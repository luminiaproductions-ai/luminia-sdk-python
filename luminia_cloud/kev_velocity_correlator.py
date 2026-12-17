"""KEV Velocity Correlator — offline CISA KEV / EPSS velocity ranking engine.

Engine: KEV_VELOCITY_CORRELATOR v1.0
Deterministic scoring over the local CVE Vault v4 (CISA KEV + FIRST.org EPSS).
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

try:
    from .cve_vault import cve_vault_search
except Exception:  # pragma: no cover - fallback for direct module load
    from luminia_cloud.cve_vault import cve_vault_search

ENGINE_NAME = "KEV_VELOCITY_CORRELATOR"
VERSION = "1.0"
DB_PATH = Path(os.environ.get("LUMINIA_KEV_VELOCITY_DB", str(Path.home() / ".luminia" / "kev_velocity.db")))

# Product surface keywords used by correlate_stack (2026 edge/appliance focus).
# Strictly specific names/tokens (zero broad substrings like "ics", "asa", "ftd", "gateway").
PRODUCT_ALIASES: Dict[str, List[str]] = {
    "fortinet": ["fortigate", "fortios", "fortinet", "fortianalyzer", "fortimail", "fortiweb"],
    "ivanti": ["ivanti", "connect secure", "pulse secure", "ivanti policy secure"],
    "paloalto": ["pan-os", "panos", "palo alto", "prisma access", "globalprotect"],
    "citrix": ["netscaler", "citrix", "citrix gateway", "citrix adc"],
    "f5": ["big-ip", "f5 big-ip", "tmui", "icontrol"],
    "cisco_asa": ["cisco asa", "cisco ftd", "firepower threat defense", "adaptive security appliance"],
    "nextjs": ["next.js", "nextjs", "next-js"],
    "drupal": ["drupal"],
    "nginx": ["nginx"],
    "envoy": ["envoy proxy", "envoy"],
    "traefik": ["traefik"],
    "cloudflare": ["cloudflare", "argo tunnel"],
    "openssh": ["openssh", "ssh server"],
    "graphql": ["graphql"],
    "openapi": ["openapi", "swagger"],
    "spring_actuator": ["spring actuator", "spring boot actuator"],
}


def _norm(value: Any) -> str:
    return str(value or "").strip().lower()


def match_product(text: str, product: str) -> bool:
    t = _norm(text)
    p = _norm(product)
    if not t or not p:
        return False
    aliases = PRODUCT_ALIASES.get(p, [p])
    for alias in aliases:
        a = _norm(alias)
        if not a:
            continue
        if re.search(rf"(?<![a-z0-9]){re.escape(a)}(?![a-z0-9])", t):
            return True
    return False


@dataclass
class VelocityFinding:
    cve_id: str
    title: str
    velocity_score: float
    cvss_score: float
    epss_score: float
    is_kev: bool
    kev_ransomware: bool
    published_year: int
    matched_product: str
    cwe_ids: List[str]
    category: str
    rationale: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def to_finding(d: Union[VelocityFinding, Dict[str, Any]]) -> VelocityFinding:
    if isinstance(d, VelocityFinding):
        return d
    if not isinstance(d, dict):
        raise TypeError(f"Expected VelocityFinding or dict, got {type(d).__name__}")
    return VelocityFinding(
        cve_id=str(d.get("cve_id", "")),
        title=str(d.get("title", "")),
        velocity_score=float(d.get("velocity_score", 0.0) or 0.0),
        cvss_score=float(d.get("cvss_score", 0.0) or 0.0),
        epss_score=float(d.get("epss_score", 0.0) or 0.0),
        is_kev=bool(d.get("is_kev", False)),
        kev_ransomware=bool(d.get("kev_ransomware", False)),
        published_year=int(d.get("published_year", 0) or 0),
        matched_product=str(d.get("matched_product", "")),
        cwe_ids=list(d.get("cwe_ids") or []),
        category=str(d.get("category", "")),
        rationale=str(d.get("rationale", "")),
    )


def compute_velocity_score(record: Dict[str, Any], matched_product: str = "") -> float:
    """Deterministic 0-100 velocity score from KEV/EPSS/CVSS/recency/surface."""
    score = 0.0
    if record.get("is_kev"):
        score += 40.0
    if record.get("kev_ransomware"):
        score += 12.0
    try:
        epss = float(record.get("epss_score") or 0.0)
    except (TypeError, ValueError):
        epss = 0.0
    score += max(0.0, min(epss, 1.0)) * 25.0
    try:
        cvss = float(record.get("cvss_score") or 0.0)
    except (TypeError, ValueError):
        cvss = 0.0
    score += (max(0.0, min(cvss, 10.0)) / 10.0) * 13.0
    year = int(record.get("published_year") or 0)
    if year >= 2026:
        score += 10.0
    elif year == 2025:
        score += 5.0
    if matched_product and match_product(str(record.get("title", "")), matched_product):
        score += 5.0
    return round(max(0.0, min(score, 100.0)), 2)


def _record_to_finding(record: Dict[str, Any], matched_product: str = "") -> VelocityFinding:
    cve_id = str(record.get("id") or record.get("cve_id") or "")
    title = str(record.get("title") or "")
    is_kev = bool(record.get("is_kev"))
    ransomware = bool(record.get("kev_ransomware"))
    epss = float(record.get("epss_score") or 0.0)
    cvss = float(record.get("cvss_score") or 0.0)
    year = int(record.get("published_year") or 0)
    product = matched_product or (str(record.get("category") or ""))
    score = compute_velocity_score(record, product)
    rationale_bits = []
    if is_kev:
        rationale_bits.append("CISA KEV listed (+40)")
    if ransomware:
        rationale_bits.append("KEV ransomware campaign (+12)")
    if epss >= 0.5:
        rationale_bits.append(f"EPSS {epss:.3f} high exploit probability (+{min(epss,1.0)*25:.1f})")
    elif epss > 0:
        rationale_bits.append(f"EPSS {epss:.3f}")
    if cvss >= 9.0:
        rationale_bits.append(f"CVSS {cvss:.1f} critical (+{cvss/10*13:.1f})")
    elif cvss > 0:
        rationale_bits.append(f"CVSS {cvss:.1f}")
    if year >= 2026:
        rationale_bits.append("2026 publication recency (+10)")
    elif year == 2025:
        rationale_bits.append("2025 publication recency (+5)")
    if product and match_product(title, product):
        rationale_bits.append(f"matches {product} surface (+5)")
    return VelocityFinding(
        cve_id=cve_id,
        title=title,
        velocity_score=score,
        cvss_score=cvss,
        epss_score=epss,
        is_kev=is_kev,
        kev_ransomware=ransomware,
        published_year=year,
        matched_product=product,
        cwe_ids=list(record.get("cwe_ids") or []),
        category=str(record.get("category") or ""),
        rationale="; ".join(rationale_bits) if rationale_bits else "baseline score",
    )


def _vault_results(**kwargs: Any) -> List[Dict[str, Any]]:
    try:
        res = cve_vault_search(**kwargs)
    except Exception as exc:
        return [{"id": "ERROR", "title": f"vault error: {exc}"}]
    if isinstance(res, dict):
        return list(res.get("results") or [])
    if isinstance(res, list):
        return res
    return []


def top_velocity(year: int = 0, min_epss: float = 0.0, kev_only: bool = False, limit: int = 25) -> Dict[str, Any]:
    records = _vault_results(query="", category="", limit=max(limit * 3, 60), semantic=False, live_fallback=False, kev_only=bool(kev_only), min_epss=float(min_epss or 0.0), min_cvss=0.0, ecosystem="", package="", year=int(year or 0))
    findings: List[VelocityFinding] = []
    for rec in records:
        if not isinstance(rec, dict):
            continue
        if str(rec.get("id", "")).startswith("ERROR"):
            continue
        if year and int(rec.get("published_year") or 0) != int(year):
            continue
        findings.append(_record_to_finding(rec))
    findings.sort(key=lambda f: (-f.velocity_score, -f.epss_score, f.cve_id))
    findings = findings[: max(1, int(limit))]
    return {
        "success": True,
        "engine": ENGINE_NAME,
        "version": VERSION,
        "count": len(findings),
        "findings": [f.to_dict() for f in findings],
    }


def correlate_stack(tech_stack: Union[List[str], List[Dict[str, Any]]], min_velocity: float = 35.0, limit: int = 30) -> Dict[str, Any]:
    products: List[str] = []
    for item in tech_stack or []:
        if isinstance(item, dict):
            p = str(item.get("product") or "")
        else:
            p = str(item or "")
        p = p.strip()
        if p and p.lower() not in [x.lower() for x in products]:
            products.append(p)
    all_findings: List[VelocityFinding] = []
    seen = set()
    for product in products:
        aliases = PRODUCT_ALIASES.get(product.lower(), [product])
        cand_records: List[Dict[str, Any]] = []
        for q in aliases[:3]:
            cand_records.extend(
                _vault_results(
                    query=q,
                    category="",
                    limit=max(limit * 2, 40),
                    semantic=False,
                    live_fallback=False,
                    kev_only=False,
                    min_epss=0.0,
                    min_cvss=0.0,
                    ecosystem="",
                    package="",
                    year=0,
                )
            )
        for rec in cand_records:
            if not isinstance(rec, dict) or str(rec.get("id", "")).startswith("ERROR"):
                continue
            title = str(rec.get("title", ""))
            if match_product(title, product) or match_product(str(rec.get("category", "")), product):
                f = _record_to_finding(rec, product)
                key = (f.cve_id, product)
                if key in seen or not f.cve_id:
                    continue
                seen.add(key)
                all_findings.append(f)
    all_findings = [f for f in all_findings if f.velocity_score >= float(min_velocity)]
    all_findings.sort(key=lambda f: (-f.velocity_score, -f.epss_score, f.cve_id))
    all_findings = all_findings[: max(1, int(limit))]
    return {
        "success": True,
        "engine": ENGINE_NAME,
        "version": VERSION,
        "products": products,
        "count": len(all_findings),
        "findings": [f.to_dict() for f in all_findings],
    }


def _init_db(db_path: Path) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute(
            "CREATE TABLE IF NOT EXISTS kev_snapshots (" "id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, scope TEXT, payload TEXT)"
        )
        conn.commit()
    finally:
        conn.close()


def record_snapshot(findings: Union[List[VelocityFinding], List[Dict[str, Any]]], db_path: Path = DB_PATH) -> Dict[str, Any]:
    db_path = Path(db_path)
    _init_db(db_path)
    norm = [to_finding(f).to_dict() for f in findings or []]
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("INSERT INTO kev_snapshots (ts, scope, payload) VALUES (?, ?, ?)", (time.time(), "snapshot", json.dumps(norm)))
        conn.commit()
    finally:
        conn.close()
    return {"success": True, "engine": ENGINE_NAME, "version": VERSION, "db_path": str(db_path), "count": len(norm)}


def detect_velocity_deltas(findings: Union[List[VelocityFinding], List[Dict[str, Any]]], db_path: Path = DB_PATH) -> Dict[str, Any]:
    db_path = Path(db_path)
    _init_db(db_path)
    current = {to_finding(f).cve_id: to_finding(f) for f in findings or []}
    prev: Dict[str, VelocityFinding] = {}
    conn = sqlite3.connect(str(db_path))
    try:
        row = conn.execute("SELECT payload FROM kev_snapshots ORDER BY id DESC LIMIT 1").fetchone()
    finally:
        conn.close()
    if row and row[0]:
        try:
            for d in json.loads(row[0]):
                f = to_finding(d)
                if f.cve_id:
                    prev[f.cve_id] = f
        except Exception:
            prev = {}
    new_kevs = [f.cve_id for cid, f in sorted(current.items()) if f.is_kev and (cid not in prev or not prev[cid].is_kev)]
    epss_spikes = [
        {"cve_id": cid, "prev": round(prev[cid].epss_score, 4), "now": round(f.epss_score, 4)}
        for cid, f in sorted(current.items())
        if cid in prev and f.epss_score - prev[cid].epss_score >= 0.05
    ]
    new_cves = [cid for cid in sorted(current) if cid not in prev]
    record_snapshot(list(current.values()), db_path=db_path)
    return {
        "success": True,
        "engine": ENGINE_NAME,
        "version": VERSION,
        "new_kevs": new_kevs,
        "epss_spikes": epss_spikes,
        "new_cves": new_cves,
        "current_count": len(current),
        "previous_count": len(prev),
    }


def push_to_godseye(findings: Union[List[VelocityFinding], List[Dict[str, Any]]], scope: str = "kev-velocity") -> Dict[str, Any]:
    from .osint_godseye import godseye

    objs: List[Any] = []
    ingested = 0
    for f in findings or []:
        f = to_finding(f)
        if not f.cve_id:
            continue
        try:
            r = godseye(action="add_entity", type="cve", value=f.cve_id, source=scope)
            if isinstance(r, dict) and (r.get("ok") or r.get("success")):
                ingested += 1
                objs.append({"cve_id": f.cve_id, "velocity_score": f.velocity_score, "is_kev": f.is_kev})
        except Exception as exc:
            objs.append({"cve_id": f.cve_id, "error": str(exc)})
    return {"success": True, "objects": objs, "count": len(objs), "ingested": ingested}


def export_dossier(result_or_findings: Union[List[VelocityFinding], List[Dict[str, Any]], Dict[str, Any]], out_path: str = "") -> Dict[str, Any]:
    if isinstance(result_or_findings, dict):
        findings = [to_finding(x) for x in result_or_findings.get("findings", [])]
        meta = {k: v for k, v in result_or_findings.items() if k != "findings"}
    else:
        findings = [to_finding(x) for x in result_or_findings or []]
        meta = {}
    lines = [f"# KEV Velocity Dossier ({ENGINE_NAME} v{VERSION})", ""]
    for k, v in sorted(meta.items()):
        lines.append(f"- **{k}**: {v}")
    lines.append("")
    for i, f in enumerate(findings, 1):
        kev = "KEV" if f.is_kev else "non-KEV"
        rw = " | ransomware" if f.kev_ransomware else ""
        lines.append(f"## {i}. {f.cve_id} — velocity {f.velocity_score:.1f} [{kev}{rw}]")
        lines.append(f"- Title: {f.title}")
        lines.append(f"- CVSS: {f.cvss_score:.1f} | EPSS: {f.epss_score:.4f} | Year: {f.published_year}")
        lines.append(f"- Product: {f.matched_product or 'n/a'} | CWEs: {', '.join(f.cwe_ids) or 'n/a'}")
        lines.append(f"- Rationale: {f.rationale}")
        lines.append("")
    payload = {
        "engine": ENGINE_NAME,
        "version": VERSION,
        "meta": meta,
        "findings": [f.to_dict() for f in findings],
    }
    out = {"success": True, "engine": ENGINE_NAME, "version": VERSION, "count": len(findings), "markdown": "\n".join(lines), "json": payload}
    if out_path:
        p = Path(out_path)
        if not str(p).endswith(".md"):
            p = p.with_suffix(".md")
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("\n".join(lines), encoding="utf-8")
        jp = p.with_suffix(".json")
        jp.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        out["out_path"] = str(p)
        out["json_path"] = str(jp)
    return out


def status() -> Dict[str, Any]:
    db_exists = DB_PATH.exists()
    last_ts: Optional[float] = None
    count = 0
    if db_exists:
        try:
            conn = sqlite3.connect(str(DB_PATH))
            try:
                row = conn.execute("SELECT MAX(ts), COUNT(*) FROM kev_snapshots").fetchone()
                if row:
                    last_ts = float(row[0]) if row[0] else None
                    count = int(row[1] or 0)
            finally:
                conn.close()
        except Exception:
            pass
    return {
        "success": True,
        "engine": ENGINE_NAME,
        "version": VERSION,
        "db_path": str(DB_PATH),
        "db_exists": db_exists,
        "snapshots": count,
        "last_snapshot_ts": last_ts,
        "actions": ["status", "top_velocity", "correlate_stack", "detect_deltas", "push_to_godseye", "export_dossier"],
    }
