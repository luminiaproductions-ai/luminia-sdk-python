"""
Luminia AETHOS — Active CVE Vault v4 (POLONIUM)
===============================================
Combines:
  1. Local SQLite FTS5 + Structured `vuln_meta` Security Intelligence Vault (~2ms lookup)
     - CISA KEV (active exploited + ransomware + due dates)
     - FIRST.org EPSS (live exploitation probability + percentile)
     - OSV.dev / GHSA (PyPI, npm, crates.io, Go, GitHub Actions with exact `affected_range` & `fixed_version`)
     - NIST NVD 2.0 High/Critical CVEs + Exploit-DB + MITRE ATT&CK Enterprise
     - Priority-Weighted Hybrid Ranking: BM25 + KEV + EPSS + CVSS + Recency + Fix-Availability
  2. Live GPU Semantic Vector Vault (:18096, BGE-small embeddings)
  3. Live Multi-API Fallback (NIST NVD 2.0 + FIRST.org EPSS + OSV.dev Package/Vuln API + Web Advisories)
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional

DEFAULT_VECTOR_URL = os.environ.get("AETHOS_VECTOR_VAULT_URL", "http://127.0.0.1:18096")
UA_HEADER = {"User-Agent": "Luminia-AETHOS-Defensive-Vault/4.0"}

_ECOSYSTEM_ALIASES = {
    "python": "PyPI",
    "pip": "PyPI",
    "pypi": "PyPI",
    "node": "npm",
    "nodejs": "npm",
    "js": "npm",
    "javascript": "npm",
    "typescript": "npm",
    "npm": "npm",
    "rust": "crates.io",
    "cargo": "crates.io",
    "crates": "crates.io",
    "crates.io": "crates.io",
    "go": "Go",
    "golang": "Go",
    "gha": "GitHub Actions",
    "github actions": "GitHub Actions",
    "github-actions": "GitHub Actions",
}


def _normalize_ecosystem(raw: str) -> str:
    k = (raw or "").strip().lower()
    if not k:
        return ""
    return _ECOSYSTEM_ALIASES.get(k, raw.strip())


def _find_vault_db() -> Optional[Path]:
    env_p = os.environ.get("AETHOS_CVE_VAULT_DB", "").strip()
    if env_p and Path(env_p).is_file():
        return Path(env_p)
    search_dirs = [
        Path("/dev/shm/ray_warp"),
        Path.home() / "Desktop" / "Luminia-AETHOS" / "vuln_feeds_cache",
        Path("/home/kali/Desktop/Luminia-AETHOS/vuln_feeds_cache"),
    ]
    for d in search_dirs:
        if d.is_dir():
            cands = sorted(d.glob("*vuln*.sqlite")) + sorted(d.glob("*mega*.sqlite"))
            for c in cands:
                if c.is_file() and c.stat().st_size > 100_000:
                    return c
    return None


def _discover_fts_table(conn: sqlite3.Connection) -> Optional[str]:
    rows = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND sql LIKE '%fts5%'"
    ).fetchall()
    return str(rows[0][0]) if rows else None


def _has_table(conn: sqlite3.Connection, name: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name = ?",
        (name,),
    ).fetchone()
    return row is not None


def _sanitize_fts_query(raw: str) -> str:
    tokens = re.findall(r"[A-Za-z0-9][A-Za-z0-9._+-]{1,40}", raw or "")
    stop = {
        "the", "and", "for", "with", "about", "over", "naar", "voor", "een",
        "het", "van", "nieuwe", "new", "recent", "latest", "denk", "eens", "cves", "cve",
    }
    clean = [t for t in tokens if t.lower() not in stop]
    if not clean:
        clean = tokens
    return " OR ".join(f'"{t}"' for t in clean[:10])


def _priority_score(bm25_raw: float, meta: Dict[str, Any]) -> float:
    """
    Deterministic priority-weighted hybrid score:
    Higher is better. Ensures active 2025/2026 CISA KEV / high-EPSS / CVSS 9+ / OSV-fixed
    advisories cleanly outrank obsolete 2008 Exploit-DB entries on broad queries while still
    respecting strong textual relevance.
    """
    # SQLite FTS5 bm25() returns negative numbers where more negative == better match.
    text_rel = min(6.0, max(0.0, -float(bm25_raw))) if bm25_raw < 0 else 1.0
    kev_boost = 4.0 if meta.get("is_kev") else 0.0
    ransom_boost = 0.8 if str(meta.get("kev_ransomware") or "").lower() == "known" else 0.0
    epss = float(meta.get("epss_score") or 0.0)
    epss_boost = min(3.5, epss * 3.5)
    cvss = float(meta.get("cvss_score") or 0.0)
    cvss_boost = min(1.5, (cvss / 10.0) * 1.5)
    yr = int(meta.get("published_year") or 0)
    if yr >= 2026:
        rec_boost = 1.6
    elif yr == 2025:
        rec_boost = 1.3
    elif yr == 2024:
        rec_boost = 0.8
    elif yr == 2023:
        rec_boost = 0.4
    else:
        rec_boost = 0.0
    fix_boost = 0.5 if meta.get("fixed_version") else 0.0
    return round(text_rel + kev_boost + ransom_boost + epss_boost + cvss_boost + rec_boost + fix_boost, 4)


def _auto_cache_advisories_to_sqlite(db_path: Optional[Path], items: List[Dict[str, Any]]) -> None:
    """Persist newly discovered live CVE / security advisories into the local SQLite FTS5 + vuln_meta vault."""
    if not items:
        return
    target_dbs = [
        p for p in (
            db_path,
            Path("/dev/shm/ray_warp/hippocampus_vuln_vault.sqlite"),
            Path("/home/kali/Desktop/Luminia-AETHOS/vuln_feeds_cache/hippocampus_mega_v3.sqlite"),
        )
        if p is not None and p.is_file()
    ]
    seen_paths: set[str] = set()
    for p in target_dbs:
        ps = str(p.resolve())
        if ps in seen_paths:
            continue
        seen_paths.add(ps)
        try:
            conn = sqlite3.connect(str(p), timeout=3.0)
            try:
                tbl = _discover_fts_table(conn)
                if not tbl:
                    continue
                cols = [r[1] for r in conn.execute(f"PRAGMA table_info({tbl})").fetchall()]
                has_meta = _has_table(conn, "vuln_meta")
                for it in items:
                    vid = str(it.get("id") or "").strip()
                    if not vid:
                        continue
                    exists = conn.execute(f"SELECT 1 FROM {tbl} WHERE upper(vuln_id) = upper(?) LIMIT 1", (vid,)).fetchone()
                    vcat = str(it.get("category") or "LIVE_CVE_ADVISORY")
                    vtitle = str(it.get("title") or vid)[:300]
                    vatt = str(it.get("attack") or "")[:900]
                    vdef = str(it.get("defense") or "Apply vendor security update and restrict untrusted network exposure.")[:600]
                    kw = f"{vid} {vtitle} {vatt} {it.get('keywords', '')}".lower()
                    if exists:
                        if "keywords" in cols:
                            conn.execute(
                                f"UPDATE {tbl} SET keywords = keywords || ' ' || ?, title = ? WHERE upper(vuln_id) = upper(?)",
                                (kw[:400], vtitle, vid),
                            )
                    else:
                        if len(cols) == 6:
                            conn.execute(f"INSERT INTO {tbl} VALUES (?, ?, ?, ?, ?, ?)", (vid, vcat, kw, vtitle, vatt, vdef))
                        elif len(cols) == 5:
                            conn.execute(f"INSERT INTO {tbl} VALUES (?, ?, ?, ?, ?)", (vid, vcat, vtitle, vatt, vdef))

                    if has_meta:
                        m_yr = re.search(r"CVE-(\d{4})-", vid, re.IGNORECASE)
                        yr = int(m_yr.group(1)) if m_yr else int(it.get("published_year") or 0)
                        conn.execute(
                            """
                            INSERT OR IGNORE INTO vuln_meta (
                                vuln_id, cve_id, cvss_score, epss_score, epss_percentile,
                                is_kev, published_year, ecosystem, package_name,
                                affected_range, fixed_version, source_feeds
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                vid,
                                vid if vid.upper().startswith("CVE-") else str(it.get("cve_id") or ""),
                                float(it.get("cvss_score") or 0.0),
                                float(it.get("epss_score") or 0.0),
                                float(it.get("epss_percentile") or 0.0),
                                1 if it.get("is_kev") else 0,
                                yr,
                                str(it.get("ecosystem") or ""),
                                str(it.get("package_name") or ""),
                                str(it.get("affected_range") or ""),
                                str(it.get("fixed_version") or ""),
                                str(it.get("source") or "live_api"),
                            ),
                        )
                conn.commit()
            finally:
                conn.close()
        except Exception:
            pass


def _fetch_live_epss(cve_ids: List[str]) -> Dict[str, Dict[str, float]]:
    if not cve_ids:
        return {}
    out: Dict[str, Dict[str, float]] = {}
    try:
        q_cves = ",".join(cve_ids[:10])
        req = urllib.request.Request(f"https://api.first.org/data/v1/epss?cve={q_cves}", headers=UA_HEADER)
        with urllib.request.urlopen(req, timeout=4.0) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
        for row in (data.get("data") or []):
            cid = str(row.get("cve") or "").upper()
            if cid:
                out[cid] = {
                    "epss_score": round(float(row.get("epss") or 0.0), 5),
                    "epss_percentile": round(float(row.get("percentile") or 0.0), 5),
                }
    except Exception:
        pass
    return out


def _fetch_live_osv_package(package: str, ecosystem: str = "", limit: int = 6) -> List[Dict[str, Any]]:
    if not package:
        return []
    hits: List[Dict[str, Any]] = []
    try:
        body: Dict[str, Any] = {"package": {"name": package}}
        if ecosystem:
            body["package"]["ecosystem"] = ecosystem
        req = urllib.request.Request(
            "https://api.osv.dev/v1/query",
            data=json.dumps(body).encode("utf-8"),
            headers={**UA_HEADER, "Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
        vulns = data.get("vulns") or []
        vulns.sort(key=lambda v: str(v.get("published") or v.get("modified") or ""), reverse=True)
        for v in vulns[:limit]:
            oid = str(v.get("id") or "").upper()
            aliases = [str(a).upper() for a in (v.get("aliases") or [])]
            cid = next((a for a in aliases if a.startswith("CVE-")), "")
            fixes: List[str] = []
            for aff in (v.get("affected") or [])[:2]:
                for rng in (aff.get("ranges") or [])[:2]:
                    for ev in (rng.get("events") or []):
                        if ev.get("fixed"):
                            fixes.append(str(ev["fixed"]))
            fix_s = ", ".join(dict.fromkeys(fixes[:3]))
            pub = str(v.get("published") or "")
            yr = int(pub[:4]) if len(pub) >= 4 and pub[:4].isdigit() else 0
            summary = str(v.get("summary") or str(v.get("details") or "")[:160]).strip()
            hits.append({
                "id": cid or oid,
                "cve_id": cid,
                "category": f"OSV_LIVE ({ecosystem or 'multi'})",
                "title": f"{cid or oid} — {ecosystem or 'pkg'}/{package}: {summary[:180]}",
                "attack": str(v.get("details") or summary)[:480],
                "defense": f"Upgrade `{package}` to fixed version: {fix_s}." if fix_s else f"Review OSV advisory {oid}.",
                "ecosystem": ecosystem,
                "package_name": package,
                "fixed_version": fix_s,
                "published_year": yr,
                "source": "osv_live_api",
            })
    except Exception:
        pass
    return hits


def _fetch_live_cve_and_web_advisories(
    query: str,
    unmatched_terms: List[str],
    limit: int = 6,
    package: str = "",
    ecosystem: str = "",
) -> List[Dict[str, Any]]:
    """
    Real-time defensive CVE & security advisory enrichment:
    1. OSV.dev live package query when `package` is specified.
    2. NIST NVD REST API v2 + FIRST.org EPSS live lookup for explicit CVE IDs.
    3. Live web security advisory search for newly published named advisories.
    """
    q = (query or "").strip()
    live_hits: List[Dict[str, Any]] = []
    seen_keys: set[str] = set()

    if package:
        for oh in _fetch_live_osv_package(package, ecosystem=ecosystem, limit=min(limit, 5)):
            k = f"{oh.get('id')}:{oh.get('package_name')}"
            if k not in seen_keys:
                seen_keys.add(k)
                live_hits.append(oh)

    if not q and live_hits:
        return live_hits[:limit]

    # Explicit CVE ID lookup against NIST NVD API v2 + FIRST EPSS
    cve_ids = list(dict.fromkeys(m.upper() for m in re.findall(r"\bCVE-\d{4}-\d{4,7}\b", q, re.IGNORECASE)))
    live_epss = _fetch_live_epss(cve_ids)
    for cid in cve_ids[:2]:
        try:
            req = urllib.request.Request(
                f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cid}",
                headers=UA_HEADER,
            )
            with urllib.request.urlopen(req, timeout=4.5) as resp:
                ndata = json.loads(resp.read().decode("utf-8", errors="replace"))
            for item in (ndata.get("vulnerabilities") or [])[:1]:
                cve_obj = item.get("cve") or {}
                descs = cve_obj.get("descriptions") or []
                en_desc = next((d.get("value", "") for d in descs if d.get("lang") == "en"), "")
                cvss_val = 0.0
                metrics = cve_obj.get("metrics") or {}
                for mk in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
                    arr = metrics.get(mk) or []
                    if arr:
                        try:
                            cvss_val = float((arr[0].get("cvssData") or {}).get("baseScore") or 0.0)
                            break
                        except ValueError:
                            pass
                if en_desc:
                    seen_keys.add(cid)
                    ep = live_epss.get(cid, {})
                    live_hits.append({
                        "id": cid,
                        "cve_id": cid,
                        "category": f"NIST_NVD_LIVE (CVSS:{cvss_val:.1f})" if cvss_val else "NIST_NVD_LIVE_ADVISORY",
                        "title": f"{cid} — {en_desc[:140]}",
                        "attack": en_desc[:480],
                        "defense": "Apply vendor patch / upgrade affected package as specified in NVD references.",
                        "cvss_score": cvss_val,
                        "epss_score": ep.get("epss_score", 0.0),
                        "epss_percentile": ep.get("epss_percentile", 0.0),
                        "source": "nvd_live_api",
                    })
        except Exception:
            pass

    # Live Web Security Advisory Search
    search_queries: List[str] = []
    if unmatched_terms:
        search_queries.append(f"{' '.join(unmatched_terms)} CVE vulnerability advisory")
    elif q:
        search_queries.append(f"{q} CVE vulnerability advisory")

    for tok in (unmatched_terms or re.findall(r"[A-Za-z0-9_-]{3,}", q)):
        t_low = tok.lower()
        if t_low.endswith(("2shell", "4shell")) and t_low not in ("php2shell", "sip2shell", "http2shell", "wp2shell", "java4shell"):
            search_queries.append("PHP2Shell OR SIP2Shell OR HTTP2Shell OR WP2Shell CVE vulnerability")
            break

    try:
        from .tools import CommercialToolHarness
        harness = CommercialToolHarness()
        for sq in search_queries[:2]:
            if len(live_hits) >= limit:
                break
            wres = harness.web_search(sq, max_results=5)
            for wr in (wres.get("results") or []):
                if len(live_hits) >= limit:
                    break
                w_title = str(wr.get("title") or "").strip()
                w_url = str(wr.get("url") or "").strip()
                w_snip = str(wr.get("snippet") or "").strip()
                if not w_title:
                    continue
                found_cves = [m.upper() for m in re.findall(r"\bCVE-\d{4}-\d{4,7}\b", f"{w_title} {w_snip}", re.IGNORECASE)]
                rec_id = found_cves[0] if found_cves else f"ADVISORY:{w_title[:36]}"
                dedup_k = f"{rec_id}:{w_url}"
                if dedup_k in seen_keys:
                    continue
                seen_keys.add(dedup_k)
                live_hits.append({
                    "id": rec_id,
                    "category": "LIVE_WEB_SECURITY_ADVISORY",
                    "title": w_title[:240],
                    "attack": f"{w_snip[:400]} (Ref: {w_url})".strip(),
                    "defense": f"Review vendor advisory at {w_url} and apply recommended security patches / network segmentation.",
                    "url": w_url,
                    "keywords": " ".join(unmatched_terms),
                    "source": f"live_advisory_{wr.get('source', 'web')}",
                })
    except Exception:
        pass

    return live_hits[:limit]


def _attach_meta_fields(hit: Dict[str, Any], meta: Dict[str, Any]) -> Dict[str, Any]:
    if not meta:
        return hit
    if meta.get("cvss_score"):
        hit["cvss_score"] = round(float(meta["cvss_score"]), 1)
    if meta.get("epss_score"):
        hit["epss_score"] = round(float(meta["epss_score"]), 5)
        hit["epss_percentile"] = round(float(meta.get("epss_percentile") or 0.0), 4)
    if meta.get("is_kev"):
        hit["is_kev"] = True
        if meta.get("kev_ransomware"):
            hit["kev_ransomware"] = meta["kev_ransomware"]
        if meta.get("kev_due_date"):
            hit["kev_due_date"] = meta["kev_due_date"]
    if meta.get("published_year"):
        hit["published_year"] = int(meta["published_year"])
    if meta.get("ecosystem"):
        hit["ecosystem"] = meta["ecosystem"]
    if meta.get("package_name"):
        hit["package_name"] = meta["package_name"]
    if meta.get("affected_range"):
        hit["affected_range"] = meta["affected_range"]
    if meta.get("fixed_version"):
        hit["fixed_version"] = meta["fixed_version"]
    if meta.get("cwe_ids"):
        hit["cwe_ids"] = meta["cwe_ids"]
    return hit


def cve_vault_search(
    query: str = "",
    category: str = "",
    limit: int = 10,
    semantic: bool = True,
    live_fallback: bool = True,
    kev_only: bool = False,
    min_epss: float = 0.0,
    min_cvss: float = 0.0,
    ecosystem: str = "",
    package: str = "",
    year: int = 0,
) -> Dict[str, Any]:
    """
    Search the local CVE Vault v4 (POLONIUM: CISA KEV + FIRST EPSS + OSV/GHSA + NVD 2.0 +
    Exploit-DB + MITRE ATT&CK) + GPU semantic vector index (:18096).
    Supports free-text queries, exact CVE/GHSA/RUSTSEC/PYSEC/EDB/MITRE IDs, structured filters
    (kev_only, min_epss, min_cvss, ecosystem, package, year), or 'latest' for newest active threats.
    """
    q = str(query or "").strip()
    cat = str(category or "").strip()
    eco = _normalize_ecosystem(str(ecosystem or ""))
    pkg = str(package or "").strip()
    lim = max(1, min(int(limit or 10), 30))
    min_epss_f = max(0.0, min(1.0, float(min_epss or 0.0)))
    min_cvss_f = max(0.0, min(10.0, float(min_cvss or 0.0)))
    yr_filter = int(year or 0)
    kev_flag = bool(kev_only)

    db_path = _find_vault_db()
    fts_hits: List[Dict[str, Any]] = []
    semantic_hits: List[Dict[str, Any]] = []
    total_indexed = 0
    gpu_vectors = 0
    vault_schema = "v3_legacy"
    meta_counts: Dict[str, int] = {}

    q_low = q.lower()
    has_struct_filters = any([kev_flag, min_epss_f > 0, min_cvss_f > 0, bool(eco), bool(pkg), yr_filter > 0])
    wants_latest = (
        (not q and not pkg)
        or q_low in ("latest", "recent", "newest", "new", "nieuwe", "2025", "2026")
        or bool(re.search(r"\b(nieuwe|latest|newest|recent)\s+cve", q_low))
    )

    if db_path is not None:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5.0)
        try:
            tbl = _discover_fts_table(conn)
            has_meta = _has_table(conn, "vuln_meta")
            if has_meta:
                vault_schema = "v4_polonium"
                meta_counts = {
                    "kev_total": int(conn.execute("SELECT COUNT(*) FROM vuln_meta WHERE is_kev = 1").fetchone()[0]),
                    "epss_scored": int(conn.execute("SELECT COUNT(*) FROM vuln_meta WHERE epss_score > 0").fetchone()[0]),
                    "with_fixed_version": int(conn.execute("SELECT COUNT(*) FROM vuln_meta WHERE fixed_version != ''").fetchone()[0]),
                }

            if tbl and re.match(r"^[A-Za-z0-9_]+$", tbl):
                total_indexed = int(conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0])

                def _load_meta_map(vids: List[str]) -> Dict[str, Dict[str, Any]]:
                    if not has_meta or not vids:
                        return {}
                    ph = ",".join("?" for _ in vids)
                    mrows = conn.execute(
                        f"SELECT vuln_id, cve_id, cvss_score, epss_score, epss_percentile, is_kev, "
                        f"kev_ransomware, kev_due_date, published_year, ecosystem, package_name, "
                        f"affected_range, fixed_version, cwe_ids FROM vuln_meta WHERE vuln_id IN ({ph})",
                        vids,
                    ).fetchall()
                    out_m: Dict[str, Dict[str, Any]] = {}
                    for r in mrows:
                        out_m[str(r[0])] = {
                            "cve_id": r[1], "cvss_score": r[2], "epss_score": r[3],
                            "epss_percentile": r[4], "is_kev": bool(r[5]),
                            "kev_ransomware": r[6], "kev_due_date": r[7],
                            "published_year": r[8], "ecosystem": r[9],
                            "package_name": r[10], "affected_range": r[11],
                            "fixed_version": r[12], "cwe_ids": r[13],
                        }
                    return out_m

                def _passes_filters(m: Dict[str, Any]) -> bool:
                    if kev_flag and not m.get("is_kev"):
                        return False
                    if min_epss_f > 0 and float(m.get("epss_score") or 0.0) < min_epss_f:
                        return False
                    if min_cvss_f > 0 and float(m.get("cvss_score") or 0.0) < min_cvss_f:
                        return False
                    if eco and str(m.get("ecosystem") or "").lower() != eco.lower():
                        return False
                    if pkg and pkg.lower() not in str(m.get("package_name") or "").lower():
                        return False
                    if yr_filter > 0 and int(m.get("published_year") or 0) != yr_filter:
                        return False
                    return True

                raw_candidates: List[tuple] = []  # (vid, vcat, vtitle, vatt, vdef, bm25_score)

                # Mode A: Structured package/ecosystem/filter-first query when query is empty or wants_latest
                if has_meta and (pkg or (wants_latest and has_struct_filters) or (not q and has_struct_filters)):
                    wheres = ["1=1"]
                    params: List[Any] = []
                    if kev_flag:
                        wheres.append("is_kev = 1")
                    if min_epss_f > 0:
                        wheres.append("epss_score >= ?")
                        params.append(min_epss_f)
                    if min_cvss_f > 0:
                        wheres.append("cvss_score >= ?")
                        params.append(min_cvss_f)
                    if eco:
                        wheres.append("lower(ecosystem) = lower(?)")
                        params.append(eco)
                    if pkg:
                        wheres.append("lower(package_name) LIKE ?")
                        params.append(f"%{pkg.lower()}%")
                    if yr_filter > 0:
                        wheres.append("published_year = ?")
                        params.append(yr_filter)
                    sql_m = (
                        f"SELECT vuln_id FROM vuln_meta WHERE {' AND '.join(wheres)} "
                        f"ORDER BY published_year DESC, is_kev DESC, epss_score DESC, cvss_score DESC LIMIT ?"
                    )
                    params.append(max(lim * 4, 60))
                    vids_sel = [str(r[0]) for r in conn.execute(sql_m, params).fetchall()]
                    if vids_sel:
                        ph = ",".join("?" for _ in vids_sel)
                        frows = conn.execute(
                            f"SELECT vuln_id, category, title, attack_mechanics, defense_remediation "
                            f"FROM {tbl} WHERE vuln_id IN ({ph})",
                            vids_sel,
                        ).fetchall()
                        for vid, vcat, vtitle, vatt, vdef in frows:
                            if cat and cat.lower() not in str(vcat).lower():
                                continue
                            raw_candidates.append((vid, vcat, vtitle, vatt, vdef, -2.0))

                # Mode B: Latest active threats (KEV + High-EPSS + 2025/2026 Critical)
                elif wants_latest:
                    if has_meta:
                        vids_sel = [
                            str(r[0]) for r in conn.execute(
                                "SELECT vuln_id FROM vuln_meta "
                                "WHERE published_year >= 2025 AND (is_kev = 1 OR epss_score >= 0.05 OR cvss_score >= 8.5) "
                                "ORDER BY published_year DESC, is_kev DESC, epss_score DESC, cvss_score DESC LIMIT ?",
                                (max(lim * 4, 60),),
                            ).fetchall()
                        ]
                        if vids_sel:
                            ph = ",".join("?" for _ in vids_sel)
                            frows = conn.execute(
                                f"SELECT vuln_id, category, title, attack_mechanics, defense_remediation "
                                f"FROM {tbl} WHERE vuln_id IN ({ph})",
                                vids_sel,
                            ).fetchall()
                            for vid, vcat, vtitle, vatt, vdef in frows:
                                if cat and cat.lower() not in str(vcat).lower():
                                    continue
                                raw_candidates.append((vid, vcat, vtitle, vatt, vdef, -2.0))
                    if not raw_candidates:
                        rows = conn.execute(
                            f"SELECT vuln_id, category, title, attack_mechanics, defense_remediation "
                            f"FROM {tbl} WHERE vuln_id LIKE 'CVE-2026-%' OR vuln_id LIKE 'CVE-2025-%' "
                            f"ORDER BY vuln_id DESC LIMIT ?",
                            (max(lim * 3, 40),),
                        ).fetchall()
                        for r in rows:
                            raw_candidates.append((*r, -1.5))

                # Mode C: Exact ID lookup or Hybrid FTS5 + Priority Reranking
                else:
                    if re.match(r"^(?:CVE-\d{4}-\d+|GHSA-[A-Za-z0-9-]+|PYSEC-\d{4}-\d+|RUSTSEC-\d{4}-\d+|GO-\d{4}-\d+|EDB-\d+|T\d{4}(?:\.\d+)?)$", q, re.IGNORECASE):
                        rows = conn.execute(
                            f"SELECT vuln_id, category, title, attack_mechanics, defense_remediation "
                            f"FROM {tbl} WHERE upper(vuln_id) = upper(?) LIMIT ?",
                            (q, lim),
                        ).fetchall()
                        for r in rows:
                            raw_candidates.append((*r, -10.0))

                    if not raw_candidates:
                        fts_q = _sanitize_fts_query(f"{q} {pkg}".strip())
                        fetch_k = max(lim * 8, 80)
                        if fts_q:
                            if has_meta and has_struct_filters:
                                m_wheres: List[str] = [f"{tbl} MATCH ?"]
                                m_params: List[Any] = [fts_q]
                                if cat:
                                    m_wheres.append(f"lower({tbl}.category) LIKE ?")
                                    m_params.append(f"%{cat.lower()}%")
                                if kev_flag:
                                    m_wheres.append("m.is_kev = 1")
                                if min_epss_f > 0:
                                    m_wheres.append("m.epss_score >= ?")
                                    m_params.append(min_epss_f)
                                if min_cvss_f > 0:
                                    m_wheres.append("m.cvss_score >= ?")
                                    m_params.append(min_cvss_f)
                                if eco:
                                    m_wheres.append("lower(m.ecosystem) = lower(?)")
                                    m_params.append(eco)
                                if pkg:
                                    m_wheres.append("lower(m.package_name) LIKE ?")
                                    m_params.append(f"%{pkg.lower()}%")
                                if yr_filter > 0:
                                    m_wheres.append("m.published_year = ?")
                                    m_params.append(yr_filter)
                                m_params.append(fetch_k)
                                rows = conn.execute(
                                    f"SELECT {tbl}.vuln_id, {tbl}.category, {tbl}.title, {tbl}.attack_mechanics, {tbl}.defense_remediation, bm25({tbl}) "
                                    f"FROM {tbl} INNER JOIN vuln_meta m ON m.vuln_id = {tbl}.vuln_id "
                                    f"WHERE {' AND '.join(m_wheres)} "
                                    f"ORDER BY m.is_kev DESC, m.published_year DESC, m.epss_score DESC, bm25({tbl}) LIMIT ?",
                                    m_params,
                                ).fetchall()
                            elif cat:
                                rows = conn.execute(
                                    f"SELECT vuln_id, category, title, attack_mechanics, defense_remediation, bm25({tbl}) "
                                    f"FROM {tbl} WHERE {tbl} MATCH ? AND lower(category) LIKE ? "
                                    f"ORDER BY bm25({tbl}) LIMIT ?",
                                    (fts_q, f"%{cat.lower()}%", fetch_k),
                                ).fetchall()
                            else:
                                rows = conn.execute(
                                    f"SELECT vuln_id, category, title, attack_mechanics, defense_remediation, bm25({tbl}) "
                                    f"FROM {tbl} WHERE {tbl} MATCH ? ORDER BY bm25({tbl}) LIMIT ?",
                                    (fts_q, fetch_k),
                                ).fetchall()
                            raw_candidates.extend(rows)

                meta_map = _load_meta_map([str(r[0]) for r in raw_candidates])
                scored_hits: List[tuple] = []
                seen_vids: set[str] = set()
                for vid, vcat, vtitle, vatt, vdef, bm25_val in raw_candidates:
                    vid_s = str(vid)
                    if vid_s in seen_vids:
                        continue
                    seen_vids.add(vid_s)
                    m = meta_map.get(vid_s, {})
                    if has_meta and has_struct_filters and not _passes_filters(m):
                        continue
                    prio = _priority_score(float(bm25_val), m) if has_meta else round(-float(bm25_val), 4)
                    hit: Dict[str, Any] = {
                        "id": vid_s,
                        "category": str(vcat),
                        "priority_score": prio,
                        "title": str(vtitle)[:240],
                        "attack": str(vatt)[:480],
                        "defense": str(vdef)[:360],
                        "source": "local_cve_vault_v4" if has_meta else "local_cve_fts5_51k",
                    }
                    _attach_meta_fields(hit, m)
                    scored_hits.append((prio, hit))

                scored_hits.sort(key=lambda x: x[0], reverse=True)
                fts_hits = [h for _, h in scored_hits[:lim]]
        except Exception as exc:
            fts_hits.append({"error": f"FTS5 query warning: {exc}"})
        finally:
            conn.close()

    # 2. Live GPU Semantic Vector Vault (:18096)
    if semantic and q and not wants_latest and not has_struct_filters:
        try:
            payload = json.dumps({"query": q, "limit": min(lim, 10)}).encode("utf-8")
            req = urllib.request.Request(
                f"{DEFAULT_VECTOR_URL.rstrip('/')}/search",
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=4.0) as resp:
                vdata = json.loads(resp.read().decode("utf-8", errors="replace"))
            if vdata.get("ok"):
                seen_ids = {h.get("id") for h in fts_hits}
                for hit in vdata.get("hits") or []:
                    hid = str(hit.get("id") or "")
                    if hid and hid not in seen_ids:
                        semantic_hits.append({
                            "id": hid,
                            "category": str(hit.get("source") or "GPU_SEMANTIC_VAULT"),
                            "score": round(float(hit.get("score") or 0.0), 4),
                            "title": str(hit.get("text") or "")[:360],
                            "source": "gpu_semantic_vector_vault",
                        })
                        seen_ids.add(hid)
                gpu_vectors = 8894
        except Exception:
            pass

    if not db_path and not semantic_hits:
        return {
            "success": False,
            "error": "Neither local CVE SQLite vault nor GPU Semantic Vector API (:18096) is reachable.",
        }

    # Detect unmatched query terms
    unmatched_terms: List[str] = []
    if q and not wants_latest:
        q_tokens = [
            t for t in re.findall(r"[A-Za-z0-9][A-Za-z0-9._+-]{2,40}", q)
            if t.lower() not in {"the", "and", "for", "with", "about", "cve", "cves", "exploit", "details", "vuln", "vulnerability"}
        ]
        combined_hit_blob = " ".join(
            f"{h.get('id', '')} {h.get('title', '')} {h.get('attack', '')} {h.get('defense', '')} {h.get('package_name', '')}"
            for h in (fts_hits + semantic_hits)
        ).lower()
        for tok in q_tokens:
            if tok.lower() not in combined_hit_blob:
                unmatched_terms.append(tok)

    # 3. Live Multi-API Fallback (OSV.dev package API + NIST NVD 2.0 + FIRST EPSS + Web Advisories)
    live_advisories: List[Dict[str, Any]] = []
    if live_fallback and not wants_latest and (not fts_hits or unmatched_terms):
        live_advisories = _fetch_live_cve_and_web_advisories(
            q, unmatched_terms, limit=min(lim, 6), package=pkg, ecosystem=eco
        )
        if live_advisories:
            _auto_cache_advisories_to_sqlite(db_path, live_advisories)
            seen_fts_ids = {f"{h.get('id')}:{h.get('title')}" for h in fts_hits}
            for lh in live_advisories:
                lk = f"{lh.get('id')}:{lh.get('title')}"
                if lk not in seen_fts_ids:
                    fts_hits.append(lh)
                    seen_fts_ids.add(lk)
            combined_after = " ".join(
                f"{h.get('id', '')} {h.get('title', '')} {h.get('attack', '')}"
                for h in fts_hits
            ).lower()
            unmatched_terms = [t for t in unmatched_terms if t.lower() not in combined_after]

    out_payload: Dict[str, Any] = {
        "success": True,
        "vault_schema": vault_schema,
        "query": q or (f"package:{pkg}" if pkg else "latest"),
        "filters": {
            "category": cat or None,
            "kev_only": kev_flag,
            "min_epss": min_epss_f or None,
            "min_cvss": min_cvss_f or None,
            "ecosystem": eco or None,
            "package": pkg or None,
            "year": yr_filter or None,
        },
        "vault_stats": {
            "local_records_indexed": total_indexed,
            **meta_counts,
            "gpu_vectors_queried": gpu_vectors,
            "live_advisories_fetched": len(live_advisories),
        },
        "fts5_count": len(fts_hits),
        "semantic_count": len(semantic_hits),
        "results": fts_hits[:lim],
        **({"semantic_hits": semantic_hits} if semantic_hits else {}),
        **({"live_advisories": live_advisories} if live_advisories else {}),
    }
    if unmatched_terms:
        out_payload["unmatched_query_terms"] = unmatched_terms
    return out_payload
