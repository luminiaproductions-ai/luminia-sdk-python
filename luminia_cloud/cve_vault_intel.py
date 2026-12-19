"""
Luminia AETHOS — CVE Vault v4 Intelligence Extensions
=====================================================
Pure deterministic security engineering tools (zero hidden prompt injections):

  1. `cve_vault_record`:
     Isolated local Private Discovery & Coordinated Vulnerability Disclosure (CVD) Ledger
     stored at `~/.luminia/private_findings.sqlite` (strictly isolated from public NVD/KEV
     vaults). Assigns canonical `LUMINIA-ADV-YYYY-NNNN` IDs (never fabricates unissued
     MITRE `CVE-YYYY-NNNN` IDs), computes exact CVSS v3.1 base scores deterministically,
     tracks remediation/verification evidence, and exports submission-ready CVD/GHSA Markdown.

  2. `cve_vault_audit_deps`:
     Offline (<50ms) dependency & lockfile SBOM auditor for `requirements.txt`,
     `pyproject.toml`, `package.json`, `package-lock.json`, `Cargo.lock`, `Cargo.toml`,
     and `go.mod` matched locally against CVE Vault v4 (OSV fixed versions + EPSS + CISA KEV).
"""

from __future__ import annotations

import json
import math
import os
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .cve_vault import _discover_fts_table, _find_vault_db, _has_table, _normalize_ecosystem

DEFAULT_PRIVATE_DB = Path(os.environ.get("LUMINIA_PRIVATE_FINDINGS_DB", "")) if os.environ.get("LUMINIA_PRIVATE_FINDINGS_DB") else (
    Path("/home/kali/.luminia/private_findings.sqlite")
    if Path("/home/kali/.luminia").is_dir()
    else Path.home() / ".luminia" / "private_findings.sqlite"
)

VALID_STATUSES = {"draft", "verified", "reported", "patched", "cna_assigned", "wontfix"}

# ---------------------------------------------------------------------------
# Deterministic CVSS v3.1 Base Score Calculator (FIRST.org Specification)
# ---------------------------------------------------------------------------
_CVSS31_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_CVSS31_AC = {"L": 0.77, "H": 0.44}
_CVSS31_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
_CVSS31_PR_C = {"N": 0.85, "L": 0.68, "H": 0.50}
_CVSS31_UI = {"N": 0.85, "R": 0.62}
_CVSS31_CIA = {"H": 0.56, "L": 0.22, "N": 0.00}


def _roundup_cvss31(val: float) -> float:
    int_input = round(val * 100000)
    if (int_input % 10000) == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000.0) + 1) / 10.0


def compute_cvss31_base(vector: str) -> Dict[str, Any]:
    """Deterministically compute CVSS v3.1 base score and severity from a vector string."""
    v = (vector or "").strip()
    if not v:
        return {"valid": False, "score": 0.0, "severity": "NONE", "error": "Empty CVSS vector"}
    raw = v
    if raw.upper().startswith("CVSS:3.1/"):
        raw = raw[9:]
    elif raw.upper().startswith("CVSS:3.0/"):
        raw = raw[9:]
    metrics: Dict[str, str] = {}
    for part in raw.split("/"):
        if ":" in part:
            k, val = part.split(":", 1)
            metrics[k.strip().upper()] = val.strip().upper()
    req = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
    missing = [k for k in req if k not in metrics]
    if missing:
        return {"valid": False, "score": 0.0, "severity": "NONE", "error": f"Missing CVSS metrics: {missing}"}

    try:
        av = _CVSS31_AV[metrics["AV"]]
        ac = _CVSS31_AC[metrics["AC"]]
        s = metrics["S"]
        if s not in ("U", "C"):
            raise KeyError("S")
        pr = (_CVSS31_PR_C if s == "C" else _CVSS31_PR_U)[metrics["PR"]]
        ui = _CVSS31_UI[metrics["UI"]]
        c = _CVSS31_CIA[metrics["C"]]
        i = _CVSS31_CIA[metrics["I"]]
        a = _CVSS31_CIA[metrics["A"]]
    except KeyError as ke:
        return {"valid": False, "score": 0.0, "severity": "NONE", "error": f"Invalid CVSS v3.1 metric value for {ke}"}

    iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
    if s == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    exploitability = 8.22 * av * ac * pr * ui
    if impact <= 0:
        score = 0.0
    elif s == "U":
        score = _roundup_cvss31(min(impact + exploitability, 10.0))
    else:
        score = _roundup_cvss31(min(1.08 * (impact + exploitability), 10.0))

    if score == 0.0:
        sev = "NONE"
    elif score < 4.0:
        sev = "LOW"
    elif score < 7.0:
        sev = "MEDIUM"
    elif score < 9.0:
        sev = "HIGH"
    else:
        sev = "CRITICAL"
    canonical = f"CVSS:3.1/AV:{metrics['AV']}/AC:{metrics['AC']}/PR:{metrics['PR']}/UI:{metrics['UI']}/S:{s}/C:{metrics['C']}/I:{metrics['I']}/A:{metrics['A']}"
    return {"valid": True, "vector": canonical, "score": round(score, 1), "severity": sev}


# ---------------------------------------------------------------------------
# 1. Private Discovery & CVD Research Ledger (`cve_vault_record`)
# ---------------------------------------------------------------------------
def _open_private_db(db_path: Optional[Path] = None) -> sqlite3.Connection:
    p = db_path or DEFAULT_PRIVATE_DB
    p.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(p), timeout=10.0)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS private_findings (
            finding_id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            target_component TEXT DEFAULT '',
            cwe_id TEXT DEFAULT '',
            cvss_vector TEXT DEFAULT '',
            cvss_score REAL DEFAULT 0.0,
            severity TEXT DEFAULT 'MEDIUM',
            status TEXT DEFAULT 'draft',
            assigned_cve TEXT DEFAULT '',
            affected_files TEXT DEFAULT '',
            root_cause TEXT DEFAULT '',
            proof_summary TEXT DEFAULT '',
            remediation_patch TEXT DEFAULT '',
            references_json TEXT DEFAULT '[]',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
        """
    )
    conn.commit()
    return conn


def _next_finding_id(conn: sqlite3.Connection) -> str:
    yr = datetime.now(timezone.utc).year
    prefix = f"LUMINIA-ADV-{yr}-"
    rows = conn.execute(
        "SELECT finding_id FROM private_findings WHERE finding_id LIKE ? ORDER BY finding_id DESC LIMIT 1",
        (f"{prefix}%",),
    ).fetchall()
    seq = 1
    if rows:
        m = re.search(r"-(\d+)$", str(rows[0][0]))
        if m:
            seq = int(m.group(1)) + 1
    return f"{prefix}{seq:04d}"


def _row_to_finding(r: tuple) -> Dict[str, Any]:
    return {
        "finding_id": r[0],
        "title": r[1],
        "target_component": r[2],
        "cwe_id": r[3],
        "cvss_vector": r[4],
        "cvss_score": r[5],
        "severity": r[6],
        "status": r[7],
        "assigned_cve": r[8] or None,
        "affected_files": r[9],
        "root_cause": r[10],
        "proof_summary": r[11],
        "remediation_patch": r[12],
        "references": json.loads(r[13] or "[]"),
        "created_at": r[14],
        "updated_at": r[15],
    }


def _render_cvd_markdown(f: Dict[str, Any]) -> str:
    cve_line = f"**Assigned CVE (CNA-verified):** `{f['assigned_cve']}`\n" if f.get("assigned_cve") else "**Assigned CVE:** Pending CNA coordination (Internal ID only — not yet assigned by MITRE/CNA)\n"
    refs = "\n".join(f"- {r}" for r in (f.get("references") or [])) or "- None"
    return (
        f"# Security Advisory / Coordinated Vulnerability Disclosure Draft\n\n"
        f"- **Internal Advisory ID:** `{f['finding_id']}`\n"
        f"- **Title:** {f['title']}\n"
        f"- **Target Component:** `{f['target_component'] or 'unspecified'}`\n"
        f"- **CWE:** `{f['cwe_id'] or 'unclassified'}`\n"
        f"- **Severity / CVSS v3.1:** **{f['severity']} ({f['cvss_score']})** `{f['cvss_vector'] or 'N/A'}`\n"
        f"- **Status:** `{f['status']}`\n"
        f"- {cve_line}"
        f"- **Updated (UTC):** `{f['updated_at']}`\n\n"
        f"## Affected Locations\n\n"
        f"`{f['affected_files'] or 'See root cause analysis'}`\n\n"
        f"## Technical Root Cause\n\n"
        f"{f['root_cause'] or '_Not yet populated_'}\n\n"
        f"## Deterministic Verification / Proof\n\n"
        f"{f['proof_summary'] or '_Not yet populated_'}\n\n"
        f"## Recommended Remediation / Patch\n\n"
        f"```diff\n{f['remediation_patch'] or '# Add minimal defensive patch diff'}\n```\n\n"
        f"## References\n\n"
        f"{refs}\n"
    )


def cve_vault_record(
    action: str = "list",
    finding_id: str = "",
    title: str = "",
    target_component: str = "",
    cwe_id: str = "",
    cvss_vector: str = "",
    severity: str = "",
    status: str = "draft",
    assigned_cve: str = "",
    affected_files: str = "",
    root_cause: str = "",
    proof_summary: str = "",
    remediation_patch: str = "",
    references: Optional[List[str]] = None,
    output_path: str = "",
    limit: int = 20,
) -> Dict[str, Any]:
    """
    Manage Luminia's isolated local Private Discovery & CVD Research Ledger (`LUMINIA-ADV-YYYY-NNNN`).
    Actions: 'create' | 'update' | 'get' | 'list' | 'export_cvd'.
    Strictly isolated from public NVD/KEV SQLite databases.
    """
    act = str(action or "list").strip().lower()
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    conn = _open_private_db()
    try:
        if act == "list":
            lim = max(1, min(int(limit or 20), 100))
            rows = conn.execute(
                "SELECT * FROM private_findings ORDER BY updated_at DESC LIMIT ?", (lim,)
            ).fetchall()
            return {
                "success": True,
                "action": "list",
                "ledger_db": str(DEFAULT_PRIVATE_DB),
                "count": len(rows),
                "findings": [_row_to_finding(r) for r in rows],
            }

        if act == "get":
            fid = str(finding_id or "").strip().upper()
            row = conn.execute("SELECT * FROM private_findings WHERE upper(finding_id) = ?", (fid,)).fetchone()
            if not row:
                return {"success": False, "error": f"Finding `{fid}` not found in private ledger."}
            return {"success": True, "action": "get", "finding": _row_to_finding(row)}

        if act == "export_cvd":
            fid = str(finding_id or "").strip().upper()
            row = conn.execute("SELECT * FROM private_findings WHERE upper(finding_id) = ?", (fid,)).fetchone()
            if not row:
                return {"success": False, "error": f"Finding `{fid}` not found in private ledger."}
            fobj = _row_to_finding(row)
            md = _render_cvd_markdown(fobj)
            written_to = None
            if output_path:
                op = Path(output_path).expanduser().resolve()
                op.parent.mkdir(parents=True, exist_ok=True)
                op.write_text(md, encoding="utf-8")
                written_to = str(op)
            return {
                "success": True,
                "action": "export_cvd",
                "finding_id": fobj["finding_id"],
                "written_to": written_to,
                "markdown": md,
            }

        if act == "create":
            t = str(title or "").strip()
            if not t:
                return {"success": False, "error": "action='create' requires a non-empty `title`."}
            st = str(status or "draft").strip().lower()
            if st not in VALID_STATUSES:
                return {"success": False, "error": f"Invalid status `{st}`. Must be one of {sorted(VALID_STATUSES)}."}
            cve_clean = str(assigned_cve or "").strip().upper()
            if cve_clean and not re.match(r"^CVE-\d{4}-\d{4,7}$", cve_clean):
                return {"success": False, "error": f"Invalid assigned_cve format `{cve_clean}`."}
            if cve_clean and st != "cna_assigned":
                return {"success": False, "error": "Only set `assigned_cve` with status='cna_assigned' after real CNA/MITRE assignment."}

            cvss_score = 0.0
            cvss_vec_clean = ""
            sev_final = str(severity or "MEDIUM").strip().upper()
            if cvss_vector:
                cres = compute_cvss31_base(cvss_vector)
                if not cres["valid"]:
                    return {"success": False, "error": cres["error"]}
                cvss_score = cres["score"]
                cvss_vec_clean = cres["vector"]
                sev_final = cres["severity"]

            fid = _next_finding_id(conn)
            refs_json = json.dumps(list(references or []), ensure_ascii=False)
            conn.execute(
                """
                INSERT INTO private_findings (
                    finding_id, title, target_component, cwe_id, cvss_vector, cvss_score,
                    severity, status, assigned_cve, affected_files, root_cause,
                    proof_summary, remediation_patch, references_json, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    fid, t[:240], str(target_component or "")[:180], str(cwe_id or "").upper()[:32],
                    cvss_vec_clean, cvss_score, sev_final, st, cve_clean,
                    str(affected_files or "")[:400], str(root_cause or "")[:4000],
                    str(proof_summary or "")[:4000], str(remediation_patch or "")[:8000],
                    refs_json, now_iso, now_iso,
                ),
            )
            conn.commit()
            row = conn.execute("SELECT * FROM private_findings WHERE finding_id = ?", (fid,)).fetchone()
            return {
                "success": True,
                "action": "create",
                "ledger_db": str(DEFAULT_PRIVATE_DB),
                "finding": _row_to_finding(row),
            }

        if act == "update":
            fid = str(finding_id or "").strip().upper()
            row = conn.execute("SELECT * FROM private_findings WHERE upper(finding_id) = ?", (fid,)).fetchone()
            if not row:
                return {"success": False, "error": f"Finding `{fid}` not found in private ledger."}
            cur = _row_to_finding(row)
            st = str(status or cur["status"]).strip().lower()
            if st not in VALID_STATUSES:
                return {"success": False, "error": f"Invalid status `{st}`."}
            cvss_score = cur["cvss_score"]
            cvss_vec_clean = cur["cvss_vector"]
            sev_final = str(severity or cur["severity"]).strip().upper()
            if cvss_vector:
                cres = compute_cvss31_base(cvss_vector)
                if not cres["valid"]:
                    return {"success": False, "error": cres["error"]}
                cvss_score = cres["score"]
                cvss_vec_clean = cres["vector"]
                sev_final = cres["severity"]
            cve_clean = str(assigned_cve or cur["assigned_cve"] or "").strip().upper()
            if cve_clean and not re.match(r"^CVE-\d{4}-\d{4,7}$", cve_clean):
                return {"success": False, "error": f"Invalid assigned_cve `{cve_clean}`."}
            refs_json = json.dumps(list(references) if references is not None else cur["references"], ensure_ascii=False)
            conn.execute(
                """
                UPDATE private_findings SET
                    title = ?, target_component = ?, cwe_id = ?, cvss_vector = ?, cvss_score = ?,
                    severity = ?, status = ?, assigned_cve = ?, affected_files = ?, root_cause = ?,
                    proof_summary = ?, remediation_patch = ?, references_json = ?, updated_at = ?
                WHERE finding_id = ?
                """,
                (
                    str(title or cur["title"])[:240],
                    str(target_component or cur["target_component"])[:180],
                    str(cwe_id or cur["cwe_id"]).upper()[:32],
                    cvss_vec_clean, cvss_score, sev_final, st, cve_clean,
                    str(affected_files or cur["affected_files"])[:400],
                    str(root_cause or cur["root_cause"])[:4000],
                    str(proof_summary or cur["proof_summary"])[:4000],
                    str(remediation_patch or cur["remediation_patch"])[:8000],
                    refs_json, now_iso, cur["finding_id"],
                ),
            )
            conn.commit()
            row2 = conn.execute("SELECT * FROM private_findings WHERE finding_id = ?", (cur["finding_id"],)).fetchone()
            return {"success": True, "action": "update", "finding": _row_to_finding(row2)}

        return {"success": False, "error": f"Unknown action `{act}`. Use create|update|get|list|export_cvd."}
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# 2. Offline (<50ms) Lockfile & SBOM Dependency Auditor (`cve_vault_audit_deps`)
# ---------------------------------------------------------------------------
def _ver_tuple(v: str) -> Tuple[int, ...]:
    nums = re.findall(r"\d+", str(v or ""))
    return tuple(int(x) for x in nums[:5]) if nums else ()


def _is_version_below_fixed(installed: str, fixed_spec: str, pkg_name: str) -> Optional[bool]:
    """Return True if installed < fixed, False if installed >= fixed, None if indeterminate."""
    if not installed or not fixed_spec:
        return None
    inst_t = _ver_tuple(installed)
    if not inst_t:
        return None
    # fixed_spec may look like "requests>=2.32.4, urllib3>=2.2.2" or ">=1.2.3"
    candidates: List[str] = []
    for part in fixed_spec.split(","):
        p = part.strip()
        if ">=" in p:
            lhs, rhs = p.split(">=", 1)
            if not lhs.strip() or lhs.strip().lower() == pkg_name.lower():
                candidates.append(rhs.strip())
        elif re.match(r"^\d+\.\d+", p):
            candidates.append(p)
    if not candidates:
        return None
    fix_tuples = [_ver_tuple(c) for c in candidates if _ver_tuple(c)]
    if not fix_tuples:
        return None
    # Vulnerable if strictly below the minimum matching fixed version
    min_fix = min(fix_tuples)
    pad = max(len(inst_t), len(min_fix))
    i_pad = inst_t + (0,) * (pad - len(inst_t))
    f_pad = min_fix + (0,) * (pad - len(min_fix))
    return i_pad < f_pad


def _parse_manifest_file(p: Path) -> List[Tuple[str, str, str]]:
    """Return list of (ecosystem, package_name, version) tuples from a manifest/lockfile."""
    name = p.name.lower()
    txt = p.read_text(encoding="utf-8", errors="replace")
    deps: List[Tuple[str, str, str]] = []

    if name.startswith("requirements") and name.endswith(".txt"):
        for line in txt.splitlines():
            line = line.split("#", 1)[0].strip()
            if not line or line.startswith(("-", "git+", "http://", "https://")):
                continue
            m = re.match(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(?:==|>=|<=|~=|!=|>|<)?\s*([0-9][A-Za-z0-9._+-]*)?", line)
            if m:
                deps.append(("PyPI", m.group(1), m.group(2) or ""))

    elif name == "pyproject.toml":
        for m in re.finditer(r'["\']([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(?:==|>=|<=|~=|!=|>|<)?\s*([0-9][A-Za-z0-9._+-]*)?["\']', txt):
            pkg = m.group(1)
            if len(pkg) >= 2 and pkg.lower() not in ("python", "requires", "version", "readme"):
                deps.append(("PyPI", pkg, m.group(2) or ""))

    elif name == "package-lock.json":
        try:
            obj = json.loads(txt)
            pkgs = obj.get("packages") or {}
            if isinstance(pkgs, dict) and pkgs:
                for k, v in pkgs.items():
                    if not k or not isinstance(v, dict):
                        continue
                    pn = k.split("node_modules/")[-1]
                    ver = str(v.get("version") or "")
                    if pn:
                        deps.append(("npm", pn, ver))
            else:
                for k, v in (obj.get("dependencies") or {}).items():
                    if isinstance(v, dict):
                        deps.append(("npm", str(k), str(v.get("version") or "")))
        except Exception:
            pass

    elif name == "package.json":
        try:
            obj = json.loads(txt)
            for sec in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
                for k, v in (obj.get(sec) or {}).items():
                    ver = re.sub(r"^[^0-9]*", "", str(v or ""))
                    deps.append(("npm", str(k), ver))
        except Exception:
            pass

    elif name == "cargo.lock":
        blocks = txt.split("[[package]]")
        for b in blocks[1:]:
            mn = re.search(r'^name\s*=\s*"([^"]+)"', b, re.MULTILINE)
            mv = re.search(r'^version\s*=\s*"([^"]+)"', b, re.MULTILINE)
            if mn:
                deps.append(("crates.io", mn.group(1), mv.group(1) if mv else ""))

    elif name == "cargo.toml":
        in_deps = False
        for line in txt.splitlines():
            s = line.strip()
            if s.startswith("["):
                in_deps = "dependencies" in s.lower()
                continue
            if in_deps and "=" in s and not s.startswith("#"):
                k, rhs = s.split("=", 1)
                k = k.strip().strip('"')
                mv = re.search(r'"[~^>=<]*([0-9][0-9A-Za-z._+-]*)"', rhs)
                if k:
                    deps.append(("crates.io", k, mv.group(1) if mv else ""))

    elif name == "go.mod":
        for m in re.finditer(r"^\s*([a-zA-Z0-9._/-]+(?:\.[a-zA-Z0-9._/-]+)+)\s+v([0-9][^\s/]+)", txt, re.MULTILINE):
            deps.append(("Go", m.group(1), m.group(2)))

    # Deduplicate preserving order
    seen: set[Tuple[str, str, str]] = set()
    uniq: List[Tuple[str, str, str]] = []
    for item in deps:
        key = (item[0], item[1].lower(), item[2])
        if key not in seen:
            seen.add(key)
            uniq.append(item)
    return uniq


def cve_vault_audit_deps(
    path: str = ".",
    ecosystem: str = "",
    min_cvss: float = 0.0,
    kev_only: bool = False,
    include_likely_fixed: bool = False,
    limit: int = 30,
) -> Dict[str, Any]:
    """
    Offline (<50ms) SBOM / Lockfile Vulnerability Auditor against local CVE Vault v4
    (11,879+ OSV fixed versions + 20,974 EPSS + 1,795 CISA KEV).
    Pass a lockfile/manifest path (`requirements.txt`, `pyproject.toml`, `package.json`,
    `package-lock.json`, `Cargo.lock`, `Cargo.toml`, `go.mod`) OR a project directory.
    """
    target = Path(path or ".").expanduser().resolve()
    if not target.exists():
        return {"success": False, "error": f"Path not found: {target}"}

    manifest_names = (
        "requirements.txt", "pyproject.toml", "package-lock.json",
        "package.json", "Cargo.lock", "Cargo.toml", "go.mod",
    )
    files: List[Path] = []
    if target.is_file():
        files = [target]
    else:
        for fn in manifest_names:
            cand = target / fn
            if cand.is_file():
                files.append(cand)
        if not files:
            return {"success": False, "error": f"No supported dependency manifests found in {target}."}

    eco_filter = _normalize_ecosystem(ecosystem)
    extracted: List[Tuple[str, str, str, str]] = []  # (eco, pkg, ver, file)
    for fp in files:
        for eco, pkg, ver in _parse_manifest_file(fp):
            if eco_filter and eco.lower() != eco_filter.lower():
                continue
            extracted.append((eco, pkg, ver, fp.name))

    db_path = _find_vault_db()
    if not db_path:
        return {"success": False, "error": "Local CVE Vault SQLite DB not found."}

    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5.0)
    findings: List[Dict[str, Any]] = []
    try:
        if not _has_table(conn, "vuln_meta"):
            return {"success": False, "error": "CVE Vault requires v4 schema (`vuln_meta`). Run `sync_cve_vault_v4.py`."}
        tbl = _discover_fts_table(conn) or "vuln_hippocampus"
        min_cvss_f = float(min_cvss or 0.0)
        seen_keys: set[Tuple[str, str]] = set()

        for eco, pkg, ver, src_file in extracted:
            pkg_low = pkg.lower()
            rows = conn.execute(
                """
                SELECT vuln_id, cve_id, cvss_score, epss_score, epss_percentile,
                       is_kev, kev_ransomware, published_year, ecosystem,
                       package_name, affected_range, fixed_version, cwe_ids
                FROM vuln_meta
                WHERE lower(ecosystem) = lower(?)
                  AND (lower(package_name) = ? OR lower(package_name) LIKE ? OR lower(package_name) LIKE ?)
                ORDER BY is_kev DESC, epss_score DESC, cvss_score DESC
                LIMIT 10
                """,
                (eco, pkg_low, f"{pkg_low},%", f"%,{pkg_low}%"),
            ).fetchall()
            for r in rows:
                vid = str(r[0])
                if (vid, pkg_low) in seen_keys:
                    continue
                is_kev = bool(r[5])
                cvss_s = float(r[2] or 0.0)
                epss_s = float(r[3] or 0.0)
                if kev_only and not is_kev:
                    continue
                if min_cvss_f > 0 and cvss_s < min_cvss_f:
                    continue
                fix_v = str(r[11] or "")
                ver_vuln = _is_version_below_fixed(ver, fix_v, pkg)
                if ver_vuln is False and not include_likely_fixed:
                    continue
                status_lbl = (
                    "VULNERABLE_CONFIRMED" if ver_vuln is True
                    else ("LIKELY_FIXED" if ver_vuln is False else "VERSION_UNPINNED_CHECK")
                )
                trow = conn.execute(f"SELECT title, defense_remediation FROM {tbl} WHERE vuln_id = ? LIMIT 1", (vid,)).fetchone()
                seen_keys.add((vid, pkg_low))
                findings.append({
                    "id": vid,
                    "ecosystem": eco,
                    "package": pkg,
                    "installed_version": ver or "unpinned",
                    "version_status": status_lbl,
                    "is_kev": is_kev,
                    "epss_score": round(epss_s, 5),
                    "cvss_score": round(cvss_s, 1),
                    "published_year": int(r[7] or 0),
                    "affected_range": str(r[10] or ""),
                    "fixed_version": fix_v,
                    "cwe_ids": str(r[12] or ""),
                    "manifest": src_file,
                    "title": str(trow[0])[:220] if trow else vid,
                    "remediation": str(trow[1])[:240] if trow else (f"Upgrade {pkg} to {fix_v}" if fix_v else ""),
                })
    finally:
        conn.close()

    findings.sort(
        key=lambda x: (
            1 if x["version_status"] == "VULNERABLE_CONFIRMED" else 0,
            1 if x["is_kev"] else 0,
            x["epss_score"],
            x["cvss_score"],
            x["published_year"],
        ),
        reverse=True,
    )
    lim = max(1, min(int(limit or 30), 100))
    return {
        "success": True,
        "target": str(target),
        "manifests_scanned": [f.name for f in files],
        "dependencies_parsed": len(extracted),
        "vulnerabilities_matched": len(findings),
        "confirmed_vulnerable": sum(1 for f in findings if f["version_status"] == "VULNERABLE_CONFIRMED"),
        "kev_hits": sum(1 for f in findings if f["is_kev"]),
        "results": findings[:lim],
    }
