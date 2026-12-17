#!/usr/bin/env python3
"""
Luminia AETHOS — CVE Vault v4 (POLONIUM) Live Multi-Feed Sync Engine
====================================================================
Upgrades `vuln_vault.sqlite` (and mirrors to `~/.cache/luminia/vuln_vault_mirror.sqlite`)
with 100% free, official, high-signal security intelligence feeds while keeping full backwards
compatibility with the existing `vuln_hippocampus` FTS5 table:

  1. CISA KEV (Live JSON): Known Exploited Vulnerabilities + ransomware + dueDate + requiredAction
  2. FIRST.org EPSS (Live bulk CSV.gz): Live exploitation probability (0..1) + percentile for all CVEs
  3. OSV.dev Official Bulk GCS Feeds (PyPI, npm, crates.io, Go, GitHub Actions):
     Exact `ecosystem`, `package_name`, `affected_range`, `fixed_version` (2023-2026 high-signal)
  4. NIST NVD REST API v2.0: Recent 2025-2026 CRITICAL & HIGH CVEs with CVSS & CWE metadata

Zero bloated temp files on `/`: all streaming archives live in `/tmp/cve_sync_v4` and are purged on exit.
"""

from __future__ import annotations

import argparse
import csv
import gzip
import io
import json
import os
import re
import shutil
import sqlite3
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

PRIMARY_DB = Path(os.environ.get("LUMINIA_CVE_VAULT_DB") or (Path.home() / ".cache" / "luminia" / "vuln_feeds_cache" / "vuln_vault.sqlite"))
RAM_MIRROR_DB = Path(os.environ.get("LUMINIA_CVE_VAULT_MIRROR") or (Path.home() / ".cache" / "luminia" / "vuln_vault_mirror.sqlite"))
TMP_DIR = Path("/tmp/cve_sync_v4")

UA = {"User-Agent": "Luminia-AETHOS-CVE-Vault/4.0 (+https://luminiaproductions.com)"}

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_CSV_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
NVD_V2_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

OSV_ECOSYSTEMS = [
    ("PyPI", "https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip"),
    ("npm", "https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip"),
    ("crates.io", "https://osv-vulnerabilities.storage.googleapis.com/crates.io/all.zip"),
    ("Go", "https://osv-vulnerabilities.storage.googleapis.com/Go/all.zip"),
    ("GitHub Actions", "https://osv-vulnerabilities.storage.googleapis.com/GitHub%20Actions/all.zip"),
]

CVE_RE = re.compile(r"\b(CVE-(\d{4})-\d{4,7})\b", re.IGNORECASE)
CVSS_IN_CAT_RE = re.compile(r"CVSS[:\s]*(\d+(?:\.\d+)?)", re.IGNORECASE)


def _log(msg: str) -> None:
    print(f"[{datetime.now().strftime('%H:%M:%S')}] [CVE-VAULT-v4] {msg}", flush=True)


def _http_get_bytes(url: str, timeout: int = 45, retries: int = 3) -> bytes:
    last_err: Optional[Exception] = None
    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, headers=UA)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read()
        except urllib.error.HTTPError as he:
            last_err = he
            if he.code in (429, 500, 502, 503, 504) and attempt < retries - 1:
                time.sleep(2.5 * (attempt + 1))
                continue
            raise
        except Exception as exc:
            last_err = exc
            if attempt < retries - 1:
                time.sleep(2.0 * (attempt + 1))
                continue
            raise
    assert last_err is not None
    raise last_err


def _download_to_file(url: str, dest: Path, timeout: int = 90) -> int:
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as resp, open(dest, "wb") as fh:
        shutil.copyfileobj(resp, fh, length=256 * 1024)
    return dest.stat().st_size


def _ensure_v4_schema(conn: sqlite3.Connection) -> str:
    row = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND sql LIKE '%fts5%'").fetchone()
    if not row:
        conn.execute(
            """
            CREATE VIRTUAL TABLE vuln_hippocampus USING fts5(
                vuln_id, category, keywords, title, attack_mechanics, defense_remediation
            )
            """
        )
        tbl = "vuln_hippocampus"
    else:
        tbl = str(row[0])

    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS vuln_meta (
            vuln_id TEXT PRIMARY KEY,
            cve_id TEXT DEFAULT '',
            cvss_score REAL DEFAULT 0.0,
            epss_score REAL DEFAULT 0.0,
            epss_percentile REAL DEFAULT 0.0,
            is_kev INTEGER DEFAULT 0,
            kev_ransomware TEXT DEFAULT '',
            kev_due_date TEXT DEFAULT '',
            published_year INTEGER DEFAULT 0,
            ecosystem TEXT DEFAULT '',
            package_name TEXT DEFAULT '',
            affected_range TEXT DEFAULT '',
            fixed_version TEXT DEFAULT '',
            cwe_ids TEXT DEFAULT '',
            source_feeds TEXT DEFAULT '',
            updated_at TEXT DEFAULT ''
        )
        """
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_vuln_meta_cve ON vuln_meta(cve_id)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_vuln_meta_rank ON vuln_meta(is_kev DESC, epss_score DESC, cvss_score DESC)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_vuln_meta_eco ON vuln_meta(ecosystem, package_name)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_vuln_meta_year ON vuln_meta(published_year DESC)")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS vault_sync_meta (
            k TEXT PRIMARY KEY,
            v TEXT
        )
        """
    )
    conn.commit()
    return tbl


def _extract_year_and_cve(vid: str, text: str = "") -> Tuple[str, int]:
    m = CVE_RE.search(vid) or CVE_RE.search(text)
    if m:
        return m.group(1).upper(), int(m.group(2))
    m_yr = re.search(r"\b(20\d{2})\b", vid)
    return ("", int(m_yr.group(1))) if m_yr else ("", 0)


def _merge_sources(old_s: str, new_s: str) -> str:
    parts = [p.strip() for p in f"{old_s},{new_s}".split(",") if p.strip()]
    return ",".join(dict.fromkeys(parts))


def _seed_vuln_meta_from_existing_fts(conn: sqlite3.Connection, tbl: str, now_iso: str) -> int:
    """Populate vuln_meta for any existing FTS5 rows not yet tracked in vuln_meta."""
    existing_meta = {r[0] for r in conn.execute("SELECT vuln_id FROM vuln_meta").fetchall()}
    rows = conn.execute(f"SELECT vuln_id, category, title FROM {tbl}").fetchall()
    batch = []
    for vid, cat, title in rows:
        vid_s = str(vid or "").strip()
        if not vid_s or vid_s in existing_meta:
            continue
        existing_meta.add(vid_s)
        cat_s = str(cat or "")
        title_s = str(title or "")
        cve_id, yr = _extract_year_and_cve(vid_s, title_s)
        cvss = 0.0
        mc = CVSS_IN_CAT_RE.search(cat_s)
        if mc:
            try:
                cvss = float(mc.group(1))
            except ValueError:
                cvss = 0.0
        is_kev = 1 if "CISA_KEV" in cat_s.upper() else 0
        src = "legacy_fts5"
        if "EXPLOIT_DB" in cat_s.upper():
            src = "exploit_db"
        elif "MITRE" in cat_s.upper():
            src = "mitre_attack"
        elif is_kev:
            src = "cisa_kev"
        elif "NVD" in cat_s.upper():
            src = "nvd"
        batch.append((vid_s, cve_id, cvss, 0.0, 0.0, is_kev, "", "", yr, "", "", "", "", "", src, now_iso))

    if batch:
        conn.executemany(
            """
            INSERT OR IGNORE INTO vuln_meta (
                vuln_id, cve_id, cvss_score, epss_score, epss_percentile,
                is_kev, kev_ransomware, kev_due_date, published_year,
                ecosystem, package_name, affected_range, fixed_version,
                cwe_ids, source_feeds, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            batch,
        )
        conn.commit()
    return len(batch)


def _upsert_fts_and_meta(
    conn: sqlite3.Connection,
    tbl: str,
    existing_fts_ids: set[str],
    *,
    vuln_id: str,
    category: str,
    keywords: str,
    title: str,
    attack: str,
    defense: str,
    cve_id: str = "",
    cvss_score: float = 0.0,
    epss_score: float = 0.0,
    epss_percentile: float = 0.0,
    is_kev: int = 0,
    kev_ransomware: str = "",
    kev_due_date: str = "",
    published_year: int = 0,
    ecosystem: str = "",
    package_name: str = "",
    affected_range: str = "",
    fixed_version: str = "",
    cwe_ids: str = "",
    source_feed: str = "",
    now_iso: str = "",
    overwrite_fts: bool = False,
) -> bool:
    vid = vuln_id.strip()
    if not vid:
        return False
    inserted_fts = False
    if vid not in existing_fts_ids:
        conn.execute(
            f"INSERT INTO {tbl} (vuln_id, category, keywords, title, attack_mechanics, defense_remediation) VALUES (?, ?, ?, ?, ?, ?)",
            (vid, category[:120], keywords[:600], title[:320], attack[:950], defense[:650]),
        )
        existing_fts_ids.add(vid)
        inserted_fts = True
    elif overwrite_fts:
        conn.execute(
            f"UPDATE {tbl} SET category = ?, keywords = ?, title = ?, attack_mechanics = ?, defense_remediation = ? WHERE vuln_id = ?",
            (category[:120], keywords[:600], title[:320], attack[:950], defense[:650], vid),
        )

    prev = conn.execute(
        "SELECT cve_id, cvss_score, epss_score, epss_percentile, is_kev, kev_ransomware, kev_due_date, "
        "published_year, ecosystem, package_name, affected_range, fixed_version, cwe_ids, source_feeds "
        "FROM vuln_meta WHERE vuln_id = ?",
        (vid,),
    ).fetchone()
    if prev:
        conn.execute(
            """
            UPDATE vuln_meta SET
                cve_id = ?, cvss_score = ?, epss_score = ?, epss_percentile = ?,
                is_kev = ?, kev_ransomware = ?, kev_due_date = ?, published_year = ?,
                ecosystem = ?, package_name = ?, affected_range = ?, fixed_version = ?,
                cwe_ids = ?, source_feeds = ?, updated_at = ?
            WHERE vuln_id = ?
            """,
            (
                cve_id or prev[0],
                max(float(cvss_score or 0.0), float(prev[1] or 0.0)),
                max(float(epss_score or 0.0), float(prev[2] or 0.0)),
                max(float(epss_percentile or 0.0), float(prev[3] or 0.0)),
                max(int(is_kev or 0), int(prev[4] or 0)),
                kev_ransomware or prev[5],
                kev_due_date or prev[6],
                published_year or prev[7],
                ecosystem or prev[8],
                package_name or prev[9],
                affected_range or prev[10],
                fixed_version or prev[11],
                cwe_ids or prev[12],
                _merge_sources(prev[13] or "", source_feed),
                now_iso,
                vid,
            ),
        )
    else:
        conn.execute(
            """
            INSERT INTO vuln_meta (
                vuln_id, cve_id, cvss_score, epss_score, epss_percentile,
                is_kev, kev_ransomware, kev_due_date, published_year,
                ecosystem, package_name, affected_range, fixed_version,
                cwe_ids, source_feeds, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                vid, cve_id, float(cvss_score or 0.0), float(epss_score or 0.0),
                float(epss_percentile or 0.0), int(is_kev or 0), kev_ransomware,
                kev_due_date, int(published_year or 0), ecosystem, package_name,
                affected_range, fixed_version, cwe_ids, source_feed, now_iso,
            ),
        )
    return inserted_fts


def sync_cisa_kev(
    conn: sqlite3.Connection,
    tbl: str,
    existing_fts_ids: set[str],
    epss_map: Dict[str, Tuple[float, float]],
    now_iso: str,
) -> Dict[str, int]:
    _log("Fetching live CISA KEV catalog...")
    raw = _http_get_bytes(CISA_KEV_URL, timeout=45)
    data = json.loads(raw.decode("utf-8", errors="replace"))
    vulns = data.get("vulnerabilities") or []
    added = 0
    updated = 0
    for v in vulns:
        cid = str(v.get("cveID") or "").strip().upper()
        if not cid:
            continue
        vendor = str(v.get("vendorProject") or "").strip()
        product = str(v.get("product") or "").strip()
        vname = str(v.get("vulnerabilityName") or "").strip()
        desc = str(v.get("shortDescription") or "").strip()
        action = str(v.get("requiredAction") or "Apply vendor mitigations immediately.").strip()
        ransomware = str(v.get("knownRansomwareCampaignUse") or "Unknown").strip()
        due = str(v.get("dueDate") or "").strip()
        cwes = ",".join(str(c) for c in (v.get("cwes") or []) if c)
        _, yr = _extract_year_and_cve(cid)
        epss_s, epss_p = epss_map.get(cid, (0.0, 0.0))

        cat = f"CISA_KEV_ACTIVE (Ransomware: {ransomware})"
        title = f"{cid} — {vendor} {product}: {vname}".strip()
        kw = f"{cid} {vendor} {product} {vname} {cwes} cisa kev active exploited".lower()
        attack = f"{desc} [CISA KEV Due: {due} | Ransomware: {ransomware}]"
        ins = _upsert_fts_and_meta(
            conn, tbl, existing_fts_ids,
            vuln_id=cid, category=cat, keywords=kw, title=title, attack=attack, defense=action,
            cve_id=cid, cvss_score=0.0, epss_score=epss_s, epss_percentile=epss_p,
            is_kev=1, kev_ransomware=ransomware, kev_due_date=due, published_year=yr,
            cwe_ids=cwes, source_feed="cisa_kev_v4", now_iso=now_iso, overwrite_fts=True,
        )
        if ins:
            added += 1
        else:
            updated += 1
    conn.commit()
    _log(f"CISA KEV synced: total={len(vulns)} added={added} updated={updated}")
    return {"total": len(vulns), "added": added, "updated": updated}


def load_first_epss() -> Dict[str, Tuple[float, float]]:
    _log("Downloading live FIRST.org EPSS bulk CSV (~2.9 MB)...")
    gz_path = TMP_DIR / "epss_scores-current.csv.gz"
    sz = _download_to_file(EPSS_CSV_URL, gz_path, timeout=60)
    epss_map: Dict[str, Tuple[float, float]] = {}
    with gzip.open(gz_path, "rt", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if not line or line.startswith("#") or line.startswith("cve,"):
                continue
            parts = line.strip().split(",")
            if len(parts) >= 3:
                try:
                    epss_map[parts[0].upper()] = (float(parts[1]), float(parts[2]))
                except ValueError:
                    pass
    try:
        gz_path.unlink(missing_ok=True)
    except Exception:
        pass
    _log(f"FIRST.org EPSS loaded: {len(epss_map):,} CVEs ({sz/1024/1024:.2f} MB gz)")
    return epss_map


def apply_epss_to_meta(conn: sqlite3.Connection, epss_map: Dict[str, Tuple[float, float]]) -> int:
    rows = conn.execute("SELECT vuln_id, cve_id FROM vuln_meta WHERE cve_id != '' OR vuln_id LIKE 'CVE-%'").fetchall()
    updates = []
    for vid, cid in rows:
        key = (cid or vid or "").upper()
        if key in epss_map:
            sc, pct = epss_map[key]
            updates.append((sc, pct, vid))
    if updates:
        conn.executemany("UPDATE vuln_meta SET epss_score = ?, epss_percentile = ? WHERE vuln_id = ?", updates)
        conn.commit()
    _log(f"Applied live EPSS scores to {len(updates):,} existing vault records")
    return len(updates)


def _extract_osv_cvss(obj: Dict[str, Any]) -> float:
    sev_str = str(((obj.get("database_specific") or {}).get("severity")) or "").upper()
    score = 0.0
    for s in (obj.get("severity") or []):
        val = str(s.get("score") or "")
        # Try direct numeric
        try:
            score = max(score, float(val))
            continue
        except ValueError:
            pass
    if score == 0.0:
        if sev_str == "CRITICAL":
            score = 9.5
        elif sev_str == "HIGH":
            score = 8.0
        elif sev_str == "MODERATE" or sev_str == "MEDIUM":
            score = 5.5
    return score


def _extract_osv_pkg_and_fix(obj: Dict[str, Any]) -> Tuple[str, str, str]:
    pkgs: List[str] = []
    ranges_out: List[str] = []
    fixes: List[str] = []
    for aff in (obj.get("affected") or [])[:4]:
        pkg = (aff.get("package") or {}).get("name") or ""
        if pkg and pkg not in pkgs:
            pkgs.append(str(pkg))
        for rng in (aff.get("ranges") or [])[:2]:
            intro = ""
            fixed = ""
            for ev in (rng.get("events") or []):
                if "introduced" in ev and not intro:
                    intro = str(ev["introduced"])
                if "fixed" in ev and not fixed:
                    fixed = str(ev["fixed"])
            if fixed:
                fixes.append(f"{pkg}>={fixed}" if pkg else fixed)
            if intro or fixed:
                ranges_out.append(f"{pkg}: [{intro or '0'}, {fixed or 'unpatched'})")
    return (
        ",".join(pkgs[:3])[:140],
        "; ".join(ranges_out[:3])[:220],
        ", ".join(dict.fromkeys(fixes[:3]))[:180],
    )


def sync_osv_ecosystems(
    conn: sqlite3.Connection,
    tbl: str,
    existing_fts_ids: set[str],
    epss_map: Dict[str, Tuple[float, float]],
    now_iso: str,
    min_year: int = 2023,
    max_per_eco: int = 4500,
) -> Dict[str, Any]:
    stats: Dict[str, Any] = {}
    for eco, url in OSV_ECOSYSTEMS:
        zpath = TMP_DIR / f"osv_{re.sub(r'[^a-z0-9]+', '_', eco.lower())}.zip"
        try:
            t0 = time.time()
            sz = _download_to_file(url, zpath, timeout=120)
            added = 0
            scanned = 0
            with zipfile.ZipFile(zpath, "r") as zf:
                names = zf.namelist()
                # Process newest-named advisories first so 2026/2025/2024 are prioritized
                names.sort(reverse=True)
                for name in names:
                    if not name.endswith(".json"):
                        continue
                    scanned += 1
                    try:
                        obj = json.loads(zf.read(name).decode("utf-8", errors="replace"))
                    except Exception:
                        continue
                    if obj.get("withdrawn"):
                        continue
                    pub = str(obj.get("published") or obj.get("modified") or "")
                    yr = int(pub[:4]) if len(pub) >= 4 and pub[:4].isdigit() else 0
                    if yr < min_year:
                        continue
                    aliases = [str(a).upper() for a in (obj.get("aliases") or [])]
                    oid = str(obj.get("id") or "").strip().upper()
                    cve_id = next((a for a in aliases if a.startswith("CVE-")), "")
                    if not cve_id and oid.startswith("CVE-"):
                        cve_id = oid
                    cvss = _extract_osv_cvss(obj)
                    epss_s, epss_p = epss_map.get(cve_id, (0.0, 0.0)) if cve_id else (0.0, 0.0)

                    # High-signal filter: 2025-2026 all CVE/HIGH+, or 2023-2024 CVSS>=7.0 or EPSS>=0.05
                    if yr < 2025 and cvss < 7.0 and epss_s < 0.05:
                        continue
                    if yr >= 2025 and cvss < 6.0 and not cve_id and epss_s < 0.02:
                        continue

                    pkg_name, aff_rng, fix_ver = _extract_osv_pkg_and_fix(obj)
                    if not pkg_name:
                        continue
                    summary = str(obj.get("summary") or "").strip()
                    details = str(obj.get("details") or "").strip()
                    cwes = ",".join(str(c) for c in ((obj.get("database_specific") or {}).get("cwe_ids") or [])[:4])
                    vid = cve_id or oid
                    cat = f"OSV_{eco.upper().replace('.', '_').replace(' ', '_')} (CVSS:{cvss:.1f})"
                    title = f"{vid} ({oid}) — {eco}/{pkg_name}: {summary or details[:120]}"
                    kw = f"{vid} {oid} {' '.join(aliases[:3])} {eco} {pkg_name} {cwes} {fix_ver}".lower()
                    attack = f"{summary}. {details[:550]} [Affected: {aff_rng}]"
                    defense = f"Upgrade {eco} package `{pkg_name}` to fixed version: {fix_ver}." if fix_ver else f"Review OSV advisory {oid} for `{pkg_name}` and apply vendor mitigation."

                    ins = _upsert_fts_and_meta(
                        conn, tbl, existing_fts_ids,
                        vuln_id=vid, category=cat, keywords=kw, title=title, attack=attack, defense=defense,
                        cve_id=cve_id, cvss_score=cvss, epss_score=epss_s, epss_percentile=epss_p,
                        is_kev=0, published_year=yr, ecosystem=eco, package_name=pkg_name,
                        affected_range=aff_rng, fixed_version=fix_ver, cwe_ids=cwes,
                        source_feed=f"osv_{eco.lower()}", now_iso=now_iso, overwrite_fts=False,
                    )
                    if ins:
                        added += 1
                    if added >= max_per_eco:
                        break
            conn.commit()
            stats[eco] = {"zip_mb": round(sz / 1024 / 1024, 2), "scanned": scanned, "added": added, "sec": round(time.time() - t0, 1)}
            _log(f"OSV `{eco}` synced in {stats[eco]['sec']}s | zip={stats[eco]['zip_mb']}MB scanned={scanned} added={added}")
        except Exception as exc:
            stats[eco] = {"error": str(exc)}
            _log(f"OSV `{eco}` WARNING: {exc}")
        finally:
            try:
                zpath.unlink(missing_ok=True)
            except Exception:
                pass
    return stats


def _extract_nvd_cvss(cve_obj: Dict[str, Any]) -> Tuple[float, str]:
    metrics = cve_obj.get("metrics") or {}
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        arr = metrics.get(key) or []
        if arr:
            cd = arr[0].get("cvssData") or {}
            try:
                return float(cd.get("baseScore") or 0.0), str(cd.get("baseSeverity") or "")
            except ValueError:
                pass
    return 0.0, ""


def sync_nvd_recent(
    conn: sqlite3.Connection,
    tbl: str,
    existing_fts_ids: set[str],
    epss_map: Dict[str, Tuple[float, float]],
    now_iso: str,
    days_back: int = 360,
    max_windows: int = 4,
) -> Dict[str, int]:
    """Pull recent HIGH/CRITICAL CVEs from NIST NVD 2.0 API in 90-day windows (polite rate limiting)."""
    api_key = os.environ.get("NVD_API_KEY", "").strip()
    sleep_s = 0.8 if api_key else 6.2
    now_dt = datetime.now(timezone.utc)
    # Handle future/skewed local clock gracefully by capping to real NVD latest if 404/empty
    added = 0
    fetched = 0
    windows_checked = 0

    for sev in ("CRITICAL", "HIGH"):
        for w in range(max_windows):
            end_dt = now_dt - timedelta(days=w * 90)
            start_dt = end_dt - timedelta(days=89)
            params = urllib.parse.urlencode({
                "pubStartDate": start_dt.strftime("%Y-%m-%dT%H:%M:%S.000"),
                "pubEndDate": end_dt.strftime("%Y-%m-%dT%H:%M:%S.000"),
                "cvssV3Severity": sev,
                "resultsPerPage": 2000,
                "startIndex": 0,
            })
            url = f"{NVD_V2_URL}?{params}"
            headers = dict(UA)
            if api_key:
                headers["apiKey"] = api_key
            try:
                req = urllib.request.Request(url, headers=headers)
                with urllib.request.urlopen(req, timeout=35) as resp:
                    payload = json.loads(resp.read().decode("utf-8", errors="replace"))
            except Exception as exc:
                _log(f"NVD {sev} window {w} warning: {exc}")
                time.sleep(sleep_s)
                continue

            windows_checked += 1
            vulns = payload.get("vulnerabilities") or []
            fetched += len(vulns)
            for item in vulns:
                cve_obj = item.get("cve") or {}
                cid = str(cve_obj.get("id") or "").strip().upper()
                if not cid:
                    continue
                descs = cve_obj.get("descriptions") or []
                en_desc = next((str(d.get("value") or "") for d in descs if d.get("lang") == "en"), "")
                if not en_desc or en_desc.startswith("** REJECT"):
                    continue
                cvss, sev_lbl = _extract_nvd_cvss(cve_obj)
                if cvss < 7.0:
                    continue
                _, yr = _extract_year_and_cve(cid)
                epss_s, epss_p = epss_map.get(cid, (0.0, 0.0))
                cwes = []
                for wk in (cve_obj.get("weaknesses") or []):
                    for wd in (wk.get("description") or []):
                        val = str(wd.get("value") or "")
                        if val.startswith("CWE-"):
                            cwes.append(val)
                cwe_str = ",".join(dict.fromkeys(cwes[:4]))
                refs = [str(r.get("url") or "") for r in (cve_obj.get("references") or [])[:2]]
                ref_s = f" Refs: {', '.join(refs)}" if refs else ""

                cat = f"NVD_{sev_lbl or sev} (CVSS:{cvss:.1f})"
                title = f"{cid} (CVSS {cvss:.1f}) — {en_desc[:160]}"
                kw = f"{cid} {cwe_str} cvss {cvss:.1f} {en_desc[:220]}".lower()
                attack = f"{en_desc[:800]}{ref_s}"
                defense = f"Apply vendor patch for {cid} (CVSS {cvss:.1f}, {cwe_str or 'security flaw'}).{ref_s}"

                ins = _upsert_fts_and_meta(
                    conn, tbl, existing_fts_ids,
                    vuln_id=cid, category=cat, keywords=kw, title=title, attack=attack, defense=defense,
                    cve_id=cid, cvss_score=cvss, epss_score=epss_s, epss_percentile=epss_p,
                    is_kev=0, published_year=yr, cwe_ids=cwe_str, source_feed="nvd_v2_2025_2026",
                    now_iso=now_iso, overwrite_fts=False,
                )
                if ins:
                    added += 1
            conn.commit()
            _log(f"NVD {sev} window {start_dt.strftime('%Y-%m-%d')}..{end_dt.strftime('%Y-%m-%d')}: fetched={len(vulns)} cum_added={added}")
            time.sleep(sleep_s)
    return {"windows": windows_checked, "fetched": fetched, "added": added}


def main() -> int:
    ap = argparse.ArgumentParser(description="Luminia AETHOS CVE Vault v4 (POLONIUM) Live Multi-Feed Sync")
    ap.add_argument("--db", default=str(PRIMARY_DB), help="Primary SQLite vault path")
    ap.add_argument("--skip-osv", action="store_true", help="Skip OSV.dev bulk ecosystems")
    ap.add_argument("--skip-nvd", action="store_true", help="Skip NVD 2.0 recent API pull")
    ap.add_argument("--nvd-windows", type=int, default=4, help="Number of 90-day NVD windows per severity (default 4 = 360d)")
    ap.add_argument("--max-per-eco", type=int, default=4500, help="Max high-signal advisories per OSV ecosystem")
    args = ap.parse_args()

    t0 = time.time()
    TMP_DIR.mkdir(parents=True, exist_ok=True)
    db_path = Path(args.db)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    conn = sqlite3.connect(str(db_path), timeout=30.0)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    try:
        tbl = _ensure_v4_schema(conn)
        seeded = _seed_vuln_meta_from_existing_fts(conn, tbl, now_iso)
        _log(f"Schema v4 ready on `{db_path}` (table={tbl}, newly seeded vuln_meta={seeded:,})")

        existing_fts_ids = {str(r[0]) for r in conn.execute(f"SELECT vuln_id FROM {tbl}").fetchall()}
        before_total = len(existing_fts_ids)

        epss_map = load_first_epss()
        epss_applied = apply_epss_to_meta(conn, epss_map)
        kev_stats = sync_cisa_kev(conn, tbl, existing_fts_ids, epss_map, now_iso)

        osv_stats: Dict[str, Any] = {}
        if not args.skip_osv:
            osv_stats = sync_osv_ecosystems(
                conn, tbl, existing_fts_ids, epss_map, now_iso,
                min_year=2023, max_per_eco=args.max_per_eco,
            )

        nvd_stats: Dict[str, Any] = {}
        if not args.skip_nvd:
            nvd_stats = sync_nvd_recent(
                conn, tbl, existing_fts_ids, epss_map, now_iso,
                max_windows=args.nvd_windows,
            )

        # Final EPSS pass so every newly inserted OSV/NVD CVE also has exact EPSS
        epss_applied_post = apply_epss_to_meta(conn, epss_map)

        # Collect final stats
        after_total = int(conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0])
        meta_total = int(conn.execute("SELECT COUNT(*) FROM vuln_meta").fetchone()[0])
        kev_total = int(conn.execute("SELECT COUNT(*) FROM vuln_meta WHERE is_kev = 1").fetchone()[0])
        epss_nonzero = int(conn.execute("SELECT COUNT(*) FROM vuln_meta WHERE epss_score > 0").fetchone()[0])
        with_fix = int(conn.execute("SELECT COUNT(*) FROM vuln_meta WHERE fixed_version != ''").fetchone()[0])
        y2026 = int(conn.execute("SELECT COUNT(*) FROM vuln_meta WHERE published_year = 2026").fetchone()[0])
        y2025 = int(conn.execute("SELECT COUNT(*) FROM vuln_meta WHERE published_year = 2025").fetchone()[0])
        y2024 = int(conn.execute("SELECT COUNT(*) FROM vuln_meta WHERE published_year = 2024").fetchone()[0])

        report = {
            "schema_version": "v4_polonium",
            "synced_at": now_iso,
            "elapsed_sec": round(time.time() - t0, 1),
            "before_total": before_total,
            "after_total": after_total,
            "net_added": after_total - before_total,
            "meta_total": meta_total,
            "kev_total": kev_total,
            "epss_scored": epss_nonzero,
            "with_fixed_version": with_fix,
            "by_year": {"2026": y2026, "2025": y2025, "2024": y2024},
            "cisa_kev": kev_stats,
            "osv": osv_stats,
            "nvd_recent": nvd_stats,
            "epss_applied_post": epss_applied_post,
        }
        conn.execute("INSERT OR REPLACE INTO vault_sync_meta (k, v) VALUES ('last_sync', ?)", (json.dumps(report),))
        conn.commit()
        try:
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        except Exception as ck_exc:
            _log(f"WAL checkpoint notice: {ck_exc}")
    finally:
        conn.close()
        shutil.rmtree(TMP_DIR, ignore_errors=True)

    # Atomic mirror to /dev/shm/ray_warp if directory exists
    if RAM_MIRROR_DB.parent.is_dir():
        tmp_ram = RAM_MIRROR_DB.with_suffix(".sqlite.tmp")
        shutil.copy2(db_path, tmp_ram)
        os.replace(tmp_ram, RAM_MIRROR_DB)
        _log(f"Mirrored v4 vault atomically to {RAM_MIRROR_DB} ({RAM_MIRROR_DB.stat().st_size/1024/1024:.1f} MB)")

    report["db_size_mb"] = round(db_path.stat().st_size / 1024 / 1024, 2)
    report_path = db_path.parent / "CVE_VAULT_V4_SYNC_REPORT.json"
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    _log(f"SYNC COMPLETE in {report['elapsed_sec']}s! {json.dumps({k: report[k] for k in ('before_total','after_total','net_added','kev_total','epss_scored','with_fixed_version','by_year','db_size_mb')})}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
