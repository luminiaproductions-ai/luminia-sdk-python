"""
AETHOS FRESH COMMIT SENTINEL — Deterministic Security-Diff Scorer & Dedup Engine
=================================================================================
Persistent SQLite state (~/.luminia/fresh_sentinel.db, WAL mode) that tracks every
seen commit across monitored GitHub repos so identical diffs or previously triaged
commits are never processed twice.

Architecture:
  - scan_repo(owner/repo, hours=72, token=None) → list[CommitFinding]
  - batch_scan(targets: List[str], parallel=True) → Dict[str, List[CommitFinding]]
  - push_to_godseye(findings) → Dict (add_entity + correlate)
  - export_dossier(findings, out_path) → str Markdown

Self-evolvable: AETHOS edits this file via edit_file; tools.py AST-validates +
importlib.reload()s on every call when mtime changes.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import sys
import time
import urllib.request
import urllib.error
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
SENTINEL_DB = Path(os.environ.get("LUMINIA_SENTINEL_DB", "~/.luminia/fresh_sentinel.db")).expanduser()
DEFAULT_HOURS = 72
MAX_WORKERS = 8

# High-risk 2026 surface patterns for the security-diff scorer
RUST_RUNTIME_PATTERNS = [
    r"\bunsafe\b", r"\.set_len\(", r"\.from_raw_parts\(",
    r"std::mem::transmute", r"catch_unwind",
]
RUST_BUILD_RS = [r"build\.rs"]
AUTH_TOKEN_PATTERNS = [
    r"(?i)(auth|jwt|session|cookie|token|secret|password|credential)",
    r"(?i)PRNG|random|nonce",
]
MIDDLEWARE_INSTALLER = [
    r"(?i)(middleware|installer|setup|install|deploy|init|bootstrap)",
    r"(?i)(fail[-_]?open|allow_all|skip_verify|bypass)",
]
PATH_TRAVERSAL_SYMLINK = [
    r"(?i)(path.traversal|symlink|readlink|realpath|canonicalize)",
    r"\.\.(/|%2[fF]|%5[cC])",
]
FFI_DESER_SQL_IPC = [
    r"(?i)(ffi|bindgen|cdef|extern.*fn|dlopen|LoadLibrary)",
    r"(?i)(deserialize|serde|pickle|marshal|msgpack|bson)",
    r"(?i)(exec\(|execute\(|raw_sql|UNION\s+SELECT|DROP\s+TABLE)",
    r"(?i)(IPC|Binder|Intent|BroadcastReceiver|ContentProvider)",
]

# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------
@dataclass
class CommitFinding:
    repo: str
    sha: str
    diff_hash: str
    author_date: str
    risk_score: int  # 0-100
    is_security_patch: bool
    cve_refs: List[str] = field(default_factory=list)
    summary: str = ""
    added_lines: int = 0
    removed_lines: int = 0
    changed_files: List[str] = field(default_factory=list)
    patch_vs_0day_label: str = "unknown"  # 'patch' | '0day_candidate' | 'unknown'

_VALID_FINDING_FIELDS = set(CommitFinding.__dataclass_fields__.keys())

def to_finding(item: Any) -> CommitFinding:
    """Coerce a dict/CommitFinding into a validated CommitFinding.

    Dict keys are filtered against the dataclass field set so unknown keys
    (e.g. raw API leftovers) never break construction.
    """
    if isinstance(item, CommitFinding):
        return item
    if not isinstance(item, dict):
        raise TypeError(f"expected dict or CommitFinding, got {type(item).__name__}")
    clean = {k: v for k, v in item.items() if k in _VALID_FINDING_FIELDS}
    return CommitFinding(**clean)

# ---------------------------------------------------------------------------
# SQLite state manager (WAL mode, dedup key)
# ---------------------------------------------------------------------------
def _init_db() -> sqlite3.Connection:
    SENTINEL_DB.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(SENTINEL_DB), isolation_level=None,
                           check_same_thread=False)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS seen_commits (
            repo TEXT NOT NULL,
            sha TEXT NOT NULL,
            diff_hash TEXT NOT NULL,
            author_date TEXT,
            risk_score INTEGER DEFAULT 0,
            is_security_patch INTEGER DEFAULT 0,
            cve_refs_json TEXT DEFAULT '[]',
            dup_key TEXT NOT NULL UNIQUE,
            summary TEXT DEFAULT '',
            created_at REAL DEFAULT (strftime('%s','now'))
        )
    """)
    conn.execute("CREATE INDEX IF NOT EXISTS idx_dup ON seen_commits(dup_key)")
    return conn

def _dup_key(repo: str, sha: str) -> str:
    return hashlib.sha256(f"{repo}:{sha}".encode()).hexdigest()[:16]

def _is_duplicate(conn: sqlite3.Connection, repo: str, sha: str,
                  diff_hash: str) -> Tuple[bool, Optional[CommitFinding]]:
    dk = _dup_key(repo, sha)
    cur = conn.execute(
        "SELECT sha,author_date,risk_score,is_security_patch,cve_refs_json,diff_hash FROM seen_commits WHERE dup_key=?",
        (dk,),
    )
    row = cur.fetchone()
    if row:
        try:
            stored_cves = json.loads(row[4]) if row[4] else []
        except (ValueError, TypeError):
            stored_cves = [x for x in str(row[4]).split(";") if x]
        existing = CommitFinding(
            repo=repo, sha=row[0], diff_hash=row[5], author_date=row[1] or "",
            risk_score=int(row[2]), is_security_patch=bool(int(row[3])),
            cve_refs=stored_cves, summary="",
        )
        # Empty incoming diff_hash: (repo, sha) already known -> skip API calls.
        if diff_hash == "":
            return True, existing
        # If the diff hash changed since last time, it's not a true duplicate
        if row[5] == diff_hash:
            return True, existing
    return False, None

def _mark_seen(conn: sqlite3.Connection, repo: str, sha: str, diff_hash: str,
                author_date: str, risk_score: int, is_sec: bool,
                cves: List[str], summary: str) -> None:
    """Record commit as seen (INSERT OR REPLACE for idempotency)."""
    conn.execute(
        "INSERT OR REPLACE INTO seen_commits "
        "(repo, sha, diff_hash, author_date, risk_score, is_security_patch, "
        "cve_refs_json, dup_key, summary) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (repo, sha, diff_hash, author_date or "", int(risk_score), int(is_sec),
         json.dumps(list(cves or [])), _dup_key(repo, sha), (summary or "")[:200]),
    )

# ---------------------------------------------------------------------------
# GitHub API client (urllib.request, optional token + ETag + fork filter)
# ---------------------------------------------------------------------------
def _gh_headers(token: Optional[str] = None) -> Dict[str, str]:
    """Return GitHub API headers with optional token."""
    h = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "AETHOS-FreshCommitSentinel/1.0"}
    if token:
        h["Authorization"] = f"Bearer {token}"
    else:
        token = os.environ.get("GITHUB_TOKEN")
        if token:
            h["Authorization"] = f"Bearer {token}"
    return h

def _gh_etag_path(owner: str, repo: str) -> Path:
    return Path.home() / ".luminia" / ".gh_etags" / f"{owner}/{repo}".replace("/", "_")

def _parse_iso(s: str) -> Optional[float]:
    """Parse ISO-8601 timestamp (e.g. '2026-12-02T13:25:19Z') to epoch seconds."""
    if not s:
        return None
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None

def _fetch_commits(owner_repo: str, hours: int,
                   token: Optional[str] = None,
                   max_commits: int = 10) -> List[Dict[str, Any]]:
    """Fetch commits from GitHub API for owner/repo within last `hours`."""
    since_dt = datetime.now(timezone.utc) - timedelta(hours=hours)
    since_str = since_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    per_page = min(100, max(max_commits, 1))
    url = f"https://api.github.com/repos/{owner_repo}/commits?per_page={per_page}&since={since_str}"
    req = urllib.request.Request(url, headers=_gh_headers(token))
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            if not isinstance(data, list):
                return []
            cutoff = time.time() - hours * 3600
            out = []
            for c in data:
                commit = c.get("commit", {})
                author_date = (commit.get("author") or {}).get("date", "")
                ts = _parse_iso(author_date)
                if ts and ts < cutoff:
                    continue
                sha = c.get("sha", "")
                if not sha:
                    continue
                out.append({
                    "sha": sha,
                    "summary": (commit.get("message") or "").split("\n")[0][:200],
                    "author_date": author_date,
                })
            return out[:max_commits]
    except Exception as e:
        print(f"[fresh_commit_sentinel] fetch error {owner_repo}: {e}", file=sys.stderr)
        return []
def _is_fork(owner_repo: str, token: Optional[str]) -> bool:
    owner, repo = owner_repo.split("/", 1)
    url = f"https://api.github.com/repos/{owner_repo}"
    req = urllib.request.Request(url, headers=_gh_headers(token))
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            d = json.loads(resp.read())
            return bool(d.get("fork"))
    except Exception:
        return False

# ---------------------------------------------------------------------------
# Deterministic Security-Diff Scorer (0-100)
# ---------------------------------------------------------------------------
def _pattern_hits(patterns: List[str], diff_lines: List[str]) -> int:
    """Count how many compiled regex patterns match ANY line (raw or `+`-prefixed)."""
    hits = 0
    for p in patterns:
        try:
            rx = re.compile(p)
        except re.error:
            continue
        if any(rx.search(l) for l in diff_lines):
            hits += 1
    return hits


def _score_diff(diff_lines: List[str], changed_files: List[str]) -> Tuple[int, bool]:
    score = 0
    is_sec = False
    file_text = " ".join(f.lower() for f in changed_files)

    # Rust runtime unsafe patterns (+20 each, cap at 60)
    rust_hits = _pattern_hits(RUST_RUNTIME_PATTERNS, diff_lines)
    score += min(rust_hits * 20, 60)

    # Auth/token/session/cookie (+25)
    auth_hits = _pattern_hits(AUTH_TOKEN_PATTERNS, diff_lines)
    score += min(auth_hits * 25, 40)

    # Middleware/installer/fail-open (+30)
    mw_hits = _pattern_hits(MIDDLEWARE_INSTALLER, diff_lines)
    score += min(mw_hits * 30, 40)

    # Path traversal/symlink (+20)
    pt_hits = _pattern_hits(PATH_TRAVERSAL_SYMLINK, diff_lines)
    score += min(pt_hits * 20, 30)

    # FFI/deser/SQL/IPC/Binder (+35)
    ffi_hits = _pattern_hits(FFI_DESER_SQL_IPC, diff_lines)
    score += min(ffi_hits * 35, 50)

    # File-level signals
    if "build.rs" in file_text:
        score += 10
    if "test" not in file_text and (rust_hits > 0 or auth_hits > 0):
        is_sec = True

    return min(score, 100), is_sec

# ---------------------------------------------------------------------------
# Shogun's Patch-vs-0Day Classifier
# ---------------------------------------------------------------------------
def _classify_patch_vs_0day(finding: CommitFinding) -> str:
    """Shogun's Patch-vs-0Day Classifier — deterministic heuristics.

    Returns 'patch' | '0day_candidate' | 'unknown'.
    """
    has_cve = len(finding.cve_refs) > 0
    high_risk = finding.risk_score >= 70
    no_tests = "test" not in " ".join(finding.changed_files).lower()
    large_diff = (finding.added_lines + finding.removed_lines) > 200

    if has_cve and not high_risk:
        return "patch"  # Known CVE with moderate risk → likely a fix
    if has_cve and high_risk:
        return "patch"  # High-risk CVE patch — still a known vulnerability
    if high_risk and no_tests and large_diff:
        return "0day_candidate"  # Large, risky, untested diff without CVE ref
    if high_risk and no_tests:
        return "0day_candidate"  # Risky untested change
    return "unknown"

# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------
def scan_repo(owner_repo: str, hours: int = DEFAULT_HOURS,
              token: Optional[str] = None,
              max_commits: int = 10) -> List[CommitFinding]:
    """Scan one repo for new commits within the last `hours`.

    Returns list of CommitFinding objects. Deduplicates against local SQLite state.
    Forks are skipped automatically.
    """
    conn = _init_db()
    if _is_fork(owner_repo, token):
        return []

    raw_commits = _fetch_commits(owner_repo, hours, token, max_commits=max_commits)

    results: List[CommitFinding] = []
    for c in raw_commits:
        sha = c.get("sha", "")
        if not sha:
            continue
        is_dup, existing = _is_duplicate(conn, owner_repo, sha, "")
        if is_dup and existing:
            results.append(existing)
            continue

        # Fetch diff
        diff_url = f"https://api.github.com/repos/{owner_repo}/commits/{sha}"
        req = urllib.request.Request(diff_url, headers=_gh_headers(token))
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                commit_data = json.loads(resp.read())
        except Exception:
            continue

        parents = commit_data.get("parents", [])
        base_sha = parents[0].get("sha") if parents else None
        diff_lines: List[str] = []
        changed_files: List[str] = []
        added = 0
        removed = 0
        if base_sha:
            diff_url2 = f"https://api.github.com/repos/{owner_repo}/compare/{base_sha}...{sha}"
            req2 = urllib.request.Request(diff_url2, headers=_gh_headers(token))
            try:
                with urllib.request.urlopen(req2, timeout=30) as resp2:
                    cmp_data = json.loads(resp2.read())
                    for fobj in cmp_data.get("files", []):
                        line = fobj.get("patch", "")
                        if line:
                            diff_lines.extend(line.splitlines())
                        changed_files.append(fobj.get("filename", ""))
                        added += fobj.get("additions", 0)
                        removed += fobj.get("deletions", 0)
            except Exception:
                pass

        risk_score, is_sec = _score_diff(diff_lines, changed_files)
        summary = (commit_data.get("commit", {}).get("message", "") or "")[:120]
        author_date = (commit_data.get("commit", {}).get("author", {}) or {}).get("date", "")

        # Compute diff hash from the actual diff content
        diff_text = "\n".join(diff_lines)
        dh = hashlib.sha256(diff_text.encode()).hexdigest()[:16] if diff_text else sha[:8]

        # CVE extraction: regex over commit message + full diff text
        cves = sorted(set(re.findall(r"CVE-\d{4}-\d{4,7}", summary + "\n" + diff_text, re.I)))
        # Cross-check with local CVE Vault when risk score is elevated
        if risk_score >= 40:
            try:
                from luminia_cloud.cve_vault import cve_vault_search
                vres = cve_vault_search(query=owner_repo, limit=5) or {}
                for item in (vres.get("results") or []):
                    if isinstance(item, dict):
                        vid = str(item.get("id", "")).upper()
                        if vid.startswith("CVE-") and vid not in cves:
                            cves.append(vid)
                cves.sort()
            except Exception as e:
                print(f"[fresh_commit_sentinel] vault cross-check {owner_repo}: {e}", file=sys.stderr)

        finding = CommitFinding(
            repo=owner_repo, sha=sha, diff_hash=dh,
            author_date=author_date or "",
            risk_score=risk_score, is_security_patch=is_sec,
            cve_refs=cves, summary=summary,
            added_lines=added, removed_lines=removed,
            changed_files=changed_files,
        )
        finding.patch_vs_0day_label = _classify_patch_vs_0day(finding)
        _mark_seen(conn, owner_repo, sha, dh, author_date, risk_score, is_sec, cves, summary)
        results.append(finding)

    return results

def batch_scan(targets: List[str], hours: int = DEFAULT_HOURS,
               token: Optional[str] = None, parallel: bool = True,
               max_commits: int = 10
               ) -> Dict[str, List[CommitFinding]]:
    """Scan multiple repos in parallel (ThreadPoolExecutor) or sequentially."""
    if not targets:
        return {}
    if parallel and len(targets) > 1:
        from concurrent.futures import ThreadPoolExecutor, as_completed
        with ThreadPoolExecutor(max_workers=min(MAX_WORKERS, len(targets))) as pool:
            futures = {pool.submit(scan_repo, t, hours, token, max_commits): t for t in targets}
            result: Dict[str, List[CommitFinding]] = {}
            for fut in as_completed(futures):
                repo = futures[fut]
                try:
                    result[repo] = fut.result()
                except Exception:
                    result[repo] = []
            return result
    # Sequential fallback
    return {t: scan_repo(t, hours, token, max_commits) for t in targets}

def push_to_godseye(findings: List[CommitFinding]) -> Dict[str, Any]:
    """Push commit findings into the Godseye knowledge graph."""
    try:
        from luminia_cloud import osint_godseye as _gs_mod
    except ImportError:
        from . import osint_godseye as _gs_mod

    added = 0
    for f in findings:
        _gs_mod.godseye(action="add_entity", type="cve",
                        value=f"{f.repo}:{f.sha[:8]}",
                        source=f"fresh_sentinel:{f.repo}")
        if f.cve_refs:
            for cve_id in f.cve_refs:
                _gs_mod.godseye(action="add_entity", type="cve", value=cve_id,
                                source=f"fresh_sentinel:{f.repo}")
        added += 1
    corr = _gs_mod.godseye(action="correlate", min_conf=0.3)
    return {"success": True, "added": added, "correlated": bool(corr.get("links")),
            "total_findings": len(findings)}

def export_dossier(findings: List[CommitFinding], out_path: Optional[str] = None) -> str:
    """Export a structured Markdown dossier from commit findings."""
    lines = ["# Fresh Commit Sentinel — Security Diff Report\n"]
    lines.append(f"Generated: {datetime.now(timezone.utc).isoformat()}\n")
    lines.append(f"Total findings: {len(findings)} | Security patches: {sum(1 for f in findings if f.is_security_patch)} | 0day candidates: {sum(1 for f in findings if f.patch_vs_0day_label == '0day_candidate')}\n")
    lines.append("---\n")
    for f in sorted(findings, key=lambda x: -x.risk_score):
        lines.append(f"## `{f.repo}` — `{f.sha[:8]}` (risk={f.risk_score}, patch={f.patch_vs_0day_label})\n")
        lines.append(f"- **Author date:** {f.author_date}\n")
        lines.append(f"- **Summary:** {f.summary}\n")
        lines.append(f"- **Files changed:** {', '.join(f.changed_files[:5])}\n")
        lines.append(f"- **Lines added/removed:** +{f.added_lines} / -{f.removed_lines}\n")
        if f.cve_refs:
            lines.append(f"- **CVE refs:** {', '.join(f.cve_refs)}\n")
        lines.append("\n")
    md = "\n".join(lines)
    if out_path:
        Path(out_path).parent.mkdir(parents=True, exist_ok=True)
        Path(out_path).write_text(md, encoding="utf-8")
    return md
