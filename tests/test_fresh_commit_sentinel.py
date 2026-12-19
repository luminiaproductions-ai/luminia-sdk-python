"""
Unit tests for fresh_commit_sentinel — deterministic scorer, dedup engine,
dossier export, and batch_scan empty-list guard.
"""
import hashlib
import json
import os
import sqlite3
import sys
from pathlib import Path
from unittest.mock import patch, MagicMock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from luminia_cloud.fresh_commit_sentinel import (
    CommitFinding,
    _init_db,
    _is_duplicate,
    _mark_seen,
    _score_diff,
    _classify_patch_vs_0day,
    scan_repo,
    batch_scan,
    push_to_godseye,
    export_dossier,
)

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
@pytest.fixture(autouse=True)
def isolated_db(tmp_path, monkeypatch):
    """Point SENTINEL_DB at a temp path so tests never touch real state."""
    db = tmp_path / "test_sentinel.db"
    monkeypatch.setattr("luminia_cloud.fresh_commit_sentinel.SENTINEL_DB", db)
    yield db

# ---------------------------------------------------------------------------
# Scorer tests
# ---------------------------------------------------------------------------
class TestScoreDiff:
    def test_empty_diff_scores_zero(self):
        score, is_sec = _score_diff([], [])
        assert score == 0
        assert is_sec is False

    def test_rust_unsafe_pattern_scores_high(self):
        lines = ["+ unsafe { ptr.write(val) }", "+ let x: u8 = std::mem::transmute(y);"]
        score, is_sec = _score_diff(lines, ["src/lib.rs"])
        assert score >= 40
        assert is_sec is True

    def test_auth_token_pattern_scores(self):
        lines = ["+ const JWT_SECRET = \"hardcoded\";", "+ session.cookie(token)"]
        score, is_sec = _score_diff(lines, ["auth.js"])
        assert score >= 25
        assert is_sec is True

    def test_middleware_fail_open_scores(self):
        lines = ["+ if (req.method === 'GET') return next(); // fail-open"]
        score, is_sec = _score_diff(lines, ["middleware.ts"])
        assert score >= 30

    def test_path_traversal_symlink_scores(self):
        lines = ["+ path.join(base, user_input) // no realpath check"]
        score, is_sec = _score_diff(lines, ["fs.js"])
        assert score >= 20

    def test_ffi_deser_sql_ipc_scores(self):
        lines = ["+ extern fn native_call(ptr: *mut c_void);", "+ db.execute(raw_sql)"]
        score, is_sec = _score_diff(lines, ["native.rs", "db.py"])
        assert score >= 35

    def test_build_rs_file_bonus(self):
        lines = ["+ unsafe { }"]
        score, _ = _score_diff(lines, ["build.rs"])
        # build.rs adds +10 on top of the unsafe hit
        assert score >= 30

    def test_score_capped_at_100(self):
        lines = [f"+ unsafe {{ }} // line {i}" for i in range(50)]
        score, _ = _score_diff(lines, ["lib.rs"])
        assert score <= 100

# ---------------------------------------------------------------------------
# Patch-vs-0Day classifier tests
# ---------------------------------------------------------------------------
class TestClassifyPatchVs0Day:
    def _finding(self, **kw) -> CommitFinding:
        defaults = dict(
            repo="o/r", sha="a" * 40, diff_hash="b" * 8,
            author_date="2026-01-01T00:00:00Z",
            risk_score=50, is_security_patch=False,
            cve_refs=[], summary="test",
            added_lines=10, removed_lines=5,
            changed_files=["src/lib.rs"],
        )
        defaults.update(kw)
        return CommitFinding(**defaults)

    def test_known_cve_moderate_risk_is_patch(self):
        f = self._finding(cve_refs=["CVE-2026-1234"], risk_score=40)
        assert _classify_patch_vs_0day(f) == "patch"

    def test_known_cve_high_risk_is_patch(self):
        f = self._finding(cve_refs=["CVE-2026-9999"], risk_score=90)
        assert _classify_patch_vs_0day(f) == "patch"

    def test_high_risk_no_tests_large_diff_is_0day_candidate(self):
        f = self._finding(risk_score=80, added_lines=150, removed_lines=100,
                          changed_files=["src/core.rs"])
        assert _classify_patch_vs_0day(f) == "0day_candidate"

    def test_high_risk_no_tests_small_diff_is_0day_candidate(self):
        f = self._finding(risk_score=75, added_lines=10, removed_lines=5,
                          changed_files=["src/core.rs"])
        assert _classify_patch_vs_0day(f) == "0day_candidate"

    def test_low_risk_with_tests_is_unknown(self):
        f = self._finding(risk_score=30, changed_files=["tests/test_lib.rs"])
        assert _classify_patch_vs_0day(f) == "unknown"

# ---------------------------------------------------------------------------
# Dedup engine tests
# ---------------------------------------------------------------------------
class TestDedupEngine:
    def test_first_insert_not_duplicate(self, isolated_db):
        conn = _init_db()
        is_dup, existing = _is_duplicate(conn, "o/r", "sha123", "dh456")
        assert is_dup is False
        assert existing is None

    def test_second_insert_same_sha_and_diff_hash_is_duplicate(self, isolated_db):
        conn = _init_db()
        _mark_seen(conn, "o/r", "sha123", "dh456", "2026-01-01", 80, True,
                   ["CVE-2026-1"], "fix: patch")
        is_dup, existing = _is_duplicate(conn, "o/r", "sha123", "dh456")
        assert is_dup is True
        assert existing is not None
        assert existing.sha == "sha123"
        assert existing.risk_score == 80
        assert existing.is_security_patch is True
        assert existing.cve_refs == ["CVE-2026-1"]

    def test_different_diff_hash_not_duplicate(self, isolated_db):
        conn = _init_db()
        _mark_seen(conn, "o/r", "sha123", "dh_old", "2026-01-01", 50, False, [], "old")
        is_dup, _ = _is_duplicate(conn, "o/r", "sha123", "dh_new")
        assert is_dup is False

    def test_different_repo_same_sha_not_duplicate(self, isolated_db):
        conn = _init_db()
        _mark_seen(conn, "o/r1", "sha123", "dh", "2026-01-01", 50, False, [], "x")
        is_dup, _ = _is_duplicate(conn, "o/r2", "sha123", "dh")
        assert is_dup is False

    def test_wal_mode_enabled(self, isolated_db):
        conn = _init_db()
        mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
        assert mode.lower() == "wal"

# ---------------------------------------------------------------------------
# batch_scan empty-list guard
# ---------------------------------------------------------------------------
class TestBatchScan:
    def test_empty_targets_returns_empty_dict(self):
        result = batch_scan([])
        assert result == {}

# ---------------------------------------------------------------------------
# Dossier export tests
# ---------------------------------------------------------------------------
class TestExportDossier:
    def test_export_dossier_returns_markdown(self, tmp_path):
        findings = [
            CommitFinding(
                repo="o/r", sha="a" * 40, diff_hash="b" * 8,
                author_date="2026-01-01T00:00:00Z",
                risk_score=95, is_security_patch=True,
                cve_refs=["CVE-2026-1234"], summary="fix: critical RCE",
                added_lines=50, removed_lines=20,
                changed_files=["src/core.rs", "tests/test_core.rs"],
                patch_vs_0day_label="patch",
            ),
        ]
        out = tmp_path / "dossier.md"
        md = export_dossier(findings, str(out))
        assert "Fresh Commit Sentinel" in md
        assert "CVE-2026-1234" in md
        assert out.exists()
        content = out.read_text()
        assert "risk=95" in content

    def test_export_dossier_no_out_path(self):
        findings = [
            CommitFinding(
                repo="o/r", sha="c" * 40, diff_hash="d" * 8,
                author_date="2026-01-02T00:00:00Z",
                risk_score=10, is_security_patch=False,
                cve_refs=[], summary="chore: bump deps",
                added_lines=5, removed_lines=2,
                changed_files=["Cargo.toml"],
                patch_vs_0day_label="unknown",
            ),
        ]
        md = export_dossier(findings)
        assert "Total findings: 1" in md
