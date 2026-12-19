import json
import sqlite3
from pathlib import Path
from unittest.mock import patch

import pytest

from luminia_cloud import kev_velocity_correlator as kvc
from luminia_cloud.tools import CommercialToolHarness


def test_status_metadata():
    st = kvc.status()
    assert st["success"] is True
    assert st["engine"] == kvc.ENGINE_NAME
    assert st["version"] == kvc.VERSION
    assert "correlate_stack" in st["actions"]


def test_compute_velocity_score_bounds_and_ordering():
    max_rec = {
        "is_kev": True,
        "kev_ransomware": True,
        "epss_score": 0.99,
        "cvss_score": 10.0,
        "published_year": 2026,
        "title": "Fortinet FortiOS auth bypass",
    }
    low_rec = {
        "is_kev": False,
        "kev_ransomware": False,
        "epss_score": 0.05,
        "cvss_score": 4.3,
        "published_year": 2021,
        "title": "Minor info leak",
    }
    hi = kvc.compute_velocity_score(max_rec, matched_product="fortinet")
    lo = kvc.compute_velocity_score(low_rec)
    assert hi == 100.0
    assert 0.0 <= lo < 25.0
    assert hi > lo


def test_match_product_aliases():
    assert kvc.match_product("Fortinet FortiGate SSL VPN RCE", "fortinet") is True
    assert kvc.match_product("Ivanti Connect Secure Auth Bypass", "ivanti") is True
    assert kvc.match_product("Drupal core critical update", "drupal") is True
    assert kvc.match_product("Unrelated kernel module", "citrix") is False


def test_to_finding_roundtrip_and_type_error():
    d = {
        "cve_id": "CVE-2026-10001",
        "title": "Test vuln",
        "velocity_score": 88.5,
        "cvss_score": 9.8,
        "epss_score": 0.72,
        "is_kev": True,
        "kev_ransomware": False,
        "published_year": 2026,
        "matched_product": "fortinet",
        "cwe_ids": ["CWE-287"],
        "category": "edge",
        "rationale": "KEV",
    }
    f = kvc.to_finding(d)
    assert isinstance(f, kvc.VelocityFinding)
    assert kvc.to_finding(f) is f
    assert f.to_dict()["cve_id"] == "CVE-2026-10001"
    with pytest.raises(TypeError):
        kvc.to_finding(12345)  # type: ignore[arg-type]


def test_top_velocity_live_offline_vault():
    res = kvc.top_velocity(kev_only=True, limit=5)
    assert res["success"] is True
    assert res["count"] >= 1
    assert res["count"] <= 5
    scores = [f["velocity_score"] for f in res["findings"]]
    assert scores == sorted(scores, reverse=True)
    assert all(f["is_kev"] is True for f in res["findings"])


def test_correlate_stack_live_offline_vault_mixed_inputs():
    res = kvc.correlate_stack(["fortinet", {"product": "drupal", "version": "10.2"}], min_velocity=20.0, limit=15)
    assert res["success"] is True
    assert res["products"] == ["fortinet", "drupal"]
    assert res["count"] >= 1
    assert all(f["velocity_score"] >= 20.0 for f in res["findings"])


def test_record_snapshot_and_wal_mode(tmp_path: Path):
    db = tmp_path / "kv_wal.db"
    f1 = kvc.VelocityFinding("CVE-2026-1111", "T1", 80.0, 9.0, 0.20, False, False, 2026, "nginx", [], "web", "r")
    res = kvc.record_snapshot([f1], db_path=db)
    assert res["success"] is True
    assert res["count"] == 1
    conn = sqlite3.connect(str(db))
    mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
    conn.close()
    assert mode.lower() == "wal"


def test_detect_velocity_deltas_new_kev_and_epss_spike(tmp_path: Path):
    db = tmp_path / "kv_delta.db"
    f_old = kvc.VelocityFinding("CVE-2026-2222", "Edge RCE", 45.0, 8.8, 0.10, False, False, 2026, "ivanti", [], "edge", "r")
    kvc.record_snapshot([f_old], db_path=db)

    f_updated = kvc.VelocityFinding("CVE-2026-2222", "Edge RCE", 92.0, 8.8, 0.65, True, True, 2026, "ivanti", [], "edge", "r")
    f_new = kvc.VelocityFinding("CVE-2026-3333", "New KEV", 85.0, 9.8, 0.40, True, False, 2026, "drupal", [], "cms", "r")
    delta = kvc.detect_velocity_deltas([f_updated, f_new], db_path=db)
    assert delta["success"] is True
    assert set(delta["new_kevs"]) == {"CVE-2026-2222", "CVE-2026-3333"}
    assert delta["new_cves"] == ["CVE-2026-3333"]
    assert len(delta["epss_spikes"]) == 1
    assert delta["epss_spikes"][0]["cve_id"] == "CVE-2026-2222"


def test_push_to_godseye_accepts_ok_and_success():
    f1 = kvc.VelocityFinding("CVE-2026-4444", "Test", 90.0, 9.8, 0.8, True, False, 2026, "fortinet", [], "edge", "r")
    with patch("luminia_cloud.osint_godseye.godseye", return_value={"ok": True, "id": 1}) as mocked:
        res = kvc.push_to_godseye([f1], scope="unit-test")
    assert res["success"] is True
    assert res["ingested"] == 1
    assert res["count"] == 1
    mocked.assert_called_once()


def test_export_dossier_list_and_dict(tmp_path: Path):
    f1 = kvc.VelocityFinding("CVE-2026-5555", "PAN-OS Auth", 95.0, 9.8, 0.9, True, True, 2026, "paloalto", ["CWE-287"], "fw", "KEV")
    out_md = tmp_path / "kev_report.md"
    r_list = kvc.export_dossier([f1], out_path=str(out_md))
    assert r_list["success"] is True
    assert out_md.is_file() and out_md.with_suffix(".json").is_file()
    assert "CVE-2026-5555" in out_md.read_text(encoding="utf-8")

    r_dict = kvc.export_dossier({"engine": kvc.ENGINE_NAME, "findings": [f1.to_dict()]})
    assert r_dict["success"] is True
    assert r_dict["count"] == 1
    assert json.loads(json.dumps(r_dict["json"]))["findings"][0]["cve_id"] == "CVE-2026-5555"


def test_harness_execute_tool_kev_velocity_correlator(tmp_path: Path):
    h = CommercialToolHarness(str(tmp_path))
    st = h.execute_tool("kev_velocity_correlator", {"action": "status"})
    assert st["success"] is True
    tv = h.execute_tool("kev_velocity", {"action": "top_velocity", "kev_only": True, "limit": 3})
    assert tv["success"] is True
    assert tv["count"] >= 1
    out_md = tmp_path / "harness_kev.md"
    exp = h.execute_tool("kev_velocity_correlator", {"action": "export_dossier", "findings": tv["findings"], "out_path": str(out_md)})
    assert exp["success"] is True
    assert out_md.is_file()
