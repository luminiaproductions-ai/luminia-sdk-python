import io
import urllib.error
from pathlib import Path
from unittest.mock import MagicMock, patch

from luminia_cloud import edge_2026_prober as e26
from luminia_cloud.tools import CommercialToolHarness


def test_status_strictly_passive():
    st = e26.status()
    assert st["success"] is True
    assert st["engine"] == e26.ENGINE_NAME
    assert "passive" in st["mode"].lower()
    assert "fortinet" in st["signature_products"]
    assert "nextjs" in st["signature_products"]


def test_fingerprint_fortinet_and_cloudflare():
    headers = {
        "Server": "cloudflare",
        "CF-Ray": "8a1b2c3d-AMS",
        "Set-Cookie": "fgsessionid=abc123; Path=/",
        "X-Powered-By": "FortiWeb",
    }
    fps = e26.fingerprint_headers(headers, body="FortiGate SSL VPN Portal", url="https://vpn.example.com")
    prods = {f.product for f in fps}
    assert "fortinet" in prods
    assert "cloudflare" in prods
    assert all(0.0 < f.confidence <= 0.95 for f in fps)


def test_fingerprint_ivanti_panos_citrix():
    fps_iv = e26.fingerprint_headers({"Set-Cookie": "JSESSIONID=1; Path=/portal"}, body="Ivanti Connect Secure")
    assert any(f.product == "ivanti" for f in fps_iv)

    fps_pa = e26.fingerprint_headers({"Server": "PaloAltoNetworks"}, body="PAN-OS GlobalProtect")
    assert any(f.product == "paloalto" for f in fps_pa)

    fps_cx = e26.fingerprint_headers({"Set-Cookie": "NSC_TMAA=xyz"}, body="Citrix NetScaler Gateway")
    assert any(f.product == "citrix" for f in fps_cx)


def test_fingerprint_nextjs_drupal_nginx_multiline():
    headers = {
        "Content-Type": "text/html",
        "Server": "nginx/1.26.1",
        "X-Powered-By": "Next.js",
        "X-Drupal-Cache": "HIT",
    }
    fps = e26.fingerprint_headers(headers, body='<script src="/_next/static/chunk.js"></script>')
    prods = {f.product for f in fps}
    assert "nginx" in prods
    assert "nextjs" in prods
    assert "drupal" in prods


def test_fingerprint_api_surfaces_graphql_openapi_actuator():
    body = 'Endpoints: /graphql and /swagger-ui and /actuator/health'
    fps = e26.fingerprint_headers({"X-ApplicationContext": "prod"}, body=body)
    prods = {f.product for f in fps}
    assert "graphql" in prods
    assert "openapi" in prods
    assert "spring_actuator" in prods


def test_fingerprint_tls_info_contributes_signal():
    fps = e26.fingerprint_headers({}, body="", url="https://gw.example.com", tls_info={"subject_alt_name": ["fortigate.corp.local"], "issuer": "Fortinet CA"})
    assert any(f.product == "fortinet" for f in fps)


def test_build_probe_plan_correlates_with_live_vault():
    fps = [e26.EdgeFingerprint(product="fortinet", version="7.4", category="edge-appliance", confidence=0.9, evidence=["fortigate"], url="https://vpn.example.com")]
    plan = e26.build_probe_plan(fps, min_velocity=20.0, limit=10)
    assert plan["success"] is True
    assert plan["products"] == ["fortinet"]
    assert plan["count"] >= 1
    assert all("GET/HEAD only" in c["safe_verification_step"] for c in plan["checks"])


def test_probe_url_mocked_success_https_uses_urlparse():
    mock_resp = MagicMock()
    mock_resp.status = 200
    mock_resp.headers = {"Server": "nginx/1.26.1", "X-Drupal-Cache": "MISS"}
    mock_resp.read.return_value = b"<html>Drupal site</html>"
    mock_resp.__enter__.return_value = mock_resp
    mock_resp.__exit__.return_value = False
    mock_opener = MagicMock()
    mock_opener.open.return_value = mock_resp

    with patch("urllib.request.build_opener", return_value=mock_opener), patch.object(e26, "_tls_info", return_value={"ok": True, "subject_alt_name": ["cms.example.com"], "issuer": "LE"}):
        res = e26.probe_url("https://cms.example.com:8443/", timeout=3.0)
    assert res["success"] is True
    assert res["status_code"] == 200
    assert any(f["product"] == "drupal" for f in res["fingerprints"])
    nx = [f for f in res["fingerprints"] if f["product"] == "nginx"]
    assert nx and nx[0]["version"] == "1.26.1"
    assert res["tls"]["ok"] is True


def test_no_false_positive_ivanti_on_metrics_or_analytics_css():
    fps = e26.fingerprint_headers(
        {"Content-Type": "text/html"},
        body='<div class="metrics-card analytics-box ftd-test">Hello world</div>',
        url="https://blog.example.com",
    )
    prods = {f.product for f in fps}
    assert "ivanti" not in prods
    assert "cisco_asa" not in prods


def test_probe_url_handles_http_error_and_network_error_cleanly():
    http_err = urllib.error.HTTPError("https://x.example", 403, "Forbidden", {"Server": "cloudflare", "CF-Ray": "abc"}, io.BytesIO(b"blocked"))
    mock_opener1 = MagicMock()
    mock_opener1.open.side_effect = http_err
    with patch("urllib.request.build_opener", return_value=mock_opener1):
        r1 = e26.probe_url("https://x.example")
    assert r1["success"] is True
    assert r1["status_code"] == 403
    assert any(f["product"] == "cloudflare" for f in r1["fingerprints"])

    mock_opener2 = MagicMock()
    mock_opener2.open.side_effect = TimeoutError("timed out")
    with patch("urllib.request.build_opener", return_value=mock_opener2):
        r2 = e26.probe_url("https://down.example")
    assert r2["success"] is False
    assert "TimeoutError" in str(r2["error"])


def test_probe_batch_and_export_report(tmp_path: Path):
    fake_ok = {"success": True, "url": "https://a.example", "status_code": 200, "headers": {}, "fingerprints": [{"product": "nginx", "version": "", "category": "reverse-proxy", "confidence": 0.6, "evidence": ["server: nginx"]}], "probe_plan": {"checks": []}}
    fake_err = {"success": False, "url": "https://b.example", "status_code": None, "headers": {}, "fingerprints": [], "probe_plan": None, "error": "DNS fail"}
    with patch.object(e26, "probe_url", side_effect=[fake_ok, fake_err]):
        batch = e26.probe_batch(["https://a.example", "https://b.example"], max_workers=2)
    assert batch["success"] is True
    assert batch["total"] == 2 and batch["ok"] == 1 and batch["failed"] == 1

    out_md = tmp_path / "edge_report.md"
    rep = e26.export_report(batch, out_path=str(out_md))
    assert rep["success"] is True
    assert out_md.is_file() and out_md.with_suffix(".json").is_file()
    assert "https://a.example" in out_md.read_text(encoding="utf-8")


def test_harness_execute_tool_edge_2026_prober(tmp_path: Path):
    h = CommercialToolHarness(str(tmp_path))
    st = h.execute_tool("edge_2026_prober", {"action": "status"})
    assert st["success"] is True
    fp = h.execute_tool("edge_prober", {
        "action": "fingerprint",
        "headers": {"Server": "cloudflare", "X-Drupal-Cache": "HIT"},
        "body": "/sites/default/files",
        "url": "https://target.example",
    })
    assert fp["success"] is True
    assert fp["count"] >= 2
    assert fp["probe_plan"]["success"] is True

    out_md = tmp_path / "harness_edge.md"
    exp = h.execute_tool("edge_2026_prober", {"action": "export_report", "results": [{"url": "https://target.example", "success": True, "status_code": 200, "fingerprints": fp["fingerprints"], "probe_plan": fp["probe_plan"]}], "out_path": str(out_md)})
    assert exp["success"] is True
    assert out_md.is_file()
