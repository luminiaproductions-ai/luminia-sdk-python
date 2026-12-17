"""Edge 2026 Prober — strictly passive fingerprinting & non-destructive probe planner.

Engine: EDGE_2026_PROBER v1.0
Only GET/HEAD requests; never exploits, never DoS, never mutating verbs.
"""
from __future__ import annotations

import ipaddress
import json
import re
import ssl
import socket
import urllib.request
import urllib.error
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

try:
    from .kev_velocity_correlator import correlate_stack
except Exception:  # pragma: no cover - fallback for direct module load
    from luminia_cloud.kev_velocity_correlator import correlate_stack

ENGINE_NAME = "EDGE_2026_PROBER"
VERSION = "1.0"

# Deterministic offline signature table for 2026 edge/web surfaces.
_SIGNATURES: List[Dict[str, Any]] = [
    {"product": "fortinet", "category": "edge-appliance", "patterns": [r"\bfortigate\b", r"\bfortios\b", r"\bfortinet\b", r"set-cookie:\s*fgsessionid", r"x-powered-by:\s*fortiweb"]},
    {"product": "ivanti", "category": "zero-trust-gateway", "patterns": [r"\bivanti\b", r"connect\s?secure", r"pulse\s?secure", r"/dana-na/", r"set-cookie:\s*dsid="]},
    {"product": "paloalto", "category": "firewall-sdp", "patterns": [r"\bpan-os\b", r"prisma\s?access", r"server:\s*paloaltonetworks", r"x-palo", r"/global-protect/"]},
    {"product": "citrix", "category": "adc-gateway", "patterns": [r"\bnetscaler\b", r"\bcitrix\b", r"set-cookie:\s*nsc_", r"x-netscaler", r"/vpn/index\.html"]},
    {"product": "f5", "category": "adc-loadbalancer", "patterns": [r"\bbig-ip\b", r"\btmui\b", r"\bicontrol\b", r"server:\s*f5-bigip", r"set-cookie:\s*bigipserver"]},
    {"product": "cisco_asa", "category": "firewall", "patterns": [r"adaptive security appliance", r"\bcisco\s+asa\b", r"firepower threat defense", r"server:\s*cisco", r"/\+cscoe\+/"]},
    {"product": "nextjs", "category": "web-framework", "patterns": [r"x-powered-by:\s*next\.js", r"__next/static", r"/_next/static", r"next-flight-header"]},
    {"product": "drupal", "category": "cms", "patterns": [r"x-drupal-cache", r"drupal-settings-json", r"/sites/default/files", r"generator:\s*drupal"]},
    {"product": "nginx", "category": "reverse-proxy", "patterns": [r"^server:\s*nginx(?:/[\d.]+)?\b", r"x-powered-by:\s*nginx"]},
    {"product": "envoy", "category": "service-mesh-proxy", "patterns": [r"^server:\s*envoy\b", r"^via:.*envoy", r"x-envoy-external-address"]},
    {"product": "traefik", "category": "reverse-proxy", "patterns": [r"^server:\s*traefik\b", r"x-traefik", r"traefik-debug"]},
    {"product": "cloudflare", "category": "cdn-waf", "patterns": [r"^server:\s*cloudflare\b", r"^cf-ray:", r"^cf-cache-status:", r"__cf_chl"]},
    {"product": "openssh", "category": "remote-access", "patterns": [r"ssh-2\.0-openssh", r"\bopenssh\b"]},
    {"product": "graphql", "category": "api-surface", "patterns": [r"/graphql\b", r"graphql-endpoint", r"x-graphql"]},
    {"product": "openapi", "category": "api-docs", "patterns": [r"/swagger(?:-ui|\.json)?\b", r"/openapi(?:/v[12]|\.json)?\b", r"generator:\s*swagger"]},
    {"product": "spring_actuator", "category": "actuator-surface", "patterns": [r"/actuator(?:/[a-z0-9_-]+)?\b", r"x-applicationcontext"]},
]

_VERSION_RE = re.compile(r"(?:^|[/\s:_-]+)v?(\d+\.\d+(?:\.\d+)*(?:-[A-Za-z0-9._]+)?)")


@dataclass
class EdgeFingerprint:
    product: str
    version: str
    category: str
    confidence: float
    evidence: List[str]
    url: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _extract_version(text: str, product: str) -> str:
    t = text.lower()
    for sig in _SIGNATURES:
        if sig["product"] != product:
            continue
        for pat in sig["patterns"]:
            m = re.search(pat, t, re.MULTILINE)
            if m:
                span_txt = text[m.start(): min(len(text), m.end() + 40)]
                vm = _VERSION_RE.search(span_txt)
                if vm:
                    return vm.group(1)
    return ""


def fingerprint_headers(headers: Union[Dict[str, str], Any], body: str = "", url: str = "", tls_info: Optional[Dict[str, Any]] = None) -> List[EdgeFingerprint]:
    """100% deterministic offline fingerprinter — no network I/O."""
    if hasattr(headers, "items"):
        hmap: Dict[str, str] = {str(k).lower(): str(v) for k, v in headers.items()}
    elif isinstance(headers, dict):
        hmap = {str(k).lower(): str(v) for k, v in headers.items()}
    else:
        hmap = {}
    blob_parts = [f"{k}: {v}" for k, v in sorted(hmap.items())]
    if body:
        blob_parts.append(body[:20000])
    if url:
        blob_parts.append(url)
    if tls_info:
        san = tls_info.get("subject_alt_name") or tls_info.get("san") or []
        if isinstance(san, list):
            blob_parts.append(" ".join(str(x) for x in san))
        issuer = str(tls_info.get("issuer") or "")
        if issuer:
            blob_parts.append(issuer)
    blob = "\n".join(blob_parts).lower()
    out: List[EdgeFingerprint] = []
    for sig in _SIGNATURES:
        hits: List[str] = []
        for pat in sig["patterns"]:
            m = re.search(pat, blob, re.MULTILINE)
            if m:
                hits.append(m.group(0)[:120])
        if not hits:
            continue
        confidence = min(0.95, 0.4 + 0.2 * len(hits))
        version = _extract_version("\n".join(f"{k}: {v}" for k, v in hmap.items()) + "\n" + (body or ""), sig["product"])
        out.append(
            EdgeFingerprint(
                product=sig["product"],
                version=version,
                category=str(sig["category"]),
                confidence=round(confidence, 2),
                evidence=hits[:6],
                url=url,
            )
        )
    out.sort(key=lambda f: (-f.confidence, f.product))
    return out


def build_probe_plan(fingerprints: Union[List[EdgeFingerprint], List[Dict[str, Any]]], min_velocity: float = 35.0, limit: int = 20) -> Dict[str, Any]:
    stack: List[Dict[str, str]] = []
    for fp in fingerprints or []:
        d = fp.to_dict() if isinstance(fp, EdgeFingerprint) else dict(fp)
        entry: Dict[str, str] = {"product": str(d.get("product", ""))}
        if d.get("version"):
            entry["version"] = str(d["version"])
        if entry["product"]:
            stack.append(entry)
    corr = correlate_stack(stack, min_velocity=float(min_velocity), limit=max(limit * 2, 40))
    checks: List[Dict[str, Any]] = []
    for fd in corr.get("findings", []):
        product = str(fd.get("matched_product", ""))
        cve_id = str(fd.get("cve_id", ""))
        kev = bool(fd.get("is_kev"))
        safe_step = (
            f"GET/HEAD only: request / and compare response headers + status for {product}; "
            f"check vendor advisory page for {cve_id} (no auth attempts, no POST, no fuzzing)."
        )
        if kev:
            safe_step += " KEV-listed: prioritize patch verification via changelog/version header."
        checks.append(
            {
                "cve_id": cve_id,
                "product": product,
                "velocity_score": float(fd.get("velocity_score", 0.0)),
                "is_kev": kev,
                "safe_verification_step": safe_step,
            }
        )
    checks.sort(key=lambda c: (-c["velocity_score"], c["cve_id"]))
    return {
        "success": True,
        "engine": ENGINE_NAME,
        "version": VERSION,
        "products": [s["product"] for s in stack],
        "count": len(checks[: max(1, int(limit))]),
        "checks": checks[: max(1, int(limit))],
    }


def _tls_info(host: str, port: int = 443) -> Dict[str, Any]:
    info: Dict[str, Any] = {"ok": False}
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=6.0) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert() or {}
                san_raw = cert.get("subjectAltName") or ()
                sans = [v for t, v in san_raw if t == "DNS"]
                issuer = []
                for rdn in cert.get("issuer", ()):
                    for k, v in rdn:
                        issuer.append(str(v))
                info.update(
                    {
                        "ok": True,
                        "subject_alt_name": sans,
                        "issuer": ", ".join(issuer),
                        "not_after": cert.get("notAfter", ""),
                    }
                )
    except Exception as exc:
        info["error"] = str(exc)
    return info


def _is_private_host(host: str) -> bool:
    if not host:
        return True
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
        return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None)
        for info in infos:
            ip = ipaddress.ip_address(info[4][0])
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
                return True
    except Exception:
        return False
    return False


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Block HTTP redirects toward private/loopback/link-local IPs (SSRF guard)."""
    def __init__(self, allow_private: bool = False) -> None:
        super().__init__()
        self._allow_private = allow_private

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urllib.parse.urlparse(newurl)
        if parsed.scheme not in ("http", "https"):
            raise urllib.error.URLError(f"Blocked non-HTTP redirect scheme: {parsed.scheme}")
        if not self._allow_private and _is_private_host(parsed.hostname or ""):
            raise urllib.error.URLError(f"Blocked SSRF redirect to private/loopback host: {parsed.hostname}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def probe_url(url: str, timeout: float = 8.0) -> Dict[str, Any]:
    result: Dict[str, Any] = {"success": False, "url": url, "status_code": None, "headers": {}, "fingerprints": [], "probe_plan": None, "tls": None, "error": None}
    try:
        parsed_in = urllib.parse.urlparse(url)
        orig_host = parsed_in.hostname or ""
        allow_priv = orig_host in ("127.0.0.1", "localhost", "::1")
        req = urllib.request.Request(url, method="GET", headers={"User-Agent": f"{ENGINE_NAME}/{VERSION} (passive-probe)", "Accept": "*/*"})
        opener = urllib.request.build_opener(_SafeRedirectHandler(allow_private=allow_priv))
        with opener.open(req, timeout=float(timeout)) as resp:
            status = int(resp.status if hasattr(resp, "status") else resp.getcode())
            headers = {str(k): str(v) for k, v in resp.headers.items()}
            body = resp.read(65536).decode("utf-8", errors="replace")
        tls_port = parsed_in.port or 443
        tls_info = _tls_info(orig_host, port=tls_port) if orig_host and url.lower().startswith("https://") else None
        fps = fingerprint_headers(headers, body=body, url=url, tls_info=tls_info)
        plan = build_probe_plan(fps)
        result.update(
            {
                "success": True,
                "status_code": status,
                "headers": headers,
                "fingerprints": [f.to_dict() for f in fps],
                "probe_plan": plan,
                "tls": tls_info,
            }
        )
    except urllib.error.HTTPError as exc:
        headers = {str(k): str(v) for k, v in (exc.headers.items() if exc.headers else [])}
        try:
            body = exc.read(65536).decode("utf-8", errors="replace")
        except Exception:
            body = ""
        fps = fingerprint_headers(headers, body=body, url=url)
        result.update({"success": True, "status_code": int(exc.code), "headers": headers, "fingerprints": [f.to_dict() for f in fps], "probe_plan": build_probe_plan(fps)})
    except Exception as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
    return result


def probe_batch(urls: List[str], max_workers: int = 6, timeout: float = 8.0) -> Dict[str, Any]:
    urls = [u for u in (urls or []) if isinstance(u, str) and u.strip()]
    results: List[Dict[str, Any]] = []
    ok = 0
    with ThreadPoolExecutor(max_workers=max(1, int(max_workers))) as pool:
        futures = {pool.submit(probe_url, u, timeout): u for u in urls}
        for fut in as_completed(futures):
            try:
                r = fut.result()
            except Exception as exc:
                r = {"success": False, "url": futures[fut], "status_code": None, "headers": {}, "fingerprints": [], "probe_plan": None, "tls": None, "error": str(exc)}
            results.append(r)
            if r.get("success"):
                ok += 1
    results.sort(key=lambda r: str(r.get("url", "")))
    return {
        "success": True,
        "engine": ENGINE_NAME,
        "version": VERSION,
        "total": len(results),
        "ok": ok,
        "failed": len(results) - ok,
        "results": results,
    }


def export_report(report_or_results: Union[Dict[str, Any], List[Dict[str, Any]]], out_path: str = "") -> Dict[str, Any]:
    if isinstance(report_or_results, list):
        payload = {"engine": ENGINE_NAME, "version": VERSION, "results": report_or_results}
    else:
        payload = dict(report_or_results)
    lines = [f"# Edge 2026 Probe Report ({ENGINE_NAME} v{VERSION})", ""]
    results = payload.get("results") or []
    for r in results:
        url = str(r.get("url", "?"))
        status = r.get("status_code")
        ok = bool(r.get("success"))
        lines.append(f"## {url} — {'OK' if ok else 'FAIL'} (HTTP {status if status is not None else 'n/a'})")
        fps = r.get("fingerprints") or []
        if fps:
            for f in fps:
                ver = f.get("version") or ""
                lines.append(f"- fingerprint: **{f.get('product')}** {ver} [{f.get('category')}] conf={f.get('confidence')} evidence={f.get('evidence')}")
        else:
            lines.append("- fingerprints: none detected")
        plan = r.get("probe_plan") or {}
        checks = plan.get("checks") or []
        if checks:
            lines.append(f"- probe plan: {len(checks)} non-destructive check(s)")
            for c in checks[:10]:
                kev = " [KEV]" if c.get("is_kev") else ""
                lines.append(f"  - {c.get('cve_id')}{kev} ({c.get('product')}, velocity {c.get('velocity_score')}): {c.get('safe_verification_step')}")
        if r.get("error"):
            lines.append(f"- error: {r['error']}")
        lines.append("")
    out = {"success": True, "engine": ENGINE_NAME, "version": VERSION, "markdown": "\n".join(lines), "json": payload}
    if out_path:
        p = Path(out_path)
        if not str(p).endswith(".md"):
            p = p.with_suffix(".md")
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("\n".join(lines), encoding="utf-8")
        jp = p.with_suffix(".json")
        jp.write_text(json.dumps(payload, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
        out["out_path"] = str(p)
        out["json_path"] = str(jp)
    return out


def status() -> Dict[str, Any]:
    return {
        "success": True,
        "engine": ENGINE_NAME,
        "version": VERSION,
        "mode": "strictly-passive (GET/HEAD only)",
        "signature_products": [s["product"] for s in _SIGNATURES],
        "actions": ["status", "fingerprint", "probe_url", "probe_batch", "export_report"],
    }
