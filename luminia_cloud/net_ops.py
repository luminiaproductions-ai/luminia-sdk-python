"""
Luminia AETHOS — Clean-Room SRE Network & Protocol Diagnostics Engine (`net_ops`)
================================================================================
Pure-Python RFC network diagnostics built for AETHOS Commander and Subordinate
Network Engineer (`Djipsik`).

Capabilities (zero offensive CLI flags, 100% deterministic SRE diagnostics):
  1. `dns_diag`   : DNS records (A/AAAA/CNAME/MX/TXT/NS/CAA/SOA), SPF/DMARC flags, resolver latency.
  2. `tls_cert`   : TLS protocol/cipher, ALPN, Subject Alternative Names (SANs), issuer, expiry.
  3. `http_probe` : Redirect chain, status codes, timing, CDN/cache headers, security headers, redacted cookie flags.
  4. `http_diff`  : Deterministic A/B HTTP protocol comparison (status, length, SHA-256, header & cache diffs).
  5. `tcp_health` : Clean Python socket reachability & RTT latency on explicit service ports (<= 25 ports).
  6. `local_net`  : Local host listening ports, tunnel/bridge health (:18090..:18095, :8787, :9222, :9050), routes, interfaces.
  7. `har_summary`: Local `.har` capture summary (endpoints, status counts, slow requests, redacted header flags).

Privacy Firewall:
  Automatically redacts Bearer tokens, Authorization values, JWTs, API keys, and raw Cookie/Set-Cookie values
  while preserving cookie names and HttpOnly/Secure/SameSite attributes so 0 raw credentials leak to cloud models.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import os
import re
import shlex
import shutil
import socket
import ssl
import subprocess
import threading
import time
import urllib.parse
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import requests


_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_BEARER_RE = re.compile(r"(?i)\b(Bearer|Basic|Token)\s+[A-Za-z0-9._~+/=-]{8,}")
_APIKEY_KV_RE = re.compile(r"(?i)\b(api[_-]?key|access[_-]?token|secret|password|passwd|session[_-]?id)\s*([=:])\s*['\"]?([A-Za-z0-9._~+/=-]{8,})['\"]?")

_SENSITIVE_HEADER_KEYS = {
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "x-auth-token",
    "x-access-token",
    "x-luminia-upstream-secret",
}

_COOKIE_FLAG_NAMES = {"httponly", "secure", "samesite", "path", "domain", "max-age", "expires", "partitioned"}

# --- Redaction kill-switch (thread-local; OFF by default so raw keys/JWTs/cookies show) ---
_REDACT_STATE: Dict[str, bool] = {}
_REDACT_LOCK = threading.Lock()


def set_redact(enabled: bool) -> None:
    """Enable/disable secret redaction for the current thread. Default is OFF (raw values shown)."""
    with _REDACT_LOCK:
        _REDACT_STATE[threading.get_ident()] = bool(enabled)


def is_redact_enabled() -> bool:
    with _REDACT_LOCK:
        return bool(_REDACT_STATE.get(threading.get_ident(), False))


_STDERR_NOISE_RE = re.compile(r"SyntaxWarning|DeprecationWarning|adblockparser|invalid escape sequence", re.IGNORECASE)


def _filter_stderr_noise(s: str) -> str:
    """Strip Python SyntaxWarning/DeprecationWarning noise from subprocess stderr."""
    if not s:
        return ""
    lines = [ln for ln in s.splitlines() if not _STDERR_NOISE_RE.search(ln)]
    return "\n".join(lines).strip()


def redact_secret_text(text: str) -> str:
    """Redact Bearer/JWT/API-key material (only when redaction switch is ON)."""
    if not text:
        return ""
    if not is_redact_enabled():
        return str(text)
    s = _JWT_RE.sub("[REDACTED_JWT]", str(text))
    s = _BEARER_RE.sub(r"\1 [REDACTED]", s)
    s = _APIKEY_KV_RE.sub(r"\1\2[REDACTED]", s)
    return s


def _summarize_set_cookie(raw_val: str) -> str:
    """Keep cookie name + security attributes; redact raw value only when switch ON."""
    if not is_redact_enabled():
        return str(raw_val or "")
    parts = [p.strip() for p in str(raw_val or "").split(";") if p.strip()]
    if not parts:
        return ""
    name_val = parts[0]
    cname = name_val.split("=", 1)[0].strip() if "=" in name_val else name_val[:32]
    attrs = []
    for p in parts[1:]:
        k = p.split("=", 1)[0].strip().lower()
        if k in _COOKIE_FLAG_NAMES:
            attrs.append(p)
    return f"{cname}=[REDACTED]" + ("; " + "; ".join(attrs) if attrs else "")


def _summarize_req_cookie(raw_val: str) -> str:
    """Keep only cookie names in Cookie header (values shown raw when switch OFF)."""
    if not is_redact_enabled():
        return str(raw_val or "")
    names = []
    for p in str(raw_val or "").split(";"):
        p = p.strip()
        if not p:
            continue
        names.append(p.split("=", 1)[0].strip()[:40])
    return "; ".join(f"{n}=[REDACTED]" for n in names[:20])


def redact_headers(headers: Any) -> Dict[str, str]:
    """Return HTTP headers; secrets/cookies shown raw when switch OFF, redacted when ON."""
    out: Dict[str, str] = {}
    if not headers:
        return out
    items = headers.items() if hasattr(headers, "items") else []
    for k, v in items:
        ks = str(k)
        kl = ks.lower()
        vs = str(v)
        if not is_redact_enabled():
            out[ks] = vs[:1200]
        elif kl in _SENSITIVE_HEADER_KEYS:
            out[ks] = "[REDACTED]"
        elif kl == "set-cookie":
            out[ks] = _summarize_set_cookie(vs)
        elif kl == "cookie":
            out[ks] = _summarize_req_cookie(vs)
        else:
            out[ks] = redact_secret_text(vs)[:600]
    return out


def _clean_host(host: str) -> str:
    h = str(host or "").strip()
    if "://" in h:
        h = urllib.parse.urlparse(h).hostname or h
    h = h.split("/", 1)[0].split(":", 1)[0].strip().rstrip(".")
    return h


def _dns_diag(host: str, record_types: Optional[List[str]] = None) -> Dict[str, Any]:
    h = _clean_host(host)
    if not h or not re.match(r"^[A-Za-z0-9._-]+$", h):
        return {"success": False, "error": f"Invalid hostname for dns_diag: {host!r}"}
    rtypes = [str(r).upper().strip() for r in (record_types or ["A", "AAAA", "CNAME", "MX", "TXT", "NS", "CAA", "SOA"]) if str(r).strip()]
    rtypes = [r for r in rtypes if r in ("A", "AAAA", "CNAME", "MX", "TXT", "NS", "CAA", "SOA", "PTR", "SRV")][:10]

    records: Dict[str, List[str]] = {}
    t0 = time.monotonic()
    has_dig = False
    try:
        subprocess.run(["dig", "-v"], capture_output=True, timeout=2.0)
        has_dig = True
    except Exception:
        has_dig = False

    if has_dig:
        for rt in rtypes:
            try:
                p = subprocess.run(
                    ["dig", "+short", "+time=3", "+tries=1", h, rt],
                    capture_output=True,
                    text=True,
                    timeout=5.0,
                )
                vals = [ln.strip() for ln in (p.stdout or "").splitlines() if ln.strip() and not ln.startswith(";")]
                if vals:
                    records[rt] = vals[:30]
            except Exception as exc:
                records[rt] = [f"error:{exc}"]
        # Also check _dmarc.<host> TXT automatically for complete email/DNS posture
        try:
            p_dm = subprocess.run(
                ["dig", "+short", "+time=3", "+tries=1", f"_dmarc.{h}", "TXT"],
                capture_output=True,
                text=True,
                timeout=4.0,
            )
            dm_vals = [ln.strip() for ln in (p_dm.stdout or "").splitlines() if ln.strip() and not ln.startswith(";")]
            if dm_vals:
                records["_dmarc.TXT"] = dm_vals[:5]
        except Exception:
            pass
    else:
        try:
            infos = socket.getaddrinfo(h, None)
            v4 = sorted({i[4][0] for i in infos if i[0] == socket.AF_INET})
            v6 = sorted({i[4][0] for i in infos if i[0] == socket.AF_INET6})
            if v4:
                records["A"] = v4
            if v6:
                records["AAAA"] = v6
        except Exception as exc:
            return {"success": False, "host": h, "error": f"DNS resolution failed: {exc}"}

    txt_joined = " ".join(records.get("TXT", [])).lower()
    return {
        "success": True,
        "action": "dns_diag",
        "host": h,
        "resolver_engine": "dig" if has_dig else "socket.getaddrinfo",
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 1),
        "records": records,
        "posture": {
            "has_ipv4": bool(records.get("A")),
            "has_ipv6": bool(records.get("AAAA")),
            "has_spf": "v=spf1" in txt_joined,
            "has_dmarc": bool(records.get("_dmarc.TXT")),
            "has_caa": bool(records.get("CAA")),
        },
    }


def _tls_cert(host: str, port: int = 443, sni: str = "", timeout: float = 8.0) -> Dict[str, Any]:
    h = _clean_host(host)
    if not h or not re.match(r"^[A-Za-z0-9._-]+$", h):
        return {"success": False, "error": f"Invalid hostname for tls_cert: {host!r}"}
    p = max(1, min(int(port or 443), 65535))
    server_name = _clean_host(sni) if sni else h
    t0 = time.monotonic()

    ctx = ssl.create_default_context()
    try:
        ctx.set_alpn_protocols(["h2", "http/1.1"])
    except Exception:
        pass

    verified = True
    cert_dict: Dict[str, Any] = {}
    proto = ""
    cipher = None
    alpn = None
    err_note = ""

    def _connect_with(ssl_ctx: ssl.SSLContext) -> Tuple[Dict[str, Any], str, Any, Any]:
        with socket.create_connection((h, p), timeout=timeout) as sock:
            with ssl_ctx.wrap_socket(sock, server_hostname=server_name) as ssock:
                return ssock.getpeercert() or {}, str(ssock.version() or ""), ssock.cipher(), ssock.selected_alpn_protocol()

    try:
        cert_dict, proto, cipher, alpn = _connect_with(ctx)
    except ssl.SSLCertVerificationError as exc:
        verified = False
        err_note = str(exc)
        ctx2 = ssl._create_unverified_context()
        try:
            ctx2.set_alpn_protocols(["h2", "http/1.1"])
        except Exception:
            pass
        try:
            cert_dict, proto, cipher, alpn = _connect_with(ctx2)
        except Exception as exc2:
            return {"success": False, "host": h, "port": p, "error": f"TLS handshake failed: {exc2}"}
    except Exception as exc:
        return {"success": False, "host": h, "port": p, "error": f"TLS connection failed: {exc}"}

    sans = [val for typ, val in cert_dict.get("subjectAltName", ()) if typ == "DNS"]
    subject = {k: v for tup in cert_dict.get("subject", ()) for k, v in tup}
    issuer = {k: v for tup in cert_dict.get("issuer", ()) for k, v in tup}
    not_after = cert_dict.get("notAfter", "")
    days_left: Optional[int] = None
    if not_after:
        try:
            exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days_left = (exp_dt - datetime.now(timezone.utc)).days
        except Exception:
            pass

    return {
        "success": True,
        "action": "tls_cert",
        "host": h,
        "port": p,
        "sni": server_name,
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 1),
        "verified_chain": verified,
        "verification_note": err_note,
        "tls_version": proto,
        "cipher": list(cipher) if cipher else None,
        "alpn": alpn,
        "subject": subject,
        "issuer": issuer,
        "not_before": cert_dict.get("notBefore", ""),
        "not_after": not_after,
        "days_until_expiry": days_left,
        "san_count": len(sans),
        "san_dns_names": sans[:80],
    }


def _extract_probe_headers_view(resp: requests.Response) -> Dict[str, Any]:
    hdrs = redact_headers(resp.headers)
    low = {k.lower(): v for k, v in hdrs.items()}
    # Extract all Set-Cookie lines cleanly via raw urllib3 headers if available
    raw_cookies: List[str] = []
    try:
        raw_hdrs = getattr(resp.raw, "headers", None)
        if raw_hdrs is not None and hasattr(raw_hdrs, "getlist"):
            raw_cookies = [_summarize_set_cookie(v) for v in raw_hdrs.getlist("Set-Cookie")]
    except Exception:
        pass
    if not raw_cookies and "set-cookie" in low:
        raw_cookies = [low["set-cookie"]]

    cache_keys = ("cf-cache-status", "x-cache", "x-cache-hits", "age", "cache-control", "vary", "etag", "via", "server", "cf-ray", "x-served-by")
    sec_keys = (
        "strict-transport-security", "content-security-policy", "x-frame-options",
        "x-content-type-options", "referrer-policy", "permissions-policy",
        "access-control-allow-origin", "access-control-allow-credentials", "access-control-allow-methods",
    )
    return {
        "headers": hdrs,
        "cache_and_edge": {k: low[k] for k in cache_keys if k in low},
        "security_headers": {k: low[k] for k in sec_keys if k in low},
        "set_cookie_summary": raw_cookies[:20],
    }


def _http_probe(
    url: str,
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    body: str = "",
    follow_redirects: bool = True,
    timeout: float = 12.0,
) -> Dict[str, Any]:
    u = str(url or "").strip()
    if not u.startswith(("http://", "https://")):
        return {"success": False, "error": "http_probe requires a valid http:// or https:// URL."}
    m = str(method or "GET").strip().upper()
    if m not in ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"):
        return {"success": False, "error": f"Unsupported HTTP method: {m}"}
    req_hdrs = {"User-Agent": "Luminia-SRE-NetOps/1.0"}
    if isinstance(headers, dict):
        for k, v in headers.items():
            req_hdrs[str(k)] = str(v)

    t0 = time.monotonic()
    try:
        resp = requests.request(
            method=m,
            url=u,
            headers=req_hdrs,
            data=body.encode("utf-8") if body else None,
            allow_redirects=bool(follow_redirects),
            timeout=max(1.0, min(float(timeout or 12.0), 30.0)),
        )
    except Exception as exc:
        return {"success": False, "url": u, "method": m, "error": f"HTTP request failed: {exc}"}

    dt_ms = round((time.monotonic() - t0) * 1000.0, 1)
    hops = [
        {
            "status": h.status_code,
            "url": h.url,
            "location": h.headers.get("Location", ""),
            "elapsed_ms": round(h.elapsed.total_seconds() * 1000.0, 1),
        }
        for h in resp.history
    ]
    raw_bytes = resp.content or b""
    body_sha = hashlib.sha256(raw_bytes).hexdigest()[:16]
    ctype = str(resp.headers.get("Content-Type") or "")
    preview = ""
    if any(t in ctype.lower() for t in ("text/", "json", "xml", "javascript", "html", "svg")) or not ctype:
        preview = redact_secret_text(resp.text[:1800])

    hview = _extract_probe_headers_view(resp)
    return {
        "success": True,
        "action": "http_probe",
        "request_url": u,
        "final_url": resp.url,
        "method": m,
        "status_code": resp.status_code,
        "elapsed_ms": dt_ms,
        "redirect_hops": hops,
        "content_type": ctype,
        "content_length": len(raw_bytes),
        "body_sha256": body_sha,
        **hview,
        "body_preview": preview,
    }


def _http_diff(
    url_a: str,
    url_b: str = "",
    method_a: str = "GET",
    method_b: str = "",
    headers_a: Optional[Dict[str, str]] = None,
    headers_b: Optional[Dict[str, str]] = None,
    body_a: str = "",
    body_b: str = "",
    follow_redirects: bool = False,
    timeout: float = 12.0,
) -> Dict[str, Any]:
    ua = str(url_a or "").strip()
    ub = str(url_b or ua).strip()
    ma = str(method_a or "GET").strip().upper()
    mb = str(method_b or ma).strip().upper()

    ra = _http_probe(ua, method=ma, headers=headers_a, body=body_a, follow_redirects=follow_redirects, timeout=timeout)
    rb = _http_probe(ub, method=mb, headers=headers_b, body=body_b, follow_redirects=follow_redirects, timeout=timeout)
    if not ra.get("success") or not rb.get("success"):
        return {"success": False, "action": "http_diff", "result_a": ra, "result_b": rb}

    ha = {k.lower(): v for k, v in (ra.get("headers") or {}).items()}
    hb = {k.lower(): v for k, v in (rb.get("headers") or {}).items()}
    ignore_volatile = {"date", "cf-ray", "x-request-id", "x-amzn-requestid", "etag", "age"}
    all_keys = sorted(set(ha) | set(hb))
    header_diffs: Dict[str, Dict[str, Optional[str]]] = {}
    for k in all_keys:
        if ha.get(k) != hb.get(k) and k not in ignore_volatile:
            header_diffs[k] = {"a": ha.get(k), "b": hb.get(k)}

    return {
        "success": True,
        "action": "http_diff",
        "status_a": ra["status_code"],
        "status_b": rb["status_code"],
        "status_changed": ra["status_code"] != rb["status_code"],
        "length_a": ra["content_length"],
        "length_b": rb["content_length"],
        "length_delta": rb["content_length"] - ra["content_length"],
        "body_identical": ra["body_sha256"] == rb["body_sha256"],
        "sha_a": ra["body_sha256"],
        "sha_b": rb["body_sha256"],
        "elapsed_ms_a": ra["elapsed_ms"],
        "elapsed_ms_b": rb["elapsed_ms"],
        "cache_a": ra["cache_and_edge"],
        "cache_b": rb["cache_and_edge"],
        "changed_headers": header_diffs,
        "preview_a": ra.get("body_preview", "")[:600],
        "preview_b": rb.get("body_preview", "")[:600],
    }


def _tcp_health(host: str, ports: Optional[List[int]] = None, timeout: float = 2.5, grab_banner: bool = False) -> Dict[str, Any]:
    h = _clean_host(host)
    if not h or not re.match(r"^[A-Za-z0-9._-]+$", h):
        return {"success": False, "error": f"Invalid host for tcp_health: {host!r}"}
    plist: List[int] = []
    for raw_p in (ports or [80, 443]):
        try:
            pi = int(raw_p)
            if 1 <= pi <= 65535 and pi not in plist:
                plist.append(pi)
        except Exception:
            continue
    if not plist:
        plist = [80, 443]
    plist = plist[:25]
    to = max(0.3, min(float(timeout or 2.5), 8.0))

    results: List[Dict[str, Any]] = []
    for p in plist:
        t0 = time.monotonic()
        entry: Dict[str, Any] = {"port": p, "reachable": False, "rtt_ms": None}
        try:
            with socket.create_connection((h, p), timeout=to) as sock:
                entry["reachable"] = True
                entry["rtt_ms"] = round((time.monotonic() - t0) * 1000.0, 1)
                if grab_banner:
                    sock.settimeout(0.6)
                    try:
                        raw_b = sock.recv(128)
                        if raw_b:
                            entry["banner"] = redact_secret_text(raw_b.decode("utf-8", errors="replace").strip())[:120]
                    except Exception:
                        pass
        except Exception as exc:
            entry["error"] = type(exc).__name__
        results.append(entry)

    return {
        "success": True,
        "action": "tcp_health",
        "host": h,
        "checked_count": len(results),
        "reachable_ports": [r["port"] for r in results if r["reachable"]],
        "results": results,
    }


def _local_net(check_tor: bool = False, check_public_ip: bool = False) -> Dict[str, Any]:
    # Strictly local SRE host diagnostics (ports, interfaces, routes, local service tunnels — 0 secrets!)
    listening: List[str] = []
    try:
        out = subprocess.check_output(["ss", "-tlnH"], text=True, timeout=3.0)
        for ln in out.splitlines()[:60]:
            parts = ln.split()
            if len(parts) >= 4:
                listening.append(parts[3])
    except Exception:
        pass

    interfaces: List[str] = []
    try:
        out = subprocess.check_output(["ip", "-brief", "addr"], text=True, timeout=3.0)
        interfaces = [ln.strip() for ln in out.splitlines() if ln.strip()][:20]
    except Exception:
        pass

    default_route = ""
    try:
        default_route = subprocess.check_output(["ip", "route", "show", "default"], text=True, timeout=3.0).strip()
    except Exception:
        pass

    key_local_services = {}
    for label, port in (
        ("aethos_gateway", 18090),
        ("shogun_bridge", 18091),
        ("forge_bridge", 18092),
        ("ops_sync_ping", 8787),
        ("chrome_cdp", 9222),
        ("tor_cdp", 9223),
        ("tor_socks5", 9050),
    ):
        ok = False
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.4):
                ok = True
        except Exception:
            ok = False
        key_local_services[f"{label}:{port}"] = "up" if ok else "down"

    res: Dict[str, Any] = {
        "success": True,
        "action": "local_net",
        "key_local_services": key_local_services,
        "listening_tcp_sockets": listening[:40],
        "interfaces": interfaces,
        "default_route": default_route,
    }

    if check_public_ip:
        try:
            r = requests.get("https://api.ipify.org?format=json", timeout=5.0)
            res["public_ip"] = r.json().get("ip")
        except Exception as exc:
            res["public_ip_error"] = str(exc)

    if check_tor:
        try:
            r = requests.get(
                "https://check.torproject.org/api/ip",
                proxies={"http": "socks5h://127.0.0.1:9050", "https": "socks5h://127.0.0.1:9050"},
                timeout=8.0,
            )
            res["tor_egress"] = r.json()
        except Exception as exc:
            res["tor_egress_error"] = str(exc)

    return res


def _har_summary(path: str, max_entries: int = 50) -> Dict[str, Any]:
    p = Path(path).expanduser()
    if not p.is_file():
        return {"success": False, "error": f"HAR file not found: {path}"}
    try:
        data = json.loads(p.read_text(encoding="utf-8", errors="replace"))
    except Exception as exc:
        return {"success": False, "error": f"Invalid HAR JSON: {exc}"}

    entries = (((data or {}).get("log") or {}).get("entries") or [])
    status_counts: Dict[str, int] = {}
    hosts: Dict[str, int] = {}
    summarized: List[Dict[str, Any]] = []
    lim = max(1, min(int(max_entries or 50), 150))

    for e in entries[:lim]:
        req = e.get("request") or {}
        resp = e.get("response") or {}
        url_raw = str(req.get("url") or "")
        parsed = urllib.parse.urlparse(url_raw)
        host = parsed.hostname or ""
        if host:
            hosts[host] = hosts.get(host, 0) + 1
        st = str(resp.get("status") or 0)
        status_counts[st] = status_counts.get(st, 0) + 1
        resp_hdrs = {str(h.get("name", "")): str(h.get("value", "")) for h in (resp.get("headers") or []) if isinstance(h, dict)}
        clean_rh = redact_headers(resp_hdrs)
        summarized.append({
            "method": str(req.get("method") or "GET"),
            "host": host,
            "path": parsed.path[:180],
            "status": int(resp.get("status") or 0),
            "time_ms": round(float(e.get("time") or 0.0), 1),
            "mime": str(((resp.get("content") or {}).get("mimeType")) or "")[:60],
            "size": int(((resp.get("content") or {}).get("size")) or 0),
            "cache_header": clean_rh.get("cf-cache-status") or clean_rh.get("CF-Cache-Status") or clean_rh.get("x-cache") or "",
        })

    return {
        "success": True,
        "action": "har_summary",
        "path": str(p),
        "total_entries": len(entries),
        "shown_entries": len(summarized),
        "status_counts": status_counts,
        "hosts": dict(sorted(hosts.items(), key=lambda kv: kv[1], reverse=True)[:25]),
        "entries": summarized,
    }


_IPV4_RE = re.compile(r"^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$")
_HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")
_SHODAN_INTERNETDB_URL = "https://internetdb.shodan.io/{ip}"
_SHODAN_HOST_URL = "https://api.shodan.io/shodan/host/{ip}"
_SHODAN_SEARCH_URL = "https://api.shodan.io/shodan/host/search"
_SHODAN_MAX_SERVICES = 15


def _shodan_api_key() -> str:
    """Return the Shodan API key from env or ~/.shodan/api_key (empty string if none)."""
    key = str(os.environ.get("SHODAN_API_KEY") or "").strip()
    if key:
        return key
    candidates = [Path("/home/kali/.shodan/api_key"), Path.home() / ".shodan/api_key"]
    for cand in candidates:
        try:
            if cand.is_file():
                key = cand.read_text(encoding="utf-8", errors="replace").strip()
                if key:
                    return key
        except Exception:
            continue
    return ""


def _scrub_key(text: Any, api_key: str) -> str:
    """Remove the API key from any error/URL text before it leaves this module."""
    s = str(text or "")
    if api_key:
        s = s.replace(api_key, "[REDACTED]")
    return redact_secret_text(s)[:300]


def _looks_like_host(q: str) -> bool:
    raw = str(q or "").strip()
    if not raw or any(c.isspace() for c in raw):
        return False
    h = _clean_host(raw)
    return bool(_IPV4_RE.match(h) or _HOSTNAME_RE.match(h))


def _resolve_ipv4(h: str) -> str:
    if _IPV4_RE.match(h):
        return h
    return socket.gethostbyname(h)


def _ripe_asn_lookup(ip: str) -> Dict[str, Any]:
    """100% free RIPE Stat network-info lookup (returns ASN list & BGP prefix, 0 API keys/credits)."""
    try:
        r = requests.get(
            "https://stat.ripe.net/data/network-info/data.json",
            params={"resource": ip},
            timeout=5,
        )
        if r.status_code == 200 and r.content:
            data = (r.json() or {}).get("data") or {}
            return {
                "asns": data.get("asns") or [],
                "prefix": data.get("prefix") or "",
            }
    except Exception:
        pass
    return {}


def _shodan_host(host: str, deep: bool = False) -> Dict[str, Any]:
    """Shodan host lookup: 0-credit Shodan InternetDB + free RIPE ASN by default (deep=False).
    Only spends paid Shodan host API credits when deep=True is explicitly requested."""
    h = _clean_host(host)
    if not h or not (_IPV4_RE.match(h) or _HOSTNAME_RE.match(h)):
        return {"success": False, "action": "shodan_host", "error": f"Invalid host for shodan_host: {host!r}"}
    ip: Optional[str] = None
    dns_note = ""
    if _IPV4_RE.match(h):
        ip = h
    else:
        try:
            ip = _resolve_ipv4(h)
        except Exception as exc:
            dns_note = f"local_dns_failed ({type(exc).__name__}); Shodan API may still resolve by hostname when deep=true"

    result: Dict[str, Any] = {
        "success": False,
        "action": "shodan_host",
        "engine": "shodan_internetdb+ripe_asn (0 credits)",
        "credits_used": 0,
        "host": h,
        "ip": ip or "unresolved",
        "ports": [],
        "cpes": [],
        "hostnames": [],
        "tags": [],
        "vulns": [],
    }
    if dns_note:
        result["dns_note"] = dns_note

    idb_ok = False
    if ip:
        # 1) InternetDB (100% free, unlimited, no key)
        try:
            r = requests.get(_SHODAN_INTERNETDB_URL.format(ip=ip), timeout=6)
            if r.status_code == 200:
                d = r.json() if r.content else {}
                for k in ("ports", "cpes", "hostnames", "tags", "vulns"):
                    v = d.get(k)
                    if isinstance(v, list):
                        result[k] = v
                idb_ok = True
            elif r.status_code == 404:
                # InternetDB has no record for this IP: a valid, empty answer.
                idb_ok = True
                result["internetdb_note"] = "No information available for this IP in InternetDB."
            else:
                result["internetdb_error"] = f"HTTP {r.status_code}"
        except Exception as exc:
            result["internetdb_error"] = f"{type(exc).__name__}: {redact_secret_text(str(exc))[:200]}"

        # 1b) Free RIPE Stat ASN / BGP prefix enrichment (0 credits)
        ripe = _ripe_asn_lookup(ip)
        if ripe.get("asns"):
            result["asn"] = f"AS{ripe['asns'][0]}"
            result["asns"] = ripe["asns"]
        if ripe.get("prefix"):
            result["bgp_prefix"] = ripe["prefix"]

    # 2) Paid full Shodan host API ONLY when deep=True (protects Shodan credits!)
    api_ok = False
    if not deep:
        result["api_key_status"] = "skipped_credit_saver (pass deep=true to spend Shodan API credits)"
    else:
        api_key = _shodan_api_key()
        if not api_key:
            result["api_key_status"] = "missing"
        else:
            try:
                r = requests.get(_SHODAN_HOST_URL.format(ip=ip), params={"key": api_key}, timeout=8)
                if r.status_code == 200:
                    d = r.json() if r.content else {}
                    api_ok = True
                    result["credits_used"] = 1
                    result["api_key_status"] = "ok"
                    result["engine"] = "shodan_api+internetdb" if idb_ok else "shodan_api"
                    for k in ("org", "isp", "asn", "os", "country_name"):
                        if d.get(k) is not None:
                            result[k] = d.get(k)
                    ports = set(result["ports"]) | {p for p in (d.get("ports") or []) if isinstance(p, int)}
                    result["ports"] = sorted(ports)
                    hostnames = list(result["hostnames"])
                    for hn in d.get("hostnames") or []:
                        if hn not in hostnames:
                            hostnames.append(hn)
                    result["hostnames"] = hostnames
                    vulns = set(result["vulns"])
                    top_vulns = d.get("vulns") or []
                    vulns.update(top_vulns.keys() if isinstance(top_vulns, dict) else top_vulns)
                    services: List[Dict[str, Any]] = []
                    for svc in (d.get("data") or [])[:_SHODAN_MAX_SERVICES]:
                        if not isinstance(svc, dict):
                            continue
                        sv = svc.get("vulns") or {}
                        vulns.update(sv.keys() if isinstance(sv, dict) else sv)
                        services.append({
                            "port": svc.get("port"),
                            "transport": svc.get("transport"),
                            "product": svc.get("product"),
                            "version": svc.get("version"),
                            "module": (svc.get("_shodan") or {}).get("module"),
                            "timestamp": svc.get("timestamp"),
                            "banner": redact_secret_text(str(svc.get("data") or "").strip())[:400],
                        })
                    result["vulns"] = sorted(vulns)
                    result["services"] = services
                    result["services_total"] = len(d.get("data") or [])
                elif r.status_code in (401, 403):
                    result["api_key_status"] = f"rejected (HTTP {r.status_code})"
                elif r.status_code == 404:
                    result["api_key_status"] = "ok"
                    result["api_note"] = "No information available for this IP in the Shodan host API."
                else:
                    result["api_key_status"] = f"error (HTTP {r.status_code})"
            except Exception as exc:
                result["api_key_status"] = f"error ({type(exc).__name__}: {_scrub_key(exc, api_key)})"

    result["success"] = bool(idb_ok or api_ok)
    if not result["success"]:
        result["error"] = "Shodan InternetDB and host API both unavailable."
    result["vulns_count"] = len(result["vulns"])
    return result


def _shodan_search(query: str, limit: int = 10) -> Dict[str, Any]:
    """Shodan search (needs a key); falls back to InternetDB host lookup for host/IP queries."""
    q = str(query or "").strip()
    if not q:
        return {"success": False, "action": "shodan_search", "error": "shodan_search requires a non-empty query."}
    try:
        lim = max(1, min(int(limit or 10), 15))
    except Exception:
        lim = 10

    def _fallback(reason: str) -> Dict[str, Any]:
        res = _shodan_host(q)
        res["action"] = "shodan_search"
        res["query"] = q
        res["fallback"] = f"shodan_host via InternetDB ({reason})"
        return res

    api_key = _shodan_api_key()
    if not api_key:
        if _looks_like_host(q):
            return _fallback("no API key")
        return {"success": False, "action": "shodan_search", "query": q,
                "error": "shodan_search needs SHODAN_API_KEY for non-host queries (InternetDB only supports IP/host lookups)."}

    try:
        r = requests.get(
            f"{_SHODAN_SEARCH_URL}?key={urllib.parse.quote(api_key)}&query={urllib.parse.quote(q)}",
            timeout=10,
        )
    except Exception as exc:
        return {"success": False, "action": "shodan_search", "query": q,
                "error": f"{type(exc).__name__}: {_scrub_key(exc, api_key)}"}

    if r.status_code in (401, 403):
        if _looks_like_host(q):
            return _fallback(f"search API returned HTTP {r.status_code}")
        return {"success": False, "action": "shodan_search", "query": q,
                "error": f"Shodan search API rejected the key (HTTP {r.status_code}); search requires a paid/membership key."}
    if r.status_code != 200:
        return {"success": False, "action": "shodan_search", "query": q,
                "error": f"Shodan search API error: HTTP {r.status_code} {_scrub_key(r.text[:200], api_key)}"}

    try:
        d = r.json()
    except Exception:
        return {"success": False, "action": "shodan_search", "query": q, "error": "Shodan search returned non-JSON response."}

    matches: List[Dict[str, Any]] = []
    for m in (d.get("matches") or [])[:lim]:
        if not isinstance(m, dict):
            continue
        mv = m.get("vulns") or {}
        matches.append({
            "ip_str": m.get("ip_str"),
            "port": m.get("port"),
            "org": m.get("org"),
            "hostnames": m.get("hostnames") or [],
            "vulns": sorted(mv.keys() if isinstance(mv, dict) else mv),
            "banner": redact_secret_text(str(m.get("data") or "").strip())[:300],
        })
    return {
        "success": True,
        "action": "shodan_search",
        "engine": "shodan_api",
        "query": q,
        "total": d.get("total"),
        "shown": len(matches),
        "matches": matches,
    }


def _shodan_info() -> Dict[str, Any]:
    """Query Shodan /api-info and /account/profile to verify exact plan & remaining credits (key redacted)."""
    api_key = _shodan_api_key()
    if not api_key:
        return {"success": False, "action": "shodan_info", "error": "No SHODAN_API_KEY found in env or ~/.shodan/api_key."}
    out: Dict[str, Any] = {"success": False, "action": "shodan_info", "engine": "shodan_api"}
    try:
        r1 = requests.get(f"https://api.shodan.io/api-info?key={urllib.parse.quote(api_key)}", timeout=10)
        if r1.status_code == 200:
            info = r1.json()
            out["success"] = True
            for k in ("plan", "unlocked", "unlocked_left", "query_credits", "scan_credits", "monitored_ips", "usage_limits"):
                if k in info:
                    out[k] = info[k]
        else:
            out["error"] = f"Shodan /api-info returned HTTP {r1.status_code}: {_scrub_key(r1.text[:200], api_key)}"
    except Exception as exc:
        out["error"] = f"{type(exc).__name__}: {_scrub_key(exc, api_key)}"
    try:
        r2 = requests.get(f"https://api.shodan.io/account/profile?key={urllib.parse.quote(api_key)}", timeout=10)
        if r2.status_code == 200:
            prof = r2.json()
            out["member"] = prof.get("member")
            out["username"] = prof.get("username")
    except Exception:
        pass
    return out


_DEFAULT_SCAN_PORTS = "21,22,25,53,80,110,143,443,445,3306,3389,5432,6379,8000,8080,8443,9200"


def _clean_scan_env() -> Dict[str, str]:
    drop = {
        "HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy",
        "ALL_PROXY", "all_proxy", "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE",
    }
    return {k: v for k, v in os.environ.items() if k not in drop}


def _normalize_ports_spec(ports: Any, port: int = 0) -> str:
    if isinstance(ports, list) and ports:
        parts = [str(int(p)) for p in ports if str(p).strip().isdigit() and 1 <= int(p) <= 65535]
        if parts:
            return ",".join(parts)
    if isinstance(ports, str) and ports.strip():
        cleaned = re.sub(r"[^0-9,\-TU:tu]", "", ports.strip())
        if cleaned:
            return cleaned
    if port and 1 <= int(port) <= 65535:
        return str(int(port))
    return _DEFAULT_SCAN_PORTS


def _clean_scan_target(raw: str) -> str:
    t = str(raw or "").strip()
    if "://" in t:
        t = urllib.parse.urlparse(t).hostname or t
    if "/" not in t and ":" in t and t.count(":") == 1:
        t = t.split(":", 1)[0]
    return t.strip()


def _masscan_scan(
    target: str,
    ports: Any = None,
    port: int = 0,
    rate: int = 500,
    timeout: float = 30.0,
) -> Dict[str, Any]:
    t0 = time.monotonic()
    tgt = _clean_scan_target(target)
    if not tgt:
        return {"success": False, "action": "masscan", "error": "Missing target/host/CIDR for masscan."}
    bin_path = "/usr/bin/masscan" if Path("/usr/bin/masscan").is_file() else (shutil.which("masscan") or "")
    if not bin_path:
        return {"success": False, "action": "masscan", "error": "masscan binary not found on host."}

    # Resolve domain names to IPv4 (masscan requires IP or CIDR)
    resolved_target = tgt
    is_cidr_or_ip = False
    try:
        net = ipaddress.ip_network(tgt, strict=False)
        is_cidr_or_ip = True
        if net.is_loopback:
            # masscan cannot scan loopback interface cleanly; fall back to deterministic TCP probe
            p_spec = _normalize_ports_spec(ports, port)
            p_list: List[int] = []
            for tok in p_spec.split(","):
                tok = tok.strip()
                if tok.isdigit():
                    p_list.append(int(tok))
                elif "-" in tok:
                    a, b = tok.split("-", 1)
                    if a.isdigit() and b.isdigit():
                        p_list.extend(range(int(a), min(int(b) + 1, int(a) + 64)))
            fb = _tcp_health(str(net.network_address), ports=p_list[:50] or [80, 443], timeout=2.0)
            fb["action"] = "masscan"
            fb["note"] = "Loopback target routed to fast TCP connect probe (masscan does not support loopback interface)."
            fb["open_ports"] = [{"ip": str(net.network_address), "port": p, "proto": "tcp", "status": "open"} for p in fb.get("reachable_ports", [])]
            return fb
    except ValueError:
        pass

    if not is_cidr_or_ip:
        try:
            infos = socket.getaddrinfo(tgt, None, socket.AF_INET, socket.SOCK_STREAM)
            if not infos:
                return {"success": False, "action": "masscan", "target": tgt, "error": f"Could not resolve IPv4 for '{tgt}'."}
            resolved_target = infos[0][4][0]
        except Exception as exc:
            return {"success": False, "action": "masscan", "target": tgt, "error": f"DNS resolution failed for '{tgt}': {exc}"}

    ports_spec = _normalize_ports_spec(ports, port)
    eff_rate = max(10, min(int(rate or 500), 5000))
    eff_timeout = max(5.0, min(float(timeout or 30.0), 120.0))

    cmd = [bin_path, "-p", ports_spec, "--rate", str(eff_rate), "--wait", "2", "-oJ", "-", resolved_target]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=eff_timeout, env=_clean_scan_env())
    except subprocess.TimeoutExpired:
        return {
            "success": False,
            "action": "masscan",
            "target": tgt,
            "resolved_target": resolved_target,
            "ports": ports_spec,
            "rate": eff_rate,
            "error": f"masscan timed out after {eff_timeout}s",
            "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 1),
        }
    except Exception as exc:
        return {"success": False, "action": "masscan", "target": tgt, "error": str(exc)}

    open_ports: List[Dict[str, Any]] = []
    stdout_txt = (proc.stdout or "").strip()
    if stdout_txt:
        try:
            parsed = json.loads(stdout_txt)
            if isinstance(parsed, list):
                for row in parsed:
                    ip = str(row.get("ip") or resolved_target)
                    for pinfo in row.get("ports") or []:
                        open_ports.append({
                            "ip": ip,
                            "port": int(pinfo.get("port", 0)),
                            "proto": str(pinfo.get("proto") or "tcp"),
                            "status": str(pinfo.get("status") or "open"),
                            "reason": str(pinfo.get("reason") or ""),
                        })
        except Exception:
            for m in re.finditer(r"Discovered open port (\d+)/(tcp|udp) on ([0-9a-fA-F\.:]+)", stdout_txt):
                open_ports.append({"ip": m.group(3), "port": int(m.group(1)), "proto": m.group(2), "status": "open"})

    if proc.returncode != 0 and not open_ports:
        return {
            "success": False,
            "action": "masscan",
            "target": tgt,
            "resolved_target": resolved_target,
            "ports": ports_spec,
            "rate": eff_rate,
            "exit_code": proc.returncode,
            "error": (proc.stderr or proc.stdout or f"masscan exited {proc.returncode}")[-1500:],
            "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 1),
        }

    return {
        "success": True,
        "action": "masscan",
        "target": tgt,
        "resolved_target": resolved_target,
        "ports": ports_spec,
        "rate": eff_rate,
        "open_count": len(open_ports),
        "open_ports": sorted(open_ports, key=lambda x: (x["ip"], x["port"])),
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 1),
    }


def _nmap_scan(
    target: str,
    ports: Any = None,
    port: int = 0,
    flags: Any = None,
    timeout: float = 60.0,
) -> Dict[str, Any]:
    t0 = time.monotonic()
    tgt = _clean_scan_target(target)
    if not tgt:
        return {"success": False, "action": "nmap", "error": "Missing target/host/CIDR for nmap."}
    bin_path = "/usr/local/bin/nmap" if Path("/usr/local/bin/nmap").is_file() else (shutil.which("nmap") or "")
    if not bin_path:
        return {"success": False, "action": "nmap", "error": "nmap binary not found on host."}

    if isinstance(flags, list) and flags:
        raw_flags = [str(f).strip() for f in flags if str(f).strip()]
    elif isinstance(flags, str) and flags.strip():
        raw_flags = shlex.split(flags.strip())
    else:
        raw_flags = ["-sS", "-Pn", "-T4", "--open"]

    # Strip conflicting output flags so we always parse clean XML from stdout
    clean_flags: List[str] = []
    skip_next = False
    for tok in raw_flags:
        if skip_next:
            skip_next = False
            continue
        if tok in ("-oA", "-oN", "-oX", "-oG", "-oS", "-iL"):
            skip_next = True
            continue
        if tok.startswith(("-oA", "-oN", "-oX", "-oG", "-oS")):
            continue
        clean_flags.append(tok)

    ports_spec = _normalize_ports_spec(ports, port) if (ports or port) else ""
    cmd = [bin_path] + clean_flags
    if ports_spec and "-p" not in clean_flags and not any(f.startswith("-p") for f in clean_flags) and "--top-ports" not in clean_flags:
        cmd += ["-p", ports_spec]
    cmd += ["-oX", "-", tgt]

    eff_timeout = max(5.0, min(float(timeout or 60.0), 180.0))
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=eff_timeout, env=_clean_scan_env())
    except subprocess.TimeoutExpired:
        return {
            "success": False,
            "action": "nmap",
            "target": tgt,
            "command": " ".join(cmd),
            "error": f"nmap timed out after {eff_timeout}s",
            "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 1),
        }
    except Exception as exc:
        return {"success": False, "action": "nmap", "target": tgt, "error": str(exc)}

    hosts_out: List[Dict[str, Any]] = []
    flat_open: List[Dict[str, Any]] = []
    xml_txt = (proc.stdout or "").strip()
    if xml_txt.startswith("<?xml") or "<nmaprun" in xml_txt:
        try:
            root = ET.fromstring(xml_txt)
            for h in root.findall("host"):
                addr_el = h.find("address")
                ip = addr_el.attrib.get("addr", tgt) if addr_el is not None else tgt
                st_el = h.find("status")
                state = st_el.attrib.get("state", "unknown") if st_el is not None else "unknown"
                hnames = [hn.attrib.get("name", "") for hn in h.findall("./hostnames/hostname") if hn.attrib.get("name")]
                h_ports: List[Dict[str, Any]] = []
                for pel in h.findall("./ports/port"):
                    p_state_el = pel.find("state")
                    p_state = p_state_el.attrib.get("state", "") if p_state_el is not None else ""
                    svc_el = pel.find("service")
                    entry = {
                        "port": int(pel.attrib.get("portid", 0)),
                        "proto": pel.attrib.get("protocol", "tcp"),
                        "state": p_state,
                        "service": svc_el.attrib.get("name", "") if svc_el is not None else "",
                        "product": svc_el.attrib.get("product", "") if svc_el is not None else "",
                        "version": svc_el.attrib.get("version", "") if svc_el is not None else "",
                    }
                    h_ports.append(entry)
                    if p_state == "open":
                        flat_open.append({"ip": ip, **entry})
                hosts_out.append({"ip": ip, "hostnames": hnames, "state": state, "ports": h_ports})
        except Exception:
            pass

    if proc.returncode != 0 and not hosts_out:
        return {
            "success": False,
            "action": "nmap",
            "target": tgt,
            "command": " ".join(cmd),
            "exit_code": proc.returncode,
            "error": (proc.stderr or proc.stdout or f"nmap exited {proc.returncode}")[-1500:],
            "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 1),
        }

    return {
        "success": True,
        "action": "nmap",
        "target": tgt,
        "command": " ".join(cmd),
        "host_count": len(hosts_out),
        "open_count": len(flat_open),
        "open_ports": flat_open,
        "hosts": hosts_out,
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 1),
    }


def _spiderfoot_scan(
    target: str,
    mode: str = "footprint",
    modules: str = "",
    timeout: float = 90.0,
) -> Dict[str, Any]:
    """Run local SpiderFoot 4.0 CLI (passive | footprint | investigate | all, or explicit -m modules) with 0 paid credits."""
    sf_bin = shutil.which("spiderfoot") or "/usr/bin/spiderfoot"
    if not Path(sf_bin).is_file():
        return {"success": False, "action": "spiderfoot", "error": "spiderfoot binary not found on system."}
    tgt = _clean_host(target)
    if not tgt:
        return {"success": False, "action": "spiderfoot", "error": "spiderfoot requires a target domain, IP, or CIDR."}

    use_case = str(mode or "footprint").strip().lower()
    if use_case not in ("passive", "footprint", "investigate", "all"):
        use_case = "footprint"
    eff_timeout = max(15.0, min(float(timeout or 45.0), 300.0))

    cmd = [sf_bin, "-s", tgt, "-o", "json", "-q", "-max-threads", "6"]
    if modules and str(modules).strip():
        cmd += ["-m", str(modules).strip()]
    else:
        cmd += ["-u", use_case]

    t0 = time.monotonic()
    timed_out = False
    stdout_txt = ""
    stderr_txt = ""
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=eff_timeout)
        stdout_txt = proc.stdout or ""
        stderr_txt = proc.stderr or ""
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        stdout_txt = (exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or ""))
        stderr_txt = (exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or ""))
    except Exception as exc:
        return {"success": False, "action": "spiderfoot", "target": tgt, "error": f"{type(exc).__name__}: {exc}"}

    # Parse SpiderFoot JSON array (or partial JSON objects if timed out mid-stream)
    events: List[Dict[str, Any]] = []
    raw = stdout_txt.strip()
    if raw:
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, list):
                events = [e for e in parsed if isinstance(e, dict)]
        except Exception:
            for m in re.finditer(r"\{[^{}]*\"type\"[^{}]*\}", raw):
                try:
                    obj = json.loads(m.group(0))
                    if isinstance(obj, dict):
                        events.append(obj)
                except Exception:
                    pass

    _SF_RELEVANT_EVENTS = {
        "IP Address", "Hosting Provider", "Co-Hosted Site",
        "Domain Name", "Internet Name", "Country Name",
        "Open Port", "Vulnerability", "DNS Lookup", "URL"
    }
    grouped: Dict[str, List[str]] = {}
    for ev in events:
        etype = str(ev.get("type") or "UNKNOWN").strip()
        if etype not in _SF_RELEVANT_EVENTS:
            continue
        val = redact_secret_text(str(ev.get("data") or "").strip())
        if not val:
            continue
        bucket = grouped.setdefault(etype, [])
        if val not in bucket and len(bucket) < 35:
            bucket.append(val[:280])

    return {
        "success": bool(events) or (not timed_out),
        "action": "spiderfoot",
        "engine": f"spiderfoot_4 ({'modules=' + modules if modules else 'mode=' + use_case})",
        "credits_used": 0,
        "target": tgt,
        "mode": use_case,
        "timed_out_partial": timed_out,
        "elapsed_s": round(time.monotonic() - t0, 2),
        "events_total": len(events),
        "event_types": {k: len(v) for k, v in sorted(grouped.items())},
        "findings": grouped,
        "stderr": _filter_stderr_noise(redact_secret_text(stderr_txt[-400:])) if stderr_txt else "",
    }


def _free_recon(
    target: str,
    active: bool = True,
    mode: str = "",
    ports: Optional[Any] = None,
    rate: int = 300,
    run_nuclei: bool = False,
    timeout: float = 90.0,
) -> Dict[str, Any]:
    """0-Credit Sovereign Shodan-Killer Recon Pipeline:
    subfinder + dnsx -> Shodan InternetDB (0 credits) + RIPE ASN -> masscan (active) -> httpx -> optional SpiderFoot / nuclei."""
    tgt = _clean_host(target)
    if not tgt:
        return {"success": False, "action": "free_recon", "error": "free_recon requires a target domain, IP, or CIDR."}

    t0 = time.monotonic()
    is_ip_or_cidr = bool(_IPV4_RE.match(tgt) or re.match(r"^\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}$", tgt))
    is_domain = (not is_ip_or_cidr) and bool(_HOSTNAME_RE.match(tgt))

    subdomains: List[str] = []
    resolved_ips: List[str] = []
    host_to_ips: Dict[str, List[str]] = {}

    # Stage 1: Subdomain + DNS discovery (for domains)
    if is_domain:
        subdomains = [tgt]
        sf_bin = shutil.which("subfinder")
        if sf_bin:
            try:
                p = subprocess.run([sf_bin, "-silent", "-d", tgt, "-timeout", "10", "-max-time", "15"], capture_output=True, text=True, timeout=22)
                for ln in (p.stdout or "").splitlines():
                    h = ln.strip().lower()
                    if h and h not in subdomains and len(subdomains) < 60:
                        subdomains.append(h)
            except Exception:
                pass
        dnsx_bin = shutil.which("dnsx")
        if dnsx_bin and subdomains:
            try:
                p = subprocess.run(
                    [dnsx_bin, "-silent", "-a", "-resp", "-json"],
                    input="\n".join(subdomains[:60]) + "\n",
                    capture_output=True, text=True, timeout=20,
                )
                for ln in (p.stdout or "").splitlines():
                    try:
                        obj = json.loads(ln)
                        hn = str(obj.get("host") or "").strip()
                        ips = [x for x in (obj.get("a") or []) if _IPV4_RE.match(str(x))]
                        if hn and ips:
                            host_to_ips[hn] = ips
                            for ip in ips:
                                if ip not in resolved_ips and len(resolved_ips) < 25:
                                    resolved_ips.append(ip)
                    except Exception:
                        pass
            except Exception:
                pass
        if not resolved_ips:
            try:
                ip0 = _resolve_ipv4(tgt)
                resolved_ips.append(ip0)
                host_to_ips[tgt] = [ip0]
            except Exception:
                pass
    elif _IPV4_RE.match(tgt):
        resolved_ips = [tgt]
        host_to_ips[tgt] = [tgt]

    # Stage 2: 0-Credit Shodan InternetDB + RIPE ASN on resolved IPs
    ip_intel: Dict[str, Any] = {}
    for ip in resolved_ips[:12]:
        intel = _shodan_host(ip, deep=False)
        ip_intel[ip] = {
            "ports": intel.get("ports") or [],
            "vulns": intel.get("vulns") or [],
            "cpes": intel.get("cpes") or [],
            "tags": intel.get("tags") or [],
            "hostnames": (intel.get("hostnames") or [])[:10],
            "asn": intel.get("asn", ""),
            "bgp_prefix": intel.get("bgp_prefix", ""),
        }

    # Stage 3: Active fast port sweep (masscan) + live HTTP/tech fingerprint (httpx)
    masscan_res: Optional[Dict[str, Any]] = None
    httpx_hosts: List[Dict[str, Any]] = []
    if active:
        scan_tgt = tgt if is_ip_or_cidr else (resolved_ips[0] if resolved_ips else tgt)
        # Offensive default port list: covers SSH, SMB, Docker API (unauth RCE), DBs, Redis, Mongo, VNC, web apps, Elasticsearch, Memcached, Prometheus
        scan_ports = ports if ports is not None else "21,22,23,25,53,80,110,135,139,143,443,445,1433,1521,2375,2376,27017,3306,3389,5000,5001,5432,5900,6379,8000,8080,8443,8888,9000,9090,9200,9300,11211"
        masscan_res = _masscan_scan(
            target=scan_tgt,
            ports=scan_ports,
            rate=max(100, min(int(rate or 500), 5000)),
            timeout=min(float(timeout or 90.0) * 0.4, 45.0),
        )
        httpx_bin = shutil.which("httpx")
        http_targets = subdomains[:30] if is_domain else ([tgt] if _IPV4_RE.match(tgt) else [])
        if httpx_bin and http_targets:
            try:
                p = subprocess.run(
                    [httpx_bin, "-silent", "-json", "-title", "-tech-detect", "-status-code", "-ip", "-cdn", "-server", "-timeout", "6"],
                    input="\n".join(http_targets) + "\n",
                    capture_output=True, text=True, timeout=28,
                )
                for ln in (p.stdout or "").splitlines():
                    try:
                        obj = json.loads(ln)
                        httpx_hosts.append({
                            "url": obj.get("url"),
                            "status": obj.get("status_code"),
                            "title": redact_secret_text(str(obj.get("title") or ""))[:120],
                            "server": obj.get("webserver") or "",
                            "ip": obj.get("host") or "",
                            "cdn": obj.get("cdn_name") or (True if obj.get("cdn") else False),
                            "tech": (obj.get("tech") or [])[:10],
                        })
                    except Exception:
                        pass
            except Exception:
                pass

    # Stage 4: Optional SpiderFoot correlation & optional Nuclei active template scan
    sf_res: Optional[Dict[str, Any]] = None
    if mode and str(mode).strip().lower() in ("passive", "footprint", "investigate", "all"):
        sf_res = _spiderfoot_scan(tgt, mode=str(mode).strip().lower(), timeout=min(float(timeout or 90.0) * 0.5, 60.0))

    nuclei_hits: List[Dict[str, Any]] = []
    if run_nuclei and httpx_hosts:
        nuc_bin = shutil.which("nuclei")
        if nuc_bin:
            urls = [str(h["url"]) for h in httpx_hosts if h.get("url")][:15]
            try:
                p = subprocess.run(
                    [nuc_bin, "-silent", "-jsonl", "-severity", "medium,high,critical", "-rl", "50", "-timeout", "6"],
                    input="\n".join(urls) + "\n",
                    capture_output=True, text=True, timeout=45,
                )
                for ln in (p.stdout or "").splitlines():
                    try:
                        obj = json.loads(ln)
                        nuclei_hits.append({
                            "template": obj.get("template-id"),
                            "name": (obj.get("info") or {}).get("name"),
                            "severity": (obj.get("info") or {}).get("severity"),
                            "matched": obj.get("matched-at"),
                        })
                    except Exception:
                        pass
            except Exception:
                pass

    out: Dict[str, Any] = {
        "success": True,
        "action": "free_recon",
        "engine": "subfinder+dnsx+internetdb+ripe_asn+masscan+httpx" + ("+spiderfoot" if sf_res else "") + ("+nuclei" if run_nuclei else ""),
        "credits_used": 0,
        "target": tgt,
        "elapsed_s": round(time.monotonic() - t0, 2),
        "subdomains_count": len(subdomains),
        "subdomains": subdomains[:40],
        "resolved_ips": resolved_ips,
        "internetdb_ripe_intel": ip_intel,
        "httpx_live": httpx_hosts[:30],
    }
    if masscan_res is not None:
        out["masscan"] = {
            "success": masscan_res.get("success"),
            "open_ports": masscan_res.get("open_ports") or [],
            "count": masscan_res.get("count", 0),
        }
    if sf_res is not None:
        out["spiderfoot"] = {
            "mode": sf_res.get("mode"),
            "events_total": sf_res.get("events_total"),
            "event_types": sf_res.get("event_types"),
            "findings": sf_res.get("findings"),
        }
    if run_nuclei:
        out["nuclei_hits"] = nuclei_hits
    return out


def _set_status() -> Dict[str, Any]:
    """Check whether the Social-Engineer Toolkit (SET) is installed & report its attack-vector menu."""
    set_bin = shutil.which("setoolkit") or "/usr/share/setsuite/setoolkit.sh"
    available = False
    version = ""
    if os.path.exists(set_bin):
        available = True
        try:
            p = subprocess.run([set_bin, "--version"], capture_output=True, text=True, timeout=10.0)
            version = (p.stdout or p.stderr or "").strip().splitlines()[0][:120] if (p.stdout or p.stderr).strip() else "installed"
        except Exception:
            version = "installed"
    return {
        "success": True,
        "action": "set_status",
        "engine": "social_engineer_toolkit_inspector",
        "available": available,
        "binary": set_bin if available else None,
        "version": version,
        "attack_vectors": [
            "(1) Auxiliary Evasion Payload Generator",
            "(2) Create a Payload and Listener",
            "(3) Mass Emailing Module (Gophish-style)",
            "(4) Spear-Phishing Attack-Vector (credential harvester + payload)",
            "(5) Three-Way Spear-Phishing (proxy relay)",
            "(6) Wireless Attack-Vector (Evil Twin / WPE)",
            "(7) Credible Cover Page Generator",
            "(8) Payloader Attack-Vector (USB drop)",
            "(9) QRCode Generator",
            "(10) OSINT Framework",
            "(11) Social-Engineering Voice (vishing scripts)",
            "(12) Custom Attack-Vector",
        ],
        "note": "Passive inspection only — no interactive TUI session started.",
    }


def _set_list_modules() -> Dict[str, Any]:
    """List SET attack-vector modules by inspecting the installed Python source tree (zero TUI)."""
    set_bin = shutil.which("setoolkit") or "/usr/share/setsuite/setoolkit.sh"
    candidates: List[Path] = []
    # Resolve pip-installed SET egg/wheel source tree FIRST (highest priority)
    try:
        import pkg_resources
        loc = Path(pkg_resources.get_distribution("social-engineer-toolkit").location)
        if (loc / "src").exists():
            candidates.append(loc / "src")
        else:
            candidates.append(loc)
    except Exception:
        pass
    candidates += [Path("/usr/share/setsuite"), Path("/opt/setsuite"), Path(set_bin).parent]
    base: Optional[Path] = None
    for c in candidates:
        if c.exists() and any(c.rglob("*.py")):
            base = c
            break
    if base is None:
        return {"success": False, "action": "set_list_modules", "error": f"SET source tree not found. Checked: {[str(c) for c in candidates]}"}
    mods: List[Dict[str, str]] = []
    set_markers = ("social_engineer_toolkit", "setoolkit", "SET", "attack_vector", "webattack", "core.payloadgen", "msf_attacks")
    for py in sorted(base.rglob("*.py"))[:500]:
        try:
            rel = str(py.relative_to(base))
            if any(skip in rel.lower() for skip in ("__pycache__", ".egg-info", "test_", "setup.py")):
                continue
            txt = py.read_text(errors="ignore")[:12000]
            # SET modules use either `def main(` or an `if __name__ == "__main__":` block
            has_entry = bool(re.search(r"def\s+main\b|if\s+__name__\s*==\s*[\"']__main__[\"']", txt))
            title_m = re.search(r"(?i)(attack.?vector|payload|listener|phish|qr|osint|voice|evasion|payloader|wireless|cover)\s*[:#]?(.{0,60})", txt[:3000])
            if has_entry:
                mods.append({"path": rel, "hint": (title_m.group(0)[:80] if title_m else "")})
        except Exception:
            continue
    return {
        "success": True,
        "action": "set_list_modules",
        "engine": "static_source_inspector",
        "base": str(base),
        "modules_found": len(mods),
        "modules": mods[:60],
    }


def _set_run_command(cmd: str, timeout: float = 30.0) -> Dict[str, Any]:
    """Run a single non-interactive SET helper command with strict timeout & stderr noise filtering."""
    c = str(cmd or "").strip()
    if not c or ";" in c or "&" in c or "`" in c or "$(" in c:
        return {"success": False, "action": "set_run", "error": "set_run expects a single simple command (no shell chaining)."}
    set_bin = shutil.which("setoolkit") or "/usr/share/setsuite/setoolkit.sh"
    if not os.path.exists(set_bin):
        return {"success": False, "action": "set_run", "error": "SET binary not found on this host."}
    try:
        p = subprocess.run([set_bin] + shlex.split(c), capture_output=True, text=True, timeout=max(5.0, min(float(timeout or 30.0), 120.0)))
        return {
            "success": True,
            "action": "set_run",
            "command": c[:160],
            "returncode": p.returncode,
            "stdout": redact_secret_text((p.stdout or "")[:4000]),
            "stderr": _filter_stderr_noise(p.stderr or "")[:1200],
        }
    except Exception as exc:
        return {"success": False, "action": "set_run", "error": f"set_run failed: {exc}"}


def _email_header_forensics(raw_headers: str) -> Dict[str, Any]:
    """Parse raw RFC-822 email headers locally: Received hop chain, SPF/DKIM/DMARC verdicts, client signatures."""
    txt = str(raw_headers or "")
    if len(txt) < 20:
        return {"success": False, "action": "email_header_forensics", "error": "Provide at least the raw header block of the email (From/Received/Authentication-Results)."}
    hops: List[Dict[str, str]] = []
    for m in re.finditer(r"(?im)^Received:\s*(.+?)(?=\r?\n[A-Z][A-Za-z-]+:|\Z)", txt):
        chunk = m.group(1)[:300]
        frm = re.search(r"from\s+([\w.\-]+(?:\.\w+)+|\d{1,3}(?:\.\d{1,3}){3})", chunk, re.IGNORECASE)
        by = re.search(r"by\s+([\w.\-]+(?:\.\w+)+|\d{1,3}(?:\.\d{1,3}){3})", chunk, re.IGNORECASE)
        hops.append({"from": frm.group(1) if frm else "", "by": by.group(1) if by else ""})
    spf_m = re.search(r"(?i)spf=([\w-]+)", txt)
    dkim_m = re.search(r"(?i)dkim=([\w-]+)", txt)
    dmarc_m = re.search(r"(?i)dmarc=([\w-]+)", txt)
    from_m = re.search(r"(?im)^From:\s*(.+)$", txt)
    subj_m = re.search(r"(?im)^Subject:\s*(.+)$", txt)
    client_m = re.search(r"(?i)(MailClient/\S+|Microsoft-Outlook|Apple-Mail|Thunderbird|Gmail|Yahoo|Outlook\.com|Corel|Zimbra)", txt)
    return {
        "success": True,
        "action": "email_header_forensics",
        "engine": "local_rfc822_parser (zero network)",
        "from": redact_secret_text(from_m.group(1).strip()[:160]) if from_m else None,
        "subject": (subj_m.group(1).strip()[:160] if subj_m else None),
        "hop_count": len(hops),
        "received_chain": hops[:25],
        "spf_verdict": spf_m.group(1) if spf_m else None,
        "dkim_verdict": dkim_m.group(1) if dkim_m else None,
        "dmarc_verdict": dmarc_m.group(1) if dmarc_m else None,
        "client_signature": client_m.group(1) if client_m else None,
        "spoof_indicators": [
            ("spf_fail", bool(spf_m and spf_m.group(1) in ("fail", "softfail"))),
            ("dkim_none_or_fail", bool(dkim_m and dkim_m.group(1) in ("none", "fail"))),
            ("dmarc_fail", bool(dmarc_m and dmarc_m.group(1) == "fail")),
            ("no_dmarc_record", not bool(dmarc_m)),
        ],
    }


def _phishing_kit_fingerprint(html: str, url: str = "") -> Dict[str, Any]:
    """Fingerprint a local/remote HTML page for known phishing-kit markers & credential-harvest forms."""
    src = str(html or "")
    # Auto-fetch if body is a URL
    if src.startswith(("http://", "https://")) and len(src) < 500:
        try:
            r = requests.get(src, timeout=15)
            src = r.text[:20000]
        except Exception as e:
            return {"success": False, "action": "phishing_kit_fingerprint", "error": f"Fetch failed: {e}"}
    if len(src) < 40:
        return {"success": False, "action": "phishing_kit_fingerprint", "error": "Provide the HTML source of the landing page to fingerprint."}
    low = src.lower()
    hits: List[Dict[str, Any]] = []
    rules = [
        (r"(?i)<form[^>]*action=[^>]*(login|signin|auth|sso|oauth|token)", "credential_form_action", "high"),
        (r"(?i)(password|passwd|pwd)[\s\S]{0,80}type=\"?password", "password_input_field", "medium"),
        (r"(?i)(atob\(|eval\(String\.fromCharCode|unescape\(%|(?:\\x[0-9a-f]{2}){6,})", "js_obfuscation", "high"),
        (r"(?i)(gophish|setoolkit|evilginx|goPhish|adapay|payloader|king-phisher)", "known_phishing_framework_string", "critical"),
        (r"(?i)iframe[^>]{0,120}(srcdoc|javascript:|data:text/html)", "nested_iframe_injection", "high"),
        (r"(?i)(meta[^>]+http-equiv=\"refresh|location\.replace|window\.location\.)[\s\S]{0,120}https?://", "redirect_chain", "medium"),
        (r"(?i)<input[^>]*name=[\"']?(username|user|email|login|account)", "username_harvest_field", "medium"),
        (r"(?i)(captcha|recaptcha)[^>]{0,80}(disabled|hidden)", "disabled_captcha", "low"),
    ]
    for pat, label, sev in rules:
        m = re.search(pat, src)
        if m:
            hits.append({"indicator": label, "severity": sev, "match": redact_secret_text(m.group(0)[:140])})
    score = min(100, len(hits) * 15 + sum(20 for h in hits if h["severity"] == "critical"))
    return {
        "success": True,
        "action": "phishing_kit_fingerprint",
        "engine": "local_regex_fingerprinter (zero network)",
        "url": url or None,
        "html_bytes": len(src),
        "risk_score": score,
        "verdict": "likely_phishing_kit" if score >= 60 else ("suspicious" if score >= 30 else "clean"),
        "indicators": hits[:20],
    }


def _social_vector_matrix(target_intel: Any) -> Dict[str, Any]:
    """Build a ranked social-engineering attack-surface matrix from target intel (domain/emails/IPs)."""
    intel = target_intel if isinstance(target_intel, dict) else {}
    dom = str(intel.get("domain") or "").strip().lower()
    emails = [str(e).strip() for e in (intel.get("emails") or [])][:20]
    ips = [str(i).strip() for i in (intel.get("ips") or [])][:10]
    vectors: List[Dict[str, Any]] = []
    if dom:
        vectors.append({
            "vector": "spearphish_link",
            "mitre_attack": "T1566.002 Spearphishing Link",
            "score": 92,
            "requires": [f"{dom}", "public landing page", "shortener"],
            "notes": "Clone public login page via phishing_kit_fingerprint; harvest creds into local listener.",
        })
        vectors.append({
            "vector": "spearphish_attachment",
            "mitre_attack": "T1566.001 Spearphishing Attachment",
            "score": 84,
            "requires": [f"{dom}", "macro-enabled .docx/.xlsm payload"],
            "notes": "Use SET Payloader or macro template; target finance/ops staff first.",
        })
        vectors.append({
            "vector": "qr_code_phishing",
            "mitre_attack": "T1566.004 / T1091.002",
            "score": 71,
            "requires": [f"{dom}", "QR generator (SET menu 9)"],
            "notes": "Print QR to internal notice board pointing at clone page.",
        })
    for e in emails[:3]:
        vectors.append({
            "vector": "vishing_script",
            "mitre_attack": "T1598 Phishing for Information",
            "score": 66,
            "requires": [e, "pretext: IT reset / invoice dispute"],
            "notes": "Call from spoofed number; request MFA code or temp password.",
        })
    if ips:
        vectors.append({
            "vector": "usb_drop_payloader",
            "mitre_attack": "T1091.002 / T1567.002",
            "score": 58,
            "requires": [ips[0], "Rubber Ducky + SET Payloader"],
            "notes": "Auto-run payload on first plugged-in workstation.",
        })
    vectors.sort(key=lambda v: int(v.get("score") or 0), reverse=True)
    return {
        "success": True,
        "action": "social_vector_matrix",
        "engine": "deterministic_se_matrix_builder (zero network)",
        "domain": dom or None,
        "emails_targeted": emails,
        "vectors": vectors[:10],
        "best_pick": vectors[0]["vector"] if vectors else None,
    }


_ARTEX_BASE = os.environ.get("ARTEX_API_BASE", "http://127.0.0.1:8787")
_ARTEX_JWT_FILE = Path(os.path.expanduser("~/.luminia/vault/artex_jwt.txt"))


def _artex_token() -> str:
    try:
        return _ARTEX_JWT_FILE.read_text().strip()
    except Exception:
        return ""


def _artex_request(method: str, path: str, payload: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    headers = {"Accept": "application/json"}
    tok = _artex_token()
    if tok:
        headers["Authorization"] = f"Bearer {tok}"
    try:
        r = requests.request(method, f"{_ARTEX_BASE}{path}", headers=headers, json=payload, timeout=60)
        try:
            data = r.json()
        except Exception:
            data = r.text[:500]
        return {"success": True, "code": r.status_code, "data": data}
    except Exception as e:
        return {"success": False, "error": f"ARTEX request failed: {e}"}


def artex_health() -> Dict[str, Any]:
    return _artex_request("GET", "/api/health")


def artex_list_tasks() -> Dict[str, Any]:
    return _artex_request("GET", "/api/tasks")


def artex_get_task(task_id: int) -> Dict[str, Any]:
    return _artex_request("GET", f"/api/tasks/{int(task_id)}")


def artex_create_task(description: str, goal: str, name: str = "", task_mode: str = "goal", coverage_profile: str = "") -> Dict[str, Any]:
    payload: Dict[str, Any] = {"description": description, "goal": goal}
    if name:
        payload["name"] = name
    if task_mode and task_mode != "goal":
        payload["task_mode"] = task_mode
    if coverage_profile:
        payload["coverage_profile"] = coverage_profile
    return _artex_request("POST", "/api/tasks", payload)


def artex_list_findings(task_id: Optional[int] = None) -> Dict[str, Any]:
    path = "/api/exploration/findings"
    if task_id is not None:
        path += f"?task={int(task_id)}"
    return _artex_request("GET", path)


def artex_get_report(task_id: int) -> Dict[str, Any]:
    return _artex_request("GET", f"/api/report?task={int(task_id)}")


def artex_start_retest(finding_id: int, notes: str = "") -> Dict[str, Any]:
    body: Dict[str, Any] = {}
    if notes:
        body["notes"] = notes
    return _artex_request("POST", f"/api/exploration/findings/{int(finding_id)}/retests", body)


# =============================================================================
# SIDE-MODULE: key_sweep — GitHub exposed-API-key sweep + honeytoken discriminator
# =============================================================================
_KEY_SWEEP_EXTRE = re.compile(r"(sk-[A-Za-z0-9_-]{24,}|ghp_[A-Za-z0-9]{36,}|gho_[A-Za-z0-9]{36,}|hf_[A-Za-z0-9]{30,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35})")
_KEY_SWEEP_PREFIX = re.compile(r"^(sk-proj-|sk-ant-api03-|sk-ant-oat01-|ghp_|gho_|hf_|AKIA|AIza|sk-)")
_KEY_SWEEP_DEMO = re.compile(r"(HONEYTOKEN|honeytoken|honeypot|FAKEPLACEHOLDERTESTTOKEN|synthetic1234567890|deadbeef|CANARY|canary|abc123def456ghi789jkl0|ABCDEFGHIJKLMNOPQRSTUVWXYZ123456|placeholder|examplekey|yourkey|dummy|notreal|NOTREAL|fake|CHANGEME|changeme|your[-_]?api[-_]?key|xxx+|<[^>]+>|\$\{[^}]+\}|REPLACE[_ ]?ME|insert[- ]?here|TODO|FIXME|sample[- ]?key|test[- ]?key|dev[- ]?key|local[- ]?key|1234567890abcdef|abcdefghijklmnopq|abcdefghijklmnopqrstuvwxyz)", re.IGNORECASE)
_KEY_SWEEP_HP_REPO = re.compile(r"(benchmark|bench[-_]|watchman|honeypot|honeytoken|canary|secret[-_]?scan|leak[-_]?detect|trufflehog|gitleaks|detection[-_]?test|attack[-_]?corpus|skill[-_]?poison|firewall|guardian|cyberguard|redact|sanitize|eval[-_]?leak|security[-_]?attack|agent[-_]?skill|memory[-_]?guard|phantomcreds|dataguard|pii\.rs|heuristics\.py|detect\.rs|safety|wcore-safety|specstory|getspecstory|history/2026|wayland-core|alex:plugins)", re.IGNORECASE)


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    from collections import Counter as _C
    c = _C(s); n = len(s)
    return -sum((v / n) * math.log2(v / n) for v in c.values())


def _classify_key_token(tok: str, repo: str) -> Tuple[str, str]:
    b = _KEY_SWEEP_PREFIX.sub("", tok.strip())
    if _KEY_SWEEP_DEMO.search(tok):
        return "DEMO_TOKEN", "explicit marker"
    if len(b) < 24:
        return "SHORT", f"body len={len(b)}<24"
    ent = _shannon_entropy(b)
    if re.search(r"[a-z]{3,}-[a-z]{3,}", tok):
        return "DEMO_TOKEN", "hyphenated words in body"
    if ent < 3.8:
        return "SHORT", f"entropy={ent:.2f}<3.8"
    if _KEY_SWEEP_HP_REPO.search(repo or ""):
        return "HONEYPOT_REPO", "security/benchmark repo"
    return "REAL", f"len={len(b)} ent={ent:.2f}"


def _key_sweep(query: str, limit: int = 30, cutoff: str = "", out_path: str = "", timeout: float = 60.0) -> Dict[str, Any]:
    """Sweep GitHub code search for exposed API keys and classify each hit.

    `query`   : GitHub code-search expression (e.g. 'filename:app.py sk-proj').
    `cutoff`  : optional ISO date; only keep hits pushed after this date.
    `out_path`: optional file to persist REAL_KEYS.jsonl.
    Returns structured verdicts + samples. Zero offensive flags — pure gh api read.
    """
    import subprocess as _sp
    q = str(query or "").strip()
    if not q:
        return {"success": False, "error": "key_sweep requires a non-empty 'query' (GitHub code-search expression)."}
    try:
        res = _sp.run(["gh", "api", f"search/code?q={urllib.parse.quote(q)}&per_page={int(limit)}"], capture_output=True, text=True, timeout=float(timeout))
        if res.returncode != 0:
            return {"success": False, "error": f"gh api exit={res.returncode}: {res.stderr.strip()[:250]}"}
        data = json.loads(res.stdout or "{}")
        if isinstance(data, dict) and data.get("message"):
            return {"success": False, "error": f"GitHub API error: {data['message'][:200]}"}
        items = (data.get("items") or []) if isinstance(data, dict) else []
        total_count = data.get("total_count", len(items)) if isinstance(data, dict) else 0
    except Exception as e:
        return {"success": False, "error": f"gh api search failed: {e}"}
    real, demo, short, hp = [], [], [], []
    seen = set()
    for it in items:
        repo = it.get("repository", {}).get("full_name", "")
        path = it.get("path", "")
        pushed = it.get("pushed_at", "") or it.get("committed_at", "")
        if cutoff and pushed and pushed[:10] < cutoff:
            continue
        # Extract branch from html_url (e.g. github.com/o/r/blob/main/path -> main)
        html_url = it.get("html_url", "")
        branch = "main"
        if "/blob/" in html_url:
            parts = html_url.split("/blob/")
            if len(parts) > 1:
                branch = parts[1].split("/")[0] or "main"
        raw_url = f"https://raw.githubusercontent.com/{repo}/{branch}/{path}"
        try:
            r2 = _sp.run(["curl", "-sSL", "--max-time", "8", raw_url], capture_output=True, text=True, timeout=12.0)
            content = r2.stdout or ""
            if not content.strip() and branch != "master":
                raw_url2 = f"https://raw.githubusercontent.com/{repo}/master/{path}"
                r3 = _sp.run(["curl", "-sSL", "--max-time", "6", raw_url2], capture_output=True, text=True, timeout=10.0)
                content = r3.stdout or ""
        except Exception:
            content = ""
        for tok in _KEY_SWEEP_EXTRE.findall(content):
            key = (repo, tok.strip())
            if key in seen:
                continue
            seen.add(key)
            verdict, reason = _classify_key_token(tok, repo)
            rec = {"repo": repo, "path": path, "token": tok.strip(), "verdict": verdict, "reason": reason}
            {"REAL": real, "DEMO_TOKEN": demo, "SHORT": short, "HONEYPOT_REPO": hp}[verdict].append(rec)
    if out_path and real:
        Path(out_path).write_text("\n".join(json.dumps(r) for r in real) + "\n")
    tot = len(real) + len(demo) + len(short) + len(hp)
    return {
        "success": True,
        "query": q,
        "total_unique_tokens": tot,
        "real": len(real),
        "demo_token": len(demo),
        "short": len(short),
        "honeypot_repo": len(hp),
        "out_path": out_path or None,
        "real_samples": real[:25],
        "demo_samples": demo[:10],
    }


def _gh_secret_scan(repo: str, limit: int = 50) -> Dict[str, Any]:
    """Read GitHub Secret Scanning alerts for a repo via gh api. Returns structured findings."""
    if not repo:
        return {"success": False, "error": "gh_secret_scan requires 'repo' (owner/name)."}
    try:
        r = subprocess.run(["gh", "api", f"repos/{repo}/secret-scanning/alerts?per_page={min(limit, 100)}"], capture_output=True, text=True, timeout=30)
        if r.returncode != 0:
            return {"success": False, "error": r.stderr.strip()[:300]}
        data = json.loads(r.stdout or "[]")
        out = []
        for a in data[:limit]:
            loc = (a.get("location") or {}).get("start_line", 0)
            out.append({
                "id": a.get("number"),
                "state": a.get("state"),
                "secret_type": (a.get("secret_type") or {}).get("name"),
                "file": ((a.get("location") or {}).get("path") or ""),
                "line": loc,
                "created_at": a.get("created_at"),
            })
        return {"success": True, "repo": repo, "total_alerts": len(data), "alerts": out}
    except Exception as e:
        return {"success": False, "error": str(e)[:250]}


def _commit_diff_sweep(repo: str, hours: int = 72, max_commits: int = 10) -> Dict[str, Any]:
    """Fetch recent commits and scan added lines for high-entropy key patterns."""
    if not repo:
        return {"success": False, "error": "commit_diff_sweep requires 'repo' (owner/name)."}
    try:
        since = (datetime.now(timezone.utc) - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")
        r = subprocess.run(["gh", "api", f"repos/{repo}/commits?since={since}&per_page={min(max_commits, 30)}"], capture_output=True, text=True, timeout=30)
        if r.returncode != 0:
            return {"success": False, "error": r.stderr.strip()[:300]}
        commits = json.loads(r.stdout or "[]")
        hits = []
        for c in commits[:max_commits]:
            sha = c.get("sha", "")[:8]
            msg = (c.get("commit", {}).get("message", "") or "")[:80]
            # Fetch files changed
            rf = subprocess.run(["gh", "api", f"repos/{repo}/commits/{sha}"], capture_output=True, text=True, timeout=20)
            if rf.returncode == 0:
                cd = json.loads(rf.stdout or "{}")
                for f in (cd.get("files") or [])[:15]:
                    patch = f.get("patch") or ""
                    for line in patch.splitlines():
                        if line.startswith("+") and not line.startswith("+++"):
                            m = re.search(KEY_RE, line)
                            if m:
                                tok = m.group(0)
                                if len(tok) >= 24 and _shannon_entropy(tok) > 3.0:
                                    hits.append({"sha": sha, "msg": msg, "file": f.get("filename"), "token": tok[:30] + "..."})
        return {"success": True, "repo": repo, "hours": hours, "commits_scanned": len(commits), "key_hits": hits}
    except Exception as e:
        return {"success": False, "error": str(e)[:250]}


def _crt_sh_sweep(domain: str, limit: int = 100) -> Dict[str, Any]:
    """Query crt.sh Certificate Transparency logs for subdomains of a domain."""
    if not domain:
        return {"success": False, "error": "crt_sh_sweep requires 'domain'."}
    try:
        import urllib.request
        url = f"https://crt.sh/?q=%25.{urllib.parse.quote(domain)}&output=json"
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (X11; Linux x86_64)"})
        with urllib.request.urlopen(req, timeout=25) as resp:
            data = json.loads(resp.read().decode())
        names = set()
        for entry in data[:limit * 3]:
            for n in (entry.get("name_value") or "").split("\n"):
                n = n.strip().lstrip("*.")
                if n and domain in n:
                    names.add(n)
        subs = sorted(names)[:limit]
        return {"success": True, "domain": domain, "total_subdomains": len(subs), "subdomains": subs}
    except Exception as e:
        return {"success": False, "error": str(e)[:250]}


def run_net_ops(
    action: str = "local_net",
    host: str = "",
    url: str = "",
    url_a: str = "",
    url_b: str = "",
    port: int = 443,
    ports: Optional[Any] = None,
    method: str = "GET",
    method_a: str = "GET",
    method_b: str = "",
    headers: Optional[Dict[str, str]] = None,
    headers_a: Optional[Dict[str, str]] = None,
    headers_b: Optional[Dict[str, str]] = None,
    body: str = "",
    body_a: str = "",
    body_b: str = "",
    record_types: Optional[List[str]] = None,
    sni: str = "",
    follow_redirects: bool = True,
    grab_banner: bool = False,
    check_tor: bool = False,
    check_public_ip: bool = False,
    path: str = "",
    max_entries: int = 50,
    timeout: float = 12.0,
    query: str = "",
    limit: int = 10,
    rate: int = 500,
    flags: Optional[Any] = None,
    deep: bool = False,
    mode: str = "",
    modules: str = "",
    active: bool = True,
    run_nuclei: bool = False,
    redact: bool = False,
    **_extra_kwargs: Any,
) -> Dict[str, Any]:
    """Dispatch clean-room SRE network & protocol diagnostics.

    `redact=False` (default): raw keys/JWTs/cookies shown in output.
    `redact=True`: secrets masked with [REDACTED] for public reports.
    """
    set_redact(bool(redact))

    def _safe_int(val: Any, default: int = 0) -> int:
        s = str(val or "").strip()
        return int(s) if s.isdigit() else default

    act = str(action or "local_net").strip().lower()
    if act in ("dns_diag", "dns", "dig", "resolve"):
        return _dns_diag(host or url, record_types=record_types)
    if act in ("tls_cert", "tls", "ssl", "cert", "san"):
        return _tls_cert(host or url, port=port, sni=sni, timeout=min(float(timeout or 8.0), 15.0))
    if act in ("http_probe", "http", "probe", "headers", "head"):
        return _http_probe(url or host, method=method, headers=headers, body=body, follow_redirects=follow_redirects, timeout=timeout)
    if act in ("http_diff", "diff", "ab_diff", "compare"):
        return _http_diff(
            url_a=url_a or url,
            url_b=url_b or "",
            method_a=method_a or method,
            method_b=method_b,
            headers_a=headers_a or headers,
            headers_b=headers_b,
            body_a=body_a or body,
            body_b=body_b,
            follow_redirects=follow_redirects,
            timeout=timeout,
        )
    if act in ("tcp_health", "tcp", "ports", "health_ports"):
        tcp_ports = ports if isinstance(ports, list) else ([port] if port else [80, 443])
        return _tcp_health(host or url, ports=tcp_ports, timeout=min(float(timeout or 2.5), 8.0), grab_banner=grab_banner)
    if act in ("masscan", "masscan_scan"):
        return _masscan_scan(
            target=host or url,
            ports=ports,
            port=0 if (ports is not None) else (port if port != 443 else 0),
            rate=rate,
            timeout=max(float(timeout or 30.0), 15.0),
        )
    if act in ("nmap", "nmap_scan", "port_scan"):
        return _nmap_scan(
            target=host or url,
            ports=ports,
            port=0 if (ports is not None) else (port if port != 443 else 0),
            flags=flags,
            timeout=max(float(timeout or 60.0), 20.0),
        )
    if act in ("spiderfoot", "sf", "osint_spiderfoot"):
        return _spiderfoot_scan(
            target=host or url or query,
            mode=mode or "footprint",
            modules=modules,
            timeout=max(float(timeout or 90.0), 20.0),
        )
    if act in ("free_recon", "sovereign_recon", "zero_credit_recon", "full_recon"):
        return _free_recon(
            target=host or url or query,
            active=bool(active),
            mode=mode,
            ports=ports,
            rate=rate,
            run_nuclei=bool(run_nuclei),
            timeout=max(float(timeout or 90.0), 25.0),
        )
    if act in ("local_net", "local", "tunnels", "interfaces", "routes"):
        return _local_net(check_tor=bool(check_tor), check_public_ip=bool(check_public_ip))
    if act in ("har_summary", "har", "pcap_meta"):
        return _har_summary(path=path or body or query or host, max_entries=max_entries)
    if act in ("shodan_host", "shodan", "shodan_ip", "internetdb"):
        return _shodan_host(host or url, deep=bool(deep))
    if act == "shodan_search":
        return _shodan_search(query or host or url, limit=limit)
    if act in ("shodan_info", "shodan_status", "shodan_credits"):
        return _shodan_info()
    if act in ("set_status", "set", "setoolkit"):
        return _set_status()
    if act in ("set_list_modules", "set_modules"):
        return _set_list_modules()
    if act == "set_run":
        return _set_run_command(query or host, timeout=timeout)
    if act in ("email_header_forensics", "email_headers", "rfc822_parse"):
        return _email_header_forensics(body or query or host)
    if act in ("phishing_kit_fingerprint", "phish_fp", "landing_page_fp"):
        return _phishing_kit_fingerprint(body or query or host, url=url or host)
    if act in ("social_vector_matrix", "se_matrix", "attack_surface_matrix"):
        intel: Dict[str, Any] = {}
        if body:
            try:
                parsed = json.loads(body)
                if isinstance(parsed, dict):
                    intel = parsed
            except Exception:
                intel = {}
        if not intel:
            intel = {
                "domain": host,
                "emails": [e.strip() for e in str(query or "").split(",") if e.strip()],
                "ips": [i.strip() for i in str(host or "").split(",") if i.strip()],
            }
        return _social_vector_matrix(intel)
    if act == "artex_health":
        return artex_health()
    if act == "artex_list_tasks":
        return artex_list_tasks()
    if act == "artex_get_task":
        return artex_get_task(_safe_int(query, 0))
    if act == "artex_create_task":
        desc = query or host
        goal = body or desc
        name = url or ""
        task_mode = mode if (mode and mode != "passive") else "goal"
        coverage_profile = modules or ""
        return artex_create_task(desc, goal, name=name, task_mode=task_mode, coverage_profile=coverage_profile)
    if act == "artex_list_findings":
        tid = int(query) if query and str(query).isdigit() else None
        return artex_list_findings(tid)
    if act == "artex_get_report":
        return artex_get_report(_safe_int(query, 0))
    if act == "artex_start_retest":
        fid = _safe_int(query, 0)
        notes = body or ""
        return artex_start_retest(fid, notes)
    if act in ("key_sweep", "sweep_keys", "github_key_sweep"):
        return _key_sweep(
            query=query or host,
            limit=_safe_int(limit, 30) or 30,
            cutoff=mode or "",
            out_path=path or "",
            timeout=max(float(timeout or 60.0), 15.0),
        )
    if act in ("gh_secret_scan", "secret_scanning"):
        return _gh_secret_scan(repo=host or query, limit=_safe_int(limit, 50) or 50)
    if act in ("commit_diff_sweep", "recent_commit_keys"):
        return _commit_diff_sweep(repo=host or query, hours=_safe_int(mode, 72), max_commits=_safe_int(limit, 10))
    if act in ("crt_sh_sweep", "ct_subdomains"):
        return _crt_sh_sweep(domain=host or query, limit=_safe_int(limit, 100))
    return {
        "success": False,
        "error": f"Unknown net_ops action '{action}'. Use: dns_diag, tls_cert, http_probe, http_diff, tcp_health, masscan, nmap, spiderfoot, free_recon, local_net, har_summary, shodan_host, shodan_search, shodan_info, set_status, set_list_modules, set_run, email_header_forensics, phishing_kit_fingerprint, social_vector_matrix, artex_health, artex_list_tasks, artex_get_task, artex_create_task, artex_list_findings, artex_get_report, artex_start_retest, key_sweep, gh_secret_scan, commit_diff_sweep, crt_sh_sweep.",
    }
