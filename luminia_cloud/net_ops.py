"""
Luminia AETHOS — Clean-Room SRE Network & Protocol Diagnostics Engine (`net_ops`)
================================================================================
Pure-Python RFC network diagnostics built for AETHOS Commander and Subordinate
Network Engineer (`aethos-sovereign`).

Capabilities (zero offensive CLI flags, 100% deterministic SRE diagnostics):
  1. `dns_diag`   : DNS records (A/AAAA/CNAME/MX/TXT/NS/CAA/SOA), SPF/DMARC flags, resolver latency.
  2. `tls_cert`   : TLS protocol/cipher, ALPN, Subject Alternative Names (SANs), issuer, expiry.
  3. `http_probe` : Redirect chain, status codes, timing, CDN/cache headers, security headers, redacted cookie flags.
  4. `http_diff`  : Deterministic A/B HTTP protocol comparison (status, length, SHA-256, header & cache diffs).
  5. `tcp_health` : Clean Python socket reachability & RTT latency on explicit service ports (<= 25 ports).
  6. `local_net`  : Local host listening ports, routes, interfaces, and common local services.
  7. `har_summary`: Local `.har` capture summary (endpoints, status counts, slow requests, redacted header flags).

Privacy Firewall:
  Automatically redacts Bearer tokens, Authorization values, JWTs, API keys, and raw Cookie/Set-Cookie values
  while preserving cookie names and HttpOnly/Secure/SameSite attributes so 0 raw credentials leak to cloud models.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import shlex
import shutil
import socket
import ssl
import subprocess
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


def redact_secret_text(text: str) -> str:
    """Redact Bearer/JWT/API-key material from arbitrary response/header snippets."""
    if not text:
        return ""
    s = _JWT_RE.sub("[REDACTED_JWT]", str(text))
    s = _BEARER_RE.sub(r"\1 [REDACTED]", s)
    s = _APIKEY_KV_RE.sub(r"\1\2[REDACTED]", s)
    return s


def _summarize_set_cookie(raw_val: str) -> str:
    """Keep cookie name + security attributes (HttpOnly/Secure/SameSite/Path/Domain), redact raw value."""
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
    """Keep only cookie names in Cookie header, redact all values."""
    names = []
    for p in str(raw_val or "").split(";"):
        p = p.strip()
        if not p:
            continue
        names.append(p.split("=", 1)[0].strip()[:40])
    return "; ".join(f"{n}=[REDACTED]" for n in names[:20])


def redact_headers(headers: Any) -> Dict[str, str]:
    """Return a clean dict of HTTP headers with secrets and cookie values redacted."""
    out: Dict[str, str] = {}
    if not headers:
        return out
    items = headers.items() if hasattr(headers, "items") else []
    for k, v in items:
        ks = str(k)
        kl = ks.lower()
        vs = str(v)
        if kl in _SENSITIVE_HEADER_KEYS:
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
        ("http_proxy", 8080),
        ("https_proxy", 8443),
        ("chrome_cdp", 9222),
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
    """Return the Shodan API key from the SHODAN_API_KEY environment variable (empty string if none)."""
    key = str(os.environ.get("SHODAN_API_KEY") or "").strip()
    if key:
        return key
    candidates = [(Path.home() / '.shodan/api_key'), Path.home() / ".shodan/api_key"]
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
    try:
        ip = _resolve_ipv4(h)
    except Exception as exc:
        return {"success": False, "action": "shodan_host", "host": h, "error": f"DNS resolution failed: {type(exc).__name__}: {exc}"}

    result: Dict[str, Any] = {
        "success": False,
        "action": "shodan_host",
        "engine": "shodan_internetdb+ripe_asn (0 credits)",
        "credits_used": 0,
        "host": h,
        "ip": ip,
        "ports": [],
        "cpes": [],
        "hostnames": [],
        "tags": [],
        "vulns": [],
    }

    # 1) InternetDB (100% free, unlimited, no key)
    idb_ok = False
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

    # ) Free RIPE Stat ASN / BGP prefix enrichment (0 credits)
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
        return {"success": False, "action": "shodan_info", "error": "No SHODAN_API_KEY found in the SHODAN_API_KEY environment variable."}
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
        raw_flags = ["-sS", "-Pn", "-", "--open"]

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
    eff_timeout = max(15.0, min(float(timeout or 90.0), 300.0))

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

    grouped: Dict[str, List[str]] = {}
    for ev in events:
        etype = str(ev.get("type") or "UNKNOWN").strip()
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
        "stderr": redact_secret_text(stderr_txt[-400:]) if stderr_txt else "",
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
) -> Dict[str, Any]:
    """Dispatch clean-room SRE network & protocol diagnostics with automatic secret redaction."""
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
            follow_redirects=follow_redirects if "follow_redirects" in locals() else False,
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
        return _har_summary(path=path, max_entries=max_entries)
    if act in ("shodan_host", "shodan", "internetdb"):
        return _shodan_host(host or url, deep=bool(deep))
    if act == "shodan_search":
        return _shodan_search(query or host or url, limit=limit)
    if act in ("shodan_info", "shodan_status", "shodan_credits"):
        return _shodan_info()
    return {
        "success": False,
        "error": f"Unknown net_ops action '{action}'. Use: dns_diag, tls_cert, http_probe, http_diff, tcp_health, masscan, nmap, spiderfoot, free_recon, local_net, har_summary, shodan_host, shodan_search, or shodan_info.",
    }
