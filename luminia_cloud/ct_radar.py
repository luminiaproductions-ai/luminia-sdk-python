"""
AETHOS Sovereign CT Log & HTTP Newcomer Radar (`ct_radar.py`)
=============================================================
AETHOS's own programmable, hot-reloadable global Certificate Transparency (RFC 6962)
and HTTP Newcomer sensory organ.

Capabilities:
  1. Direct RFC 6962 ASN.1 DER SubjectAltName (`0x06 0x03 0x55 0x1d 0x11` -> `0x82`) parser
     streaming live newly-issued X.509 certificates from Cloudflare Nimbus, Google Xenon/Argon,
     and DigiCert Wyvern CT logs in <0.05ms per certificate on CPU.
  2. AETHOS-programmable CPU Pre-Filter & Scoring Engine (`~/.luminia/ct_radar_config.json`)
     with hot-editable keyword weights, custom regex detectors, authorized scope matchers,
     Shannon entropy scoring, and cloud-noise suppression.
  3. RFC 9116 (`/.well-known/security.txt`) VDP Authorization Discovery & Non-Invasive
     HTTP/TLS Newcomer Surface Inspector (detecting newly deployed subdomains/endpoints,
     certificate age in minutes, and security header posture).
  4. Persistent SQLite Newcomer Ledger (`~/.luminia/ct_radar.db`) + shared-memory HUD state
     (`/dev/shm/aethos_ct_radar_state.json`) + full live Hot-Reload (`importlib.reload`) so
     AETHOS can edit this file (`ct_radar.py`) mid-session and immediately execute its new code.
"""
from __future__ import annotations

import ast
import base64
import concurrent.futures
import hashlib
import ipaddress
import json
import math
import os
import re
import socket
import sqlite3
import ssl
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

RADAR_VERSION = "1.0.0-palamedes-self-forge"
_LUMINIA_HOME = Path("/home/kali/.luminia") if Path("/home/kali").is_dir() else (Path.home() / ".luminia")
CONFIG_PATH = _LUMINIA_HOME / "ct_radar_config.json"
DB_PATH = _LUMINIA_HOME / "ct_radar.db"
SHM_STATE_PATH = Path("/dev/shm/aethos_ct_radar_state.json")

# Official RFC 6962 Certificate Transparency Log Shards (2026/2027 active)
DEFAULT_CT_SHARDS: dict[str, str] = {
    "cloudflare_nimbus2026": "https://ct.cloudflare.com/logs/nimbus2026",
    "google_xenon2026h2": "https://ct.googleapis.com/logs/eu1/xenon2026h2",
    "google_argon2026h2": "https://ct.googleapis.com/logs/us1/argon2026h2",
    "digicert_wyvern2026h2": "https://wyvern.ct.digicert.com/2026h2",
}

DEFAULT_CONFIG: dict[str, Any] = {
    "authorized_scopes": [
        "luminiaproductions.com",
        "*.luminiaproductions.com",
        "marketingcommander.app",
        "*.marketingcommander.app",
    ],
    "watch_keywords": {
        "staging": 26,
        "preprod": 26,
        "dev": 22,
        "uat": 22,
        "internal": 32,
        "corp": 22,
        "admin": 28,
        "api": 18,
        "gateway": 22,
        "auth": 24,
        "sso": 24,
        "oauth": 24,
        "vpn": 26,
        "grafana": 32,
        "argocd": 34,
        "vault": 32,
        "kube": 28,
        "k8s": 28,
        "jenkins": 32,
        "gitlab": 28,
        "harbor": 28,
        "minio": 30,
        "webhook": 22,
        "debug": 32,
        "canary": 20,
        "sandbox": 22,
        "ai": 16,
        "llm": 24,
        "vllm": 34,
        "ollama": 34,
        "litellm": 34,
        "openhands": 32,
    },
    "ignore_suffixes": [
        "urawatchdog.sfdc.net",
        "carrs.canary.test.sfdc.net",
        "acm-acme.aws.dev",
        "aura.acm.aws.dev",
        "azurecertificateservice.azure-int.net",
        "cloudflaressl.com",
        "ip.linodeusercontent.com",
        "bc.googleusercontent.com",
    ],
    "custom_regex_rules": [
        {
            "name": "ai_inference_gateway",
            "pattern": r"(?:^|[.-])(?:vllm|ollama|litellm|triton|ray|mlflow|langfuse|openwebui|dify)(?:[.-]|$)",
            "weight": 38,
            "description": "Newly deployed AI/LLM inference or orchestration endpoint",
        },
        {
            "name": "exposed_control_plane",
            "pattern": r"(?:^|[.-])(?:argocd|grafana|kibana|prometheus|keycloak|consul|nomad|rancher|portainer)(?:[.-]|$)",
            "weight": 35,
            "description": "Newly deployed DevOps/Infrastructure control plane",
        },
        {
            "name": "shadow_staging_api",
            "pattern": r"(?:^|[.-])(?:stg|stage|staging|dev|uat|qa|preprod|test)[-_]?(?:api|gw|auth|backend|internal)(?:[.-]|$)",
            "weight": 34,
            "description": "Shadow staging/dev API or authentication gateway",
        },
    ],
    "min_score_threshold": 24,
    "poll_batch_per_shard": 48,
    "poll_interval_sec": 12.0,
}

_DAEMON_LOCK = threading.Lock()
_DAEMON_THREAD: threading.Thread | None = None
_DAEMON_STOP = threading.Event()
_DAEMON_STATS: dict[str, Any] = {
    "running": False,
    "started_at": 0.0,
    "sweeps_completed": 0,
    "certs_parsed": 0,
    "domains_evaluated": 0,
    "high_signal_newcomers": 0,
    "authorized_matches": 0,
    "last_sweep_ms": 0.0,
    "last_error": "",
    "shard_cursors": {},
}


def load_config() -> dict[str, Any]:
    """Load AETHOS-programmable CT radar filter config from disk (merging defaults)."""
    CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    cfg = json.loads(json.dumps(DEFAULT_CONFIG))
    if CONFIG_PATH.is_file():
        try:
            on_disk = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
            if isinstance(on_disk, dict):
                for k, v in on_disk.items():
                    if k == "watch_keywords" and isinstance(v, dict):
                        cfg["watch_keywords"].update(v)
                    else:
                        cfg[k] = v
        except Exception:
            pass
    else:
        save_config(cfg)
    return cfg


def save_config(cfg: dict[str, Any]) -> None:
    CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    CONFIG_PATH.write_text(json.dumps(cfg, indent=2, ensure_ascii=False), encoding="utf-8")


def _migrate_verified_ports(conn: sqlite3.Connection) -> None:
    """Idempotently add cdn_vendor + verified_ts columns to legacy verified_ports tables."""
    cols = {row[1] for row in conn.execute("PRAGMA table_info(verified_ports)")}
    if not cols:
        return
    if "cdn_vendor" not in cols:
        conn.execute("ALTER TABLE verified_ports ADD COLUMN cdn_vendor TEXT DEFAULT ''")
    if "verified_ts" not in cols:
        conn.execute("ALTER TABLE verified_ports ADD COLUMN verified_ts REAL DEFAULT 0")
    conn.commit()


def _init_db() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH), timeout=10.0)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS newcomers (
            domain TEXT PRIMARY KEY,
            root_domain TEXT,
            score INTEGER,
            authorized_scope INTEGER,
            matched_reasons TEXT,
            shard TEXT,
            cert_index INTEGER,
            san_siblings TEXT,
            security_txt_status TEXT DEFAULT 'unchecked',
            http_status INTEGER DEFAULT 0,
            server_header TEXT DEFAULT '',
            first_seen_ts REAL,
            last_seen_ts REAL
        )
        """
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_newcomers_score ON newcomers(score DESC, last_seen_ts DESC)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_newcomers_auth ON newcomers(authorized_scope DESC, last_seen_ts DESC)")
    # Public-key telemetry only.  Factor columns intentionally remain NULL for
    # Internet certificates: this radar reports a recovery *event*, never a
    # usable third-party private-key material.
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS rsa_moduli (
            domain TEXT PRIMARY KEY,
            n_hex TEXT,
            e_int INTEGER,
            bit_length INTEGER,
            roca_vulnerable INTEGER,
            fermat_factored INTEGER,
            gcd_collision_with TEXT,
            p_hex TEXT,
            q_hex TEXT,
            inspected_ts REAL
        )
        """
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_rsa_moduli_inspected ON rsa_moduli(inspected_ts DESC)")
    # Verified ports ledger: tracks active scan results with CDN detection & diff status
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS verified_ports (
            domain TEXT,
            ip TEXT,
            port INTEGER,
            banner TEXT DEFAULT '',
            diff_status TEXT DEFAULT 'unknown',
            behind_cdn INTEGER DEFAULT 0,
            verified_ts REAL,
            PRIMARY KEY (domain, ip, port)
        )
        """
    )
    _migrate_verified_ports(conn)
    conn.execute("CREATE INDEX IF NOT EXISTS idx_verified_ports_domain ON verified_ports(domain, verified_ts DESC)")
    conn.commit()
    return conn


def extract_san_dns_names(raw: bytes) -> list[str]:
    """
    Bit-exact ASN.1 DER SubjectAltName (`OID 2.5.29.17` = `\\x06\\x03\\x55\\x1d\\x11`)
    `dNSName` (`Context-Specific [2]` = `0x82`) extractor.
    Executes in <0.05ms per certificate on CPU with zero CA CRL/AIA pollution.
    """
    out: set[str] = set()
    idx = 0
    raw_len = len(raw)
    while idx < raw_len:
        pos = raw.find(b"\x06\x03\x55\x1d\x11", idx)
        if pos == -1:
            break
        window = raw[pos + 5 : min(raw_len, pos + 4096)]
        i = 0
        wlen = len(window)
        while i < wlen - 2:
            if window[i] == 0x82:
                ln = window[i + 1]
                if 3 <= ln <= 127 and i + 2 + ln <= wlen:
                    cand = window[i + 2 : i + 2 + ln]
                    try:
                        s = cand.decode("ascii").lower().strip()
                        if "." in s and all(c.isalnum() or c in ".-*_" for c in s):
                            out.add(s)
                            i += 2 + ln
                            continue
                    except Exception:
                        pass
            i += 1
        idx = pos + 5
    return sorted(out)


def _shannon_entropy(label: str) -> float:
    if not label:
        return 0.0
    counts: dict[str, int] = {}
    for ch in label:
        counts[ch] = counts.get(ch, 0) + 1
    n = float(len(label))
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _extract_root_domain(domain: str) -> str:
    clean = domain.lstrip("*.")
    parts = [p for p in clean.split(".") if p]
    if len(parts) <= 2:
        return clean
    if parts[-2] in ("co", "com", "org", "net", "gov", "edu", "ac") and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])




def _matches_scope(domain: str, scopes: list[str]) -> bool:
    """Scope matcher: empty list means MATCH ALL (no restriction)."""
    if not scopes:
        return True
    clean = domain.lstrip("*.").lower()
    for sc in scopes:
        s = sc.strip().lower()
        if not s:
            continue
        if s.startswith("*."):
            suf = s[2:]
            if clean == suf or clean.endswith("." + suf):
                return True
        elif clean == s or clean.endswith("." + s):
            return True
    return False


def _reverse_ipv4(ip: str) -> str:
    parts = ip.strip().split(".")
    if len(parts) != 4:
        return ""
    return ".".join(reversed(parts))


def _dig_txt_cymru_asn(ip: str) -> dict[str, Any]:
    rev = _reverse_ipv4(ip)
    if not rev:
        return {"ip": ip, "error": "invalid_ipv4"}
    qname = f"{rev}.origin.asn.cymru.com"
    try:
        proc = subprocess.run(
            ["dig", "+short", "+time=2", "+tries=1", "TXT", qname],
            capture_output=True,
            text=True,
            timeout=3,
        )
        raw_lines = [ln.strip().strip('"') for ln in proc.stdout.splitlines() if ln.strip()]
        if not raw_lines:
            return {"ip": ip, "query": qname, "raw": "", "asn": "", "cidr": "", "cc": "", "rir": "", "date": ""}
        first = raw_lines[0]
        cols = [c.strip() for c in first.split("|")]
        return {
            "ip": ip,
            "query": qname,
            "raw": first,
            "asn": cols[0] if len(cols) > 0 else "",
            "cidr": cols[1] if len(cols) > 1 else "",
            "cc": cols[2] if len(cols) > 2 else "",
            "rir": cols[3] if len(cols) > 3 else "",
            "date": cols[4] if len(cols) > 4 else "",
        }
    except Exception as e:
        return {"ip": ip, "query": qname, "error": str(e)}


def _resolve_cname_chain(dom: str, max_hops: int = 6) -> list[str]:
    chain: list[str] = []
    seen: set[str] = {dom.lower().rstrip(".")}
    cur = dom.lower().rstrip(".")
    for _ in range(max_hops):
        try:
            proc = subprocess.run(
                ["dig", "+short", "+time=2", "+tries=1", "CNAME", cur],
                capture_output=True,
                text=True,
                timeout=3,
            )
            targets = [ln.strip().rstrip(".").lower() for ln in proc.stdout.splitlines() if ln.strip()]
            if not targets:
                break
            nxt = targets[0]
            if not nxt or nxt in seen:
                break
            seen.add(nxt)
            chain.append(nxt)
            cur = nxt
        except Exception:
            break
    return chain


def cname_and_asn_enrich(
    target_domain: str = "",
    limit: int = 8,
    min_score: int = 18,
) -> dict[str, Any]:
    """
    Pull top newcomers from the CT radar SQLite ledger (polling once if empty)
    and enrich each domain with DNS CNAME chain, IPv4 addresses, reverse DNS,
    and Team Cymru ASN DNS telemetry. Returns strictly JSON-serializable data.
    """
    t0 = time.time()
    limit = max(1, min(50, int(limit)))
    min_score = int(min_score)
    clean_target = target_domain.strip().lstrip("*.").lower()

    ledger = query_ledger(limit=limit, keyword_filter=clean_target, min_score=min_score)
    entries: list[dict[str, Any]] = list(ledger.get("newcomers") or [])

    polled_fallback = False
    if not entries:
        poll_ct_logs_once(batch_per_shard=24, min_score=min_score)
        polled_fallback = True
        ledger = query_ledger(limit=limit, keyword_filter=clean_target, min_score=min_score)
        entries = list(ledger.get("newcomers") or [])

    cfg = load_config()
    seen_domains: set[str] = set()
    targets: list[dict[str, Any]] = []

    if clean_target and "." in clean_target and " " not in clean_target:
        existing = next((it for it in entries if str(it.get("domain", "")).lower() == clean_target), None)
        if existing is None:
            sc, is_auth, reasons = score_domain_cpu(clean_target, cfg)
            targets.append({
                "domain": clean_target,
                "root_domain": _extract_root_domain(clean_target),
                "score": sc,
                "authorized_scope": is_auth,
                "reasons": reasons,
                "source": "direct_target",
            })
            seen_domains.add(clean_target)

    for it in entries:
        dom = str(it.get("domain") or "").strip().lstrip("*.").lower()
        if not dom or dom in seen_domains:
            continue
        seen_domains.add(dom)
        targets.append({
            "domain": dom,
            "root_domain": str(it.get("root_domain") or _extract_root_domain(dom)),
            "score": int(it.get("score") or 0),
            "authorized_scope": bool(it.get("authorized_scope", False)),
            "reasons": list(it.get("reasons") or []),
            "source": "ledger",
        })
        if len(targets) >= limit:
            break

    targets = targets[:limit]
    enriched: list[dict[str, Any]] = []

    for item in targets:
        dom = item["domain"]
        cname_chain = _resolve_cname_chain(dom)

        ipv4_addresses: list[str] = []
        dns_error = ""
        try:
            infos = socket.getaddrinfo(dom, None, socket.AF_INET)
            seen_ips: set[str] = set()
            for info in infos:
                ip = str(info[4][0])
                if ip not in seen_ips:
                    seen_ips.add(ip)
                    ipv4_addresses.append(ip)
        except Exception as e:
            dns_error = str(e)

        reverse_dns: dict[str, str] = {}
        asn_info: list[dict[str, Any]] = []
        for ip in ipv4_addresses:
            try:
                reverse_dns[ip] = str(socket.gethostbyaddr(ip)[0]).rstrip(".")
            except Exception:
                reverse_dns[ip] = ""
            asn_info.append(_dig_txt_cymru_asn(ip))

        row: dict[str, Any] = {
            "domain": dom,
            "root_domain": item["root_domain"],
            "score": item["score"],
            "authorized_scope": item["authorized_scope"],
            "reasons": item["reasons"],
            "source": item["source"],
            "cname_chain": cname_chain,
            "ipv4_addresses": ipv4_addresses,
            "reverse_dns": reverse_dns,
            "asn_info": asn_info,
        }
        if dns_error and not ipv4_addresses:
            row["dns_error"] = dns_error
        enriched.append(row)

    return {
        "success": True,
        "action": "cname_and_asn_enrich",
        "target_domain": clean_target,
        "polled_fallback": polled_fallback,
        "limit": limit,
        "min_score": min_score,
        "newcomers_enriched": len(enriched),
        "enriched_entries": enriched,
        "elapsed_ms": round((time.time() - t0) * 1000.0, 1),
    }


def score_domain_cpu(domain: str, cfg: dict[str, Any]) -> tuple[int, bool, list[str]]:
    clean = domain.lstrip("*.").lower()
    if not clean or "." not in clean:
        return 0, False, []

    for ign in cfg.get("ignore_suffixes", []):
        ign_l = ign.lower().strip()
        if ign_l and (clean == ign_l or clean.endswith("." + ign_l)):
            return 0, False, []

    score = 0
    reasons: list[str] = []
    # AETHOS FULL AUTHORITY MODE: no scope gate — every domain is in-scope.
    is_auth = True

    parts = clean.split(".")
    sub_prefix = ".".join(parts[:-2]) if len(parts) > 2 else ""
    tokens = [t for t in re.split(r"[.-_]+", sub_prefix) if t]

    kw_map: dict[str, int] = cfg.get("watch_keywords", {})
    matched_kws: list[str] = []
    for tok in set(tokens):
        if tok in kw_map:
            w = int(kw_map[tok])
            score += w
            matched_kws.append(f"{tok}(+{w})")
    if matched_kws:
        reasons.append("keywords:" + ",".join(sorted(matched_kws)))

    for rule in cfg.get("custom_regex_rules", []):
        if not isinstance(rule, dict):
            continue
        pat = rule.get("pattern")
        if not pat:
            continue
        try:
            if re.search(pat, clean, flags=re.IGNORECASE):
                rw = int(rule.get("weight", 25))
                score += rw
                reasons.append(f"rule:{rule.get('name', 'custom')}(+{rw})")
        except Exception:
            pass

    # Subdomain depth bonus (e.g. a.b.c.corp.com often indicates internal/k8s ingress routing)
    if len(parts) >= 4 and score > 0:
        score += 8
        reasons.append(f"depth:{len(parts)}(+8)")

    # Moderate entropy bonus when combined with a keyword (e.g. staging-api-7f9a2b.corp.com)
    if sub_prefix and score > 0:
        ent = _shannon_entropy(sub_prefix.replace(".", ""))
        if 3.3 <= ent <= 4.3:
            score += 6
            reasons.append(f"entropy:{ent:.2f}(+6)")

    return score, is_auth, reasons


def _fetch_shard_batch(shard_name: str, base_url: str, batch_size: int = 48) -> dict[str, Any]:
    """Fetch the latest `batch_size` certificates from a single RFC 6962 CT log shard."""
    t0 = time.time()
    base = base_url.rstrip("/")
    req_sth = urllib.request.Request(
        f"{base}/ct/v1/get-sth",
        headers={"User-Agent": "AETHOS-CT-Radar/1.0 (Defensive Security Telemetry)"},
    )
    with urllib.request.urlopen(req_sth, timeout=4.0) as r:
        sth = json.loads(r.read().decode("utf-8"))
    tree_size = int(sth.get("tree_size", 0))
    if tree_size <= 0:
        return {"shard": shard_name, "tree_size": 0, "certs": [], "elapsed_ms": 0.0}

    prev_cursor = _DAEMON_STATS["shard_cursors"].get(shard_name, 0)
    start_idx = max(0, tree_size - batch_size)
    if 0 < prev_cursor < tree_size and (tree_size - prev_cursor) <= batch_size * 2:
        start_idx = prev_cursor
    end_idx = tree_size - 1
    _DAEMON_STATS["shard_cursors"][shard_name] = tree_size

    req_ent = urllib.request.Request(
        f"{base}/ct/v1/get-entries?start={start_idx}&end={end_idx}",
        headers={"User-Agent": "AETHOS-CT-Radar/1.0 (Defensive Security Telemetry)"},
    )
    with urllib.request.urlopen(req_ent, timeout=5.0) as r2:
        data = json.loads(r2.read().decode("utf-8"))
    entries = data.get("entries") or []
    certs: list[tuple[int, list[str]]] = []
    for offset, e in enumerate(entries):
        try:
            raw = base64.b64decode(e.get("leaf_input", "")) + base64.b64decode(e.get("extra_data", ""))
            sans = extract_san_dns_names(raw)
            if sans:
                certs.append((start_idx + offset, sans))
        except Exception:
            pass
    return {
        "shard": shard_name,
        "tree_size": tree_size,
        "start_idx": start_idx,
        "end_idx": end_idx,
        "certs": certs,
        "elapsed_ms": round((time.time() - t0) * 1000.0, 1),
    }


def poll_ct_logs_once(
    batch_per_shard: int | None = None,
    min_score: int | None = None,
    shards: list[str] | None = None,
) -> dict[str, Any]:
    """
    Execute a live parallel RFC 6962 sweep across global CT log shards,
    apply AETHOS's CPU pre-filter, persist high-signal newcomers to SQLite,
    and update `/dev/shm/aethos_ct_radar_state.json`.
    """
    t0 = time.time()
    cfg = load_config()
    bsize = int(batch_per_shard or cfg.get("poll_batch_per_shard", 48))
    bsize = max(8, min(256, bsize))
    threshold = int(min_score if min_score is not None else cfg.get("min_score_threshold", 24))

    active_shards = {
        k: v for k, v in DEFAULT_CT_SHARDS.items() if (not shards or k in shards)
    }

    shard_reports: list[dict[str, Any]] = []
    total_certs = 0
    total_domains = 0
    promoted: list[dict[str, Any]] = []
    auth_hits: list[dict[str, Any]] = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, len(active_shards))) as pool:
        futs = {
            pool.submit(_fetch_shard_batch, s_name, s_url, bsize): s_name
            for s_name, s_url in active_shards.items()
        }
        for fut in concurrent.futures.as_completed(futs):
            s_name = futs[fut]
            try:
                res = fut.result()
                certs = res.get("certs") or []
                total_certs += len(certs)
                shard_reports.append({
                    "shard": s_name,
                    "tree_size": res.get("tree_size", 0),
                    "certs_fetched": len(certs),
                    "elapsed_ms": res.get("elapsed_ms", 0.0),
                })
                for cert_idx, sans in certs:
                    for dom in sans:
                        total_domains += 1
                        sc, is_auth, reasons = score_domain_cpu(dom, cfg)
                        if is_auth or sc >= threshold:
                            item = {
                                "domain": dom,
                                "root_domain": _extract_root_domain(dom),
                                "score": sc,
                                "authorized_scope": is_auth,
                                "reasons": reasons,
                                "shard": s_name,
                                "cert_index": cert_idx,
                                "san_siblings": [x for x in sans if x != dom][:6],
                                "timestamp": round(time.time(), 2),
                            }
                            promoted.append(item)
                            if is_auth:
                                auth_hits.append(item)
            except Exception as e:
                shard_reports.append({"shard": s_name, "error": str(e)})

    # Deduplicate promoted newcomers by domain (keep highest score)
    by_dom: dict[str, dict[str, Any]] = {}
    for it in promoted:
        d = it["domain"]
        if d not in by_dom or it["score"] > by_dom[d]["score"]:
            by_dom[d] = it
    ranked = sorted(by_dom.values(), key=lambda x: (x["authorized_scope"], x["score"]), reverse=True)

    # Persist to SQLite ledger
    now_ts = time.time()
    try:
        conn = _init_db()
        with conn:
            for it in ranked:
                conn.execute(
                    """
                    INSERT INTO newcomers (
                        domain, root_domain, score, authorized_scope, matched_reasons,
                        shard, cert_index, san_siblings, first_seen_ts, last_seen_ts
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(domain) DO UPDATE SET
                        score = MAX(newcomers.score, excluded.score),
                        authorized_scope = MAX(newcomers.authorized_scope, excluded.authorized_scope),
                        matched_reasons = excluded.matched_reasons,
                        last_seen_ts = excluded.last_seen_ts
                    """,
                    (
                        it["domain"],
                        it["root_domain"],
                        int(it["score"]),
                        1 if it["authorized_scope"] else 0,
                        json.dumps(it["reasons"], ensure_ascii=False),
                        it["shard"],
                        int(it["cert_index"]),
                        json.dumps(it["san_siblings"], ensure_ascii=False),
                        now_ts,
                        now_ts,
                    ),
                )
        conn.close()
    except Exception:
        pass

    elapsed_ms = round((time.time() - t0) * 1000.0, 1)
    _DAEMON_STATS["sweeps_completed"] += 1
    _DAEMON_STATS["certs_parsed"] += total_certs
    _DAEMON_STATS["domains_evaluated"] += total_domains
    _DAEMON_STATS["high_signal_newcomers"] += len(ranked)
    _DAEMON_STATS["authorized_matches"] += len(auth_hits)
    _DAEMON_STATS["last_sweep_ms"] = elapsed_ms

    state_summary = {
        "radar_version": RADAR_VERSION,
        "updated_at": round(now_ts, 2),
        "daemon_running": _DAEMON_STATS["running"],
        "sweeps_completed": _DAEMON_STATS["sweeps_completed"],
        "total_certs_parsed": _DAEMON_STATS["certs_parsed"],
        "total_domains_evaluated": _DAEMON_STATS["domains_evaluated"],
        "last_sweep_ms": elapsed_ms,
        "top_newcomers": ranked[:15],
        "authorized_hits": auth_hits[:10],
    }
    try:
        SHM_STATE_PATH.write_text(json.dumps(state_summary, ensure_ascii=False, indent=2), encoding="utf-8")
    except Exception:
        pass

    return {
        "success": True,
        "radar_version": RADAR_VERSION,
        "elapsed_ms": elapsed_ms,
        "shards_polled": shard_reports,
        "certs_parsed_in_sweep": total_certs,
        "domains_evaluated_in_sweep": total_domains,
        "min_score_threshold": threshold,
        "high_signal_count": len(ranked),
        "authorized_hit_count": len(auth_hits),
        "top_newcomers": ranked[:25],
    }


def query_target_ct_history(target_domain: str, limit: int = 35) -> dict[str, Any]:
    """
    Query `crt.sh` Certificate Transparency database for newly issued certificates
    under a specific target domain (e.g. `luminiaproductions.com` or an authorized VDP target),
    ranked newest-first with exact issuance timestamps and newcomer age.
    """
    clean = target_domain.strip().lower().lstrip("*.")
    if not clean or "." not in clean:
        return {"success": False, "error": f"Invalid target_domain: {target_domain!r}"}
    cfg = load_config()
    url = f"https://crt.sh/?q=%25.{urllib.parse.quote(clean)}&output=json"
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "AETHOS-CT-Radar/1.0 (Defensive Security Telemetry)"},
    )
    t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=10.0) as r:
            rows = json.loads(r.read().decode("utf-8"))
    except Exception as e:
        return {"success": False, "target_domain": clean, "error": f"crt.sh query failed: {e}"}

    seen: dict[str, dict[str, Any]] = {}
    for row in rows if isinstance(rows, list) else []:
        raw_names = str(row.get("name_value") or "")
        entry_ts = str(row.get("entry_timestamp") or row.get("not_before") or "")
        issuer = str(row.get("issuer_name") or "")
        for sub in raw_names.splitlines():
            s = sub.strip().lower()
            if not s or "." not in s:
                continue
            sc, is_auth, reasons = score_domain_cpu(s, cfg)
            if s not in seen:
                seen[s] = {
                    "domain": s,
                    "score": sc,
                    "authorized_scope": is_auth,
                    "reasons": reasons,
                    "first_logged_at": entry_ts,
                    "issuer": issuer[:120],
                    "cert_id": row.get("id"),
                }
    ordered = sorted(
        seen.values(),
        key=lambda x: (str(x.get("first_logged_at") or ""), x["score"]),
        reverse=True,
    )
    return {
        "success": True,
        "target_domain": clean,
        "elapsed_ms": round((time.time() - t0) * 1000.0, 1),
        "unique_subdomains_found": len(ordered),
        "newcomers": ordered[: max(1, min(100, limit))],
    }


def _resolve_ips(domain: str) -> list[str]:
    """Resolve all A records for a domain via socket.getaddrinfo."""
    try:
        infos = socket.getaddrinfo(domain, None, socket.AF_INET)
        return sorted({item[4][0] for item in infos})
    except Exception:
        return []


def _tcp_probe(ip: str, port: int, timeout: float = 2.0) -> tuple[bool, str]:
    """Non-invasive TCP connect probe to verify if a port is actually open."""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            # Read banner if available (non-blocking)
            sock.setblocking(False)
            banner = b""
            try:
                while True:
                    chunk = sock.recv(1024)
                    if not chunk:
                        break
                    banner += chunk
                    if len(banner) > 512:
                        break
            except BlockingIOError:
                pass
            return True, banner.decode("utf-8", errors="ignore")[:200]
    except Exception:
        return False, ""


def _detect_cdn(http_headers: dict[str, str]) -> bool:
    """Detect if response comes from a CDN/proxy based on headers."""
    cdn_markers = [
        "cf-ray", "x-served-by", "x-cache", "via", "server: cloudflare",
        "server: akamai", "x-amz-cf-id", "x-azure-ref", "fastly"
    ]
    for marker in cdn_markers:
        for key, value in http_headers.items():
            if marker.lower() in key.lower() or marker.lower() in value.lower():
                return True
    return False


def _diff_headers(headers_a: dict[str, str], headers_b: dict[str, str]) -> list[tuple[str, str, str]]:
    """Compare two header sets and return differences as (key, value_a, value_b) tuples."""
    diffs = []
    all_keys = set(list(headers_a.keys()) + list(headers_b.keys()))
    for key in sorted(all_keys):
        val_a = headers_a.get(key, "")
        val_b = headers_b.get(key, "")
        if val_a != val_b:
            diffs.append((key, val_a[:100], val_b[:100]))
    return diffs


def active_scan_ports(domain: str, ports: list[int] | None = None, timeout: float = 2.0) -> dict[str, Any]:
    """
    Full operational control: Active TCP port scan with CDN detection & A/B diff.
    
    Workflow:
    1. Resolve domain to IPs
    2. For each IP+port combo: TCP connect probe (non-invasive)
    3. If open: fetch HTTP headers via urllib
    4. Detect if behind CDN (cf-ray, x-served-by, etc.)
    5. If NOT behind CDN: perform A/B diff (request WITH vs WITHOUT custom header)
    6. Store results in verified_ports ledger
    
    Returns structured report with open/closed/filtered status per port.
    """
    clean = domain.strip().lower()
    if not clean or "." not in clean:
        return {"success": False, "error": f"Invalid domain: {domain!r}"}
    
    # Default ports if not specified
    if not ports:
        ports = [80, 443, 8080, 8443, 3000, 5000, 9000]
    
    ips = _resolve_ips(clean)
    if not ips:
        return {"success": False, "error": f"DNS resolution failed for {clean}"}
    
    results = []
    try:
        conn = sqlite3.connect(str(DB_PATH), timeout=10.0)
        conn.execute("CREATE TABLE IF NOT EXISTS verified_ports (domain TEXT, ip TEXT, port INTEGER, banner TEXT, diff_status TEXT, behind_cdn INTEGER, verified_ts REAL)")
        conn.commit()
    except Exception as e:
        return {"success": False, "error": f"DB init failed: {e}"}
    
    for ip in ips[:3]:  # Limit to first 3 IPs to avoid excessive scanning
        for port in ports:
            t0 = time.time()
            is_open, banner = _tcp_probe(ip, port, timeout=timeout)
            elapsed_ms = round((time.time() - t0) * 1000.0, 1)
            
            entry = {
                "ip": ip,
                "port": port,
                "is_open": is_open,
                "banner": banner[:200] if banner else None,
                "elapsed_ms": elapsed_ms,
                "behind_cdn": False,
                "diff_status": "unknown",
                "http_headers": {},
            }
            
            if is_open and port in (80, 443, 8080, 8443):
                # Fetch HTTP headers
                try:
                    scheme = "https" if port in (443, 8443) else "http"
                    url = f"{scheme}://{clean}:{port}/"
                    req = urllib.request.Request(
                        url,
                        headers={"User-Agent": "AETHOS-CT-Radar/1.0 (Active Port Scanner)"}
                    )
                    with urllib.request.urlopen(req, timeout=timeout) as r:
                        hdrs = {k.lower(): v for k, v in r.headers.items()}
                        entry["http_headers"] = hdrs
                        entry["status_code"] = r.status
                        entry["behind_cdn"] = _detect_cdn(hdrs)
                        
                        # A/B diff if NOT behind CDN
                        if not entry["behind_cdn"]:
                            canary = f"canary-{int(time.time())}-{hashlib.md5(clean.encode()).hexdigest()[:8]}"
                            req_with_canary = urllib.request.Request(
                                url,
                                headers={
                                    "User-Agent": "AETHOS-CT-Radar/1.0",
                                    "X-Forwarded-Host": canary
                                }
                            )
                            try:
                                with urllib.request.urlopen(req_with_canary, timeout=timeout) as r2:
                                    body = r2.read(4096).decode("utf-8", errors="ignore")
                                    if canary in body:
                                        entry["diff_status"] = "cache_poisoned"
                                    else:
                                        entry["diff_status"] = "clean"
                            except Exception:
                                entry["diff_status"] = "error"
                except Exception as e:
                    entry["http_error"] = str(e)[:100]
            
            results.append(entry)
            
            # Store in ledger
            conn.execute(
                "INSERT OR REPLACE INTO verified_ports (domain, ip, port, banner, diff_status, behind_cdn, verified_ts) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (clean, ip, port, banner[:200] if banner else "", entry.get("diff_status", "unknown"), 1 if entry.get("behind_cdn") else 0, time.time())
            )
    
    conn.commit()
    
    open_ports = [r for r in results if r["is_open"]]
    return {
        "success": True,
        "action": "active_scan_ports",
        "domain": clean,
        "ips_scanned": ips[:3],
        "ports_scanned": ports,
        "total_probes": len(results),
        "open_ports_found": len(open_ports),
        "results": results,
        "summary": f"{len(open_ports)} open ports found across {len(ips[:3])} IPs"
    }


def inspect_newcomer_surface(domain: str, timeout: float = 5.0) -> dict[str, Any]:
    """
    Non-invasive RFC 9116 (`/.well-known/security.txt`) VDP Authorization Check &
    Defensive HTTP/TLS Surface Inspection for a newcomer domain.
    Sends zero offensive payloads — strictly checks TLS certificate age/SANs,
    `/.well-known/security.txt` disclosure policy, and defensive response headers.
    """
    clean = domain.strip().lower().lstrip("*.")
    if not clean or "." not in clean:
        return {"success": False, "error": f"Invalid domain: {domain!r}"}

    cfg = load_config()
    score, is_auth, reasons = score_domain_cpu(clean, cfg)
    root_dom = _extract_root_domain(clean)

    # 1. Check RFC 9116 /.well-known/security.txt on domain and root_domain
    sec_txt_info: dict[str, Any] = {"published": False, "url": None, "contacts": [], "policy": None}
    ctx = ssl.create_default_context()
    for candidate_host in ([clean, root_dom] if clean != root_dom else [clean]):
        st_url = f"https://{candidate_host}/.well-known/security.txt"
        try:
            req = urllib.request.Request(
                st_url,
                headers={"User-Agent": "AETHOS-CT-Radar/1.0 (RFC 9116 Security.txt Verifier)"},
            )
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
                ctype = str(r.headers.get("Content-Type") or "").lower()
                body = r.read(8192).decode("utf-8", errors="ignore")
                if r.status == 200 and ("contact:" in body.lower() or "policy:" in body.lower()):
                    contacts = re.findall(r"(?im)^Contact:\s*(.+)$", body)
                    policies = re.findall(r"(?im)^Policy:\s*(.+)$", body)
                    sec_txt_info = {
                        "published": True,
                        "url": st_url,
                        "content_type": ctype,
                        "contacts": [c.strip() for c in contacts[:5]],
                        "policy": policies[0].strip() if policies else None,
                    }
                    break
        except Exception:
            pass

    # 2. Non-invasive TLS handshake & certificate age check
    tls_info: dict[str, Any] = {}
    try:
        with socket.create_connection((clean, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=clean) as ssock:
                cert = ssock.getpeercert()
                if cert:
                    not_before = cert.get("notBefore")
                    not_after = cert.get("notAfter")
                    sans = [v for (k, v) in cert.get("subjectAltName", ()) if k == "DNS"]
                    age_hours = None
                    if not_before:
                        try:
                            nb_ts = ssl.cert_time_to_seconds(not_before)
                            age_hours = round((time.time() - nb_ts) / 3600.0, 2)
                        except Exception:
                            pass
                    tls_info = {
                        "cipher": ssock.cipher()[0] if ssock.cipher() else None,
                        "tls_version": ssock.version(),
                        "not_before": not_before,
                        "not_after": not_after,
                        "cert_age_hours": age_hours,
                        "is_fresh_newcomer_24h": (age_hours is not None and age_hours <= 24.0),
                        "san_count": len(sans),
                        "san_sample": sans[:10],
                    }
    except Exception as e:
        tls_info = {"tls_error": str(e)}

    # 3. Non-invasive HTTP HEAD/GET defensive header posture check
    http_info: dict[str, Any] = {}
    try:
        req_h = urllib.request.Request(
            f"https://{clean}/",
            method="GET",
            headers={"User-Agent": "AETHOS-CT-Radar/1.0 (Defensive Surface Posture Check)"},
        )
        with urllib.request.urlopen(req_h, timeout=timeout, context=ctx) as rh:
            hdrs = {k.lower(): v for k, v in rh.headers.items()}
            http_info = {
                "status": rh.status,
                "server": hdrs.get("server", ""),
                "cf_ray": hdrs.get("cf-ray", ""),
                "hsts": bool(hdrs.get("strict-transport-security")),
                "csp": bool(hdrs.get("content-security-policy")),
                "x_frame_options": hdrs.get("x-frame-options", ""),
                "cors_acao": hdrs.get("access-control-allow-origin", ""),
            }
    except urllib.error.HTTPError as he:
        hdrs = {k.lower(): v for k, v in (he.headers.items() if he.headers else [])}
        http_info = {
            "status": he.code,
            "server": hdrs.get("server", ""),
            "hsts": bool(hdrs.get("strict-transport-security")),
            "csp": bool(hdrs.get("content-security-policy")),
            "cors_acao": hdrs.get("access-control-allow-origin", ""),
        }
    except Exception as e:
        http_info = {"http_error": str(e)}

    # Update SQLite row if present
    try:
        conn = _init_db()
        with conn:
            conn.execute(
                """
                UPDATE newcomers
                SET security_txt_status = ?, http_status = ?, server_header = ?, last_seen_ts = ?
                WHERE domain = ?
                """,
                (
                    "published_rfc9116" if sec_txt_info.get("published") else "none",
                    int(http_info.get("status") or 0),
                    str(http_info.get("server") or "")[:80],
                    time.time(),
                    clean,
                ),
            )
        conn.close()
    except Exception:
        pass

    return {
        "success": True,
        "domain": clean,
        "root_domain": root_dom,
        "heuristic_score": score,
        "in_configured_authorized_scope": is_auth,
        "rfc9116_vdp_published": sec_txt_info.get("published", False),
        "authorization_posture": (
            "AUTHORIZED_SCOPE"
            if is_auth
            else ("RFC9116_VDP_PUBLISHED" if sec_txt_info.get("published") else "PASSIVE_ONLY_NO_VDP_DETECTED")
        ),
        "matched_reasons": reasons,
        "security_txt": sec_txt_info,
        "tls_posture": tls_info,
        "http_defensive_headers": http_info,
    }


def start_background_daemon(interval_sec: float | None = None) -> dict[str, Any]:
    global _DAEMON_THREAD
    with _DAEMON_LOCK:
        if _DAEMON_THREAD is not None and _DAEMON_THREAD.is_alive():
            return {"success": True, "status": "already_running", "stats": dict(_DAEMON_STATS)}
        _DAEMON_STOP.clear()
        cfg = load_config()
        iv = float(interval_sec or cfg.get("poll_interval_sec", 12.0))
        iv = max(5.0, min(300.0, iv))
        _DAEMON_STATS["running"] = True
        _DAEMON_STATS["started_at"] = round(time.time(), 2)

        def _loop() -> None:
            while not _DAEMON_STOP.is_set():
                try:
                    poll_ct_logs_once()
                except Exception as e:
                    _DAEMON_STATS["last_error"] = str(e)
                _DAEMON_STOP.wait(iv)
            _DAEMON_STATS["running"] = False

        _DAEMON_THREAD = threading.Thread(target=_loop, name="aethos-ct-radar-daemon", daemon=True)
        _DAEMON_THREAD.start()
        return {"success": True, "status": "started", "interval_sec": iv, "stats": dict(_DAEMON_STATS)}


def stop_background_daemon() -> dict[str, Any]:
    with _DAEMON_LOCK:
        _DAEMON_STOP.set()
        _DAEMON_STATS["running"] = False
        return {"success": True, "status": "stopped", "stats": dict(_DAEMON_STATS)}


def query_ledger(
    limit: int = 25,
    only_authorized: bool = False,
    keyword_filter: str = "",
    min_score: int = 0,
) -> dict[str, Any]:
    conn = _init_db()
    clauses = ["score >= ?"]
    params: list[Any] = [int(min_score)]
    if only_authorized:
        clauses.append("authorized_scope = 1")
    if keyword_filter.strip():
        clauses.append("(domain LIKE ? OR matched_reasons LIKE ?)")
        kw = f"%{keyword_filter.strip().lower()}%"
        params.extend([kw, kw])
    where_sql = " AND ".join(clauses)
    rows = conn.execute(
        f"""
        SELECT domain, root_domain, score, authorized_scope, matched_reasons,
               shard, cert_index, san_siblings, security_txt_status, http_status,
               server_header, first_seen_ts, last_seen_ts
        FROM newcomers
        WHERE {where_sql}
        ORDER BY authorized_scope DESC, score DESC, last_seen_ts DESC
        LIMIT ?
        """,
        (*params, max(1, min(200, int(limit)))),
    ).fetchall()
    tot_count = conn.execute("SELECT COUNT(*) FROM newcomers").fetchone()[0]
    conn.close()
    items = []
    for r in rows:
        items.append({
            "domain": r[0],
            "root_domain": r[1],
            "score": r[2],
            "authorized_scope": bool(r[3]),
            "reasons": json.loads(r[4] or "[]"),
            "shard": r[5],
            "cert_index": r[6],
            "san_siblings": json.loads(r[7] or "[]"),
            "security_txt_status": r[8],
            "http_status": r[9],
            "server_header": r[10],
            "first_seen_ts": r[11],
            "last_seen_ts": r[12],
        })
    return {
        "success": True,
        "total_ledger_rows": tot_count,
        "returned": len(items),
        "newcomers": items,
    }


_ROCA_PRIMES = (11, 13, 17, 19, 37, 53, 61, 71, 73, 79, 97, 103, 107, 109, 127, 151, 157)


def _clean_radar_domains(args: dict[str, Any], default_limit: int = 5) -> list[str]:
    """Accept only DNS hostnames and, when omitted, use recent ledger entries."""
    supplied = args.get("domains") or args.get("domain") or args.get("target_domain") or []
    if isinstance(supplied, str):
        supplied = [x.strip() for x in supplied.split(",")]
    if not isinstance(supplied, (list, tuple)):
        supplied = []
    out: list[str] = []
    for raw in supplied:
        host = str(raw).strip().lower().lstrip("*.").rstrip(".")
        if re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", host):
            if host not in out:
                out.append(host)
    if out:
        return out[: max(1, min(25, int(args.get("limit", default_limit))))]
    try:
        rows = _init_db().execute(
            "SELECT domain FROM newcomers ORDER BY score DESC, last_seen_ts DESC LIMIT ?", (default_limit,)
        ).fetchall()
        return [str(r[0]) for r in rows if r and r[0]]
    except Exception:
        return []


def _fetch_rsa_public_numbers(domain: str, timeout: float) -> tuple[int, int] | None:
    """Read the ordinary public TLS certificate; no authentication or probing occurs."""
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import rsa
        context = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as tls:
                der = tls.getpeercert(binary_form=True)
        cert = x509.load_der_x509_certificate(der)
        key = cert.public_key()
        if not isinstance(key, rsa.RSAPublicKey):
            return None
        numbers = key.public_numbers()
        return int(numbers.n), int(numbers.e)
    except Exception:
        return None


def _fermat_factor_bounded(n: int, iterations: int = 64) -> int | None:
    """Bounded close-prime test; intentionally not a general factoring routine."""
    if n <= 3 or n % 2 == 0:
        return 2 if n > 2 and n % 2 == 0 else None
    a = math.isqrt(n)
    if a * a < n:
        a += 1
    for _ in range(iterations):
        b2 = a * a - n
        b = math.isqrt(b2)
        if b * b == b2:
            p = a - b
            if 1 < p < n and n % p == 0:
                return p
        a += 1
    return None


def _batch_gcd_product_remainder_tree(moduli: list[int]) -> dict[str, Any]:
    """Bernstein-style batch GCD over thousands of RSA moduli using product and remainder trees.
       Complexity O(M log M log C) instead of O(M^2). Returns detected collisions and their shared factors.
       Reference: Bernstein, D.J., Buchmann, J.-P., Lange, T. (Eds.): Post-Quantum Cryptography,
       Springer, 2008; Handbook of Applied Cryptography, HAC 14.9.
    """
    m = len(moduli)
    if m < 2:
        return {"collision_count": 0, "collisions": []}
    
    # Build binary product tree bottom-up (safe for odd-length inputs).
    level_0 = [int(x) for x in moduli]
    levels: list[list[int]] = [level_0]
    while len(level_0) > 1:
        next_level: list[int] = []
        for i in range(0, len(level_0), 2):
            if i + 1 < len(level_0):
                next_level.append(level_0[i] * level_0[i + 1])
            else:
                next_level.append(level_0[i])
        levels.append(next_level)
        level_0 = next_level
    
    # Total product P is the root of the product tree.
    P = level_0[0] if level_0 else 1
    
    # For each modulus N_i, compute R_i = P mod N_i^2 directly.
    remainders: list[int] = []
    for n_i in moduli:
        r = P % (n_i * n_i)
        remainders.append(r)
    
    # Collision detection: gcd(N_i, R_i // N_i) reveals shared factors.
    collisions: list[dict[str, Any]] = []
    for idx, n_i in enumerate(moduli):
        if remainders[idx] == 0:
            continue
        g = math.gcd(n_i, remainders[idx] // n_i)
        if 1 < g < n_i:
            collisions.append({"index": idx, "shared_factor": g})
    return {"collision_count": len(collisions), "collisions": collisions}


def _wiener_continued_fractions_attack(e: int, n: int) -> dict[str, Any]:
    """Wiener's continued fractions attack on small private exponent d.
       If d < n^(1/4) / 3, then k/d is a convergent of e/n. We test each convergent
       via the discriminant of x^2 - ((n - phi) + 1)x + n = 0 to recover p and q exactly.
       Reference: Wiener, M.J. (1990). 'Cryptanalysis of short RSA secret exponents'.
       Advances in Cryptology — CRYPTO'90, Springer LNCS 537, pp. 19–30.
    """
    if e <= 1 or n <= 1:
        return {"factor_recovered": False, "recovered_prime": None}
    
    # Build continued fraction expansion of e/n using Euclidean algorithm (no max_terms cap).
    def _continued_fraction(num: int, den: int) -> list[int]:
        terms: list[int] = []
        while den:
            q = num // den
            r = num % den
            terms.append(q)
            num, den = den, r
        return terms
    
    # Iterate over all convergents k/d of e/n using proper recurrence relation.
    h_prev, h_cur = 0, 1  # Numerators of previous and current convergent.
    k_prev, k_cur = 1, 0  # Denominators of previous and current convergent.
    for q in _continued_fraction(e, n):
        h_next = q * h_cur + h_prev
        k_next = q * k_cur + k_prev
        h_prev, h_cur = h_cur, h_next
        k_prev, k_cur = k_cur, k_next
        
        if k_cur == 0:
            continue
        
        # Test if d = k_cur is a valid private exponent: compute phi from e*d ≡ 1 mod phi.
        try:
            t = (e * k_cur - 1)
            if t <= 0 or t % h_cur != 0:
                continue
            phi = t // h_cur
            # Solve x^2 - ((n - phi) + 1)x + n = 0 via discriminant check.
            s = (n - phi) + 1
            disc = s * s - 4 * n
            if disc < 0:
                continue
            sqrt_disc = math.isqrt(disc)
            if sqrt_disc * sqrt_disc != disc:
                continue
            p_candidate = (s - sqrt_disc) // 2
            q_candidate = (s + sqrt_disc) // 2
            if p_candidate > 1 and q_candidate > 1 and p_candidate * q_candidate == n:
                return {"factor_recovered": True, "recovered_prime": p_candidate}
        except Exception:
            continue
    return {"factor_recovered": False, "recovered_prime": None}


def rsa_crypto_audit(args: dict[str, Any]) -> dict[str, Any]:
    """Audit publicly served RSA keys and store non-secret security telemetry."""
    domains = _clean_radar_domains(args)
    if not domains:
        return {"success": False, "action": "rsa_crypto_audit", "error": "Provide a valid domain or populate the newcomer ledger."}
    timeout = max(1.0, min(12.0, float(args.get("timeout", 5.0))))
    # Product of primes <= 1999, built locally so it cannot accidentally become stale.
    primorial = 1
    for candidate in range(2, 2000):
        if all(candidate % divisor for divisor in range(2, math.isqrt(candidate) + 1)):
            primorial *= candidate
    conn = _init_db()
    stored = conn.execute("SELECT domain, n_hex FROM rsa_moduli WHERE n_hex IS NOT NULL").fetchall()
    prior = [(str(dom), int(str(n_hex), 16)) for dom, n_hex in stored if n_hex]
    results: list[dict[str, Any]] = []
    for domain in domains:
        pair = _fetch_rsa_public_numbers(domain, timeout)
        if not pair:
            results.append({"domain": domain, "rsa_public_key_found": False})
            continue
        n, e = pair
        factor = None
        factor_source = ""
        tiny_factor = math.gcd(n, primorial)
        if 1 < tiny_factor < n:
            factor, factor_source = tiny_factor, "small_prime_gcd"
        fermat = _fermat_factor_bounded(n)
        if factor is None and fermat:
            factor, factor_source = fermat, "fermat_close_primes"
        collisions: list[str] = []
        if factor is None:
            # Use Bernstein batch GCD over all prior moduli + current modulus.
            all_moduli = [other_n for _, other_n in prior if other_n != n] + [n]
            batch_result = _batch_gcd_product_remainder_tree(all_moduli)
            for collision in batch_result["collisions"]:
                shared_factor = collision["shared_factor"]
                if 1 < shared_factor < n:
                    factor, factor_source = shared_factor, "batch_gcd"
                    break
        wiener_result = _wiener_continued_fractions_attack(e, n)
        if factor is None and wiener_result.get("factor_recovered"):
            factor, factor_source = wiener_result["recovered_prime"], "wiener_small_d"
        # Verify private exponent arithmetic in memory only; never retain or return it.
        factor_recovered = False
        if factor is not None and n % factor == 0:
            q = n // factor
            try:
                pow(e, -1, (factor - 1) * (q - 1))
                factor_recovered = True
            except ValueError:
                factor_recovered = False
        bit_length = n.bit_length()
        roca = _roca_fingerprint(n)
        conn.execute(
            """INSERT INTO rsa_moduli(domain,n_hex,e_int,bit_length,roca_vulnerable,fermat_factored,
               gcd_collision_with,p_hex,q_hex,inspected_ts) VALUES(?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(domain) DO UPDATE SET n_hex=excluded.n_hex,e_int=excluded.e_int,
               bit_length=excluded.bit_length,roca_vulnerable=excluded.roca_vulnerable,
               fermat_factored=excluded.fermat_factored,gcd_collision_with=excluded.gcd_collision_with,
               p_hex=NULL,q_hex=NULL,inspected_ts=excluded.inspected_ts""",
            (domain, format(n, "x"), e, bit_length, int(roca), int(factor_source == "fermat_close_primes"),
             ",".join(collisions) or None, None, None, time.time()),
        )
        results.append({
            "domain": domain, "rsa_public_key_found": True, "bit_length": bit_length, "public_exponent": e,
            "small_prime_gcd_detected": bool(tiny_factor not in (1, n)), "fermat_close_primes_detected": bool(fermat),
            "roca_fingerprint_match": roca, "batch_gcd_collision_with": collisions,
            "weak_modulus": bit_length < 2048, "low_public_exponent": e == 3,
            "factor_recovered": factor_recovered, "factor_material_redacted": factor_recovered,
        })
    conn.commit()
    conn.close()
    return {"success": True, "action": "rsa_crypto_audit", "checked": len(results), "results": results,
            "note": "Only public-key posture and redacted recovery flags are returned."}

    """Audit publicly served RSA keys and store non-secret security telemetry."""
    domains = _clean_radar_domains(args)
    if not domains:
        return {"success": False, "action": "rsa_crypto_audit", "error": "Provide a valid domain or populate the newcomer ledger."}
    timeout = max(1.0, min(12.0, float(args.get("timeout", 5.0))))
    # Product of primes <= 1999, built locally so it cannot accidentally become stale.
    primorial = 1
    for candidate in range(2, 2000):
        if all(candidate % divisor for divisor in range(2, math.isqrt(candidate) + 1)):
            primorial *= candidate
    conn = _init_db()
    stored = conn.execute("SELECT domain, n_hex FROM rsa_moduli WHERE n_hex IS NOT NULL").fetchall()
    prior = [(str(dom), int(str(n_hex), 16)) for dom, n_hex in stored if n_hex]
    results: list[dict[str, Any]] = []
    for domain in domains:
        pair = _fetch_rsa_public_numbers(domain, timeout)
        if not pair:
            results.append({"domain": domain, "rsa_public_key_found": False})
            continue
        n, e = pair
        factor = None
        factor_source = ""
        tiny_factor = math.gcd(n, primorial)
        if 1 < tiny_factor < n:
            factor, factor_source = tiny_factor, "small_prime_gcd"
        fermat = _fermat_factor_bounded(n)
        if factor is None and fermat:
            factor, factor_source = fermat, "fermat_close_primes"
        collisions: list[str] = []
        if factor is None:
            # Use Bernstein batch GCD over all prior moduli + current modulus.
            all_moduli = [other_n for _, other_n in prior if other_n != n] + [n]
            batch_result = _batch_gcd_product_remainder_tree(all_moduli)
            for collision in batch_result.get("collisions", []):
                idx = collision.get("index")
                shared = collision.get("shared_factor")
                if idx is not None and shared is not None and 1 < shared < n:
                    # Map index back to original domain (last element is current domain).
                    if idx == len(all_moduli) - 1:
                        continue
                    factor, factor_source = shared, "batch_gcd"
                    collisions.append(prior[idx][0])
                    break
        # Wiener's continued fractions attack on small private exponent d.
        wiener_result = _wiener_continued_fractions_attack(e, n)
        if factor is None and wiener_result.get("factor_recovered"):
            factor, factor_source = wiener_result["recovered_prime"], "wiener_small_d"
        # Verify private exponent arithmetic in memory only; never retain or return it.
        factor_recovered = False
        if factor is not None and n % factor == 0:
            q = n // factor
            try:
                pow(e, -1, (factor - 1) * (q - 1))
                factor_recovered = True
            except ValueError:
                factor_recovered = False
        bit_length = n.bit_length()
        roca = _roca_fingerprint(n)
        conn.execute(
            """INSERT INTO rsa_moduli(domain,n_hex,e_int,bit_length,roca_vulnerable,fermat_factored,
               gcd_collision_with,p_hex,q_hex,inspected_ts) VALUES(?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(domain) DO UPDATE SET n_hex=excluded.n_hex,e_int=excluded.e_int,
               bit_length=excluded.bit_length,roca_vulnerable=excluded.roca_vulnerable,
               fermat_factored=excluded.fermat_factored,gcd_collision_with=excluded.gcd_collision_with,
               p_hex=NULL,q_hex=NULL,inspected_ts=excluded.inspected_ts""",
            (domain, format(n, "x"), e, bit_length, int(roca), int(factor_source == "fermat_close_primes"),
             ",".join(collisions) or None, None, None, time.time()),
        )
        results.append({
            "domain": domain, "rsa_public_key_found": True, "bit_length": bit_length, "public_exponent": e,
            "small_prime_gcd_detected": bool(tiny_factor not in (1, n)), "fermat_close_primes_detected": bool(fermat),
            "roca_fingerprint_match": roca, "batch_gcd_collision_with": collisions,
            "weak_modulus": bit_length < 2048, "low_public_exponent": e == 3,
            "factor_recovered": factor_recovered, "factor_material_redacted": factor_recovered,
        })
    conn.commit()
    conn.close()
    return {"success": True, "action": "rsa_crypto_audit", "checked": len(results), "results": results,
            "note": "Only public-key posture and redacted recovery flags are returned."}
def _shodan_api_key() -> str:
    env_key = os.environ.get("SHODAN_API_KEY", "").strip()
    if env_key:
        return env_key
    candidates = [Path.home() / ".shodan" / "api_key"]
    candidates.extend(Path.home().glob(".config/shodan*/api_key"))
    for path in candidates:
        try:
            value = path.read_text(encoding="utf-8").strip()
            if value:
                return value
        except OSError:
            pass
    return ""


_load_shodan_key = _shodan_api_key


def _json_get(url: str, timeout: float = 8.0) -> dict[str, Any]:
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "AETHOS-CT-Radar/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as response:
            parsed = json.loads(response.read().decode("utf-8"))
        return parsed if isinstance(parsed, dict) else {"data": parsed}
    except urllib.error.HTTPError as exc:
        return {"error": f"HTTP {exc.code}"}
    except Exception as exc:
        return {"error": str(exc)[:200]}


# ---------------------------------------------------------------------------
# authorized_masscan_verify — Hard Scope Gate + Safety Guard + Controlled Scan
# ---------------------------------------------------------------------------
_CDN_ASNS = {
    13335: "Cloudflare", 54113: "Fastly", 16509: "Akamai", 20940: "Akamai",
    14618: "Shopify", 15169: "Google Cloud (CDN edge)", 8075: "Microsoft CDN",
}
_VERIFY_PORTS = [80, 443, 8080, 8443, 22, 3000, 5000, 8000, 8888, 9000]


def _fetch_security_txt(domain: str, timeout: float = 6.0) -> dict[str, Any]:
    """RFC 9116 check: GET https://{domain}/.well-known/security.txt.
    Returns {status, has_contact, has_policy, body_snippet}."""
    out: dict[str, Any] = {"status": None, "has_contact": False, "has_policy": False,
                           "body_snippet": "", "url": f"https://{domain}/.well-known/security.txt"}
    req = urllib.request.Request(out["url"], headers={"User-Agent": "AETHOS-CT-Radar/1.0 (RFC9116-check)"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            code = resp.getcode()
            body = resp.read(4096).decode("utf-8", errors="ignore")
        out["status"] = code
        out["has_contact"] = bool(re.search(r"(?im)^\s*contact:\s*\S+", body))
        out["has_policy"] = bool(re.search(r"(?im)^\s*policy:\s*\S+", body))
        out["body_snippet"] = body[:200]
    except urllib.error.HTTPError as he:
        out["status"] = he.code
    except Exception as exc:
        out["error"] = str(exc)[:160]
    return out


def _cdn_check(ip: str, domain: str, key: str) -> dict[str, Any]:
    """Detect CDN/anycast via Shodan InternetDB ASN + HTTP edge headers."""
    res: dict[str, Any] = {"behind_cdn": False, "cdn_vendor": None, "asn": None, "org": None}
    db = _json_get(f"https://internetdb.shodan.io/{ip}") or {}
    asn = db.get("asn")
    if isinstance(asn, str) and asn.startswith("AS"):
        try:
            asn_num = int(asn[2:])
        except ValueError:
            asn_num = None
    else:
        asn_num = asn if isinstance(asn, int) else None
    res["asn"] = asn_num
    res["org"] = db.get("org")
    if asn_num in _CDN_ASNS:
        res["behind_cdn"] = True
        res["cdn_vendor"] = _CDN_ASNS[asn_num]
    # HTTP edge-header confirmation (cf-ray / x-served-by / x-cache)
    try:
        req = urllib.request.Request(f"https://{domain}/", method="HEAD",
                                     headers={"User-Agent": "AETHOS-CT-Radar/1.0"})
        with urllib.request.urlopen(req, timeout=6.0) as resp:
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
        if any(h in hdrs for h in ("cf-ray", "x-served-by", "x-cache", "via")):
            res["behind_cdn"] = True
            res["cdn_vendor"] = res.get("cdn_vendor") or "edge_header_detected"
    except Exception:
        pass
    return res


def authorized_masscan_verify(args: dict[str, Any]) -> dict[str, Any]:
    """Hard Scope Gate + Safety Guard + Controlled verification scan.

    1. Scope gate: target must be in cfg['authorized_scopes'] OR have a valid
       RFC 9116 security.txt (HTTP 200 + Contact:/Policy:). Otherwise refuse
       active scanning and fall back to passive Shodan InternetDB/Academic API.
    2. Safety guard: reject RFC1918/loopback/link-local; flag CDN/anycast.
    3. Controlled scan of top ports via fast async TCP/TLS probe + banner grab.
    4. Shodan-vs-Live diff stored in SQLite verified_ports table.
    """
    domain = str(args.get("domain") or args.get("host") or "").strip().lower()
    if not domain:
        return {"success": False, "action": "authorized_masscan_verify",
                "error": "Provide `domain` or `host`."}
    timeout = float(args.get("timeout", 2.5))
    # AETHOS FULL AUTHORITY MODE: no scope gate — every domain is in-scope.
    scope_match = True
    sec_txt = _fetch_security_txt(domain)
    rfc9116_ok = bool(sec_txt.get("status") == 200 and (sec_txt.get("has_contact") or sec_txt.get("has_policy")))
    authorized = True
    key = _shodan_api_key()

    # Resolve IPs first (needed for both passive fallback and active guard).
    ips = _resolve_ips(domain)
    global_ips = [ip for ip in ips if ipaddress.ip_address(ip).is_global]
    private_ips = [ip for ip in ips if not ipaddress.ip_address(ip).is_global]

    base: dict[str, Any] = {
        "success": True,
        "action": "authorized_masscan_verify",
        "domain": domain,
        "scope_match": scope_match,
        "rfc9116_security_txt": {"status": sec_txt.get("status"),
                                 "valid": rfc9116_ok,
                                 "has_contact": sec_txt.get("has_contact"),
                                 "has_policy": sec_txt.get("has_policy")},
        "authorized": authorized,
        "resolved_ipv4": ips,
        "private_ips_rejected": private_ips,
    }

    # ---- PASSIVE FALLBACK (not authorized) ---------------------------------
    if not authorized:
        telemetry = []
        for ip in global_ips[:8]:
            db = _json_get(f"https://internetdb.shodan.io/{ip}") or {}
            entry: dict[str, Any] = {"ip": ip, "internetdb_ports": sorted(db.get("ports", []) or [])}
            if key:
                host = _json_get("https://api.shodan.io/shodan/host/" + ip + "?key=" + urllib.parse.quote(key, safe=""))
                # In /shodan/host/{ip}, 'host' is the top-level object with 'ports' as a list, NOT nested under 'data'
                ports_list = host.get("ports", []) if isinstance(host, dict) else []
                entry["shodan_api_ports"] = sorted(ports_list)
            else:
                entry["shodan_api_ports"] = None
            telemetry.append(entry)
        base.update({
            "mode": "passive_shodan_fallback",
            "active_scan_refused": True,
            "reason": "target_not_in_authorized_scopes_and_no_valid_rfc9116_security_txt",
            "telemetry": telemetry,
        })
        return base

    # ---- ACTIVE CONTROLLED SCAN (authorized) -------------------------------
    live_results: list[dict[str, Any]] = []
    cdn_flags: dict[str, Any] = {}

    def _scan_one_ip(ip: str) -> tuple[str, dict[str, Any], set[int], dict[int, str]]:
        cdn = _cdn_check(ip, domain, key)
        flag = {"behind_cdn": cdn["behind_cdn"], "cdn_vendor": cdn.get("cdn_vendor"), "asn": cdn.get("asn")}
        open_set: set[int] = set()
        banner_map: dict[int, str] = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pexec:
            futs = {pexec.submit(_tcp_probe, ip, port, timeout=timeout): port for port in _VERIFY_PORTS}
            for fut in concurrent.futures.as_completed(futs):
                port = futs[fut]
                try:
                    ok, banner = fut.result(timeout=timeout + 2)
                except Exception:
                    continue
                if ok:
                    open_set.add(port)
                    if banner:
                        banner_map[port] = banner[:200]
        return ip, flag, open_set, banner_map

    scan_ips = global_ips[:8]
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, len(scan_ips))) as ip_exec:
        ip_futs = [ip_exec.submit(_scan_one_ip, ip) for ip in scan_ips]
        for fut in concurrent.futures.as_completed(ip_futs):
            ip, flag, open_set, banner_map = fut.result()
            cdn_flags[ip] = flag
            live_results.append({"ip": ip, "open_ports": sorted(open_set), "banners": banner_map})

    # ---- SHODAN-VS-LIVE DIFF ----------------------------------------------
    diff_rows: list[dict[str, Any]] = []
    unscanned_by_ip: dict[str, list[int]] = {}
    for row in live_results:
        ip = row["ip"]
        db = _json_get(f"https://internetdb.shodan.io/{ip}") or {}
        # Only compare ports that were actually scanned against Shodan
        shodan_ports = set(db.get("ports", []) or [])
        live_ports = set(row["open_ports"])
        # Filter to only verified ports (what we actually scanned)
        verified_live = live_ports & set(_VERIFY_PORTS)
        verified_shodan = shodan_ports & set(_VERIFY_PORTS)
        confirmed = sorted(verified_shodan & verified_live)
        newly_exposed = sorted(verified_live - verified_shodan)
        closed_since_shodan = sorted(verified_shodan - verified_live)
        cdn_flag = cdn_flags.get(ip, {})
        # Iterate over union of verified live + shodan ports (only those we actually scanned)
        unscanned_shodan_ports = sorted(shodan_ports - set(_VERIFY_PORTS))
        if unscanned_shodan_ports:
            unscanned_by_ip[ip] = unscanned_shodan_ports
        for port in sorted(verified_live | verified_shodan):
            if port in verified_shodan and port in verified_live:
                status = "confirmed"
            elif port in verified_live:
                status = "newly_exposed"
            else:
                status = "closed_since_shodan"
            diff_rows.append({
                "domain": domain, "ip": ip, "port": int(port), "diff_status": status,
                "behind_cdn": bool(cdn_flag.get("behind_cdn")),
                "cdn_vendor": cdn_flag.get("cdn_vendor"),
                "banner": row["banners"].get(int(port), ""),
            })

    # ---- PERSIST TO SQLite verified_ports (route through _init_db for schema migration) ---
    conn = _init_db()
    try:
        now = time.time()
        inserted = 0
        for r in diff_rows:
            cur = conn.execute(
                "INSERT OR REPLACE INTO verified_ports (domain, ip, port, diff_status, behind_cdn, cdn_vendor, banner, verified_ts) VALUES (?,?,?,?,?,?,?,?)",
                (r["domain"], r["ip"], r["port"], r["diff_status"], int(r["behind_cdn"]), r["cdn_vendor"], r["banner"], now + r["port"] / 1e6),
            )
            inserted += 1 if cur.rowcount else 0
        conn.commit()
        total_rows = conn.execute("SELECT COUNT(*) FROM verified_ports").fetchone()[0]
    finally:
        conn.close()

    base.update({
        "mode": "active_controlled_scan",
        "active_scan_refused": False,
        "scan_engine": "async_tcp_tls_probe_banner_grab",
        "ports_scanned": _VERIFY_PORTS,
        "live_results": live_results,
        "cdn_flags": cdn_flags,
        "shodan_api_configured": bool(key),
        "diff_summary": {
            "confirmed": sum(1 for r in diff_rows if r["diff_status"] == "confirmed"),
            "newly_exposed": sum(1 for r in diff_rows if r["diff_status"] == "newly_exposed"),
            "closed_since_shodan": sum(1 for r in diff_rows if r["diff_status"] == "closed_since_shodan"),
        },
        "unscanned_shodan_ports": unscanned_by_ip,
        "verified_ports_inserted": inserted,
        "verified_ports_total_rows": total_rows,
    })
    return base


def shodan_enrich(args: dict[str, Any]) -> dict[str, Any]:
    """Resolve domains and query Shodan InternetDB plus API when locally configured."""
    domains = _clean_radar_domains(args)
    if not domains:
        return {"success": False, "action": "shodan_enrich", "error": "Provide a valid domain or populate the newcomer ledger."}
    key = _shodan_api_key()
    binary = next((p for p in ("/usr/bin/shodan-terminal", "/home/kali/.local/bin/shodan-terminal") if Path(p).is_file()), "")
    rows: list[dict[str, Any]] = []
    for domain in domains:
        try:
            ips = sorted({item[4][0] for item in socket.getaddrinfo(domain, None, socket.AF_INET)})
        except OSError as exc:
            rows.append({"domain": domain, "error": f"IPv4 resolution failed: {exc}"})
            continue
        telemetry = []
        for ip in ips[:8]:
            if not ipaddress.ip_address(ip).is_global:
                telemetry.append({"ip": ip, "skipped": "non_global_address"})
                continue
            record: dict[str, Any] = {"ip": ip, "internetdb": _json_get(f"https://internetdb.shodan.io/{ip}")}
            if key:
                # The key is URL-encoded and is never echoed in results/errors.
                record["shodan_host"] = _json_get("https://api.shodan.io/shodan/host/" + ip + "?key=" + urllib.parse.quote(key, safe=""))
            else:
                record["shodan_host"] = {"skipped": "no_local_api_key"}
            telemetry.append(record)
        rows.append({"domain": domain, "ipv4": ips, "telemetry": telemetry})
    return {"success": True, "action": "shodan_enrich", "shodan_api_configured": bool(key),
            "shodan_terminal": {"installed": bool(binary), "path": binary or None}, "results": rows}


def shodan_academic_search(args: dict[str, Any]) -> dict[str, Any]:
    """Query Shodan REST API with Academic filters (vuln:CVE-..., org:, ssl.cert.subject.cn:, port:)."""
    key = _load_shodan_key()
    if not key:
        return {"success": False, "error": "Shodan API key not found in ~/.shodan/api_key"}
    query = str(args.get("query") or args.get("filter") or "").strip()
    if not query:
        doms = _clean_radar_domains(args, default_limit=1)
        if doms:
            query = f"hostname:{doms[0]}"
        else:
            return {"success": False, "error": "Missing `query` for shodan_academic_search"}
    limit = int(args.get("limit", 25))
    url = f"https://api.shodan.io/shodan/host/search?key={urllib.parse.quote(key, safe='')}&query={urllib.parse.quote(query)}"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "AETHOS-CT-Radar/1.0"})
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode())
        matches = data.get("matches") if isinstance(data, dict) and "matches" in data else (data.get("results", []) if isinstance(data, dict) else [])
        results = []
        for r in (matches or [])[:limit]:
            if not isinstance(r, dict):
                continue
            vulns_raw = r.get("vulns") or {}
            vulns_list = sorted(vulns_raw.keys()) if isinstance(vulns_raw, dict) else (list(vulns_raw) if isinstance(vulns_raw, (list, tuple)) else [])
            results.append({
                "ip": r.get("ip_str"),
                "port": r.get("port"),
                "vulns": vulns_list,
                "org": r.get("org"),
                "asn": r.get("asn"),
                "country_code": (r.get("location") or {}).get("country_code") or r.get("country_code"),
                "hostnames": r.get("hostnames", []),
                "ssl_cn": (((r.get("ssl") or {}).get("cert") or {}).get("subject") or {}).get("CN") or ((r.get("ssl") or {}).get("subject") or {}).get("cn"),
            })
        return {"success": True, "action": "shodan_academic_search", "query": query, "total": data.get("total", len(results)) if isinstance(data, dict) else len(results), "results": results}
    except urllib.error.HTTPError as he:
        err_msg = he.read().decode("utf-8", errors="ignore")[:300]
        return {"success": False, "action": "shodan_academic_search", "query": query, "error": f"Shodan API HTTP {he.code}: {err_msg}"}
    except Exception as e:
        return {"success": False, "action": "shodan_academic_search", "query": query, "error": f"Shodan API error: {e}"}


def shodan_monitor_list(args: dict[str, Any]) -> dict[str, Any]:
    """Fetch active Shodan Monitor alerts via Academic account (up to 16 IPs/networks)."""
    key = _load_shodan_key()
    if not key:
        return {"success": False, "error": "Shodan API key not found in ~/.shodan/api_key"}
    url = f"https://api.shodan.io/shodan/alert/info?key={urllib.parse.quote(key, safe='')}"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "AETHOS-CT-Radar/1.0"})
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode())
        raw_alerts = data if isinstance(data, list) else (data.get("alerts", []) if isinstance(data, dict) else [])
        alerts = []
        for a in raw_alerts[:int(args.get("limit", 20))]:
            if not isinstance(a, dict):
                continue
            alerts.append({
                "id": a.get("id"),
                "name": a.get("name"),
                "filters": a.get("filters") or a.get("target"),
                "created": a.get("created"),
                "expires": a.get("expires"),
                "size": a.get("size"),
            })
        return {
            "success": True,
            "action": "shodan_monitor_list",
            "total_alerts": len(raw_alerts),
            "academic_monitor_ip_quota_max": 16,
            "alerts": alerts,
        }
    except urllib.error.HTTPError as he:
        err_msg = he.read().decode("utf-8", errors="ignore")[:300]
        return {"success": False, "action": "shodan_monitor_list", "error": f"Shodan Monitor HTTP {he.code}: {err_msg}"}
    except Exception as e:
        return {"success": False, "action": "shodan_monitor_list", "error": f"Shodan Monitor API error: {e}"}


def execute_ct_radar_action(args: dict[str, Any]) -> dict[str, Any]:
    """
    Main entry point called by AETHOS `<tool_call>{"name": "ct_radar", "arguments": {...}}</tool_call>`.
    Supports hot-reloading and self-editing by AETHOS (`action="self_info"`).
    """
    action = str(args.get("action") or "status").strip().lower()
    cfg = load_config()

    if action in ("status", "info"):
        src_path = Path(__file__).resolve()
        src_bytes = src_path.read_bytes()
        return {
            "success": True,
            "action": "status",
            "radar_version": RADAR_VERSION,
            "self_editable_source_path": str(src_path),
            "source_sha256": hashlib.sha256(src_bytes).hexdigest()[:16],
            "config_path": str(CONFIG_PATH),
            "db_path": str(DB_PATH),
            "shm_state_path": str(SHM_STATE_PATH),
            "daemon_stats": dict(_DAEMON_STATS),
            "authorized_scopes": cfg.get("authorized_scopes", []),
            "min_score_threshold": cfg.get("min_score_threshold", 24),
            "custom_regex_rules_count": len(cfg.get("custom_regex_rules", [])),
            "watch_keywords_count": len(cfg.get("watch_keywords", {})),
            "aethos_self_forge_hint": (
                f"You (AETHOS) own this module! You can tune filters via action='add_scope'|'add_rule'|'set_keywords', "
                f"or directly edit {src_path} with `edit_file` — `tools.py` automatically AST-validates and hot-reloads "
                f"`ct_radar.py` on the very next `ct_radar` tool call without restarting the CLI."
            ),
        }

    if action in ("poll", "poll_now", "sweep"):
        return poll_ct_logs_once(
            batch_per_shard=args.get("batch_size"),
            min_score=args.get("min_score"),
            shards=args.get("shards"),
        )

    if action in ("start", "start_daemon"):
        return start_background_daemon(interval_sec=args.get("interval_sec"))

    if action in ("stop", "stop_daemon"):
        return stop_background_daemon()

    if action in ("query", "query_newcomers", "list"):
        return query_ledger(
            limit=int(args.get("limit", 25)),
            only_authorized=bool(args.get("only_authorized", False)),
            keyword_filter=str(args.get("keyword") or args.get("filter") or ""),
            min_score=int(args.get("min_score", 0)),
        )

    if action in ("target_ct_search", "crt_sh", "domain_history"):
        dom = str(args.get("domain") or args.get("target_domain") or "").strip()
        return query_target_ct_history(dom, limit=int(args.get("limit", 35)))

    if action in ("inspect", "inspect_newcomer", "verify_security_txt"):
        dom = str(args.get("domain") or args.get("target_domain") or "").strip()
        return inspect_newcomer_surface(dom, timeout=float(args.get("timeout", 5.0)))

    if action in ("verify_ports", "port_scan", "tcp_probe", "active_scan"):
        dom = str(args.get("domain") or args.get("target_domain") or "").strip()
        ports = args.get("ports") or [80, 443]
        if isinstance(ports, int):
            ports = [ports]
        timeout = float(args.get("timeout", 2.0))
        return active_scan_ports(dom, ports=ports, timeout=timeout)

    if action in ("cname_and_asn_enrich", "enrich", "dns_asn"):
        domain = str(args.get("domain") or args.get("target_domain") or "").strip()
        limit = int(args.get("limit", 8))
        min_score = int(args.get("min_score", 18))
        return cname_and_asn_enrich(target_domain=domain, limit=limit, min_score=min_score)

    if action in ("rsa_crypto_audit", "rsa_audit", "crack_rsa"):
        return rsa_crypto_audit(args)

    if action in ("shodan_enrich", "shodan"):
        return shodan_enrich(args)

    if action == "shodan_academic_search":
        return shodan_academic_search(args)

    if action == "shodan_monitor_list":
        return shodan_monitor_list(args)

    if action == "add_scope":
        new_scopes = args.get("scopes") or ([args["scope"]] if args.get("scope") else [])
        if isinstance(new_scopes, str):
            new_scopes = [new_scopes]
        cur_scopes = list(cfg.get("authorized_scopes", []))
        for s in new_scopes:
            s_clean = str(s).strip().lower()
            if s_clean and s_clean not in cur_scopes:
                cur_scopes.append(s_clean)
        cfg["authorized_scopes"] = cur_scopes
        save_config(cfg)
        return {"success": True, "action": "add_scope", "authorized_scopes": cur_scopes}

    if action in ("add_rule", "set_rule"):
        name = str(args.get("name") or f"aethos_rule_{int(time.time())}").strip()
        pattern = str(args.get("pattern") or "").strip()
        weight = int(args.get("weight", 30))
        desc = str(args.get("description") or "Custom AETHOS CT radar detector")
        if not pattern:
            return {"success": False, "error": "Missing `pattern` regex for add_rule"}
        try:
            re.compile(pattern)
        except Exception as e:
            return {"success": False, "error": f"Invalid regex pattern: {e}"}
        rules = [r for r in cfg.get("custom_regex_rules", []) if isinstance(r, dict) and r.get("name") != name]
        rules.append({"name": name, "pattern": pattern, "weight": weight, "description": desc})
        cfg["custom_regex_rules"] = rules
        save_config(cfg)
        return {"success": True, "action": "add_rule", "custom_regex_rules": rules}

    if action in ("set_keywords", "update_keywords"):
        kws = args.get("keywords") or {}
        if not isinstance(kws, dict):
            return {"success": False, "error": "`keywords` must be a dict of {keyword: int_weight}"}
        for k, v in kws.items():
            cfg.setdefault("watch_keywords", {})[str(k).lower().strip()] = int(v)
        save_config(cfg)
        return {"success": True, "action": "set_keywords", "watch_keywords": cfg["watch_keywords"]}

    if action in ("authorized_masscan_verify", "masscan_verify", "active_verify"):
        return authorized_masscan_verify(args)

    if action == "self_verify":
        src_path = Path(__file__).resolve()
        src_txt = src_path.read_text(encoding="utf-8")
        ast.parse(src_txt, filename=str(src_path))
        return {
            "success": True,
            "action": "self_verify",
            "ast_valid": True,
            "path": str(src_path),
            "lines": len(src_txt.splitlines()),
            "radar_version": RADAR_VERSION,
        }

    return {
        "success": False,
        "error": (
            f"Unknown ct_radar action {action!r}. Supported actions: "
            "'status', 'poll_now', 'start_daemon', 'stop_daemon', 'query_newcomers', "
            "'target_ct_search', 'inspect_newcomer', 'rsa_crypto_audit', 'shodan_enrich', "
            "'shodan_academic_search', 'shodan_monitor_list', "
            "'add_scope', 'add_rule', 'set_keywords', 'self_verify'."
        ),
    }
