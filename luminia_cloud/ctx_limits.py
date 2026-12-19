"""Live context limits per model server. [PATCH 2026-12-18 16:19] (BY CLAUDE) #7

Asks each node for its own context size and slot count, so a bigger context, more slots or
another model needs no code change. Used by the :18090 proxy and by the CLI.
"""
from __future__ import annotations

import json
import re
import threading
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Iterable, NamedTuple, Optional

REFERENCE_CTX = 196_608  # the CLI's size settings were tuned at this context; scale() is relative to it
TYPICAL_CHARS_PER_TOKEN = 3.6  # measured on code 2026-12-18; only for estimates, fit() measures the real text
_OK_TTL_S, _FAIL_TTL_S, _TIMEOUT_S = 60.0, 30.0, 1.5
_FAMILY_RE = re.compile(r"\d+b")
_lock = threading.Lock()
_cache: dict[tuple[str, str], tuple[float, Optional["Limits"]]] = {}


class Limits(NamedTuple):
    ctx: int  # tokens available to one request (llama.cpp reports this per slot)
    slots: int

    @property
    def chars(self) -> int:
        """Rough prompt size in characters, leaving 1/8 of the context for the answer."""
        return int((self.ctx - self.ctx // 8) * TYPICAL_CHARS_PER_TOKEN)


def _get(url: str) -> dict[str, Any]:
    with urllib.request.urlopen(url, timeout=_TIMEOUT_S) as r:
        return json.loads(r.read().decode("utf-8", "replace"))


def _probe(url: str, family: str) -> Optional[Limits]:
    try:
        d = _get(f"{url}/props")
        return Limits(int(d["default_generation_settings"]["n_ctx"]), max(1, int(d.get("total_slots") or 1)))
    except Exception:
        pass
    try:  # routers: {"cfg4": {"alias": ..., "ctx": ...}, ...}
        cfgs = [c for k, c in _get(f"{url}/health").items() if k.startswith("cfg") and isinstance(c, dict) and c.get("ctx")]
        same = [c for c in cfgs if family and family in str(c.get("alias") or "").lower()]
        c = min(same or cfgs, key=lambda x: int(x["ctx"]))
        return Limits(int(c["ctx"]), max(1, int(c.get("slots") or c.get("np") or 1)))
    except Exception:
        return None


def node_limits(url: str, model: str = "") -> Optional[Limits]:
    """Limits of one node, or None when it does not answer or does not say."""
    url = url.rstrip("/")
    m = _FAMILY_RE.search(model.lower())
    key = (url, m.group(0) if m else "")
    now = time.monotonic()
    with _lock:
        hit = _cache.get(key)
    if hit and now - hit[0] < (_OK_TTL_S if hit[1] else _FAIL_TTL_S):
        return hit[1]
    lim = _probe(*key)
    with _lock:
        _cache[key] = (now, lim)
    return lim


_up_cache: dict[str, tuple[float, bool]] = {}


def is_up(url: str) -> bool:
    """[PATCH 2026-12-18 16:22] (BY CLAUDE) #10: does the node answer /health right now? Remembered for 10 seconds."""
    now = time.monotonic()
    with _lock:
        hit = _up_cache.get(url)
    if hit and now - hit[0] < 10:
        return hit[1]
    try:
        with urllib.request.urlopen(f"{url.rstrip('/')}/health", timeout=_TIMEOUT_S) as r:
            up = r.status == 200
    except Exception:
        up = False
    with _lock:
        _up_cache[url] = (now, up)
    return up


def all_limits(urls: Iterable[str], model: str = "") -> dict[str, Optional[Limits]]:
    urls = list(dict.fromkeys(urls))
    if not urls:
        return {}
    with ThreadPoolExecutor(max_workers=len(urls)) as ex:
        return dict(zip(urls, ex.map(lambda u: node_limits(u, model), urls)))


def measured_chars_per_token(url: str, text: str, model: str = "") -> float:
    """Ask the node's own tokenizer about samples spread over the text (logs and hex are far denser than prose)."""
    n, parts = 3_000, 16
    step = len(text) // parts
    sample = text if len(text) <= n * parts else "".join(text[i * step : i * step + n] for i in range(parts))
    try:
        body = json.dumps({"content": sample, "model": model}).encode()
        req = urllib.request.Request(f"{url.rstrip('/')}/tokenize", body, {"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=5) as r:
            return len(sample) / max(1, len(json.loads(r.read())["tokens"]))
    except Exception:
        return 3.0  # a bit pessimistic, so an unknown tokenizer does not overflow


def prompt_budget_chars(url: str, text: str, max_tokens: int = 4096, model: str = "") -> Optional[int]:
    """Characters of this text that fit on the node; None = the node's limit is unknown."""
    lim = node_limits(url, model)
    if lim is None:
        return None
    room = int((lim.ctx - min(max_tokens, lim.ctx // 4)) * 0.96)
    if len(text) <= room:  # at least one character per token: fits for certain, no need to measure
        return room
    return int(room * measured_chars_per_token(url, text, model))


def scale(base_url: str, model: str) -> float:
    """How much larger/smaller the live context is than REFERENCE_CTX. Local proxy only; 1.0 when unknown."""
    if urllib.parse.urlsplit(base_url).hostname not in ("127.0.0.1", "localhost"):
        return 1.0
    url = f"{base_url.rstrip('/')}/limits?model={urllib.parse.quote(model)}"
    now = time.monotonic()
    with _lock:
        hit = _cache.get((url, "proxy"))
    if not hit or now - hit[0] >= _OK_TTL_S:
        try:
            with urllib.request.urlopen(url, timeout=4) as r:
                d = json.loads(r.read())
            lim = Limits(int(d["ctx"]), int(d["slots"])) if d.get("ctx") else None
        except Exception:
            lim = None
        hit = (now, lim)
        with _lock:
            _cache[(url, "proxy")] = hit
    return hit[1].ctx / REFERENCE_CTX if hit[1] else 1.0
