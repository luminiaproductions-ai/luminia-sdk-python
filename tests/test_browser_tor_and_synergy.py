"""
Browser / Tor / Robin OSINT tooling + Dual-A100 swarm synergy test-suite.

Covers (fully hermetic — no real network, Tor, Chromium or gateway is touched):
  * ``web_search``      — zero Wikipedia/GitHub/StackOverflow/HackerNews filler, engine routing,
                          ``use_tor`` SOCKS5 stream isolation, ``new_circuit`` rotation, result caching.
  * ``robin_search``    — ``search`` / ``scrape`` / ``new_circuit`` / ``investigate`` bridge contracts.
  * ``browser_action``  — ``status`` / ``tabs`` / ``goto`` / ``evaluate`` / ``cookies`` / ``screenshot``,
                          alias dispatch (``browser`` / ``chrome`` / ``playwright``), launch/Tor port
                          separation, closed-tab + CDP-restart recovery, orphan-process cleanup.
  * ``CommercialREPL``  — ``/browser`` and ``/web`` slash commands.
  * ``_format_tool_completion_summary`` — calm 1-line summaries for the OSINT/browser tools.
  * ``swarm_board``     — specialist subagent routing markers (Forge :18092 vs Shogun :18091),
                          real-time ``stream_chat`` thoughts and de-duplicated peer cross-pollination.
"""

from __future__ import annotations

import io
import json
import os
import socket
import subprocess
import sys
import types
from pathlib import Path
from typing import Any, Dict, List, Optional
from unittest.mock import MagicMock

import pytest

pytest.importorskip("rich")
pytest.importorskip("requests")
pytest.importorskip("bs4")
pytest.importorskip("lxml")

from rich.console import Console  # noqa: E402

GATEWAY_SRC = Path("/home/kali/Desktop/Luminia-AETHOS/symbiosis_unified_gateway.py")


# ---------------------------------------------------------------------------
# Shared fixtures / fakes
# ---------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def _hermetic_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Isolated HOME, no Pro search API keys, and NO real Tor ControlPort / SOCKS connections."""
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setenv("HOME", str(fake_home))
    for k in ("BRAVE_API_KEY", "TAVILY_API_KEY", "LUMINIA_CDP_URL", "LUMINIA_SWARM_TURBO_AUTO", "LUMINIA_STRICT_LOOP_GUARD"):
        monkeypatch.delenv(k, raising=False)

    def _no_socket(*_a: Any, **_k: Any) -> Any:
        raise ConnectionRefusedError("hermetic test: no real sockets")

    monkeypatch.setattr(socket, "create_connection", _no_socket)
    return fake_home


@pytest.fixture
def harness(tmp_path: Path) -> Any:
    from luminia_cloud.tools import CommercialToolHarness

    ws = tmp_path / "ws"
    ws.mkdir()
    return CommercialToolHarness(workspace_root=ws)


class _Resp:
    def __init__(self, text: str = "", status_code: int = 200) -> None:
        self.text = text
        self.status_code = status_code
        self.headers = {"Content-Type": "text/html"}
        self.url = ""


def _brave_html(n: int, prefix: str = "brave") -> str:
    items = "".join(
        f'<div class="snippet" data-type="web"><a href="https://{prefix}{i}.example.org/page">'
        f'<div class="title">{prefix.title()} Result {i}</div></a>'
        f'<div class="snippet-description">Organic snippet {i}</div></div>'
        for i in range(n)
    )
    return f"<html><body>{items}</body></html>"


def _startpage_html(n: int) -> str:
    items = "".join(
        f'<div class="w-gl__result"><a class="w-gl__result-title" href="https://sp{i}.example.net/">SP Result {i}</a>'
        f'<p class="w-gl__description">Startpage snippet {i}</p></div>'
        for i in range(n)
    )
    return f"<html><body>{items}</body></html>"


def _ddg_html(n: int) -> str:
    items = "".join(
        f'<div class="result"><a class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fddg{i}.example.com%2F">DDG Result {i}</a>'
        f'<a class="result__snippet">DDG snippet {i}</a></div>'
        for i in range(n)
    )
    return f"<html><body>{items}</body></html>"


class _NetRecorder:
    """Fake ``requests.get`` / ``requests.post`` routed by host, recording every call."""

    def __init__(self, brave: int = 0, startpage: int = 0, ddg: int = 0) -> None:
        self.calls: List[Dict[str, Any]] = []
        self.counts = {"brave": brave, "startpage": startpage, "ddg": ddg}

    def _route(self, method: str, url: str, **kw: Any) -> _Resp:
        self.calls.append({"method": method, "url": url, "proxies": kw.get("proxies")})
        if "search.brave.com" in url:
            return _Resp(_brave_html(self.counts["brave"]))
        if "startpage.com" in url:
            return _Resp(_startpage_html(self.counts["startpage"]))
        if "duckduckgo.com" in url:
            return _Resp(_ddg_html(self.counts["ddg"]))
        return _Resp("", 404)

    def get(self, url: str, **kw: Any) -> _Resp:
        return self._route("GET", url, **kw)

    def post(self, url: str, **kw: Any) -> _Resp:
        return self._route("POST", url, **kw)

    def hosts(self) -> List[str]:
        return [c["url"] for c in self.calls]


def _install_net(monkeypatch: pytest.MonkeyPatch, rec: _NetRecorder) -> None:
    import requests

    monkeypatch.setattr(requests, "get", rec.get)
    monkeypatch.setattr(requests, "post", rec.post)


def _block_playwright(monkeypatch: pytest.MonkeyPatch) -> List[str]:
    """Make the headless-Chromium fallback deterministic: it is attempted, but yields nothing."""
    attempts: List[str] = []
    mod = types.ModuleType("playwright.sync_api")

    def _sync_playwright() -> Any:
        attempts.append("launch")
        raise RuntimeError("hermetic: no chromium")

    mod.sync_playwright = _sync_playwright  # type: ignore[attr-defined]
    parent = types.ModuleType("playwright")
    parent.sync_api = mod  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "playwright", parent)
    monkeypatch.setitem(sys.modules, "playwright.sync_api", mod)
    return attempts


# ---------------------------------------------------------------------------
# 1. web_search
# ---------------------------------------------------------------------------

def test_web_search_has_zero_hardcoded_wiki_github_so_hn_filler(harness: Any, monkeypatch: pytest.MonkeyPatch):
    import inspect

    src = inspect.getsource(type(harness).web_search).lower()
    for banned in (
        "wikipedia.org", "api.github.com", "github.com/search", "api.stackexchange.com",
        "stackoverflow.com", "hn.algolia.com", "news.ycombinator.com",
    ):
        assert banned not in src, f"web_search still contains hard-coded filler source: {banned}"

    # Behavioural proof: when every organic engine is empty, we get an honest failure — no filler hits.
    rec = _NetRecorder()
    _install_net(monkeypatch, rec)
    pw_attempts = _block_playwright(monkeypatch)
    res = harness.web_search("zero filler probe", max_results=5)
    assert res["success"] is False
    assert res["results"] == [] and res["count"] == 0
    assert "No organic web results" in res["error"]
    assert pw_attempts, "headless Chromium last-resort fallback should have been attempted"
    joined = " ".join(rec.hosts()).lower()
    for banned in ("wikipedia", "github", "stackexchange", "stackoverflow", "algolia", "ycombinator"):
        assert banned not in joined


def test_web_search_auto_clearnet_brave_first_and_dedup(harness: Any, monkeypatch: pytest.MonkeyPatch):
    rec = _NetRecorder(brave=6, ddg=6, startpage=6)
    _install_net(monkeypatch, rec)
    _block_playwright(monkeypatch)
    res = harness.web_search("rust async runtimes", max_results=5)
    assert res["success"] is True
    assert res["count"] == 5
    assert res["source"] == "brave_html"
    assert res["via_tor"] is False and "tor_circuit_id" not in res
    assert all(r["url"].startswith("https://brave") for r in res["results"])
    assert len({r["url"] for r in res["results"]}) == 5
    # Brave satisfied the quota -> no further engines hit.
    assert all("search.brave.com" in u for u in rec.hosts())


@pytest.mark.parametrize(
    "engine,expect_host,expect_src",
    [
        ("ddg", "duckduckgo.com", "duckduckgo_html"),
        ("duckduckgo", "duckduckgo.com", "duckduckgo_html"),
        ("startpage", "startpage.com", "startpage_html"),
        ("brave", "search.brave.com", "brave_html"),
    ],
)
def test_web_search_explicit_engine_routing(harness: Any, monkeypatch: pytest.MonkeyPatch, engine: str, expect_host: str, expect_src: str):
    rec = _NetRecorder(brave=3, startpage=3, ddg=3)
    _install_net(monkeypatch, rec)
    _block_playwright(monkeypatch)
    res = harness.web_search("engine routing", max_results=3, engine=engine)
    assert res["success"] is True, res
    assert res["source"] == expect_src
    assert rec.hosts() and all(expect_host in u for u in rec.hosts()), rec.hosts()


def test_web_search_use_tor_routes_everything_over_isolated_socks5(harness: Any, monkeypatch: pytest.MonkeyPatch):
    rec = _NetRecorder(startpage=4, brave=4)
    _install_net(monkeypatch, rec)
    _block_playwright(monkeypatch)
    res = harness.web_search("tor isolated query", max_results=4, use_tor="true")  # string bool coercion
    assert res["success"] is True
    assert res["via_tor"] is True
    assert res["tor_circuit_id"].startswith("wsearch_")
    assert res["source"].startswith("startpage_tor")
    for call in rec.calls:
        prox = call["proxies"] or {}
        assert prox.get("https", "").startswith("socks5h://") and prox["https"].endswith("@127.0.0.1:9050"), call


def test_web_search_engine_tor_alias_forces_tor(harness: Any, monkeypatch: pytest.MonkeyPatch):
    rec = _NetRecorder(startpage=3)
    _install_net(monkeypatch, rec)
    _block_playwright(monkeypatch)
    res = harness.web_search("alias", max_results=3, engine="tor")
    assert res["via_tor"] is True and res["success"] is True
    assert all((c["proxies"] or {}).get("https", "").startswith("socks5h://") for c in rec.calls)


def test_web_search_new_circuit_rotates_identity_and_bypasses_cache(harness: Any, monkeypatch: pytest.MonkeyPatch):
    rec = _NetRecorder(startpage=3)
    _install_net(monkeypatch, rec)
    _block_playwright(monkeypatch)
    r1 = harness.web_search("rotate me", max_results=3, use_tor=True)
    calls_after_first = len(rec.calls)
    r2 = harness.web_search("rotate me", max_results=3, use_tor=True, new_circuit=True)
    r3 = harness.web_search("rotate me", max_results=3, use_tor=True, new_circuit="yes")
    assert r1["success"] and r2["success"] and r3["success"]
    assert not r2.get("cached") and not r3.get("cached")
    assert len(rec.calls) > calls_after_first, "new_circuit must bypass the cache and hit the network"
    assert len({r1["tor_circuit_id"], r2["tor_circuit_id"], r3["tor_circuit_id"]}) == 3
    # Different SOCKS usernames == different Tor stream-isolation circuits.
    socks_users = {c["proxies"]["https"].split("@")[0] for c in rec.calls if c["proxies"]}
    assert len(socks_users) >= 3


def test_web_search_cache_hit_is_isolated_copy(harness: Any, monkeypatch: pytest.MonkeyPatch):
    rec = _NetRecorder(brave=5)
    _install_net(monkeypatch, rec)
    _block_playwright(monkeypatch)
    first = harness.web_search("Cache Probe", max_results=5)
    n_calls = len(rec.calls)
    first["results"][0]["title"] = "MUTATED BY CALLER"
    first["results"].clear()
    second = harness.web_search("  cache probe  ", max_results=5)  # normalised key (case/whitespace)
    assert second["cached"] is True
    assert len(rec.calls) == n_calls, "cache hit must not touch the network"
    assert second["count"] == 5 and len(second["results"]) == 5
    assert second["results"][0]["title"] != "MUTATED BY CALLER"
    # Tor and clearnet results never share a cache slot.
    tor_res = harness.web_search("cache probe", max_results=5, use_tor=True)
    assert not tor_res.get("cached")


def test_web_search_bad_args_never_raise(harness: Any, monkeypatch: pytest.MonkeyPatch):
    rec = _NetRecorder(brave=2)
    _install_net(monkeypatch, rec)
    _block_playwright(monkeypatch)
    assert harness.web_search("")["success"] is False
    res = harness.web_search("garbage limit", max_results="lots")
    assert res["success"] is True and res["count"] == 2
    via_dispatch = harness.execute_tool("web_search", {"query": "x", "max_results": "NaN-ish", "bogus_kw": 1})
    assert isinstance(via_dispatch, dict) and "success" in via_dispatch


# ---------------------------------------------------------------------------
# 2. robin_search
# ---------------------------------------------------------------------------

class _RunRecorder:
    def __init__(self, payload: Dict[str, Any], noise: str = "", stderr: str = "") -> None:
        self.payload = payload
        self.noise = noise
        self.stderr = stderr
        self.cmds: List[List[str]] = []
        self.timeouts: List[Any] = []

    def __call__(self, cmd: List[str], **kw: Any) -> subprocess.CompletedProcess:
        self.cmds.append(list(cmd))
        self.timeouts.append(kw.get("timeout"))
        out = (self.noise + "\n" if self.noise else "") + json.dumps(self.payload) + "\n"
        if self.noise:
            out += "WARNING: trailing log noise after JSON\n"
        return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr=self.stderr)


def _install_run(monkeypatch: pytest.MonkeyPatch, rec: _RunRecorder) -> None:
    import luminia_cloud.tools as tools_mod

    monkeypatch.setattr(tools_mod.subprocess, "run", rec)


def test_robin_search_search_action(harness: Any, monkeypatch: pytest.MonkeyPatch):
    rec = _RunRecorder({
        "ok": True, "count": 2, "total_found": 9, "engines_queried": 16, "engines_answered": 11,
        "results": [{"title": "a", "url": "http://abc.onion"}, {"title": "b", "url": "http://def.onion"}],
    }, noise="[robin] booting")
    _install_run(monkeypatch, rec)
    res = harness.robin_search(query="ransomware leak site", max_results="7", new_circuit="true")
    assert res["success"] is True and res["action"] == "search"
    assert res["count"] == 2 and res["engines_answered"] == 11
    cmd = rec.cmds[-1]
    assert cmd[2] == "search" and "--query" in cmd and "ransomware leak site" in cmd
    assert cmd[cmd.index("--max-results") + 1] == "7"
    assert cmd[cmd.index("--threads") + 1] == "16"
    assert "--new-circuit" in cmd
    assert rec.timeouts[-1] == 65


def test_robin_search_investigate_action_and_alias(harness: Any, monkeypatch: pytest.MonkeyPatch):
    rec = _RunRecorder({"ok": True, "summary": "TL;DR", "pivots": ["p1"], "results": [], "scraped_count": 3})
    _install_run(monkeypatch, rec)
    res = harness.robin_search(query="actor X", action="investigate")
    assert res["success"] and res["action"] == "investigate"
    assert res["summary"] == "TL;DR" and res["pivots"] == ["p1"] and res["scraped_count"] == 3
    assert rec.cmds[-1][2] == "investigate" and rec.timeouts[-1] == 90
    via_alias = harness.execute_tool("robin_investigate", {"query": "actor Y"})
    assert via_alias["action"] == "investigate" and rec.cmds[-1][2] == "investigate"


def test_robin_search_scrape_action(harness: Any, monkeypatch: pytest.MonkeyPatch):
    rec = _RunRecorder({"ok": True, "count": 2, "pages": [{"url": "u1"}, {"url": "u2"}], "circuit": {"circuit_id": "c"}})
    _install_run(monkeypatch, rec)
    res = harness.robin_search(action="scrape", url="http://abc.onion", urls=["http://def.onion", " "], new_circuit=True)
    assert res["success"] and res["action"] == "scrape" and res["count"] == 2
    cmd = rec.cmds[-1]
    assert cmd[2] == "scrape" and cmd[cmd.index("--url") + 1] == "http://abc.onion"
    assert "--urls" in cmd and "http://def.onion" in cmd and " " not in cmd
    assert "--allow-clearweb" in cmd and "--new-circuit" in cmd
    # URL in query is accepted as target; no URL at all is a clean error.
    harness.robin_search(action="scrape", query="https://example.org")
    assert rec.cmds[-1][rec.cmds[-1].index("--url") + 1] == "https://example.org"
    assert harness.robin_search(action="scrape")["success"] is False


def test_robin_search_new_circuit_action(harness: Any, monkeypatch: pytest.MonkeyPatch):
    rec = _RunRecorder({"ok": True, "circuit_id": "robin_x", "tor_exit_ip": "185.220.101.7", "control_port_newnym": True})
    _install_run(monkeypatch, rec)
    before = getattr(harness, "_tor_circuit_id", "")
    res = harness.robin_search(action="new_circuit")
    assert res["success"] and res["action"] == "new_circuit"
    assert res["tor_exit_ip"] == "185.220.101.7" and res["control_port_newnym"] is True
    cmd = rec.cmds[-1]
    assert cmd[2] == "circuit" and cmd[cmd.index("--tag") + 1].startswith("robin_")
    assert harness._tor_circuit_id != before


def test_robin_search_failures_are_clean(harness: Any, monkeypatch: pytest.MonkeyPatch):
    assert harness.robin_search(query="")["success"] is False
    rec = _RunRecorder({"ok": False, "error": "all engines down"})
    _install_run(monkeypatch, rec)
    res = harness.robin_search(query="x")
    assert res["success"] is False and "all engines down" in res["error"]

    import luminia_cloud.tools as tools_mod

    def _garbage(cmd: List[str], **kw: Any) -> subprocess.CompletedProcess:
        return subprocess.CompletedProcess(cmd, 1, stdout="not json at all", stderr="Traceback: boom")

    monkeypatch.setattr(tools_mod.subprocess, "run", _garbage)
    res2 = harness.robin_search(action="new_circuit")
    assert res2["success"] is False and "boom" in res2["error"]

    def _timeout(cmd: List[str], **kw: Any) -> Any:
        raise subprocess.TimeoutExpired(cmd, kw.get("timeout", 1))

    monkeypatch.setattr(tools_mod.subprocess, "run", _timeout)
    res3 = harness.robin_search(query="slow")
    assert res3["success"] is False and "failed" in res3["error"].lower()


# ---------------------------------------------------------------------------
# 3. browser_action (fake CDP + fake Playwright)
# ---------------------------------------------------------------------------

_PAGE_HTML = (
    "<html><head><title>Fake Tab</title></head><body><main><h1>Hello CDP</h1>"
    "<a href='/next'>next</a><input id='q' name='q' placeholder='Search'/>"
    "<button>Go</button><script>var x=1;</script></main></body></html>"
)


class _FakePage:
    def __init__(self, url: str = "https://start.example/", closed: bool = False) -> None:
        self.url = url
        self._closed = closed
        self.goto_calls: List[str] = []
        self.evaluated: List[str] = []
        self.eval_result: Any = 42

    def is_closed(self) -> bool:
        return self._closed

    def title(self) -> str:
        return "Fake Tab"

    def content(self) -> str:
        return _PAGE_HTML

    def goto(self, url: str, **kw: Any) -> Any:
        self.goto_calls.append(url)
        self.url = url
        resp = MagicMock()
        resp.status = 200
        return resp

    def wait_for_timeout(self, ms: int) -> None:
        return None

    def evaluate(self, code: str) -> Any:
        self.evaluated.append(code)
        return self.eval_result

    def screenshot(self, path: str, **kw: Any) -> None:
        Path(path).write_bytes(b"\x89PNG\r\n\x1a\nfake")

    def bring_to_front(self) -> None:
        return None


class _FakeCtx:
    def __init__(self, pages: List[_FakePage]) -> None:
        self.pages = pages
        self.cookie_urls: List[Any] = []

    def new_page(self) -> _FakePage:
        p = _FakePage("about:blank")
        self.pages.append(p)
        return p

    def cookies(self, urls: Any = None) -> List[Dict[str, Any]]:
        self.cookie_urls.append(urls)
        return [
            {"name": "session", "value": "SUPER-SECRET-TOKEN", "domain": ".example", "path": "/", "httpOnly": True, "secure": True, "sameSite": "Lax"},
            {"name": "empty", "value": "", "domain": ".example", "path": "/", "httpOnly": False, "secure": False, "sameSite": "None"},
        ]


class _FakeCDP:
    """Fake ``playwright.sync_api`` module with a controllable CDP browser."""

    def __init__(self, pages: Optional[List[_FakePage]] = None, fail_connects: int = 0) -> None:
        self.ctx = _FakeCtx(pages if pages is not None else [_FakePage()])
        self.connect_urls: List[str] = []
        self.fail_connects = fail_connects
        self.exits = 0

    def install(self, monkeypatch: pytest.MonkeyPatch) -> None:
        outer = self

        class _Chromium:
            def connect_over_cdp(self, url: str, timeout: int = 0) -> Any:
                outer.connect_urls.append(url)
                if outer.fail_connects > 0:
                    outer.fail_connects -= 1
                    raise RuntimeError("WebSocket error: connect ECONNREFUSED (CDP restarting)")
                br = MagicMock()
                br.contexts = [outer.ctx]
                return br

        class _PW:
            chromium = _Chromium()

            def __enter__(self) -> Any:
                return self

            def __exit__(self, *a: Any) -> None:
                outer.exits += 1

        mod = types.ModuleType("playwright.sync_api")
        mod.sync_playwright = lambda: _PW()  # type: ignore[attr-defined]
        parent = types.ModuleType("playwright")
        parent.sync_api = mod  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "playwright", parent)
        monkeypatch.setitem(sys.modules, "playwright.sync_api", mod)


def _cdp_alive(monkeypatch: pytest.MonkeyPatch, harness: Any, ports_alive: tuple = (9222,)) -> List[int]:
    probed: List[int] = []

    def _probe(port: int = 9222) -> Optional[Dict[str, Any]]:
        probed.append(port)
        if port in ports_alive:
            return {"cdp_url": f"http://127.0.0.1:{port}", "browser": "Chromium/140", "ws_endpoint": "ws://x", "tabs": [{"type": "page", "title": "T0", "url": "https://t0.example/"}]}
        return None

    monkeypatch.setattr(harness, "_probe_cdp_endpoint", _probe)
    return probed


def test_browser_status_reports_cdp_profile_and_tor(harness: Any, monkeypatch: pytest.MonkeyPatch):
    _cdp_alive(monkeypatch, harness, ports_alive=(9222,))
    monkeypatch.setattr(harness, "_detect_operator_chrome_profile", lambda: Path("/fake/.config/chromium"))
    res = harness.browser_action(action="status")
    assert res["success"] and res["action"] == "status"
    assert res["cdp_connected"] is True and res["cdp_endpoint"] == "http://127.0.0.1:9222"
    assert res["open_tabs"] == [{"index": 0, "title": "T0", "url": "https://t0.example/"}]
    assert res["operator_chrome_profile"] == "/fake/.config/chromium"
    assert res["tor_socks5_9050"] is False  # hermetic: sockets refused
    assert res["cdp_tor_connected"] is False


def test_browser_tabs_goto_evaluate_cookies_screenshot(harness: Any, monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    _cdp_alive(monkeypatch, harness)
    cdp = _FakeCDP(pages=[_FakePage("https://a.example/"), _FakePage("https://b.example/")])
    cdp.install(monkeypatch)

    tabs = harness.browser_action(action="tabs")
    assert tabs["success"] and tabs["count"] == 2 and tabs["tabs"][1]["url"] == "https://b.example/"

    goto = harness.browser_action(action="goto", url="news.example/today", tab_index=1)
    assert goto["success"] and goto["action"] == "goto" and goto["status_code"] == 200
    assert goto["url"] == "https://news.example/today", "scheme must be auto-prefixed"
    assert goto["tab_index"] == 1 and goto["title"] == "Fake Tab"
    assert "Hello CDP" in goto["content"] and "var x" not in goto["content"]
    assert any(l["url"] == "https://news.example/next" for l in goto["links"])
    assert any(c["selector_hint"] == "#q" for c in goto["interactive_controls"])

    ev = harness.browser_action(action="evaluate", script="document.title")
    assert ev["success"] and ev["result"] == 42 and ev["truncated"] is False
    assert cdp.ctx.pages[0].evaluated == ["document.title"]
    assert harness.browser_action(action="evaluate")["success"] is False

    ck = harness.browser_action(action="cookies")
    assert ck["success"] and ck["count"] == 2
    assert "SUPER-SECRET-TOKEN" not in json.dumps(ck), "raw cookie values must never be returned"
    assert ck["cookies"][0] == {"name": "session", "domain": ".example", "path": "/", "httpOnly": True, "secure": True, "sameSite": "Lax", "has_value": True}
    assert ck["cookies"][1]["has_value"] is False

    shot = harness.browser_action(action="screenshot")
    assert shot["success"] and shot["bytes"] > 0
    shot_p = Path(shot["path"])
    assert shot_p.is_file() and shot_p.parent.name == "artifacts"
    assert str(shot_p).startswith(str(Path.home() / ".luminia" / "brain")), "screenshots belong in the Session Brain artifacts dir"
    custom = harness.browser_action(action="screenshot", path="shots/tab.png")
    assert Path(custom["path"]) == (harness.workspace_root / "shots" / "tab.png").resolve()
    assert cdp.exits >= 6, "every call must tear down its Playwright driver (no leaked connections)"


def test_browser_evaluate_large_result_is_capped(harness: Any, monkeypatch: pytest.MonkeyPatch):
    _cdp_alive(monkeypatch, harness)
    page = _FakePage()
    page.eval_result = "A" * 200_000
    _FakeCDP(pages=[page]).install(monkeypatch)
    ev = harness.browser_action(action="js", code="'A'.repeat(200000)", max_chars=5000)
    assert ev["success"] and ev["truncated"] is True
    assert isinstance(ev["result"], str) and len(ev["result"]) <= 5000 + len("...[truncated]")


@pytest.mark.parametrize("alias", ["browser", "chrome", "playwright", "cdp_browser", "pocket_browser", "browser_action"])
def test_browser_alias_dispatch(harness: Any, monkeypatch: pytest.MonkeyPatch, alias: str):
    _cdp_alive(monkeypatch, harness)
    cdp = _FakeCDP()
    cdp.install(monkeypatch)
    st = harness.execute_tool(alias, {"action": "status"})
    assert st["success"] and st["action"] == "status"
    # Parameter aliases: href -> url, js -> script, css -> selector; unknown kwargs are tolerated.
    g = harness.execute_tool(alias, {"action": "open", "href": "https://alias.example/", "css": "h1", "junk": True})
    assert g["success"] and g["url"] == "https://alias.example/" and g["content"].strip() == "Hello CDP"
    e = harness.execute_tool(alias, {"action": "eval", "js": "1+1"})
    assert e["success"] and cdp.ctx.pages[0].evaluated[-1] == "1+1"


def test_browser_bad_numeric_args_do_not_crash(harness: Any, monkeypatch: pytest.MonkeyPatch):
    _cdp_alive(monkeypatch, harness)
    _FakeCDP().install(monkeypatch)
    res = harness.execute_tool("browser", {"action": "tabs", "tab_index": "first", "wait_ms": "soon", "max_chars": "max"})
    assert res["success"] is True


def test_browser_closed_tab_and_cdp_restart_recovery(harness: Any, monkeypatch: pytest.MonkeyPatch):
    _cdp_alive(monkeypatch, harness)
    cdp = _FakeCDP(pages=[_FakePage("https://gone.example/", closed=True)], fail_connects=1)
    cdp.install(monkeypatch)
    res = harness.browser_action(action="goto", url="https://fresh.example/")
    assert res["success"], res
    assert len(cdp.connect_urls) == 2, "stale CDP connect must be retried exactly once after re-probe"
    assert len(cdp.ctx.pages) == 2 and cdp.ctx.pages[1].goto_calls == ["https://fresh.example/"]
    assert res["tab_index"] == 1

    dead = _FakeCDP(fail_connects=5)
    dead.install(monkeypatch)
    err = harness.browser_action(action="tabs")
    assert err["success"] is False and "browser_action failed" in err["error"]


def test_browser_launch_headless_sentinel_and_tor_port_split(harness: Any, monkeypatch: pytest.MonkeyPatch):
    calls: List[Dict[str, Any]] = []

    def _ensure(port: int = 9222, headless: bool = False, use_tor: bool = False, sync_profile: bool = True) -> Dict[str, Any]:
        calls.append({"port": port, "headless": headless, "use_tor": use_tor, "sync_profile": sync_profile})
        return {"success": True, "cdp_url": f"http://127.0.0.1:{port}"}

    monkeypatch.setattr(harness, "_ensure_cdp_chromium", _ensure)
    harness.browser_action(action="launch")
    harness.browser_action(action="launch", headless=True)
    harness.browser_action(action="launch", headless="false")
    harness.browser_action(action="launch_attached", headless=True)
    harness.browser_action(action="launch", use_tor=True)
    assert calls[0] == {"port": 9222, "headless": False, "use_tor": False, "sync_profile": True}
    assert calls[1]["headless"] is True, "explicit headless=True must be honoured on launch"
    assert calls[2]["headless"] is False
    assert calls[3]["headless"] is False, "launch_attached is always a visible window"
    assert calls[4] == {"port": 9223, "headless": False, "use_tor": True, "sync_profile": False}, (
        "Tor browser must use its own CDP port + clean profile (never the operator-session browser)"
    )

    # Non-launch actions auto-start headless by default, and Tor actions go to :9223.
    calls.clear()
    _cdp_alive(monkeypatch, harness, ports_alive=())
    monkeypatch.setattr(harness, "_ensure_cdp_chromium", lambda **kw: calls.append(kw) or {"success": False, "error": "nope"})
    assert harness.browser_action(action="tabs")["success"] is False
    assert harness.browser_action(action="goto", url="x.onion", use_tor=True)["success"] is False
    assert calls[0]["port"] == 9222 and calls[0]["headless"] is True and calls[0]["sync_profile"] is True
    assert calls[1]["port"] == 9223 and calls[1]["use_tor"] is True and calls[1]["sync_profile"] is False


def test_browser_close_kills_both_cdp_profiles_and_new_circuit(harness: Any, monkeypatch: pytest.MonkeyPatch):
    killed: List[List[str]] = []
    real_run = subprocess.run

    def _run(cmd: Any, **kw: Any) -> Any:
        if isinstance(cmd, list) and cmd and cmd[0] == "pkill":
            killed.append(cmd)
            return subprocess.CompletedProcess(cmd, 1, "", "")
        if isinstance(cmd, list) and len(cmd) > 2 and cmd[2] == "circuit":
            return subprocess.CompletedProcess(cmd, 0, json.dumps({"ok": True, "circuit_id": cmd[-1], "tor_exit_ip": "1.2.3.4"}), "")
        return real_run(cmd, **kw)

    monkeypatch.setattr(subprocess, "run", _run)
    res = harness.browser_action(action="close")
    assert res["success"] and res["action"] == "close"
    patterns = {c[-1] for c in killed}
    assert patterns == {"luminia_cdp_profile_9222", "luminia_cdp_profile_9223"}

    rot = harness.browser_action(action="new_circuit")
    assert rot["success"] and rot["action"] == "new_circuit" and rot["tor_exit_ip"] == "1.2.3.4"


def test_ensure_cdp_never_leaks_orphan_chromium_and_locks_down_origins(harness: Any, monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    import shutil

    import luminia_cloud.tools as tools_mod

    popen_cmds: List[List[str]] = []

    class _Proc:
        returncode = None

        def __init__(self) -> None:
            self.terminated = False

        def poll(self) -> Any:
            return None

        def terminate(self) -> None:
            self.terminated = True

        def wait(self, timeout: Any = None) -> int:
            return 0

        def kill(self) -> None:
            pass

    procs: List[_Proc] = []

    def _popen(cmd: List[str], **kw: Any) -> _Proc:
        popen_cmds.append(cmd)
        p = _Proc()
        procs.append(p)
        return p

    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/chromium" if name == "chromium" else None)
    monkeypatch.setattr(tools_mod.subprocess, "Popen", _popen)
    monkeypatch.setattr(tools_mod.time, "sleep", lambda s: None)
    monkeypatch.setattr(harness, "_probe_cdp_endpoint", lambda port=9222: None)
    monkeypatch.setattr(harness, "_detect_operator_chrome_profile", lambda: None)

    res = harness._ensure_cdp_chromium(port=9399, headless=True)
    assert res["success"] is False and "did not respond" in res["error"]
    assert procs and procs[0].terminated, "half-started Chromium must be terminated (no orphan holding the profile lock)"
    cmd = popen_cmds[0]
    assert "--remote-debugging-port=9399" in cmd and "--headless=new" in cmd
    assert "--remote-allow-origins=*" not in cmd, "wildcard CDP origins let any web page drive the logged-in browser"
    assert any(a.startswith("--remote-allow-origins=http://127.0.0.1:9399") for a in cmd)

    class _DeadProc(_Proc):
        returncode = 21

        def poll(self) -> Any:
            return 21

    monkeypatch.setattr(tools_mod.subprocess, "Popen", lambda cmd, **kw: _DeadProc())
    early = harness._ensure_cdp_chromium(port=9399, headless=True)
    assert early["success"] is False and "exited early" in early["error"]


def test_profile_snapshot_skips_saved_passwords_and_is_private(harness: Any, tmp_path: Path):
    src = tmp_path / "src_profile"
    (src / "Default" / "Local Storage" / "leveldb").mkdir(parents=True)
    (src / "Local State").write_text("{}")
    (src / "Default" / "Cookies").write_bytes(b"cookie-db")
    (src / "Default" / "Login Data").write_bytes(b"saved-passwords")
    (src / "Default" / "Preferences").write_text("{}")
    (src / "Default" / "Local Storage" / "leveldb" / "000001.log").write_bytes(b"ls")
    dst = tmp_path / "cdp_profile"
    dst.mkdir()
    (dst / "SingletonLock").symlink_to("/nonexistent-host-12345")

    out = harness._sync_chrome_profile_snapshot(src, dst)
    assert out == dst
    assert (dst / "Default" / "Cookies").read_bytes() == b"cookie-db"
    assert (dst / "Default" / "Local Storage" / "leveldb" / "000001.log").is_file()
    assert (dst / "Local State").is_file()
    assert not (dst / "Default" / "Login Data").exists(), "saved passwords must never be copied into the CDP profile"
    assert not (dst / "SingletonLock").is_symlink(), "stale Chromium singleton locks must be cleared"
    assert (os.stat(dst).st_mode & 0o777) == 0o700


# ---------------------------------------------------------------------------
# 4. CLI: /browser + /web slash commands and 1-line tool summaries
# ---------------------------------------------------------------------------

def _record_console() -> Console:
    return Console(record=True, width=120, file=io.StringIO(), force_terminal=False, color_system=None)


def _bare_repl(harness_mock: Any) -> Any:
    from luminia_cloud.cli import CommercialREPL

    repl = CommercialREPL.__new__(CommercialREPL)
    repl.console = _record_console()
    repl.tui = MagicMock()
    repl.harness = harness_mock
    repl.session_id = None
    repl.history = []
    repl.resumed_info = None
    return repl


def test_slash_browser_subcommands():
    h = MagicMock()
    h.browser_action.side_effect = lambda **kw: {
        "status": {"success": True, "cdp_endpoint": "http://127.0.0.1:9222", "operator_chrome_profile": "/p", "open_tabs": [{}], "tor_socks5_9050": True, "tor_circuit_id": "c1"},
        "tabs": {"success": True, "tabs": [{"index": 0, "title": "Inbox", "url": "https://mail.example/"}]},
        "goto": {"success": True, "url": kw.get("url"), "title": "T", "content_length": 10},
        "close": {"success": True, "message": "Closed pocket CDP browser session."},
        "launch_attached": {"success": True, "cdp_url": "http://127.0.0.1:9223", "profile_dir": "/tmp/x"},
    }[kw["action"]]
    h.robin_search.return_value = {"success": True, "circuit_id": "robin_1", "tor_exit_ip": "9.9.9.9"}
    repl = _bare_repl(h)

    assert repl.handle_slash_command("/browser") is True
    assert h.browser_action.call_args.kwargs == {"action": "status"}
    assert "ONLINE" in str(repl.tui.render_info.call_args)

    assert repl.handle_slash_command("/browser tabs") is True
    assert "Inbox" in repl.console.export_text()

    assert repl.handle_slash_command("/browser launch --tor https://check.torproject.org") is True
    kw = h.browser_action.call_args.kwargs
    assert kw["action"] == "launch_attached" and kw["use_tor"] is True and kw["url"] == "https://check.torproject.org"
    assert kw["headless"] is False
    repl.tui.render_success.assert_called()

    assert repl.handle_slash_command("/chrome goto example.org") is True
    assert h.browser_action.call_args.kwargs == {"action": "goto", "url": "example.org"}

    assert repl.handle_slash_command("/cdp tor") is True
    h.robin_search.assert_called_with(action="new_circuit")
    assert "9.9.9.9" in str(repl.tui.render_success.call_args)

    assert repl.handle_slash_command("/browser close") is True
    assert h.browser_action.call_args.kwargs == {"action": "close"}


def test_slash_browser_tabs_error_is_surfaced():
    h = MagicMock()
    h.browser_action.return_value = {"success": False, "error": "Chromium/Chrome binary not found in PATH."}
    repl = _bare_repl(h)
    assert repl.handle_slash_command("/browser tabs") is True
    repl.tui.render_error.assert_called()
    assert "binary not found" in str(repl.tui.render_error.call_args)


@pytest.mark.parametrize(
    "line,query,tor,newc",
    [
        ("/web rust tokio", "rust tokio", False, False),
        ("/web --tor onion mirrors", "onion mirrors", True, False),
        ("/web onion mirrors --tor", "onion mirrors", True, False),
        ("/crawl --new-circuit exit ip", "exit ip", True, True),
    ],
)
def test_slash_web_flag_parsing(line: str, query: str, tor: bool, newc: bool):
    h = MagicMock()
    h.web_search.return_value = {"success": True, "source": "brave_html", "results": [{"title": "t", "url": "https://u.example/"}]}
    repl = _bare_repl(h)
    assert repl.handle_slash_command(line) is True
    h.web_search.assert_called_once_with(query=query, max_results=8, use_tor=tor, new_circuit=newc)


def test_slash_web_flags_without_query_show_usage():
    h = MagicMock()
    repl = _bare_repl(h)
    assert repl.handle_slash_command("/web --tor") is True
    h.web_search.assert_not_called()
    assert "Usage" in str(repl.tui.render_info.call_args)


def test_tool_completion_summaries_are_single_calm_lines():
    from luminia_cloud.cli import _format_tool_completion_summary as fmt

    cases = [
        ("web_search", {"query": "q"}, {"success": True, "source": "brave_html", "via_tor": False,
         "results": [{"url": "https://www.alpha.example/a"}, {"url": "https://beta.example/b"}, {"url": "https://alpha.example/c"}]},
         "3 result(s) via brave_html (alpha.example, beta.example)"),
        ("web_search", {}, {"source": "startpage_tor", "via_tor": True, "results": []}, "0 result(s) via startpage_tor [Tor]"),
        ("robin_search", {"query": "x"}, {"results": [{}, {}], "engines_answered": 9, "engines_queried": 16}, "2 DarkWeb/Tor result(s) (9/16 engines)"),
        ("robin_search", {"action": "scrape"}, {"action": "scrape", "count": 3}, "scraped 3 page(s) over Tor SOCKS5"),
        ("robin", {}, {"action": "new_circuit", "circuit_id": "robin_abc", "tor_exit_ip": "5.6.7.8"}, "new Tor circuit robin_abc · exit IP 5.6.7.8"),
        ("web_fetch", {"url": "u"}, {"status_code": 200, "engine": "tor_socks5", "content_length": 1234}, "HTTP 200 via tor_socks5 (1234 chars)"),
        ("browser_action", {"action": "tabs"}, {"action": "tabs", "count": 4}, "4 open tab(s)"),
        ("chrome", {}, {"action": "status", "cdp_connected": True, "open_tabs": [{}, {}], "tor_socks5_9050": False}, "CDP connected · 2 tab(s) · Tor=OFF"),
        ("playwright", {}, {"action": "screenshot", "path": "/x/y/browser_tab0_1.png"}, "saved screenshot to browser_tab0_1.png"),
        ("browser", {}, {"action": "goto", "title": "Example Domain", "url": "https://example.com/"}, "goto · Example Domain"),
    ]
    for name, args, res, expected in cases:
        out = fmt(name, args, res)
        assert out == expected, f"{name}: {out!r} != {expected!r}"
        assert "\n" not in out and "┃" not in out and "│" not in out, "summary must be one line without table chrome"


# ---------------------------------------------------------------------------
# 5. Swarm synergy: specialist routing, live streaming thoughts, peer cross-pollination
# ---------------------------------------------------------------------------

def _gateway_route(system_blob: str) -> str:
    """Mirror of the gateway's organ classifier (symbiosis_unified_gateway.py, ctx flags)."""
    is_coder = (
        "LuminiaCode Surgeon" in system_blob
        or "LuminiaCode Deep Vulnerability" in system_blob
        or "LuminiaCode Red-Team" in system_blob
        or any(tag in system_blob for tag in ("(ID: sub-coder-", "(ID: sub-zeroday-", "(ID: sub-auditor-", "(ID: auditor-", "(ID: coder-", "(ID: zeroday-"))
    )
    is_sub = (
        "(ID: sub-" in system_blob
        or "LuminiaCode Explorer" in system_blob
        or "LuminiaCode Independent Verifier" in system_blob
        or "LuminiaCode Architect" in system_blob
    ) and not is_coder
    if is_coder:
        return "forge-18092"
    if is_sub:
        return "shogun-18091"
    return "main"


def test_gateway_routing_markers_still_present_in_gateway_source():
    if not GATEWAY_SRC.is_file():
        pytest.skip("gateway source not present on this host")
    src = GATEWAY_SRC.read_text(encoding="utf-8", errors="replace")
    for marker in ("LuminiaCode Surgeon", "LuminiaCode Deep Vulnerability", "LuminiaCode Red-Team",
                   "LuminiaCode Explorer", "LuminiaCode Independent Verifier", "LuminiaCode Architect",
                   "(ID: sub-coder-", "(ID: sub-"):
        assert marker in src, f"gateway routing marker vanished: {marker}"


class LuminiaCloudClient:  # noqa: N801 — name must match the real client for the live-path gate
    """Fake *real local* client: streams events like the gateway client does."""

    def __init__(self, scripts: List[List[Dict[str, Any]]], chat_reply: str = "chat fallback report") -> None:
        self.scripts = list(scripts)
        self.stream_calls: List[Dict[str, Any]] = []
        self.chat_calls: List[Dict[str, Any]] = []
        self.chat_reply = chat_reply

    def _is_local_sovereign_gateway(self) -> bool:
        return True

    def stream_chat(self, prompt: str, model: str = "", system_prompt: str = "", messages: Any = None, **kw: Any):
        self.stream_calls.append({"prompt": prompt, "model": model, "system_prompt": system_prompt})
        events = self.scripts.pop(0) if self.scripts else [{"type": "done", "content": "final", "reasoning": ""}]
        for ev in events:
            yield ev

    def chat(self, prompt: str, model: str = "", system_prompt: str = "", messages: Any = None, **kw: Any) -> Dict[str, Any]:
        self.chat_calls.append({"prompt": prompt, "system_prompt": system_prompt})
        return {"content": self.chat_reply, "reasoning": ""}


class _SwarmHarness:
    def __init__(self, root: Path, plan: List[List[Dict[str, Any]]], on_exec: Any = None) -> None:
        self.workspace_root = root
        self.session_id = "synergy-test"
        self.plan = list(plan)
        self.on_exec = on_exec
        self.executed: List[str] = []

    def extract_tool_calls(self, content: str) -> List[Dict[str, Any]]:
        return self.plan.pop(0) if self.plan else []

    def execute_tool(self, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
        self.executed.append(name)
        if self.on_exec:
            self.on_exec(name, args)
        return {"success": True, "content": f"{name} ok"}


def _registry(tmp_path: Path) -> Any:
    from luminia_cloud.swarm_board import LuminiaAgentRegistry, SwarmBoard

    board = SwarmBoard(db_path=tmp_path / "board.db", workspace=str(tmp_path))
    return LuminiaAgentRegistry(board=board, custom_agents_path=tmp_path / "custom_agents.json")


@pytest.mark.parametrize(
    "agent_type,expected",
    [
        ("coder", "forge-18092"),
        ("auditor", "forge-18092"),
        ("zeroday", "forge-18092"),
        ("engineer", "forge-18092"),
        ("explorer", "shogun-18091"),
        ("recon", "shogun-18091"),
        ("planner", "shogun-18091"),
        ("verifier", "shogun-18091"),
        ("general", "shogun-18091"),
    ],
)
def test_specialist_subagent_routes_to_correct_a100_organ(tmp_path: Path, agent_type: str, expected: str):
    reg = _registry(tmp_path)
    client = LuminiaCloudClient([[{"type": "done", "content": "report", "reasoning": ""}]])
    h = _SwarmHarness(tmp_path, plan=[])
    res = reg.spawn(agent_type, "inspect module", client, h, model="aethos-symbiosis-v2", post_to_board=False, show_live_spinner=False)
    assert res["success"] and res["report"] == "report"
    sys_prompt = client.stream_calls[0]["system_prompt"]
    assert _gateway_route(sys_prompt) == expected, f"{agent_type} routed to {_gateway_route(sys_prompt)}"


def test_swarm_worker_names_route_like_their_specialist(tmp_path: Path):
    reg = _registry(tmp_path)
    for worker_name, agent_type, expected in (("coder-1", "coder", "forge-18092"), ("recon-2", "explorer", "shogun-18091"), ("qa-3", "verifier", "shogun-18091")):
        client = LuminiaCloudClient([[{"type": "done", "content": "ok", "reasoning": ""}]])
        reg.spawn(agent_type, "slice", client, _SwarmHarness(tmp_path, []), conversation_id=worker_name, post_to_board=False, show_live_spinner=False)
        assert _gateway_route(client.stream_calls[0]["system_prompt"]) == expected


def test_main_cli_prompt_never_carries_subagent_routing_markers():
    root = Path(__file__).resolve().parents[1] / "luminia_cloud"
    for fname in ("cli.py", "agentic_engine.py", "client.py", "tools.py"):
        src = (root / fname).read_text(encoding="utf-8")
        for marker in ("LuminiaCode Surgeon", "LuminiaCode Explorer", "LuminiaCode Red-Team", "LuminiaCode Independent Verifier", "(ID: sub-"):
            assert marker not in src, f"{fname} leaks subagent routing marker {marker!r} into main-session prompts"


def test_stream_chat_live_thoughts_and_authoritative_done_payload(tmp_path: Path):
    reg = _registry(tmp_path)
    client = LuminiaCloudClient([[
        {"type": "phase", "phase": "radar"},
        {"type": "think_delta", "text": "Inspecting the auth flow for token reuse. "},
        {"type": "content_delta", "text": "draft draft draft draft"},
        {"type": "done", "content": "Clean final report.", "reasoning": "Inspecting the auth flow for token reuse.", "usage": {"total_tokens": 12}},
    ]])
    res = reg.spawn("explorer", "map auth", client, _SwarmHarness(tmp_path, []), post_to_board=False, show_live_spinner=False)
    assert res["report"] == "Clean final report.", "the scrubbed/trimmed `done` payload must win over raw deltas"
    inst = reg._instances[res["conversation_id"]]
    assert "auth flow" in inst["thought"].lower()
    assert client.chat_calls == []


def test_empty_stream_falls_back_to_blocking_chat(tmp_path: Path):
    reg = _registry(tmp_path)
    client = LuminiaCloudClient([[{"type": "phase", "phase": "radar"}]], chat_reply="recovered via chat()")
    res = reg.spawn("planner", "plan it", client, _SwarmHarness(tmp_path, []), post_to_board=False, show_live_spinner=False)
    assert res["report"] == "recovered via chat()"
    assert len(client.chat_calls) == 1


def test_peer_cross_pollination_is_fresh_and_deduplicated(tmp_path: Path):
    reg = _registry(tmp_path)
    board = reg.board
    board.post_message("old-worker", "@coordinator [done] STALE-FINDING-FROM-YESTERDAY", kind="message")

    posted = {"n": 0}

    def _sibling_posts(name: str, args: Dict[str, Any]) -> None:
        if posted["n"] == 0:
            board.post_message("sibling-7", "FRESH-PEER-FINDING-42 in auth.py line 88", kind="message")
        posted["n"] += 1

    h = _SwarmHarness(
        tmp_path,
        plan=[[{"name": "read_file", "args": {"path": "a.py"}}], [{"name": "read_file", "args": {"path": "b.py"}}], []],
        on_exec=_sibling_posts,
    )
    client = LuminiaCloudClient([
        [{"type": "done", "content": "<tool_call>read a</tool_call>"}],
        [{"type": "done", "content": "<tool_call>read b</tool_call>"}],
        [{"type": "done", "content": "final synthesis"}],
    ])
    res = reg.spawn("coder", "fix auth", client, h, conversation_id="coder-1", post_to_board=True, show_live_spinner=False)
    assert res["report"] == "final synthesis"
    prompts = [c["prompt"] for c in client.stream_calls]
    assert len(prompts) == 3
    assert "LIVE SWARM PEER CROSS-POLLINATION" in prompts[1]
    assert "FRESH-PEER-FINDING-42" in prompts[1]
    assert "STALE-FINDING-FROM-YESTERDAY" not in prompts[1], "pre-spawn board history must not be injected as a live peer finding"
    assert "FRESH-PEER-FINDING-42" not in prompts[2], "a peer finding must be cross-pollinated only once"
    assert "Mission assigned" not in prompts[1]
    done_msgs = [m for m in board.read_board(limit=50)["messages"] if m["agent"] == "coder-1"]
    assert done_msgs and "[done]" in done_msgs[-1]["text"]


def test_mock_clients_never_take_live_stream_or_peer_paths(tmp_path: Path):
    reg = _registry(tmp_path)
    reg.board.post_message("sibling", "PEER-NOISE", kind="message")
    client = MagicMock()
    client.chat.return_value = {"content": "mock report"}
    h = _SwarmHarness(tmp_path, plan=[[{"name": "read_file", "args": {"path": "x"}}], []])
    res = reg.spawn("general", "task", client, h, post_to_board=True, show_live_spinner=False)
    assert res["success"]
    client.stream_chat.assert_not_called()
    for call in client.chat.call_args_list:
        assert "CROSS-POLLINATION" not in str(call.kwargs.get("prompt", ""))


def test_web_fetch_playwright_fallback_preserves_tor_proxy_and_chrome_session_engine(harness: Any, monkeypatch: pytest.MonkeyPatch):
    import shutil

    launch_calls: List[Dict[str, Any]] = []

    class _FakeBrowser:
        def new_page(self, **kw: Any) -> Any:
            p = _FakePage("https://secret.onion/")
            return p

        def close(self) -> None:
            pass

    class _FakeChromium:
        def launch(self, **kw: Any) -> Any:
            launch_calls.append(dict(kw))
            if "executable_path" in kw:
                raise RuntimeError("system chromium launch failed")
            return _FakeBrowser()

    class _PW:
        chromium = _FakeChromium()

        def __enter__(self) -> Any:
            return self

        def __exit__(self, *a: Any) -> None:
            pass

    mod = types.ModuleType("playwright.sync_api")
    mod.sync_playwright = lambda: _PW()  # type: ignore[attr-defined]
    parent = types.ModuleType("playwright")
    parent.sync_api = mod  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "playwright", parent)
    monkeypatch.setitem(sys.modules, "playwright.sync_api", mod)
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/chromium" if name == "chromium" else None)

    res = harness.web_fetch("http://secret.onion/page", render_js=True, use_tor=True)
    assert res["success"] is True and res["via_tor"] is True and res["engine"] == "playwright_tor"
    assert len(launch_calls) == 2
    assert "executable_path" not in launch_calls[1]
    assert launch_calls[1].get("proxy") == {"server": "socks5://127.0.0.1:9050"}, "fallback launch must never drop Tor proxy"

    # use_chrome_session delegates to browser_action and tags engine cleanly
    monkeypatch.setattr(harness, "browser_action", lambda **kw: {"success": True, "status_code": 200, "url": kw["url"], "content": "hi", "content_length": 2})
    c_res = harness.web_fetch("https://app.example/", use_chrome_session=True)
    assert c_res["success"] is True and c_res["engine"] == "cdp_chrome"


def test_permission_gate_includes_all_osint_and_browser_aliases():
    from luminia_cloud.agentic_engine import PermissionGate

    for alias in (
        "web_search", "clearnet_search", "search_web", "crawl",
        "web_fetch", "fetch_url", "open_url", "read_url", "browse_url", "http_get",
        "robin_search", "robin", "robin_investigate", "darkweb_search", "osint_search", "tor_search",
        "browser_action", "browser", "chrome", "playwright", "cdp_browser", "pocket_browser",
    ):
        assert alias in PermissionGate.READ_ONLY_TOOLS, f"missing READ_ONLY_TOOLS alias: {alias}"


def test_commercial_subagent_manager_supports_zeroday_and_specialist_routing(tmp_path: Path):
    from luminia_cloud.subagents import CommercialSubagentManager

    mgr = CommercialSubagentManager()
    seen: List[Dict[str, Any]] = []

    class _CapClient:
        def chat(self, prompt: str, model: str = "", system_prompt: str = "", messages: Any = None) -> Dict[str, Any]:
            seen.append({"model": model, "system_prompt": system_prompt})
            return {"content": "ok report"}

    h = _SwarmHarness(tmp_path, plan=[])
    expected_models = {
        "coder": ("aethos-forge-27b-v5", "forge-18092"),
        "auditor": ("aethos-forge-27b-v5", "forge-18092"),
        "zeroday": ("aethos-forge-27b-v5", "forge-18092"),
        "engineer": ("aethos-forge-27b-v5", "forge-18092"),
        "0day": ("aethos-forge-27b-v5", "forge-18092"),
        "explorer": ("aethos-symbiosis-v2", "shogun-18091"),
        "planner": ("aethos-symbiosis-v2", "shogun-18091"),
        "verifier": ("aethos-symbiosis-v2", "shogun-18091"),
        "recon": ("aethos-symbiosis-v2", "shogun-18091"),
    }
    for agent_type, (exp_model, exp_organ) in expected_models.items():
        seen.clear()
        res = mgr.spawn(agent_type, "audit target", _CapClient(), h, console=None)
        assert res["success"] is True, res
        assert res["model"] == exp_model, f"{agent_type}: {res['model']} != {exp_model}"
        assert seen[0]["model"] == exp_model
        assert _gateway_route(seen[0]["system_prompt"]) == exp_organ


def test_swarm_registry_and_coordinator_route_specialists_to_dual_models(tmp_path: Path):
    from luminia_cloud.swarm_board import LuminiaSwarmCoordinator, resolve_specialist_model

    assert resolve_specialist_model("coder") == "aethos-forge-27b-v5"
    assert resolve_specialist_model("auditor") == "aethos-forge-27b-v5"
    assert resolve_specialist_model("zeroday") == "aethos-forge-27b-v5"
    assert resolve_specialist_model("explorer") == "aethos-symbiosis-v2"
    assert resolve_specialist_model("planner") == "aethos-symbiosis-v2"
    assert resolve_specialist_model("verifier") == "aethos-symbiosis-v2"
    assert resolve_specialist_model("coder", "aethos-nova-low") == "aethos-nova-low"

    reg = _registry(tmp_path)
    client = LuminiaCloudClient([[{"type": "done", "content": "ok"}] for _ in range(3)])
    h = _SwarmHarness(tmp_path, plan=[])
    r_coder = reg.spawn("coder", "fix", client, h, post_to_board=False, show_live_spinner=False)
    r_expl = reg.spawn("explorer", "map", client, h, post_to_board=False, show_live_spinner=False)
    assert r_coder["model"] == "aethos-forge-27b-v5"
    assert r_expl["model"] == "aethos-symbiosis-v2"
    assert client.stream_calls[0]["model"] == "aethos-forge-27b-v5"
    assert client.stream_calls[1]["model"] == "aethos-symbiosis-v2"

    # Coordinator launch_mission_swarm sends auditor-1 to Forge v5 and explorer-1/verifier-1 to Symbiosis v2
    coord = LuminiaSwarmCoordinator(board=reg.board, registry=reg)
    c2 = LuminiaCloudClient([[{"type": "done", "content": "done"}] for _ in range(3)])
    out = coord.launch_mission_swarm("audit target.example.org", c2, _SwarmHarness(tmp_path, []), console=None)
    assert out["status"] == "completed"
    by_cid = {w["conversation_id"]: w["model"] for w in out["workers"]}
    assert by_cid["auditor-1"] == "aethos-forge-27b-v5"
    assert by_cid["explorer-1"] == "aethos-symbiosis-v2"
    assert by_cid["verifier-1"] == "aethos-symbiosis-v2"


def test_cli_ux_fixes_from_live_pty_audit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    import re as _re
    import shutil
    from luminia_cloud.brain_db import BrainSessionManager
    from luminia_cloud.cli import CommercialREPL, _SLASH_COMMAND_META
    from luminia_cloud.tui import CommercialTUI

    # 1. /browser status renders literal [url] (not swallowed by Rich markup)
    h = MagicMock()
    h.browser_action.return_value = {
        "success": True, "cdp_endpoint": "http://127.0.0.1:9222",
        "operator_chrome_profile": "/p", "open_tabs": [], "tor_socks5_9050": True, "tor_circuit_id": "c1",
    }
    con = _record_console()
    repl = CommercialREPL.__new__(CommercialREPL)
    repl.console = con
    repl.tui = CommercialTUI(console=con)
    repl.harness = h
    repl.session_id = None
    repl.history = []
    repl.resumed_info = None
    assert repl.handle_slash_command("/browser") is True
    rendered = con.export_text()
    assert "[--tor] [url]" in rendered, f"Rich swallowed bracket text: {rendered}"

    # 2. _get_bottom_toolbar idle Swarm Bolletjes fits cleanly within 120 cols (zero cropping!)
    repl.permission_mode = MagicMock(value="full-access")
    repl.current_model = "aethos-symbiosis-v2"
    monkeypatch.setattr(shutil, "get_terminal_size", lambda fallback=(100, 24): os.terminal_size((120, 38)))
    from luminia_cloud import swarm_board as sb_mod
    sb_mod.clear_global_swarm_tray()
    tb = repl._get_bottom_toolbar()
    raw_html = getattr(tb, "value", str(tb))
    for line in raw_html.splitlines():
        plain = _re.sub(r"<[^>]+>", "", line).replace("&lt;", "<").replace("&gt;", ">")
        assert len(plain) <= 120, f"bottom toolbar line exceeded 120 cols ({len(plain)}): {plain!r}"
    assert "/swarm <mission>" in raw_html.replace("&lt;", "<").replace("&gt;", ">")

    # 3. /history on a 0-exchange session displays the workspace session title, not 'Untitled session'
    ws = tmp_path / "aethos_e2e_crucible"
    ws.mkdir()
    brain = BrainSessionManager(workspace=str(ws), db_path=tmp_path / "sessions.db", brain_base=tmp_path / "brain")
    sid = brain.start_session(title="Workspace aethos_e2e_crucible")
    con2 = _record_console()
    repl2 = CommercialREPL.__new__(CommercialREPL)
    repl2.console = con2
    repl2.tui = CommercialTUI(console=con2)
    repl2.brain = brain
    repl2.session_id = sid
    repl2.resumed_info = None
    assert repl2.handle_slash_command("/history") is True
    hist_txt = con2.export_text()
    assert "Workspace aethos_e2e_crucible" in hist_txt and "Untitled session" not in hist_txt

    # 4. Autocomplete metadata & slash_commands cover all browser/osint/audit/bolletjes commands
    cli_src = (Path(__file__).resolve().parents[1] / "luminia_cloud" / "cli.py").read_text(encoding="utf-8")
    for cmd in ("/browser", "/web", "/robin", "/bolletjes", "/boost", "/0day", "/audit"):
        assert cmd in _SLASH_COMMAND_META, f"missing _SLASH_COMMAND_META for {cmd}"
        assert f'"{cmd}"' in cli_src


