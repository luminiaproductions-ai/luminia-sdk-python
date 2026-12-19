"""
PRO-UX & SWARM FREEDOM — Verification & Red-Team Test Suite
===========================================================
Team 4 contract tests for the "Pro UX" and "Swarm Freedom" upgrade:

  * no default penalties injected by ``stream_chat``
  * high-context Brain defaults + structured transcript exchanges
  * THOUGHTS full/compact modes, user-message rendering, clipboard copy
  * session picker / resume + history rendering
  * unbounded subagent tool batches + inherited parent context
  * slash-only completion + new ``/thoughts`` ``/history`` ``/copy`` commands
  * OPSEC cleanliness of every production source file

Every test is self-contained: the network is never touched, no real
``~/.luminia`` database is opened (``tmp_path`` + monkeypatched HOME), and
the REPL objects are built uninitialised so no background subsystems start.
"""

from __future__ import annotations

import ast
import enum
import inspect
import io
import json
import re
import sys
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

pytest.importorskip("rich")
pytest.importorskip("requests")
pytest.importorskip("prompt_toolkit")

from rich.console import Console

PKG_ROOT = Path(__file__).resolve().parent.parent
PRODUCTION_ROOT = PKG_ROOT / "luminia_cloud"
if str(PKG_ROOT) not in sys.path:
    sys.path.insert(0, str(PKG_ROOT))


# ---------------------------------------------------------------------------
# Isolation helpers — never touch the real ~/.luminia/
# ---------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def isolated_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Point HOME/XDG and the Luminia env override at a throwaway tmp_path."""
    fake_home = tmp_path / "home"
    fake_home.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(fake_home / ".config"))
    monkeypatch.delenv("LUMINIA_API_KEY", raising=False)
    monkeypatch.delenv("LUMINIA_SESSION_TOKEN", raising=False)
    monkeypatch.delenv("LUMINIA_LOCAL_RAW", raising=False)
    monkeypatch.delenv("LUMINIA_FORCE_OPSEC_SCRUB", raising=False)
    return fake_home


def _record_console(width: int = 100) -> Console:
    """A recording Rich console that never writes to stdout."""
    return Console(record=True, width=width, file=io.StringIO(), force_terminal=False, color_system=None)


def _rendered(console: Console) -> str:
    """Plain text captured by a record console (ANSI/styles stripped)."""
    return console.export_text(styles=False)


def _bare_repl(brain: Any, console: Console) -> Any:
    """Build a ``CommercialREPL`` without ``__init__`` (no client/PTY/brain side effects)."""
    from luminia_cloud.cli import CommercialREPL

    repl = CommercialREPL.__new__(CommercialREPL)
    repl.brain = brain
    repl.console = console
    repl.tui = MagicMock()
    repl.session_id = None
    repl.history = []
    repl.resumed_info = None
    return repl


def _new_brain(tmp_path: Path, workspace: Path | None = None) -> Any:
    from luminia_cloud.brain_db import BrainSessionManager

    ws = workspace or (tmp_path / "workspace")
    ws.mkdir(parents=True, exist_ok=True)
    return BrainSessionManager(
        workspace=str(ws),
        db_path=tmp_path / "sessions.db",
        brain_base=tmp_path / "brain",
    )


def _norm(text: str) -> str:
    """Collapse whitespace so assertions survive Rich's line wrapping."""
    return " ".join(str(text).split())


# ---------------------------------------------------------------------------
# 1. stream_chat must not inject frequency/presence penalties by default
# ---------------------------------------------------------------------------

class _FakeResponse:
    """Minimal ``requests`` streaming response double (dict-like JSON + SSE lines)."""

    status_code = 200
    headers: dict[str, str] = {"content-type": "text/event-stream"}

    def __init__(self, payload: dict) -> None:
        self._payload = payload

    def json(self) -> dict:
        return self._payload

    def raise_for_status(self) -> None:
        return None

    def iter_lines(self, *args: Any, **kwargs: Any):
        line = "data: " + json.dumps(self._payload)
        yield line
        yield "data: [DONE]"

    def __enter__(self):
        return self

    def __exit__(self, *exc: Any) -> bool:
        return False

    def close(self) -> None:
        return None


class _StreamingTransport:
    """Patchable stand-in for ``luminia_cloud.client.requests.post``."""

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def __call__(self, url: str, **kwargs: Any) -> _FakeResponse:
        self.calls.append({"url": url, **kwargs})
        return _FakeResponse(
            {
                "id": "chatcmpl-test",
                "model": "aethos-nova",
                "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 3, "completion_tokens": 1, "total_tokens": 4},
            }
        )


def _drain_stream(client: Any, **kwargs: Any) -> list[dict]:
    return list(client.stream_chat("Hello there", **kwargs))


def _last_payload(transport: _StreamingTransport) -> dict:
    assert transport.calls, "stream_chat never issued an HTTP request"
    return transport.calls[-1].get("json") or {}


def test_stream_chat_no_default_penalties(monkeypatch: pytest.MonkeyPatch):
    import luminia_cloud.client as client_mod

    transport = _StreamingTransport()
    monkeypatch.setattr(client_mod.requests, "post", transport)
    client = client_mod.LuminiaCloudClient(api_key="lum_test_key", base_url="https://gateway.example.test")

    # 1. Defaults must NOT carry penalties.
    _drain_stream(client)
    call = transport.calls[-1]
    assert call["url"].endswith("/v1/chat/completions")
    payload = _last_payload(transport)
    assert "frequency_penalty" not in payload, f"frequency_penalty injected by default: {payload}"
    assert "presence_penalty" not in payload, f"presence_penalty injected by default: {payload}"
    assert payload.get("stream") is True
    assert payload.get("messages"), "messages must be present"

    # 2. Explicit kwargs are still forwarded verbatim when the caller asks for them.
    _drain_stream(client, frequency_penalty=0.4, presence_penalty=0.25)
    explicit = _last_payload(transport)
    assert explicit.get("frequency_penalty") == pytest.approx(0.4)
    assert explicit.get("presence_penalty") == pytest.approx(0.25)

    # 3. Passing 0.0 explicitly is honoured (not treated as falsy/dropped).
    _drain_stream(client, frequency_penalty=0.0, presence_penalty=0.0)
    zeros = _last_payload(transport)
    assert zeros.get("frequency_penalty") == 0.0
    assert zeros.get("presence_penalty") == 0.0


# ---------------------------------------------------------------------------
# 2. Brain DB — high-context defaults + transcript exchanges
# ---------------------------------------------------------------------------

def test_brain_db_high_context_defaults_and_transcript_exchanges(tmp_path: Path):
    from luminia_cloud.brain_db import BrainSessionManager

    # -- defaults signature --------------------------------------------------
    params = inspect.signature(BrainSessionManager.get_session_history).parameters
    assert "max_messages" in params and "max_chars" in params
    assert params["max_messages"].default >= 100, f"max_messages default {params['max_messages'].default} < 100"
    assert params["max_chars"].default >= 500_000, f"max_chars default {params['max_chars'].default} < 500000"
    assert hasattr(BrainSessionManager, "get_session_transcript_exchanges")
    try:
        bound = inspect.signature(BrainSessionManager.get_session_transcript_exchanges)
        assert "limit" in bound.parameters
    except (TypeError, ValueError):  # pragma: no cover - signature introspection fallback
        pass

    # -- record 3 human/model turns with tool noise + reasoning --------------
    brain = _new_brain(tmp_path)
    sid = brain.start_session(title="Workspace proj-alpha")
    assert brain.current_session_id == sid

    turns = [
        (
            "Please read the config.\nIt lives in src/app/main.py",
            "I read src/app/main.py.\nThe port is 8080.",
            "The user wants the config; I should open the entry module first.\nThen report the port.",
            [("read_file", {"path": "src/app/main.py"})],
        ),
        (
            "Now check tests.\nLook for the smoke test.",
            "Found tests/test_smoke.py.\nIt asserts /health returns 200.",
            "Read the test directory listing before answering.",
            [("search_text", {"pattern": "health"}), ("read_file", {"path": "tests/test_smoke.py"})],
        ),
        (
            "Summarise everything.\nKeep it to two lines.",
            "App on port 8080.\nHealth endpoint covered by a smoke test.",
            "Summarise both findings; keep the answer short.",
            [],
        ),
    ]

    for user_text, assistant_text, reasoning, tools in turns:
        brain.record_turn(user_text, assistant_text, reasoning=reasoning, duration_s=0.2, tokens=10)
        # Intermediate [TOOL_RESULT] turns: their assistant replies are transcript noise.
        for tool_name, tool_args in tools:
            brain.record_turn(
                f"[TOOL_RESULT tool={tool_name}]\n" + json.dumps({"success": True, "tool": tool_name, "args": tool_args}),
                f"Observation for {tool_name}:\nline-a\nline-b",
                reasoning="Tool reasoning which must not surface as an exchange key.",
            )

    exchanges = brain.get_session_transcript_exchanges(sid, limit=10)
    assert isinstance(exchanges, list) and len(exchanges) == 3, f"expected 3 exchanges, got {len(exchanges)}"

    for idx, (user_text, assistant_text, reasoning, tools) in enumerate(turns):
        ex = exchanges[idx]
        for key in ("user", "assistant", "reasoning", "created_at", "tool_steps"):
            assert key in ex, f"exchange {idx} missing key {key!r}: {ex}"
        assert "Observation for" not in ex["assistant"], f"tool-step reply leaked: {ex['assistant']!r}"
        assert not ex["user"].lstrip().startswith("[TOOL_RESULT"), f"tool noise leaked into user: {ex['user']!r}"
        assert not ex["assistant"].lstrip().startswith("[TOOL_RESULT"), f"tool noise leaked into assistant: {ex['assistant']!r}"
        assert user_text in ex["user"], f"multi-line user text mangled: {ex['user']!r}"
        assert "\n" in ex["user"], f"newlines lost in user text: {ex['user']!r}"
        assert assistant_text in ex["assistant"], f"multi-line assistant text mangled: {ex['assistant']!r}"
        assert "\n" in ex["assistant"], f"newlines lost in assistant text: {ex['assistant']!r}"
        assert ex["reasoning"] == reasoning, f"reasoning mismatch: {ex['reasoning']!r}"
        assert isinstance(ex["created_at"], str) and ex["created_at"].strip()
        assert int(ex["tool_steps"]) == len(tools), f"tool_steps {ex['tool_steps']} != {len(tools)}"

    # -- limit keeps the newest N, oldest first ------------------------------
    tail = brain.get_session_transcript_exchanges(sid, limit=1)
    assert len(tail) == 1
    assert turns[-1][0] in tail[0]["user"]

    # History still reads back cleanly under the new high default caps.
    history = brain.get_session_history(sid)
    assert history and history[-1]["role"] == "assistant"


# ---------------------------------------------------------------------------
# 3. TUI — THOUGHTS modes, user message rendering, clipboard
# ---------------------------------------------------------------------------

def test_tui_thoughts_mode_full_vs_compact_and_user_message(monkeypatch: pytest.MonkeyPatch):
    from luminia_cloud.tui import CommercialTUI

    console = _record_console(width=100)
    tui = CommercialTUI(console)

    # -- default mode --------------------------------------------------------
    assert tui.thoughts_mode == "full", f"default thoughts_mode is {tui.thoughts_mode!r}"

    # -- full mode renders every line, no truncation footer ------------------
    lines = [f"reasoning line {i:02d}" for i in range(1, 19)]
    tui._render_thought_block("\n".join(lines), title="Thought", max_lines=0)
    full_text = _norm(_rendered(console))
    for ln in lines:
        assert ln in full_text, f"full mode dropped {ln!r}"
    lowered = full_text.lower()
    assert "more lines" not in lowered, "full mode truncated with a 'more lines' footer"
    assert "…" not in lowered and "..." not in lowered, "full mode emitted an ellipsis truncation marker"

    # -- compact mode caps the preview --------------------------------------
    compact_console = _record_console(width=100)
    compact_tui = CommercialTUI(compact_console)
    compact_tui._render_thought_block("\n".join(lines), title="Thought", max_lines=4)
    compact_text = _norm(_rendered(compact_console))
    assert "reasoning line 01" in compact_text
    assert "reasoning line 18" not in compact_text, "compact mode should hide later reasoning lines"
    assert "more lines" in compact_text.lower(), "compact mode should advertise hidden lines"

    # -- render_user_message -------------------------------------------------
    user_console = _record_console(width=100)
    CommercialTUI(user_console).render_user_message("Line 1\nLine 2", timestamp="04:15")
    user_text = _rendered(user_console)
    assert "You" in user_text
    assert "04:15" in user_text
    assert "Line 1" in user_text
    assert "Line 2" in user_text
    assert user_text.index("Line 1") < user_text.index("Line 2")

    # -- copy_to_clipboard contract -----------------------------------------
    assert hasattr(CommercialTUI, "copy_to_clipboard")
    import luminia_cloud.tui as tui_mod

    # Hide clipboard helpers so the test never touches the host clipboard.
    monkeypatch.setattr(tui_mod.shutil, "which", lambda _name: None)
    result = CommercialTUI(_record_console()).copy_to_clipboard("clipboard payload")
    assert isinstance(result, tuple) and len(result) == 2, f"copy_to_clipboard returned {result!r}"
    ok, message = result
    assert isinstance(ok, bool), f"copy status is not bool: {ok!r}"
    assert isinstance(message, str), f"copy message is not str: {message!r}"


# ---------------------------------------------------------------------------
# 4. Session picker — resume header + history rendering
# ---------------------------------------------------------------------------

def _make_exchanges(count: int) -> list[dict]:
    return [
        {
            "user": f"Question {i}: what changed\nin module_{i}?",
            "assistant": f"Answer {i}: module_{i} now validates input\nand returns JSON.",
            "reasoning": f"Considered module_{i} edge cases.",
            "created_at": f"2026-11-22 04:1{i}:00",
            "tool_steps": i,
        }
        for i in range(1, count + 1)
    ]


def test_session_picker_resume_and_history_rendering():
    import luminia_cloud.session_picker as sp

    session = {
        "session_id": "sess_deadbeef1234",
        "title": "Workspace proj-alpha",
        "turn_count": 4,
        "updated_at": "2026-11-22 04:15:00",
        "workspace": "/tmp/proj-alpha",
    }

    # -- resume header shows all four exchanges -----------------------------
    header_console = _record_console(width=100)
    sp.render_resume_header(
        header_console,
        session,
        loaded_messages=8,
        exchanges=_make_exchanges(4),
        max_exchanges=4,
    )
    header_text = _norm(_rendered(header_console))
    assert "Resumed" in header_text
    for i in range(1, 5):
        assert f"Question {i}" in header_text, f"resume header dropped exchange {i}"
        assert f"Answer {i}" in header_text, f"resume header dropped answer {i}"

    # Distinguish speakers: render a single exchange and assert the user/assistant split
    # via the picker's speaker markers, plus the project's AETHOS brand present in the header.
    single_console = _record_console(width=100)
    sp.render_resume_header(single_console, session, loaded_messages=2, exchanges=_make_exchanges(1), max_exchanges=1)
    single_text = _norm(_rendered(single_console))
    prompt_mark = getattr(sp, "_PROMPT_MARK", "›")
    assert prompt_mark in single_text, "user lines must be marked with the prompt glyph"
    assert "Question 1" in single_text and "Answer 1" in single_text

    # -- history rendering (with and without reasoning) ---------------------
    assert hasattr(sp, "render_session_history"), "missing render_session_history"
    render_history = sp.render_session_history

    plain_console = _record_console(width=100)
    render_history(plain_console, session, _make_exchanges(3), show_thoughts=False)
    plain_text = _norm(_rendered(plain_console))
    for i in range(1, 4):
        assert f"Question {i}" in plain_text, f"history dropped user turn {i}"
        assert f"Answer {i}" in plain_text, f"history dropped assistant turn {i}"
    assert "module_1 now validates input" in plain_text
    assert "Considered module_1 edge cases." not in plain_text, "show_thoughts=False still leaked reasoning"

    thoughts_console = _record_console(width=100)
    render_history(thoughts_console, session, _make_exchanges(3), show_thoughts=True)
    thoughts_text = _norm(_rendered(thoughts_console))
    assert "Considered module_1 edge cases." in thoughts_text, "show_thoughts=True omitted reasoning"
    assert "Considered module_3 edge cases." in thoughts_text


# ---------------------------------------------------------------------------
# 5. Swarm freedom — builtin capabilities + unbounded tool batch + context
# ---------------------------------------------------------------------------

def test_swarm_parent_child_tools_and_unbounded_tool_batch(tmp_path: Path):
    from luminia_cloud.swarm_board import BUILTIN_SUBAGENTS, LuminiaAgentRegistry

    # -- catalogue -----------------------------------------------------------
    assert BUILTIN_SUBAGENTS["coder"]["max_steps"] >= 30, (
        f"coder max_steps {BUILTIN_SUBAGENTS['coder']['max_steps']} < 30"
    )
    for agent in ("coder", "planner", "general"):
        tools = [str(t).lower() for t in BUILTIN_SUBAGENTS[agent].get("allowed_tools", [])]
        assert "invoke_subagent" in tools, f"{agent} cannot spawn nested subagents: {tools}"

    # -- unbounded batch execution + inherited parent context ---------------
    observed: list[dict] = []

    class _FakeHarness:
        workspace_root = tmp_path
        _parent_context_summary = "PARENT-CTX-MARKER: user is auditing module_7 for SSRF."

        def __init__(self) -> None:
            self.chat_messages: list[list[dict]] = []

        def extract_tool_calls(self, content: str) -> list[dict]:
            return [{"name": c["name"], "args": c.get("args", {})} for c in getattr(self, "_pending_calls", [])]

        def execute_tool(self, name: str, args: dict) -> dict:
            observed.append({"name": name, "args": args})
            return {"success": True, "tool": name, "path": args.get("path", ""), "content": "ok"}

    class _FakeClient:
        def __init__(self, harness: _FakeHarness) -> None:
            self.harness = harness
            self.rounds = 0

        def chat(self, prompt: str = "", model: str = "", system_prompt: str = "", messages: Any = None, **_: Any) -> dict:
            self.harness.chat_messages.append([{"role": "system", "content": system_prompt}, *list(messages or [])])
            self.rounds += 1
            if self.rounds == 1:
                self.harness._pending_calls = [
                    {"name": "read_file", "args": {"path": f"src/mod_{i}.py"}} for i in range(1, 7)
                ]
                return {"content": "Reading all six modules at once."}
            self.harness._pending_calls = []
            return {"content": "Final report: inspected six modules and found no issues."}

    harness = _FakeHarness()
    client = _FakeClient(harness)
    registry = LuminiaAgentRegistry(custom_agents_path=tmp_path / "custom_agents.json")
    registry._agents["coder"] = {**registry._agents["coder"], "max_steps": 30}

    result = registry.spawn(
        "coder",
        "Audit src/mod_1.py through src/mod_6.py in one batch.",
        client=client,
        harness=harness,
        console=_record_console(),
        post_to_board=False,
        show_live_spinner=False,
        conversation_id="sub-coder-test",
    )

    executed = [c["args"]["path"] for c in observed if c["name"] == "read_file"]
    assert len(executed) == 6, f"only {len(executed)}/6 tool calls executed: {executed}"
    assert executed == [f"src/mod_{i}.py" for i in range(1, 7)]
    assert result.get("success") is True
    assert "Final report" in result.get("report", "")

    # The parent context summary must be inherited into the subagent system prompt.
    assert harness.chat_messages, "subagent never called the model"
    first_system = harness.chat_messages[0][0]["content"]
    assert "PARENT-CTX-MARKER" in first_system, "parent context summary was not injected into the subagent prompt"
    assert "SSRF" in first_system


# ---------------------------------------------------------------------------
# 6. Slash-only completer + new REPL commands
# ---------------------------------------------------------------------------

def _complete_texts(completer: Any, text: str) -> list[str]:
    from prompt_toolkit.document import Document

    doc = Document(text=text, cursor_position=len(text))
    return [c.text for c in completer.get_completions(doc, None)]


def _completer_rows(completer: Any, document: Any) -> list[tuple[str, str]]:
    """Return (text, display) pairs for both fresh and indexed completion states."""
    rows: list[tuple[str, str]] = []
    seen: set[str] = set()
    state = 0
    while True:
        comp = completer.get_completion(document, state)
        if comp is None:
            break
        text = str(getattr(comp, "text", "") or getattr(comp.replacement, "text", ""))
        if text in seen:
            break
        seen.add(text)
        rows.append((text, str(getattr(comp, "display_text", ""))))
        state += 1
    return rows


def test_cli_slash_only_completer_and_new_commands(tmp_path: Path):
    import luminia_cloud.cli as cli_mod
    from prompt_toolkit.document import Document

    completer = cli_mod.SlashOnlyCompleter(
        ["/help", "/history", "/hist", "/thoughts", "/copy", "/clear"]
    )

    # get_completions protocol -------------------------------------------------
    for typed, expected in (("/his", "/history"), ("/tho", "/thoughts"), ("/cop", "/copy")):
        texts = _complete_texts(completer, typed)
        assert any(t.startswith(expected) for t in texts), f"{typed!r} did not offer {expected}: {texts}"

    for typed in ("check /etc/hosts", "hello world", "", "cat README.md"):
        assert _complete_texts(completer, typed) == [], f"normal text {typed!r} produced completions"

    # -- new slash commands on a bare, tmp_path-isolated REPL ---------------
    brain = _new_brain(tmp_path)
    sid = brain.start_session(title="Workspace proj-alpha")
    for i in range(1, 6):
        brain.record_turn(f"Prompt {i}\nsecond line", f"Reply {i}\ncontinued", reasoning=f"thought {i}")

    console = _record_console(width=110)
    repl = _bare_repl(brain, console)
    from luminia_cloud.tui import CommercialTUI

    repl.tui = CommercialTUI(console)
    repl.session_id = sid
    repl.history = brain.get_session_history(sid)

    for command in ("/thoughts compact", "/thoughts full", "/history 5"):
        assert repl.handle_slash_command(command) is True, f"{command!r} was not handled"
    assert repl.handle_slash_command("/copy") is True
    assert repl.handle_slash_command("/history") is True
    assert repl.handle_slash_command("/thoughts") is True

    output = _rendered(console)
    assert "Prompt 5" in output or "Reply 5" in output, "/history produced no conversation output"

    # Sanity: non-slash input is still a normal prompt.
    assert repl.handle_slash_command("hello world") is False


# ---------------------------------------------------------------------------
# 7. OPSEC — no internal tokens leaked in production source
# ---------------------------------------------------------------------------

_HEX_VIEW = re.compile(r"^\s*(?:[0-9a-fA-F]{2}\s*)+$")


def _production_python_files() -> list[Path]:
    files = sorted(PRODUCTION_ROOT.rglob("*.py"))
    assert files, f"no production python files found under {PRODUCTION_ROOT}"
    return files


def _opsec_detector():
    from luminia_cloud.opsec_scrubber import _COMPILED_RULES

    def _decode(node: ast.AST) -> str | None:
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, ast.JoinedStr):
            return None  # f-strings assembled at runtime are not static leaks
        if isinstance(node, ast.BinOp):
            left, right = _decode(node.left), _decode(node.right)
            if left is not None and right is not None:
                return left + right
        return None

    def iter_string_literals(tree: ast.AST):
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                yield node.value
            elif isinstance(node, ast.JoinedStr):
                for part in node.values:
                    if isinstance(part, ast.Constant) and isinstance(part.value, str):
                        yield part.value

    def scan(text: str) -> list[str]:
        leaks: list[str] = []
        for pattern, _replacement in _COMPILED_RULES:
            for match in pattern.finditer(text):
                leak = match.group(0)
                if leak and leak not in leaks:
                    leaks.append(leak)
        return leaks

    return _COMPILED_RULES, iter_string_literals, _decode, scan


_FORBIDDEN_TOKENS = (
    "qwen", "deepseek", "llama", "70b", "72b", "32b", "14b", "scribe",
    "shogun", "bushido", "colab", "ollama", "11435", "ray-mthos",
)


def test_opsec_clean_all_production_files():
    """No forbidden internal token may appear in any production .py (scrubber itself excluded)."""
    failures: list[str] = []
    for path in _production_python_files():
        if path.name == "opsec_scrubber.py":
            continue
        raw = path.read_text(encoding="utf-8", errors="replace")
        low = raw.lower()
        for token in _FORBIDDEN_TOKENS:
            if token in low:
                failures.append(f"{path.name}: forbidden token {token!r}")
        if re.search(r"(?i)\b7b\b", raw):
            failures.append(f"{path.name}: standalone '7b'")
        if re.search(r"(?i)\b3\s*eur(?:o|os)?\b", raw) or any(e in raw for e in ("\u20ac3", "3\u20ac")):
            failures.append(f"{path.name}: forbidden 3-euro price")

    assert not failures, "OPSEC leaks detected in production source:\n" + "\n".join(failures)
