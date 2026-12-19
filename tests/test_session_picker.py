"""
Session picker, rich session metadata and resume wiring.

Every database in this file lives under pytest's tmp_path; no test touches the
user's home directory state.
"""

from __future__ import annotations

import io
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from rich.cells import cell_len
from rich.console import Console

from luminia_cloud.brain_db import BrainSessionManager
from luminia_cloud import session_picker as sp

NOW = datetime(2026, 11, 22, 12, 0, 0, tzinfo=timezone.utc)
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def _iso(delta: timedelta) -> str:
    return (NOW - delta).isoformat()


@pytest.fixture()
def brain(tmp_path: Path) -> BrainSessionManager:
    ws = tmp_path / "proj-alpha"
    ws.mkdir()
    return BrainSessionManager(
        workspace=str(ws),
        tier="aethos-nova",
        db_path=tmp_path / "sessions_test.db",
        brain_base=tmp_path / "brain",
    )


def _seed(brain: BrainSessionManager) -> dict[str, str]:
    """Three sessions: two with turns (one tool-heavy), one empty."""
    ids: dict[str, str] = {}

    ids["auth"] = brain.start_session(title="Workspace proj-alpha")
    brain.record_turn("Audit the auth middleware", "Reading middleware first.")
    brain.record_turn('[TOOL_RESULT tool=read_file]\n{"success": true}', "Middleware checks bearer tokens.")
    brain.record_turn("Now add rate limiting", "Added a token bucket limiter.")

    ids["docs"] = brain.start_session(title="Write release notes")
    brain.record_turn("Draft release notes for 1.2", "Here is a draft.")

    ids["empty"] = brain.start_session(title="Workspace proj-alpha")

    # Deterministic recency: docs newest, auth older, empty oldest.
    conn = brain._get_conn()
    try:
        for sid, age in ((ids["docs"], timedelta(minutes=12)), (ids["auth"], timedelta(hours=2)), (ids["empty"], timedelta(days=3))):
            conn.execute("UPDATE sessions SET updated_at = ?, created_at = ? WHERE session_id = ?", (_iso(age), _iso(age), sid))
        conn.commit()
    finally:
        conn.close()
    return ids


# -----------------------------------------------------------------------------
# brain_db: list_sessions_rich / get_recent_exchanges
# -----------------------------------------------------------------------------

def test_list_sessions_rich_fields_order_and_previews(brain: BrainSessionManager):
    ids = _seed(brain)
    rows = brain.list_sessions_rich()
    assert [r["session_id"] for r in rows] == [ids["docs"], ids["auth"]], "empty session skipped, newest first"

    expected_keys = {
        "session_id", "title", "workspace", "tier", "message_count",
        "created_at", "updated_at", "first_user_preview", "last_user_preview",
    }
    for r in rows:
        assert expected_keys <= set(r)

    auth = rows[1]
    assert auth["message_count"] == 6
    assert auth["title"] == "Audit the auth middleware"  # generic title replaced by first real prompt
    assert auth["first_user_preview"] == "Audit the auth middleware"
    assert auth["last_user_preview"] == "Now add rate limiting"  # tool observation skipped
    assert auth["workspace"].endswith("proj-alpha")
    assert auth["tier"] == "aethos-nova"


def test_list_sessions_rich_limit_workspace_and_include_empty(brain: BrainSessionManager, tmp_path: Path):
    ids = _seed(brain)
    assert len(brain.list_sessions_rich(limit=1)) == 1
    assert len(brain.list_sessions_rich(include_empty=True)) == 3
    assert brain.list_sessions_rich(workspace=str(tmp_path / "elsewhere")) == []
    same_ws = brain.list_sessions_rich(workspace=str(tmp_path / "proj-alpha"))
    assert {r["session_id"] for r in same_ws} == {ids["auth"], ids["docs"]}


def test_list_recent_sessions_still_backward_compatible(brain: BrainSessionManager):
    _seed(brain)
    legacy = brain.list_recent_sessions(limit=12)
    assert len(legacy) == 3
    assert {"session_id", "title", "turn_count", "updated_at"} <= set(legacy[0])


def test_get_recent_exchanges_default_limit_and_final_reply(brain: BrainSessionManager):
    ids = _seed(brain)
    ex = brain.get_recent_exchanges(ids["auth"])
    assert [e["user"] for e in ex] == ["Audit the auth middleware", "Now add rate limiting"]
    # The tool-loop turn reports its final reply, not the intermediate step.
    assert ex[0]["assistant"] == "Middleware checks bearer tokens."
    assert ex[1]["assistant"] == "Added a token bucket limiter."

    assert brain.get_recent_exchanges(ids["empty"]) == []
    brain.current_session_id = ids["auth"]
    assert brain.get_recent_exchanges(None, limit=1)[0]["user"] == "Now add rate limiting"
    assert brain.get_recent_exchanges("missing-session") == []


def test_get_recent_exchanges_caps_at_three_by_default(brain: BrainSessionManager):
    sid = brain.start_session(title="Many turns")
    for i in range(6):
        brain.record_turn(f"prompt {i}", f"reply {i}")
    ex = brain.get_recent_exchanges(sid)
    assert [e["user"] for e in ex] == ["prompt 3", "prompt 4", "prompt 5"]


# -----------------------------------------------------------------------------
# session_picker: formatting and filtering
# -----------------------------------------------------------------------------

@pytest.mark.parametrize(
    "delta,expected",
    [
        (timedelta(seconds=10), "just now"),
        (timedelta(minutes=12), "12m ago"),
        (timedelta(hours=2), "2h ago"),
        (timedelta(days=3), "3d ago"),
        (timedelta(days=21), "3w ago"),
    ],
)
def test_relative_time(delta: timedelta, expected: str):
    assert sp.relative_time(_iso(delta), now=NOW) == expected


def test_relative_time_handles_bad_and_old_values():
    assert sp.relative_time(None, now=NOW) == "-"
    assert sp.relative_time("not a date", now=NOW) == "-"
    assert sp.relative_time("2026-01-04T10:00:00Z", now=NOW) == "2026-01-04"


def test_short_session_id_and_workspace_label():
    assert sp.short_session_id("20261122-101500-ab12cd34") == "ab12cd34"
    assert sp.short_session_id("sess_x") == "sess_x"
    assert sp.workspace_label("/home/user/proj-alpha/") == "proj-alpha"
    assert sp.workspace_label("") == "-"


def test_fuzzy_filter_by_title_preview_workspace_and_id(brain: BrainSessionManager):
    ids = _seed(brain)
    rows = brain.list_sessions_rich()
    assert [r["session_id"] for r in sp.filter_sessions(rows, "release")] == [ids["docs"]]
    assert [r["session_id"] for r in sp.filter_sessions(rows, "rate limit")] == [ids["auth"]]
    assert {r["session_id"] for r in sp.filter_sessions(rows, "proj-alpha")} == {ids["auth"], ids["docs"]}
    short = sp.short_session_id(ids["auth"])
    assert sp.filter_sessions(rows, short)[0]["session_id"] == ids["auth"]
    assert sp.filter_sessions(rows, "audmw")[0]["session_id"] == ids["auth"]  # subsequence match
    assert sp.filter_sessions(rows, "zzzqqq") == []
    assert sp.filter_sessions(rows, "") == rows


@pytest.mark.parametrize("width", [30, 49, 50, 71, 72, 120])
def test_row_parts_never_exceed_width(width: int):
    session = {
        "session_id": "20261122-101500-ab12cd34",
        "title": "A very long session title " * 6,
        "workspace": "/home/user/an-extremely-long-workspace-name",
        "message_count": 1234,
        "updated_at": _iso(timedelta(hours=5)),
    }
    title, meta = sp.format_row_parts(session, width, now=NOW)
    assert cell_len(title) + 2 + cell_len(meta) <= max(width, 4 + 2 + cell_len(meta))
    if width >= 72:
        assert "an-extremely-lo" in meta and "1234 msgs" in meta and "ab12cd34" in meta
    elif width >= 50:
        assert "1234 msgs" in meta and "an-extremely" not in meta
    assert "5h ago" in meta


def test_trim_handles_wide_characters():
    out = sp.trim("界" * 20, 9)
    assert cell_len(out) <= 9
    assert out.endswith(sp.ELLIPSIS)


# -----------------------------------------------------------------------------
# session_picker: interactive state machine (no real TTY needed)
# -----------------------------------------------------------------------------

def _rows(brain: BrainSessionManager) -> list[dict]:
    _seed(brain)
    return brain.list_sessions_rich()


def _picker(rows: list[dict], current: str | None = None) -> "sp._TerminalPicker":
    return sp._TerminalPicker(
        rows,
        title="Resume a session",
        current_session_id=current,
        preview_loader=lambda sid: [{"user": f"last prompt of {sid}", "assistant": "last reply"}],
        stdin=io.StringIO(),
        stdout=io.StringIO(),
        now=NOW,
        max_visible=10,
    )


def test_picker_arrows_and_jk_navigation(brain: BrainSessionManager):
    rows = _rows(brain)
    p = _picker(rows)
    assert p.handle_key("down") == (False, None) and p.index == 1
    p.handle_key("down")
    assert p.index == 1  # clamped
    p.handle_key("char:k")
    assert p.index == 0 and p.query == ""
    p.handle_key("char:j")
    assert p.index == 1
    done, chosen = p.handle_key("enter")
    assert done and chosen["session_id"] == rows[1]["session_id"]


def test_picker_typing_filters_and_jk_become_text(brain: BrainSessionManager):
    rows = _rows(brain)
    p = _picker(rows)
    for ch in "rel":
        p.handle_key("char:" + ch)
    assert p.query == "rel" and len(p.filtered) == 1
    p.handle_key("char:k")  # with a non-empty query, k is text
    assert p.query == "relk" and p.filtered == []
    assert p.handle_key("enter") == (False, None)  # nothing to pick: stay open
    p.handle_key("backspace")
    assert p.query == "rel" and len(p.filtered) == 1
    done, chosen = p.handle_key("enter")
    assert done and chosen["title"] == "Write release notes"


@pytest.mark.parametrize("key", ["esc", "cancel", "eof"])
def test_picker_cancel_keys(brain: BrainSessionManager, key: str):
    p = _picker(_rows(brain))
    assert p.handle_key(key) == (True, None)


def test_picker_frame_fits_width_and_shows_preview(brain: BrainSessionManager):
    rows = _rows(brain)
    for width in (40, 64, 100, 140):
        p = _picker(rows, current=rows[0]["session_id"])
        lines = p.render_lines(width, 30)
        plain = [ANSI_RE.sub("", ln) for ln in lines]
        assert all(cell_len(ln) <= width for ln in plain), (width, plain)
        body = "\n".join(plain)
        assert sp.DOT_ON in body and sp.DOT_OFF in body
        assert "(current)" in body
        assert "last prompt of" in body
        if width >= 64:
            assert f"last prompt of {rows[0]['session_id']}" in body
        assert "2 of 2" in body
    # Zero emoji in the rendered frame.
    assert not re.search("[\U0001F000-\U0001FFFF☀-⛿️]", body)


# -----------------------------------------------------------------------------
# session_picker: numbered fallback (non-TTY)
# -----------------------------------------------------------------------------

def _numbered(rows: list[dict], answer: str):
    out = io.StringIO()
    chosen = sp.pick_session_interactive(rows, console=None, stdin=io.StringIO(answer), stdout=out, now=NOW)
    return chosen, out.getvalue()


def test_numbered_fallback_selects_by_number_prefix_and_text(brain: BrainSessionManager):
    rows = _rows(brain)
    chosen, text = _numbered(rows, "2\n")
    assert chosen["session_id"] == rows[1]["session_id"]
    assert "Resume a session" in text and "1  " in text and "Select 1-2" in text

    short = sp.short_session_id(rows[0]["session_id"])
    assert _numbered(rows, short + "\n")[0]["session_id"] == rows[0]["session_id"]
    assert _numbered(rows, "release\n")[0]["title"] == "Write release notes"


@pytest.mark.parametrize("answer", ["\n", "", "999999999\n", "zzzqqq\n"])
def test_numbered_fallback_cancel_or_no_match(brain: BrainSessionManager, answer: str):
    assert _numbered(_rows(brain), answer)[0] is None


def test_picker_with_no_sessions_returns_none():
    out = io.StringIO()
    assert sp.pick_session_interactive([], stdin=io.StringIO("1\n"), stdout=out) is None
    assert "No saved sessions yet." in out.getvalue()
    assert sp.pick_session_interactive(MagicMock(), stdin=io.StringIO("1\n"), stdout=io.StringIO()) is None


# -----------------------------------------------------------------------------
# Resume header
# -----------------------------------------------------------------------------

def test_render_resume_header_format(brain: BrainSessionManager):
    ids = _seed(brain)
    session = next(r for r in brain.list_sessions_rich() if r["session_id"] == ids["auth"])
    buf = io.StringIO()
    console = Console(file=buf, force_terminal=False, width=100)
    sp.render_resume_header(console, session, sp.resumed_message_count(session), brain.get_recent_exchanges(ids["auth"], limit=2))
    out = buf.getvalue()
    short = sp.short_session_id(ids["auth"])
    assert f"● Resumed {short} · Audit the auth middleware · 6 messages" in out
    assert "› Audit the auth middleware" in out and "› Now add rate limiting" in out
    assert "Added a token bucket limiter." in out
    assert all(cell_len(ln) <= 100 for ln in out.splitlines())


def test_resumed_message_count_fallbacks():
    assert sp.resumed_message_count({"message_count": 4}) == 4
    assert sp.resumed_message_count({"turn_count": 3}) == 6
    assert sp.resumed_message_count({}, fallback=5) == 5


# -----------------------------------------------------------------------------
# cli.py wiring (REPL built without __init__ so no home-directory databases are opened)
# -----------------------------------------------------------------------------

def _bare_repl(brain: BrainSessionManager, session_id: str):
    from luminia_cloud.cli import CommercialREPL

    repl = CommercialREPL.__new__(CommercialREPL)
    repl.brain = brain
    repl.console = Console(file=io.StringIO(), force_terminal=False, width=110)
    repl.tui = MagicMock()
    repl.session_id = session_id
    repl.history = []
    repl.resumed_info = None
    return repl


def test_cli_resume_prefix_and_latest_still_work(brain: BrainSessionManager):
    ids = _seed(brain)
    current = brain.start_session(title="Workspace proj-alpha")
    repl = _bare_repl(brain, current)

    # Full-id prefix and short-id (substring) both resolve.
    assert repl.handle_slash_command(f"/resume {ids['docs']}") is True
    assert repl.session_id == ids["docs"]
    assert repl.handle_slash_command(f"/resume {sp.short_session_id(ids['docs'])}") is True
    assert repl.session_id == ids["docs"]
    assert [m["role"] for m in repl.history] == ["user", "assistant"]
    out = repl.console.file.getvalue()
    assert f"● Resumed {sp.short_session_id(ids['docs'])} · Write release notes · 2 messages" in out

    # `latest` with an empty history skips the current session (unchanged behaviour).
    repl.history = []
    assert repl.handle_slash_command("/resume latest") is True
    assert repl.session_id == ids["auth"]

    assert repl.handle_slash_command("/resume does-not-exist") is True
    repl.tui.render_error.assert_called_with("Session not found matching: does-not-exist")


@pytest.mark.parametrize("command", ["/resume", "/sessions", "/resume pick"])
def test_cli_picker_commands_load_chosen_session(brain: BrainSessionManager, command: str):
    ids = _seed(brain)
    repl = _bare_repl(brain, brain.start_session(title="Workspace proj-alpha"))
    seen: dict = {}

    def fake_pick(rows, **kwargs):
        seen["ids"] = [r["session_id"] for r in rows]
        seen["preview"] = kwargs["preview_loader"](ids["auth"])
        return next(r for r in rows if r["session_id"] == ids["auth"])

    with patch("luminia_cloud.cli.pick_session_interactive", side_effect=fake_pick):
        assert repl.handle_slash_command(command) is True

    assert seen["ids"] == [ids["docs"], ids["auth"]]
    assert seen["preview"][-1]["user"] == "Now add rate limiting"
    assert repl.session_id == ids["auth"]
    assert repl.resumed_info["message_count"] == 6
    out = repl.console.file.getvalue()
    assert f"● Resumed {sp.short_session_id(ids['auth'])} · Audit the auth middleware · 6 messages" in out
    assert "› Now add rate limiting" in out


def test_cli_picker_cancel_keeps_current_session(brain: BrainSessionManager):
    _seed(brain)
    current = brain.start_session(title="Workspace proj-alpha")
    repl = _bare_repl(brain, current)
    with patch("luminia_cloud.cli.pick_session_interactive", return_value=None):
        assert repl.handle_slash_command("/resume") is True
    assert repl.session_id == current and repl.resumed_info is None
    assert "No session selected." in repl.console.file.getvalue()


def test_cli_resume_flag_defaults_to_picker():
    from luminia_cloud.cli import build_argument_parsers

    _, gen_parser, _ = build_argument_parsers()
    assert gen_parser.parse_args(["--resume"]).resume == "pick"
    assert gen_parser.parse_args(["--resume", "latest"]).resume == "latest"
    assert gen_parser.parse_args(["--resume", "ab12"]).resume == "ab12"
    assert gen_parser.parse_args([]).resume is None


def test_cli_prompt_is_calm(brain: BrainSessionManager):
    repl = _bare_repl(brain, "x")
    prompt = repl._get_prompt_string()
    text = getattr(prompt, "value", prompt)
    assert "›" in text and "luminia&gt;" not in text and "TOOLS:" not in text


def test_cli_and_picker_sources_have_no_toy_emoji():
    root = Path(__file__).resolve().parent.parent / "luminia_cloud"
    toy = re.compile("[\U0001F000-\U0001FFFF☀-⛿️⊘✅✔✖]")
    for name in ("cli.py", "session_picker.py"):
        hits = [ln for ln in (root / name).read_text(encoding="utf-8").splitlines() if toy.search(ln)]
        assert hits == [], f"{name}: {hits[:3]}"
