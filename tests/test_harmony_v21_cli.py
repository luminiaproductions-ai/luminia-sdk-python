"""
Unit Tests for Luminia CLI v2.1 (Argon Design + Symbiosis Harmony Suite)
========================================================================
Verifies:
1. Pure Circular CNC Mechanical 7-Blade Leica Diaphragm Emblem & 24-bit Renderer
2. Claude Code / AGY CLI / Codex CLI style Split-Column Header Panel
3. Live Account, lum_live_* Key & 300 Preview Credits Synchronization (/sync, /account)
4. AETHOS - SYMBIOSIS v2.1 (aethos-symbiosis-v2) Tier & /swarm Support
5. Zero lightning emojis (⚡) and zero legacy refusal/censorship strings
"""

from __future__ import annotations

import argparse
import io
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from rich.console import Console

from luminia_cloud.cli import (
    _extract_account_metrics,
    handle_models,
    handle_sync,
)
from luminia_cloud.config import resolve_model_id
from luminia_cloud.eye_banner import (
    render_7blade_eye,
    render_compact_leica_emblem,
    render_luminia_banner_panel,
)
from luminia_cloud.tui import CommercialTUI


def test_symbiosis_harmony_banner_and_sync():
    """Verify Circular 7-Blade Leica Emblem and 300 Preview Credits extraction."""
    emblem = render_compact_leica_emblem()
    assert "⊕" in emblem.plain
    assert "╭─────╮" in emblem.plain

    metrics = _extract_account_metrics(
        {
            "account": {"email": "bro@luminiaproductions.com"},
            "tier": "Preview",
            "credit": {
                "preview_credit_active": True,
                "credit_balance_millicents": 300000,
            },
            "api_key": {"prefix": "lum_live_99a1"},
        }
    )
    assert metrics["email"] == "bro@luminiaproductions.com"
    assert metrics["preview_credits"] == 300
    assert metrics["key_prefix"] == "lum_live_99a1"
    assert metrics["is_free_preview"] is True


def test_split_banner_panel_renders_account_and_leica_logo():
    """Verify split header renders Circular Leica Emblem + live account/key/300 Preview Credits."""
    console = Console(file=io.StringIO(), force_terminal=False, width=140)
    render_luminia_banner_panel(
        console=console,
        model_id="aethos-symbiosis-v2",
        mode="full-auto",
        account_info={
            "email": "founder@luminiaproductions.com",
            "tier": "Sovereign",
            "key_prefix": "lum_live_77f2",
            "is_free_preview": True,
            "preview_credits": 300,
        },
        git_branch="main",
    )
    out = console.file.getvalue()
    assert "LUMINIA AETHOS — NOVA & SYMBIOSIS" in out
    assert "founder@luminiaproductions.com" in out
    assert "lum_live_77f2" in out
    assert "300 Preview Credits" in out
    assert "In-Depth Systems Engineering" in out
    assert "Uninterrupted Execution" in out
    assert "⊕" in out


def test_symbiosis_v2_model_resolution_and_sync_command():
    """Verify aethos-symbiosis-v2 alias resolution and handle_sync execution."""
    assert resolve_model_id("symbiosis") == "aethos-symbiosis-v2"
    assert resolve_model_id("raijin") == "aethos-symbiosis-v2"

    console = Console(file=io.StringIO(), force_terminal=True, width=140)
    tui = CommercialTUI(console=console)

    mock_client = MagicMock()
    mock_client.base_url = "https://api.luminiaproductions.com"
    mock_client.sync_account.return_value = {
        "account": {"email": "operator@luminiaproductions.com"},
        "tier": "Preview Credit",
        "credit": {"preview_credit_active": True, "credit_balance_millicents": 300000},
        "api_key": {"prefix": "lum_live_sync88"},
    }

    with patch("luminia_cloud.cli.CommercialConfig") as mock_cfg_cls, patch(
        "luminia_cloud.cli.LuminiaCloudClient", return_value=mock_client
    ):
        mock_cfg = MagicMock()
        mock_cfg.is_authenticated = True
        mock_cfg.api_key = "lum_live_sync880000"
        mock_cfg.session_token = None
        mock_cfg.base_url = "https://api.luminiaproductions.com"
        mock_cfg_cls.return_value = mock_cfg

        rc = handle_sync(argparse.Namespace(base_url=None), console, tui)
        assert rc == 0
        out = console.file.getvalue()
        assert "Synchronized CLI credentials" in out
        assert "lum_live_sync88" in out
        assert "300 Preview Credits" in out


def test_corporate_keys_dict_extraction_use_and_rotate():
    """Verify corporate /v1/keys create dict extraction, live activation, use, rotate, and active badge."""
    from luminia_cloud.cli import handle_keys

    console = Console(file=io.StringIO(), force_terminal=False, width=160)
    tui = CommercialTUI(console=console)

    # 1. Test render_keys_table with active_key and corporate columns
    keys_payload = [
        {
            "id": "key_live_01",
            "name": "Corporate Master",
            "key_prefix": "lum_live_corp01",
            "tier": "Enterprise",
            "rate_limit_rpm": 120,
            "tokens_used_this_month": 45000,
            "monthly_token_quota": 5000000,
            "created_at": "2026-11-19T12:00:00Z",
            "status": "Active",
        },
        {
            "id": "key_live_02",
            "name": "Backup Key",
            "key_prefix": "lum_live_back02",
            "status": "Active",
        },
    ]
    tui.render_keys_table(keys_payload, active_key="lum_live_corp01_secret999")
    out_table = console.file.getvalue()
    assert "ACTIVE (LIVE)" in out_table
    assert "Corporate Master" in out_table
    assert "120 rpm" in out_table
    assert "45,000 / 5,000,000" in out_table

    # 2. Test handle_keys("create") when res["key"] is a dict (POST /v1/keys production response)
    console.file.truncate(0)
    console.file.seek(0)
    mock_client = MagicMock()
    mock_client.create_key.return_value = {
        "secret_key": "lum_live_newly_created_secret_xyz",
        "key": {
            "id": "key_new_99",
            "name": "Ops Key",
            "key_prefix": "lum_live_newly_",
            "tier": "Sovereign",
            "rate_limit_rpm": 60,
        },
    }
    with patch("luminia_cloud.cli.CommercialConfig") as mock_cfg_cls, patch(
        "luminia_cloud.cli.LuminiaCloudClient", return_value=mock_client
    ):
        mock_cfg = MagicMock()
        mock_cfg.is_authenticated = True
        mock_cfg.api_key = "lum_live_old_key"
        mock_cfg.session_token = None
        mock_cfg.base_url = "https://api.luminiaproductions.com"
        mock_cfg_cls.return_value = mock_cfg

        rc = handle_keys(
            argparse.Namespace(action="create", target="Ops Key", name="Ops Key", id=None, base_url=None),
            console,
            tui,
        )
        assert rc == 0
        mock_cfg.update.assert_called_with(api_key="lum_live_newly_created_secret_xyz", auto_save=True)
        out_create = console.file.getvalue()
        assert "lum_live_newly_created_secret_xyz" in out_create
        assert "ACTIVATED IN ~/.luminia/config.json" in out_create

    # 3. Test handle_keys("rotate") creates new key, auto-activates it, and revokes old matching key
    console.file.truncate(0)
    console.file.seek(0)
    mock_client.list_keys.return_value = [
        {"id": "key_old_77", "name": "Old Key", "key_prefix": "lum_live_old_key"}
    ]
    mock_client.create_key.return_value = {
        "secret_key": "lum_live_rotated_fresh_999",
        "key": {"id": "key_rot_88", "name": "Rotated Key", "key_prefix": "lum_live_rotate"},
    }
    with patch("luminia_cloud.cli.CommercialConfig") as mock_cfg_cls, patch(
        "luminia_cloud.cli.LuminiaCloudClient", return_value=mock_client
    ):
        mock_cfg = MagicMock()
        mock_cfg.is_authenticated = True
        mock_cfg.api_key = "lum_live_old_key_full"
        mock_cfg.session_token = None
        mock_cfg.base_url = "https://api.luminiaproductions.com"
        mock_cfg_cls.return_value = mock_cfg

        rc_rot = handle_keys(
            argparse.Namespace(action="rotate", target="Rotated Key", name="Rotated Key", id=None, base_url=None),
            console,
            tui,
        )
        assert rc_rot == 0
        mock_client.revoke_key.assert_called_once_with("key_old_77")
        mock_cfg.update.assert_called_with(api_key="lum_live_rotated_fresh_999", auto_save=True)


def test_live_input_bar_cursor_navigation_and_esc_cancel():
    """Verify LiveInputBar cursor movement (arrows, Home/End, Ctrl+A/E/W/U, Delete) and Esc cancel."""
    from luminia_cloud.tui import LiveInputBar

    bar = LiveInputBar(tier_label="symbiosis")
    # Type "hello world"
    bar.handle_key_sequence("hello world")
    assert bar.current_text == "hello world"
    assert bar.cursor_pos == 11

    # Left arrow 5 times -> cursor before 'w'
    bar.handle_key_sequence("\x1b[D" * 5)
    assert bar.cursor_pos == 6

    # Insert "brave " at cursor
    bar.handle_key_sequence("brave ")
    assert bar.current_text == "hello brave world"
    assert bar.cursor_pos == 12

    # Ctrl+W deletes "brave " before cursor
    bar.handle_key_sequence("\x17")
    assert bar.current_text == "hello world"
    assert bar.cursor_pos == 6

    # Home (\x1b[H) moves cursor to 0, Delete (\x1b[3~) deletes 'h'
    bar.handle_key_sequence("\x1b[H\x1b[3~")
    assert bar.current_text == "ello world"
    assert bar.cursor_pos == 0

    # End (\x1b[F) moves cursor to end, Backspace deletes 'd'
    bar.handle_key_sequence("\x1b[F\x7f")
    assert bar.current_text == "ello worl"

    # Ctrl+U clears line
    bar.handle_key_sequence("\x15")
    assert bar.current_text == ""
    assert bar.cursor_pos == 0

    # Standalone Esc requests stream cancellation
    assert bar.cancel_requested is False
    bar.handle_key_sequence("\x1b")
    assert bar.cancel_requested is True


def test_tools_dispatch_normalization_and_typo_autoheal(tmp_path: Path):
    """Verify trailing-whitespace arg keys, edit_file aliases, read_file typo auto-heal, and relative paths."""
    from luminia_cloud.tools import CommercialToolHarness, extract_tool_calls

    sub = tmp_path / "src" / "api"
    sub.mkdir(parents=True)
    target_file = sub / "route.ts"
    target_file.write_text("export const status = 'ok';\n", encoding="utf-8")

    harness = CommercialToolHarness(workspace_root=str(tmp_path))

    # 1. Trailing whitespace in tool call keys ("args ", "command ")
    raw_resp = '<tool_call>{"tool": "run_command", "args ": {"command ": "echo ok"}}</tool_call>'
    calls = extract_tool_calls(raw_resp)
    assert len(calls) == 1
    assert calls[0]["name"] == "run_command"
    assert calls[0]["arguments"] == {"command": "echo ok"}

    # 2. read_file single-character filename typo auto-heal (rroute.ts -> route.ts)
    res_read = harness.execute_tool("read_file", {"path": "src/api/rroute.ts", "start_line": "1", "end_line": "5"})
    assert res_read["success"] is True
    assert "export const status" in res_read["content"]
    assert res_read.get("auto_healed_from") == "src/api/rroute.ts"

    # 2b. System-prompt placeholder tool calls are ignored by extract_tool_calls
    placeholder_resp = '<tool_call>{"tool": "run_shell", "args": {"command": "bash command"}}</tool_call>'
    assert extract_tool_calls(placeholder_resp) == []

    # 3. edit_file with old_str / new_str aliases and file_path alias
    res_edit = harness.execute_tool(
        "edit_file",
        {
            "file_path": "src/api/route.ts",
            "old_str": "export const status = 'ok';",
            "new_str": "export const status = 'hardened';",
        },
    )
    assert res_edit["success"] is True
    assert "hardened" in target_file.read_text(encoding="utf-8")

    # 4. list_files and search_text return workspace-relative paths
    res_list = harness.execute_tool("list_files", {"directory": "src", "recursive": True})
    assert res_list["success"] is True
    assert "src/api/route.ts" in res_list["files"]

    res_search = harness.execute_tool("search_text", {"pattern": "hardened", "directory": "src"})
    assert res_search["success"] is True
    assert res_search["matches"][0]["path"] == "src/api/route.ts"


def test_compact_context_preserves_tool_pairs_and_brain_db_strips_empty_turns(tmp_path: Path):
    """Verify compact_context never orphans <tool_call>/[TOOL_RESULT] pairs and BrainDB drops empty turns."""
    from luminia_cloud.agentic_engine import compact_context
    from luminia_cloud.brain_db import BrainSessionManager

    # 1. Build 14 messages with tool_call -> [TOOL_RESULT] pairs
    messages = [
        {"role": "user", "content": "Audit src/auth.py and fix token validation"},
        {"role": "assistant", "content": '<tool_call>{"name": "read_file", "arguments": {"path": "src/auth.py"}}</tool_call>'},
    ]
    for i in range(6):
        messages.append({"role": "user", "content": f"[TOOL_RESULT tool=read_file]\nline {i}"})
        messages.append(
            {
                "role": "assistant",
                "content": f'<tool_call>{{"name": "run_command", "arguments": {{"command": "pytest -k test_{i}"}}}}</tool_call>',
            }
        )
    compacted, stats = compact_context(messages, keep_recent_turns=4)
    assert stats["compacted"] is True
    # Any [TOOL_RESULT] in compacted must be immediately preceded by an assistant <tool_call>
    for idx, msg in enumerate(compacted):
        if msg["content"].startswith("[TOOL_RESULT"):
            assert idx > 0 and compacted[idx - 1]["role"] == "assistant"
            assert "<tool_call>" in compacted[idx - 1]["content"]
    # Strict role alternation check
    for idx in range(1, len(compacted)):
        assert compacted[idx]["role"] != compacted[idx - 1]["role"]

    # 2. BrainSessionManager resume_session("latest") and get_session_history empty-turn filtering
    db = BrainSessionManager(workspace="/tmp/ws", db_path=tmp_path / "sessions.db", brain_base=tmp_path / "brain")
    s1 = db.start_session(title="Workspace ws")
    db.record_turn("Audit proxy.ts", "Found middleware in proxy.ts", tokens=120)
    # Empty assistant response should be ignored by record_turn
    db.record_turn("Broken empty step", "", tokens=0)
    hist = db.get_session_history(s1)
    assert len(hist) == 2
    assert all(m["content"].strip() for m in hist)

    # Start a new 0-turn session (simulating CLI startup before --resume latest)
    s2 = db.start_session(title="Workspace ws")
    resumed = db.resume_session("latest", exclude_session_id=s2)
    assert resumed is not None
    assert resumed["session_id"] == s1
    assert resumed["title"] == "Audit proxy.ts"


def test_repl_slash_commands_and_repetition_scrubber(tmp_path: Path):
    """Verify REPL /sessions, /ps, /diff (with harness undo stack) and repetition loop trimming."""
    from luminia_cloud.agentic_engine import PermissionMode
    from luminia_cloud.cli import CommercialREPL
    from luminia_cloud.client import _detect_repetition_degeneration, _trim_repetition_tail
    from luminia_cloud.config import CommercialConfig
    from luminia_cloud.opsec_scrubber import scrub_commercial_opsec

    # 1. BDP header scrubbing & repetition loop trimming
    leaked = "BDP:1BRAIN|TIER:SYMBIOSIS_V2.1|MODE:1_BRAIN_UNIFIED\nReal architectural analysis."
    scrubbed = scrub_commercial_opsec(leaked)
    assert "BDP:" not in scrubbed
    assert "Real architectural analysis." in scrubbed

    degen = "Let us check the form components: " + ", ".join(["UpdateForm"] * 25)
    assert _detect_repetition_degeneration(degen) is True
    trimmed = _trim_repetition_tail(degen)
    assert len(trimmed) < len(degen)

    # 2. REPL slash commands (/sessions, /ps, /diff) without UnboundLocalError: Table
    console = Console(file=io.StringIO(), force_terminal=False, width=120)
    cfg = CommercialConfig(api_key="lum_live_test_repl", base_url="http://127.0.0.1:18090")
    with patch("luminia_cloud.cli.BrainSessionManager") as mock_brain_cls:
        mock_brain = MagicMock()
        mock_brain.start_session.return_value = "sess_test_01"
        mock_brain.list_sessions.return_value = [
            {
                "session_id": "sess_test_01",
                "title": "Audit workspace",
                "model": "aethos-symbiosis-v2",
                "turn_count": 3,
                "total_tokens": 450,
                "updated_at": "2026-11-19T20:00:00Z",
            }
        ]
        mock_brain.list_subagents.return_value = []
        mock_brain_cls.return_value = mock_brain

        repl = CommercialREPL(
            config=cfg,
            model_tier="symbiosis",
            tools_enabled=True,
            console=console,
            animate=False,
            permission_mode=PermissionMode.ASK,
        )
        # /sessions and /ps must not raise UnboundLocalError: Table
        assert repl.handle_slash_command("/sessions") is True
        assert repl.handle_slash_command("/ps") is True

        # PermissionGate in ASK mode blocks write_file and edit_file
        allowed_w, _ = repl.agentic_engine.permission_gate.check_permission("write_file", {"path": "x.py"})
        allowed_r, _ = repl.agentic_engine.permission_gate.check_permission("read_file", {"path": "x.py"})
        assert allowed_w is False
        assert allowed_r is True


def test_luminiacode_full_access_mode_and_tab_alt_s_hotkeys():
    """Verify FULL-ACCESS mode, /full, Tab/Shift+Tab mode cycling, and Alt+S swarm board hotkey."""
    from luminia_cloud.agentic_engine import PermissionGate, PermissionMode
    from luminia_cloud.cli import CommercialREPL, build_argument_parsers
    from luminia_cloud.config import CommercialConfig
    from luminia_cloud.tui import LiveInputBar

    # 1. PermissionMode.FULL_ACCESS aliases and PermissionGate auto-approval
    assert PermissionMode.from_str("full-access") == PermissionMode.FULL_ACCESS
    assert PermissionMode.from_str("yolo") == PermissionMode.FULL_ACCESS
    assert PermissionMode.from_str("full") == PermissionMode.FULL_ACCESS
    gate = PermissionGate(mode=PermissionMode.FULL_ACCESS)
    allowed, reason = gate.check_permission("write_file", {"path": "/tmp/any_file.py"})
    assert allowed is True
    assert "full-access" in reason

    # 2. CLI parser supports --full-access, --yolo, --auto, --mode full-access
    _, gen_parser, _ = build_argument_parsers()
    parsed = gen_parser.parse_args(["--full-access", "audit repo"])
    assert parsed.full_access is True

    # 3. LiveInputBar Tab (\t), Shift+Tab (\x1b[Z), and Alt+S (\x1bs)
    bar = LiveInputBar(tier_label="symbiosis")
    bar.handle_key_sequence("\t")
    assert bar.mode_cycle_requested is True
    bar.mode_cycle_requested = False
    bar.handle_key_sequence("\x1b[Z")
    assert bar.mode_cycle_requested is True
    bar.handle_key_sequence("\x1bs")
    assert bar.board_requested is True

    # 4. REPL /full and cycle_permission_mode()
    console = Console(file=io.StringIO(), force_terminal=False, width=140)
    cfg = CommercialConfig(api_key="lum_live_test_full", base_url="http://127.0.0.1:18090")
    with patch("luminia_cloud.cli.BrainSessionManager") as mock_brain_cls:
        mock_brain_cls.return_value.start_session.return_value = "sess_full_01"
        repl = CommercialREPL(config=cfg, model_tier="symbiosis", console=console, permission_mode=PermissionMode.ASK)
        assert repl.handle_slash_command("/full") is True
        assert repl.permission_mode == PermissionMode.FULL_ACCESS
        assert repl.harness.full_access is True
        # Cycle FULL_ACCESS -> AUTO_EDIT -> ASK -> FULL_ACCESS
        assert repl.cycle_permission_mode() == PermissionMode.AUTO_EDIT
        assert repl.cycle_permission_mode() == PermissionMode.ASK
        assert repl.cycle_permission_mode() == PermissionMode.FULL_ACCESS


def test_luminiacode_swarm_board_todo_and_subagent_tools(tmp_path: Path):
    """Verify SwarmBoard, TodoManager (todowrite/todoread), LuminiaAgentRegistry, and first-class tools."""
    from luminia_cloud.swarm_board import LuminiaAgentRegistry, LuminiaSwarmCoordinator, SwarmBoard, TodoManager
    from luminia_cloud.tools import CommercialToolHarness

    harness = CommercialToolHarness(workspace_root=str(tmp_path))
    harness.todo_manager = TodoManager(storage_path=tmp_path / "todos.json")
    harness.swarm_board = SwarmBoard(db_path=tmp_path / "board.db", workspace=str(tmp_path))
    harness.agent_registry = LuminiaAgentRegistry(
        board=harness.swarm_board,
        custom_agents_path=tmp_path / "custom_agents.json",
    )
    harness.swarm_coordinator = LuminiaSwarmCoordinator(
        board=harness.swarm_board,
        registry=harness.agent_registry,
    )

    mock_client = MagicMock()
    mock_client.chat.return_value = {"content": "Subagent reconnaissance complete: 3 endpoints verified."}
    harness.client = mock_client

    # 1. todowrite & todoread
    res_tw = harness.execute_tool(
        "todowrite",
        {
            "todos": [
                {"id": "t1", "content": "Audit proxy.ts", "status": "completed", "priority": "high"},
                {"id": "t2", "content": "Run vitest suite", "status": "in_progress", "priority": "medium"},
            ]
        },
    )
    assert res_tw["success"] is True
    assert res_tw["count"] == 2
    res_tr = harness.execute_tool("todoread", {})
    assert res_tr["success"] is True
    assert len(res_tr["todos"]) == 2

    # 2. post_message & read_board
    res_pm = harness.execute_tool("post_message", {"text": "@auditor @verifier [done] Auth check passed"})
    assert res_pm["success"] is True
    assert res_pm["seq"] == 1
    assert res_pm["kind"] == "done"
    assert "auditor" in res_pm["mentions"]

    res_rb = harness.execute_tool("read_board", {"since": 0, "limit": 10})
    assert res_rb["success"] is True
    assert res_rb["head"] == 1
    assert res_rb["messages"][0]["text"] == "@auditor @verifier [done] Auth check passed"

    # 3. define_subagent, invoke_subagent, send_message, manage_subagents
    res_def = harness.execute_tool(
        "define_subagent",
        {
            "name": "crypto-reviewer",
            "description": "Cryptographic implementation auditor",
            "system_prompt": "Inspect cryptographic primitives.",
        },
    )
    assert res_def["success"] is True
    assert res_def["type"] == "crypto-reviewer"

    res_inv = harness.execute_tool(
        "invoke_subagent",
        {"agent_type": "explorer", "task_prompt": "Map all auth routes"},
    )
    assert res_inv["success"] is True
    assert "3 endpoints verified" in res_inv["report"]
    cid = res_inv["conversation_id"]

    res_msg = harness.execute_tool("send_message", {"recipient": cid, "message": "Check middleware too"})
    assert res_msg["success"] is True

    res_mng = harness.execute_tool("manage_subagents", {"action": "list"})
    assert res_mng["success"] is True
    assert any(inst["conversation_id"] == cid for inst in res_mng["subagents"])

    # 4. swarm tool actions (title, status, models)
    res_sw_title = harness.execute_tool("swarm", {"action": "title", "title": "LuminiaCode Hardening Swarm"})
    assert res_sw_title["success"] is True
    res_sw_status = harness.execute_tool("swarm", {"action": "status"})
    assert res_sw_status["success"] is True
    assert res_sw_status["title"] == "LuminiaCode Hardening Swarm"


def test_luminiacode_20fps_async_spinning_wheel_and_tool_spinner():
    """Verify 20-FPS async queue stream consumer and run_with_tool_spinner."""
    import time as _time
    from luminia_cloud.swarm_board import ORBIT_FRAMES, SLIDE_FRAMES, WHEEL_FRAMES

    assert len(WHEEL_FRAMES) == 10
    assert len(ORBIT_FRAMES) == 6
    assert len(SLIDE_FRAMES) == 10

    console = Console(file=io.StringIO(), force_terminal=False, width=120)
    tui = CommercialTUI(console=console)

    def _delayed_events():
        yield {"type": "phase", "phase": "◈ LuminiaCode Radar..."}
        _time.sleep(0.06)
        yield {"type": "think_delta", "text": "Analyzing "}
        yield {"type": "think_delta", "text": "architecture..."}
        yield {"type": "content_delta", "text": "All systems "}
        yield {"type": "content_delta", "text": "verified."}
        yield {"type": "done", "usage": {"prompt_tokens": 20, "completion_tokens": 10, "total_tokens": 30}}

    result = tui.render_live_stream(_delayed_events(), model_id="aethos-symbiosis-v2")
    assert result["content"] == "All systems verified."
    assert result["reasoning"] == "Analyzing architecture..."
    assert result["cancelled"] is False

    tool_out = tui.run_with_tool_spinner("read_file", lambda: {"success": True, "lines": 42})
    assert tool_out == {"success": True, "lines": 42}


def test_luminiacode_default_model_env_override():
    """Verify LUMINIACODE_DEFAULT_MODEL is honored when --model is omitted."""
    import os as _os
    from luminia_cloud.cli import main

    captured: dict = {}

    class _DummyREPL:
        resumed_info = None
        session_id = "dummy"

        def __init__(self, config, model_tier, **kwargs):
            captured["model_tier"] = model_tier
            captured["permission_mode"] = kwargs.get("permission_mode")

        def run(self):
            pass

    with patch.dict(_os.environ, {"LUMINIACODE_DEFAULT_MODEL": "aethos-symbiosis-v2", "LUMINIACODE_DEFAULT_MODE": "full-access"}), patch(
        "luminia_cloud.cli.CommercialREPL", side_effect=_DummyREPL
    ):
        rc = main([])
        assert rc == 0
        assert captured["model_tier"] == "aethos-symbiosis-v2"
        assert str(captured["permission_mode"].value) == "full-access"


def test_subagent_tool_first_anti_hallucination_and_alias_normalization(tmp_path: Path):
    """Verify subagent Step 1 enforces real tool inspection when no tools are emitted and allows tool aliases."""
    from luminia_cloud.swarm_board import LuminiaAgentRegistry, SwarmBoard
    from luminia_cloud.tools import CommercialToolHarness

    (tmp_path / "proxy.ts").write_text("export function isMobileBearerRoute() { return true; }\n", encoding="utf-8")
    harness = CommercialToolHarness(workspace_root=str(tmp_path))
    board = SwarmBoard(db_path=tmp_path / "board_anti.db", workspace=str(tmp_path))
    reg = LuminiaAgentRegistry(board=board, custom_agents_path=tmp_path / "custom_anti.json")

    call_responses = [
        # Step 1 attempt: model tries to answer without inspecting disk -> registry must push it to call a tool!
        {"content": "I guess maybe app/api/fake.py handles auth."},
        # Step 2: model emits aliased tool `ls` (alias for `list_files`)
        {"content": '<tool_call>{"tool": "ls", "args": {"directory": "."}}</tool_call>'},
        # Step 3: model gives verified final answer
        {"content": "Verified proxy.ts exists in workspace."},
    ]
    mock_client = MagicMock()
    mock_client.chat.side_effect = call_responses

    res = reg.spawn(
        agent_type="explorer",
        task_prompt="List workspace auth files",
        client=mock_client,
        harness=harness,
        show_live_spinner=False,
    )
    assert res["success"] is True
    assert res["steps"] == 3
    assert "Verified proxy.ts exists" in res["report"]
    # Ensure sys_prompt included real workspace root manifest
    sys_sent = mock_client.chat.call_args_list[0].kwargs["system_prompt"]
    assert "proxy.ts" in sys_sent


def test_deep_step_compaction_ledger_and_malformed_json_recovery():
    """Verify compact_context preserves bare-JSON tool calls, read_file line ranges, search hits, todowrite state, and REPL recovers from malformed tool JSON."""
    from luminia_cloud.agentic_engine import PermissionMode, compact_context
    from luminia_cloud.cli import CommercialREPL
    from luminia_cloud.config import CommercialConfig

    # 1. compact_context ledger over bare-JSON assistant calls + [TOOL_RESULT] observations
    msgs = [
        {"role": "user", "content": "Audit proxy.ts and run vitest"},
        {"role": "assistant", "content": '{"tool": "todowrite", "args": {"todos": [{"id": "t1", "content": "Read proxy.ts", "status": "completed"}]}}'},
        {"role": "user", "content": '[TOOL_RESULT tool=todowrite]\n{"success": true, "count": 1, "todos": [{"id": "t1", "content": "Read proxy.ts", "status": "completed"}]}'},
        {"role": "assistant", "content": '{"tool": "read_file", "args": {"path": "proxy.ts", "start_line": 1, "end_line": 120}}'},
        {"role": "user", "content": '[TOOL_RESULT tool=read_file]\n{"success": true, "path": "/ws/proxy.ts", "start_line": 1, "end_line": 120, "total_lines": 498, "content": "ok"}'},
        {"role": "assistant", "content": '{"tool": "search_text", "args": {"pattern": "isMobileBearerRoute", "directory": "."}}'},
        {"role": "user", "content": '[TOOL_RESULT tool=search_text]\n{"success": true, "pattern": "isMobileBearerRoute", "count": 2, "matches": [{"path": "proxy.ts", "line": 321}]}'},
    ]
    for i in range(6):
        msgs.append({"role": "assistant", "content": f'<tool_call>{{"tool": "read_file", "args": {{"path": "f{i}.ts"}}}}</tool_call>'})
        msgs.append({"role": "user", "content": f'[TOOL_RESULT tool=read_file]\n{{"success": true, "path": "f{i}.ts", "start_line": 1, "end_line": 10, "total_lines": 10}}'})

    compacted, stats = compact_context(msgs, keep_recent_turns=4)
    assert stats["compacted"] is True
    digest_block = compacted[1]["content"] if len(compacted) > 1 and "<commit_digest" in compacted[1]["content"] else compacted[0]["content"]
    assert "/ws/proxy.ts:1-120/498" in digest_block
    assert "isMobileBearerRoute" in digest_block
    assert "Read proxy.ts" in digest_block

    # 2. REPL malformed tool JSON auto-retry ([TOOL_CALL_PARSE_ERROR]) instead of premature loop exit
    console = Console(file=io.StringIO(), force_terminal=False, width=120)
    cfg = CommercialConfig(api_key="lum_live_test_retry", base_url="http://127.0.0.1:18090")
    mock_client = MagicMock()
    mock_client.is_authenticated = True
    mock_client.base_url = "http://127.0.0.1:18090"
    mock_client.sync_account.return_value = {"account": {"email": "op@luminiaproductions.com"}}
    # Step 1: malformed broken JSON -> retry -> Step 2: valid final prose -> Exit REPL
    mock_client.chat.side_effect = [
        {"content": '{"tool": "invoke_subagent", "args": {"broken', "usage": {}},
        {"content": "Recovered cleanly and finished audit.", "usage": {}},
    ]

    with patch("luminia_cloud.cli.BrainSessionManager") as mock_brain_cls, patch(
        "luminia_cloud.cli.LuminiaCloudClient", return_value=mock_client
    ), patch("builtins.input", side_effect=["Audit sandbox", "/exit"]):
        mock_brain_cls.return_value.start_session.return_value = "sess_retry_01"
        repl = CommercialREPL(
            config=cfg,
            model_tier="symbiosis",
            console=console,
            permission_mode=PermissionMode.FULL_ACCESS,
        )
        # Ensure non-streaming fallback so mock_client.chat is used
        del mock_client.stream_chat
        repl.session = None
        try:
            repl.run()
        except SystemExit:
            pass
        assert mock_client.chat.call_count == 2
        retry_prompt = mock_client.chat.call_args_list[1].kwargs["prompt"]
        assert "[TOOL_CALL_PARSE_ERROR]" in retry_prompt


def test_strip_hallucinated_tool_results_and_mojibake_repair(tmp_path: Path):
    """Verify fabricated [TOOL_RESULT] blocks are stripped while keeping leading real tool calls intact, plus raw_decode fallback in md_regex and Mojibake repair."""
    from luminia_cloud.swarm_board import SwarmBoard
    from luminia_cloud.tools import extract_tool_calls, strip_hallucinated_tool_results

    # 1. Model emits real run_shell JSON followed by fabricated [TOOL_RESULT] inside same unclosed fence
    hallucinated_resp = (
        "Let me run the tests.\n"
        "```json\n"
        '{"tool": "run_shell", "args": {"command": "npx vitest run"}}\n'
        "\n"
        '[TOOL_RESULT tool=run_shell]\n'
        '{"success": true, "stdout": "FAKE VITEST PASS"}\n'
        "```\n"
        "Also checking todos:\n"
        "```json\n"
        '{"tool": "todoread", "args": {}}\n'
        "```"
    )
    cleaned, fabricated = strip_hallucinated_tool_results(hallucinated_resp)
    assert fabricated is True
    assert "FAKE VITEST PASS" not in cleaned
    assert "npx vitest run" in cleaned

    # extract_tool_calls must extract the REAL run_shell call (via raw_decode inside md_regex) and drop the fabricated output
    calls = extract_tool_calls(hallucinated_resp)
    assert len(calls) == 1
    assert calls[0]["name"] == "run_shell"
    assert calls[0]["arguments"] == {"command": "npx vitest run"}

    # 2. Pure hallucinated [TOOL_RESULT] with no tool call -> returns empty calls so REPL triggers [HALLUCINATION_REJECTED]
    pure_fake = 'Done!\n[TOOL_RESULT tool=read_file]\n{"success": true, "content": "invented"}'
    c2, fab2 = strip_hallucinated_tool_results(pure_fake)
    assert fab2 is True
    assert "invented" not in c2
    assert extract_tool_calls(pure_fake) == []

    # 3. SwarmBoard repairs Latin-1 UTF-8 Mojibake (e.g. ðŸŽ‰ -> 🎉)
    board = SwarmBoard(db_path=tmp_path / "m_board.db", workspace=str(tmp_path))
    mojibake = "🎉 Test!".encode("utf-8").decode("latin-1")
    res_p = board.post_message("verifier-1", mojibake)
    assert res_p["text"] == "🎉 Test!"
    assert board.read_board(limit=5)["messages"][0]["text"] == "🎉 Test!"

    # 4. _build_compact_tool_obs strips ANSI escape codes from stdout/stderr and client repairs Mojibake
    import json as _json
    from luminia_cloud.cli import _build_compact_tool_obs
    from luminia_cloud.client import _repair_mojibake

    obs_raw = _build_compact_tool_obs(
        "run_shell",
        {"success": True, "stdout": "\x1b[32m30 passed\x1b[0m\n", "stderr": "\x1b[31mwarn\x1b[0m"},
    )
    obs_parsed = _json.loads(obs_raw)
    assert "\x1b[" not in obs_parsed["stdout"]
    assert obs_parsed["stdout"].strip() == "30 passed"
    assert obs_parsed["stderr"] == "warn"
    assert _repair_mojibake("geÃ¯mplementeerd") == "geïmplementeerd"
    # Segment-aware Mojibake repair preserves valid high-Unicode symbols alongside Mojibake
    assert _repair_mojibake("◈ formula â€” fixed") == "◈ formula — fixed"


def test_tool_loop_guard_mutation_reset_oscillation_and_turn_collapse():
    """Verify ToolLoopGuard blocks duplicates/oscillations/repeats without false-triggering after edits, and turn history collapses cleanly."""
    from luminia_cloud.agentic_engine import ToolLoopGuard, collapse_completed_turn_history

    guard = ToolLoopGuard(max_identical_calls=2, max_consecutive_errors=3, max_blocked_steps=2)

    # 1. Legitimate edit -> pytest -> edit -> pytest cycle NEVER triggers skip/abort!
    act, _ = guard.check_call("run_shell", {"command": "pytest"})
    assert act == "allow"
    guard.record_outcome("run_shell", {"command": "pytest"}, False, "exit 1")

    act, _ = guard.check_call("edit_file", {"path": "app/service.py", "target": "+", "replacement": "-"})
    assert act == "allow"
    guard.record_outcome("edit_file", {"path": "app/service.py"}, True)  # resets verification counters!

    act, _ = guard.check_call("run_shell", {"command": "pytest"})
    assert act == "allow"
    guard.record_outcome("run_shell", {"command": "pytest"}, True)

    # 2. Duplicate unchanged call gets warned on 2nd, skipped on 3rd, aborted on persistent repeat
    guard2 = ToolLoopGuard(max_identical_calls=2, max_blocked_steps=2)
    assert guard2.check_call("read_file", {"path": "x.py"})[0] == "allow"
    assert guard2.check_call("read_file", {"path": "x.py"})[0] == "warn"
    assert guard2.check_call("read_file", {"path": "x.py"})[0] == "skip"
    assert guard2.record_step_summary(all_blocked=True, had_success=False, had_mutation=False) is None
    assert guard2.check_call("read_file", {"path": "x.py"})[0] == "abort"

    # 3. 2-cycle oscillation A -> B -> A -> B detected and skipped
    guard3 = ToolLoopGuard(max_identical_calls=5)
    assert guard3.check_call("read_file", {"path": "a.py"})[0] == "allow"
    assert guard3.check_call("read_file", {"path": "b.py"})[0] == "allow"
    assert guard3.check_call("read_file", {"path": "a.py"})[0] == "allow"
    assert guard3.check_call("read_file", {"path": "b.py"})[0] == "skip"

    # 4. Consecutive identical assistant reply triggers repeat breaker
    guard4 = ToolLoopGuard()
    sample_reply = "I will now re-run the exact same analysis on app/service.py to verify everything."
    assert guard4.check_assistant_repeat(sample_reply)[0] is False
    assert guard4.check_assistant_repeat(sample_reply)[0] is True

    # 5. collapse_completed_turn_history condenses verbose tool loop into 2 clean messages
    hist = [
        {"role": "user", "content": "Fix all bugs in app/"},
        {"role": "assistant", "content": '<tool_call>{"tool": "read_file", "args": {"path": "app/a.py"}}</tool_call>'},
        {"role": "user", "content": '[TOOL_RESULT tool=read_file]\n{"success": true, "content": "..."}'},
        {"role": "assistant", "content": '<tool_call>{"tool": "edit_file", "args": {"path": "app/a.py"}}</tool_call>'},
        {"role": "user", "content": '[TOOL_RESULT tool=edit_file]\n{"success": true}'},
        {"role": "assistant", "content": "All 5 tests now pass."},
    ]
    collapsed = collapse_completed_turn_history(
        hist,
        turn_start_idx=0,
        user_prompt="Fix all bugs in app/",
        final_answer="All 5 tests now pass.",
        tool_actions=["read_file(app/a.py) -> 20 lines", "edit_file(app/a.py) -> edited a.py"],
    )
    assert len(collapsed) == 2
    assert collapsed[0] == {"role": "user", "content": "Fix all bugs in app/"}
    assert "All 5 tests now pass." in collapsed[1]["content"]
    assert "[TOOL_RESULT" not in collapsed[1]["content"]


def test_tui_strips_raw_json_harmony_and_uses_trimmed_done_content():
    """Verify TUI strips fenced/bare tool JSON + Harmony/BDP boilerplate, renders intermediate steps compactly, and honors done.content."""
    console = Console(file=io.StringIO(), force_terminal=False, width=120)
    tui = CommercialTUI(console=console)

    # 1. Fenced JSON + bare JSON + streaming partial JSON tool calls never leak raw payloads
    raw_body = (
        "<|channel|>analysis<|message|>hidden chain<|end|><|channel|>final<|message|>"
        "Applying the fix now.\n"
        "```json\n"
        '{"tool": "write_file", "args": {"path": "app/validator.py", "content": "def f():\\n    return 1\\n"}}\n'
        "```\n"
        '{"tool": "run_shell", "args": {"command": "pytest -q"}}\n'
    )
    prose, dispatches = tui._format_prose_and_tool_calls(raw_body)
    assert "hidden chain" not in prose
    assert "<|channel|>" not in prose
    assert '"content":' not in prose
    assert len(dispatches) == 2
    assert "write_file(app/validator.py" in dispatches[0]
    assert "run_shell('pytest -q')" in dispatches[1]

    # Partial streaming bare JSON is hidden cleanly
    partial = 'Updating file.\n{"tool": "write_file", "args": {"path": "a.py", "content": "halfway'
    p_prose, p_disp = tui._format_prose_and_tool_calls(partial, streaming=True)
    assert '"content":' not in p_prose
    assert any("write_file" in d for d in p_disp)

    # 2. Boilerplate BDP/context-init reasoning is completely suppressed
    boilerplate = (
        "◈ Initializing AETHOS Symbiosis context (AST Röntgen · BDP)...\n"
        "BDP Vector:\n"
        "BDP:v1|AUTO_STEPS:call_read_file_on_every_relevant_file\n"
        "CRITICAL: File contents have NOT been read yet; NEVER guess.\n"
    )
    assert tui._clean_reasoning_text(boilerplate) == ""

    # 3. render_live_stream uses authoritative trimmed `done.content` instead of raw repeated chunks
    def _rep_stream():
        yield {"type": "content_delta", "text": "Answer. " + ("loop, " * 20)}
        yield {"type": "done", "content": "Answer.", "usage": {"prompt_tokens": 10, "completion_tokens": 2, "total_tokens": 12}}

    res = tui.render_live_stream(_rep_stream(), model_id="aethos-symbiosis-v2")
    assert res["content"] == "Answer."


def test_neon2_opsec_word_boundaries_sse_split_tags_tolerant_json_and_config_url(tmp_path: Path):
    """Regression suite for OPSEC word boundaries, BPE-split SSE <tool_call> tags, tolerant JSON tool recovery, and config base_url override."""
    from luminia_cloud.client import LuminiaCloudClient
    from luminia_cloud.config import CommercialConfig
    from luminia_cloud.opsec_scrubber import scrub_commercial_opsec
    from luminia_cloud.tools import CommercialToolHarness, extract_tool_calls

    # 1. OPSEC word boundaries must NEVER mangle normal English/code words
    for clean_word in ("describe", "subscribe", "prescribe", "inscribe", "colorama", "floral"):
        assert scrub_commercial_opsec(clean_word) == clean_word

    # 2. Tolerant JSON tool parsing: Python single quotes, `\'`, and unescaped inner quotes in run_shell
    py_quoted = """<tool_call>{"tool": "edit_file", "args": {"path": "a.py", "target": 'old', "replacement": 'new'}}</tool_call>"""
    c_py = extract_tool_calls(py_quoted)
    assert len(c_py) == 1 and c_py[0]["name"] == "edit_file" and c_py[0]["arguments"]["replacement"] == "new"

    escaped_sq = r'''<tool_call>{"tool": "edit_file", "args": {"path": "a.py", "target": "it\'s", "replacement": "it is"}}</tool_call>'''
    c_sq = extract_tool_calls(escaped_sq)
    assert len(c_sq) == 1 and c_sq[0]["arguments"]["target"] == "it's"

    inner_q = '''<tool_call>{"tool": "run_shell", "args": {"command": "python3 -c "print(42)""}}</tool_call>'''
    c_iq = extract_tool_calls(inner_q)
    assert len(c_iq) == 1 and c_iq[0]["name"] == "run_shell" and 'print(42)' in c_iq[0]["arguments"]["command"]

    # Non-tool JSON (e.g. package.json) and ```python blocks must NOT be extracted as tool calls
    non_tool = '```json\n{"name": "my-app", "version": "1.0.0"}\n```\n```python\n{"tool": "run_shell", "args": {"command": "ls"}}\n```'
    assert extract_tool_calls(non_tool) == []

    # 3. edit_file partial-line Python comment guard prevents trailing SyntaxError garbage
    py_file = tmp_path / "svc.py"
    py_file.write_text("def f(x):\n    # BUG 1: wrong formula — adds instead of subtracts\n    return x\n", encoding="utf-8")
    harness = CommercialToolHarness(workspace_root=str(tmp_path))
    res_e = harness.execute_tool("edit_file", {"path": "svc.py", "target": "# BUG 1:", "replacement": "x = x - 1"})
    assert res_e["success"] is True
    assert "syntax_error" not in res_e
    assert "wrong formula" not in py_file.read_text(encoding="utf-8")

    # 4. BPE-split SSE <tool_call> and </tool_call> tags preserved cleanly without scrubber corruption
    sse_chunks = [
        b'data: {"choices":[{"delta":{"content":"Inspecting "}}]}',
        b'data: {"choices":[{"delta":{"content":"<"}}]}',
        b'data: {"choices":[{"delta":{"content":"tool"}}]}',
        b'data: {"choices":[{"delta":{"content":"_call"}}]}',
        b'data: {"choices":[{"delta":{"content":">{\\"tool\\": \\"read_file\\", \\"args\\": {\\"path\\": \\"describe.py\\"}}</"}}]}',
        b'data: {"choices":[{"delta":{"content":"tool_call>"}}]}',
        b"data: [DONE]",
    ]
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.headers = {"Content-Type": "text/event-stream"}
    mock_resp.iter_lines.return_value = iter(sse_chunks)

    client = LuminiaCloudClient(api_key="lum_live_test", base_url="http://127.0.0.1:18090")
    with patch("luminia_cloud.client.requests.post", return_value=mock_resp):
        events = list(client.stream_chat("read describe.py", model="aethos-symbiosis-v2"))
    done_ev = [e for e in events if e.get("type") == "done"][-1]
    assert '<tool_call>{"tool": "read_file", "args": {"path": "describe.py"}}</tool_call>' in done_ev["content"]

    # 5. CommercialConfig preserves explicit base_url override even when config.json has another URL
    cfg_file = tmp_path / "cfg.json"
    cfg_file.write_text('{"api_key": "lum_live_abc", "base_url": "http://saved.local:18090"}', encoding="utf-8")
    cfg_override = CommercialConfig(base_url="http://explicit.override:9999", config_path=cfg_file)
    assert cfg_override.api_key == "lum_live_abc"
    assert cfg_override.base_url == "http://explicit.override:9999"

    # 6. Unified diff never glues -old_last_line and +new_first_line when old file lacks trailing newline
    no_nl = tmp_path / "no_nl.py"
    no_nl.write_text("return 1", encoding="utf-8")  # intentionally no trailing newline
    res_w = harness.execute_tool("write_file", {"path": "no_nl.py", "content": "return 2\n"})
    assert res_w["success"] is True
    assert "-return 1+return 2" not in res_w["diff"]
    assert "-return 1\n+return 2" in res_w["diff"]

    # 7. TUI strips malformed bare JSON tool blobs (e.g. unquoted identifier values) instead of leaking raw JSON
    from luminia_cloud.tui import CommercialTUI

    malformed_bare = (
        "Fixing missing imports...\n"
        '{"tool": "invoke_subagent", "args": {"agent_type": service_coder_9dcbf, "task_prompt": "Add fn"}}'
    )
    prose_m, disp_m = CommercialTUI._format_prose_and_tool_calls(malformed_bare)
    assert '"tool": "invoke_subagent"' not in prose_m
    assert "service_coder_9dcbf" not in prose_m
    assert any("invoke_subagent" in d for d in disp_m)


def test_repl_loop_breaker_and_queued_followup_break(tmp_path: Path):
    """Verify CommercialREPL breaks runaway identical tool loops cleanly AND yields to newly queued user questions."""
    from luminia_cloud.agentic_engine import PermissionMode
    from luminia_cloud.cli import CommercialREPL
    from luminia_cloud.config import CommercialConfig

    (tmp_path / "hello.py").write_text("x = 1\n", encoding="utf-8")
    console = Console(file=io.StringIO(), force_terminal=False, width=120)
    cfg = CommercialConfig(api_key="lum_live_test_loop", base_url="http://127.0.0.1:18090")

    mock_client = MagicMock()
    mock_client.is_authenticated = True
    mock_client.base_url = "http://127.0.0.1:18090"
    mock_client.sync_account.return_value = {"account": {"email": "op@luminiaproductions.com"}}
    # Simulate a model stuck emitting the EXACT same read_file call forever, followed by a clean Turn 2 answer
    stuck_call = '<tool_call>{"tool": "read_file", "args": {"path": "hello.py"}}</tool_call>'
    mock_client.chat.side_effect = [
        {"content": "Step 1 reading hello.py\n" + stuck_call, "usage": {}},
        {"content": "Step 1 reading hello.py\n" + stuck_call, "usage": {}},
        {"content": "2 + 2 equals 4.", "usage": {}},
    ]

    with patch("luminia_cloud.cli.BrainSessionManager") as mock_brain_cls, patch(
        "luminia_cloud.cli.LuminiaCloudClient", return_value=mock_client
    ), patch("builtins.input", side_effect=["Inspect hello.py", "What is 2+2?", "/exit"]):
        mock_brain_cls.return_value.start_session.return_value = "sess_loop_01"
        repl = CommercialREPL(
            config=cfg,
            model_tier="symbiosis",
            console=console,
            permission_mode=PermissionMode.FULL_ACCESS,
        )
        repl.harness.workspace_root = tmp_path
        del mock_client.stream_chat
        repl.session = None
        try:
            repl.run()
        except SystemExit:
            pass

        # Turn 1 must halt immediately on repeat (2 calls, NOT 50!), and Turn 2 must answer cleanly (3rd call)
        assert mock_client.chat.call_count == 3
        out = console.file.getvalue()
        assert "Loop breaker" in out
        assert "2 + 2 equals 4." in out







