"""
Unit and integration test suite for Luminia Cloud Commercial AgenticEngine.
Validates:
- PermissionMode & PermissionGate
- DiffRenderer & ANSI styling + stats badge (+N -M lines)
- UndoManager snapshots in /tmp/luminia_undo_stack/<session_id>/ & undo_last()
- RepoMapBuilder AST & regex symbol parsing across languages
- Built-in Agent Tools (read_file, edit_file, write_file, run_command, grep_search, glob_files, repo_map)
- AgenticSession multi-step loop with structured tool calls, step event streaming, and tool feedback
- compact_context memory optimization (/compact)
"""

import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import pytest

from luminia_cloud.agentic_engine import (
    AgenticEngine,
    AgenticSession,
    AgenticStepEvent,
    DiffRenderer,
    PermissionGate,
    PermissionMode,
    RepoMapBuilder,
    ToolResult,
    UndoManager,
    compact_context,
)


def test_permission_mode_parsing():
    assert PermissionMode.from_str("ask") == PermissionMode.ASK
    assert PermissionMode.from_str("auto-edit") == PermissionMode.AUTO_EDIT
    assert PermissionMode.from_str("full-auto") == PermissionMode.FULL_AUTO
    assert PermissionMode.from_str("--dangerously-skip-permissions") == PermissionMode.FULL_AUTO


def test_permission_gate_read_only_always_allowed():
    for mode in [PermissionMode.ASK, PermissionMode.AUTO_EDIT, PermissionMode.FULL_AUTO]:
        gate = PermissionGate(mode=mode)
        allowed, _ = gate.check_permission("read_file", {"path": "foo.py"})
        assert allowed is True
        allowed, _ = gate.check_permission("grep_search", {"pattern": "class"})
        assert allowed is True
        allowed, _ = gate.check_permission("glob_files", {"pattern": "*.py"})
        assert allowed is True
        allowed, _ = gate.check_permission("repo_map", {})
        assert allowed is True


def test_permission_gate_file_mutations():
    gate_ask = PermissionGate(mode=PermissionMode.ASK)
    allowed, _ = gate_ask.check_permission("edit_file", {"path": "foo.py", "target": "a", "replacement": "b"})
    assert allowed is False

    gate_ask_cb = PermissionGate(
        mode=PermissionMode.ASK,
        confirm_callback=lambda tool, args, msg: True,
    )
    allowed, _ = gate_ask_cb.check_permission("edit_file", {"path": "foo.py"})
    assert allowed is True

    gate_auto = PermissionGate(mode=PermissionMode.AUTO_EDIT)
    allowed, reason = gate_auto.check_permission("edit_file", {"path": "foo.py"})
    assert allowed is True
    assert "shadow undo snapshot" in reason

    gate_full = PermissionGate(mode=PermissionMode.FULL_AUTO)
    allowed, _ = gate_full.check_permission("write_file", {"path": "bar.py", "content": "x = 1"})
    assert allowed is True


def test_permission_gate_shell_commands():
    gate_auto = PermissionGate(mode=PermissionMode.AUTO_EDIT)
    allowed, _ = gate_auto.check_permission("run_command", {"command": "git status"})
    assert allowed is True

    allowed_risky, _ = gate_auto.check_permission("run_command", {"command": "rm -rf /tmp/test_dir"})
    assert allowed_risky is False

    gate_full = PermissionGate(mode=PermissionMode.FULL_AUTO)
    allowed, _ = gate_full.check_permission("run_command", {"command": "python3 -m unittest"})
    assert allowed is True

    allowed_cat, msg = gate_full.check_permission("run_command", {"command": "rm -rf /"})
    assert allowed_cat is False
    assert "Catastrophic" in msg


def test_diff_renderer_ansi_and_stats():
    old_text = "def hello():\n    print('world')\n    return 0\n"
    new_text = "def hello():\n    print('universe')\n    print('welcome')\n    return 1\n"

    added, removed = DiffRenderer.get_diff_stats(old_text, new_text)
    assert added == 3
    assert removed == 2

    badge = DiffRenderer.format_stats_badge(added, removed, colorize=False)
    assert badge == "+3 -2 lines"

    diff_plain = DiffRenderer.render_diff(old_text, new_text, file_path="hello.py", colorize=False)
    assert "--- a/hello.py" in diff_plain
    assert "+++ b/hello.py" in diff_plain
    assert "-    print('world')" in diff_plain
    assert "+    print('universe')" in diff_plain

    diff_ansi = DiffRenderer.render_diff(old_text, new_text, file_path="hello.py", colorize=True)
    assert "\033[32m+" in diff_ansi
    assert "\033[31m-" in diff_ansi
    assert "\033[36m@@" in diff_ansi


def test_undo_manager_snapshot_and_rollback(tmp_path):
    session_id = f"test_pub_session_{os.getpid()}"
    undo = UndoManager(session_id=session_id)

    target_file = tmp_path / "app.py"
    target_file.write_text("INITIAL_STATE\n", encoding="utf-8")

    undo.snapshot_before_change(target_file, action="edit_file")
    target_file.write_text("MODIFIED_STATE\n", encoding="utf-8")

    assert undo.can_undo() is True
    res = undo.undo_last()
    assert res["success"] is True
    assert "INITIAL_STATE" in target_file.read_text(encoding="utf-8")
    assert "Reverted changes" in res["summary"]

    new_file = tmp_path / "new_created.py"
    undo.snapshot_before_change(new_file, action="write_file")
    new_file.write_text("NEW_CONTENT\n", encoding="utf-8")
    assert new_file.exists()

    res_del = undo.undo_last()
    assert res_del["success"] is True
    assert not new_file.exists()
    assert "Deleted newly created file" in res_del["summary"]

    undo.clear()


def test_repo_map_builder(tmp_path):
    py_file = tmp_path / "core.py"
    py_file.write_text("""
class EngineWorker(BaseWorker):
    def __init__(self, name: str) -> None:
        self.name = name

    def execute_task(self, command: str) -> int:
        return 0

def standalone_helper(x: int) -> str:
    return str(x)
""", encoding="utf-8")

    js_file = tmp_path / "service.js"
    js_file.write_text("""
export class AuthService {
    login() {}
}
export function verifyToken(token) {}
""", encoding="utf-8")

    go_file = tmp_path / "server.go"
    go_file.write_text("""
type Config struct {}
func StartServer(port int) error { return nil }
""", encoding="utf-8")

    rs_file = tmp_path / "lib.rs"
    rs_file.write_text("""
pub struct Node {}
pub fn process_data(data: &[u8]) -> bool { true }
""", encoding="utf-8")

    repo_map = RepoMapBuilder.build_repo_map(tmp_path, max_tokens=2000)

    assert "core.py:" in repo_map
    assert "class EngineWorker(BaseWorker):" in repo_map
    assert "def execute_task" in repo_map
    assert "def standalone_helper" in repo_map
    assert "service.js:" in repo_map
    assert "class AuthService" in repo_map
    assert "function verifyToken" in repo_map
    assert "server.go:" in repo_map
    assert "type Config struct" in repo_map
    assert "func StartServer" in repo_map
    assert "lib.rs:" in repo_map
    assert "pub struct Node" in repo_map
    assert "fn process_data" in repo_map


def test_agentic_engine_built_in_tools(tmp_path):
    engine = AgenticEngine(
        working_dir=tmp_path,
        permission_mode=PermissionMode.FULL_AUTO,
    )

    res_w = engine.execute_tool("write_file", {"path": "module.py", "content": "x = 10\ny = 20\n"})
    assert res_w.success is True
    assert (tmp_path / "module.py").exists()

    res_r = engine.execute_tool("read_file", {"path": "module.py", "start_line": 1, "end_line": 2})
    assert res_r.success is True
    assert "x = 10" in res_r.output
    assert "y = 20" in res_r.output

    res_e = engine.execute_tool("edit_file", {"path": "module.py", "target": "y = 20", "replacement": "y = 99"})
    assert res_e.success is True
    assert "y = 99" in (tmp_path / "module.py").read_text(encoding="utf-8")
    assert res_e.diff is not None

    res_c = engine.execute_tool("run_command", {"command": "python3 -c \"print('AGENTIC_OK')\""})
    assert res_c.success is True
    assert "AGENTIC_OK" in res_c.output

    res_g = engine.execute_tool("grep_search", {"pattern": "y = 99"})
    assert res_g.success is True
    assert "module.py" in res_g.output

    res_glob = engine.execute_tool("glob_files", {"pattern": "*.py"})
    assert res_glob.success is True
    assert "module.py" in res_glob.output

    res_m = engine.execute_tool("repo_map", {})
    assert res_m.success is True

    res_u = engine.undo_last()
    assert res_u["success"] is True
    assert "y = 20" in (tmp_path / "module.py").read_text(encoding="utf-8")


def test_agentic_session_multi_step_loop(tmp_path):
    engine = AgenticEngine(
        working_dir=tmp_path,
        permission_mode=PermissionMode.FULL_AUTO,
    )
    session = engine.create_session()

    call_count = 0

    def mock_llm(messages):
        nonlocal call_count
        call_count += 1
        if call_count == 1:
            return """<thinking>I should create a greeting file.</thinking>
<tool_call>
{
  "name": "write_file",
  "arguments": {
    "path": "greeting.txt",
    "content": "Hello from AgenticSession"
  }
}
</tool_call>"""
        else:
            return "Successfully created greeting.txt with the requested greeting message."

    events = []
    gen = session.run_agent_turn("Create a greeting file", mock_llm, max_steps=5)
    for ev in gen:
        events.append(ev)

    event_types = [e.event_type for e in events]
    assert "thinking" in event_types
    assert "tool_start" in event_types
    assert "tool_diff" in event_types
    assert "tool_result" in event_types
    assert "final_answer" in event_types

    assert (tmp_path / "greeting.txt").read_text(encoding="utf-8") == "Hello from AgenticSession"
    assert session.last_answer == "Successfully created greeting.txt with the requested greeting message."


def test_compact_context():
    messages = [
        {"role": "system", "content": "You are an agent."},
        {"role": "user", "content": "Build feature A"},
        {
            "role": "assistant",
            "content": "<tool_call>{\"name\": \"write_file\", \"arguments\": {\"path\": \"feature_a.py\", \"content\": \"code\"}}</tool_call>",
        },
        {"role": "user", "content": "<tool_result name=\"write_file\">File written</tool_result>"},
        {"role": "assistant", "content": "Feature A is done."},
        {"role": "user", "content": "Now run tests"},
        {
            "role": "assistant",
            "content": "<tool_call>{\"name\": \"run_command\", \"arguments\": {\"command\": \"pytest test_a.py\"}}</tool_call>",
        },
        {"role": "user", "content": "<tool_result name=\"run_command\">1 passed</tool_result>"},
        {"role": "assistant", "content": "All tests passed."},
        {"role": "user", "content": "What is the status now?"},
        {"role": "assistant", "content": "Everything is ready."},
    ]

    compacted, stats = compact_context(messages, keep_recent_turns=1)
    assert stats["compacted"] is True
    assert stats["turns_reduced"] > 0
    assert len(compacted) < len(messages)

    found_digest = any("<commit_digest" in m.get("content", "") for m in compacted)
    assert found_digest is True

    assert stats["files_tracked"] >= 1
    assert stats["commands_tracked"] >= 1


if __name__ == "__main__":
    pytest.main(["-v", __file__])
