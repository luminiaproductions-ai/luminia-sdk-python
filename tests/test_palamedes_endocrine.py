"""
Unit & Control-Theory Tests for the Palamedes Endocrine Homeostasis Regulator ("Hypothalamus").
Verifies Carbon's coupled Ornstein-Uhlenbeck equations, Zero Cortisol-Freeze, Zero Dopamine-Mania,
Adversarial Parser-Differential Hardening Gate, and TUI HUD rendering.
"""

from __future__ import annotations

import json
import pytest

from luminia_cloud import endocrine, tui


def test_homeostatic_baseline_and_dry_multiplier_invariant():
    st = endocrine.EndocrineState()
    assert st.da == pytest.approx(0.45)
    assert st.cort == pytest.approx(0.20)
    assert st.ne == pytest.approx(0.35)
    assert st.sht == pytest.approx(0.55)
    assert st.dry_multiplier == 0.0
    assert st.mode == "HOMEOSTATIC_CRUISE"
    assert endocrine.format_endocrine_impulse(st) == ""


def test_zero_cortisol_freeze_immediate_postfix_relief():
    """When CORT spikes to ~0.85 after repeated failures, a single verified fix must drop CORT back near baseline."""
    st = endocrine.EndocrineState(da=0.35, cort=0.88, ne=0.60, sht=0.55, had_failure_to_recover=True)
    # Verified fix passes all tests (delta_pass = 1.0, r_pass = 0.65)
    tel = endocrine.EndocrineTelemetry(r_pass=0.65, f_err=0.0, delta_pass=1.0, passed_count=10, failed_count=0, total_count=10)
    st_next = endocrine.step_endocrine_state(st, tel)
    # CORT must drop below 0.25 in a single step (Zero Cortisol-Freeze)
    assert st_next.cort < 0.25
    assert st_next.da > 0.60
    assert st_next.dry_multiplier == 0.0


def test_high_cortisol_triggers_surgical_verify_and_cools_temperature():
    st = endocrine.EndocrineState()
    tel_fail = endocrine.EndocrineTelemetry(f_err=0.95, blind_edit_attempt=True, passed_count=2, failed_count=4, total_count=6)
    st1 = endocrine.step_endocrine_state(st, tel_fail)
    assert st1.cort >= 0.60
    assert st1.mode == "SURGICAL_VERIFY"
    assert st1.temperature < 0.25
    assert st1.top_p < 0.90
    imp = endocrine.format_endocrine_impulse(st1)
    assert "[PALAMEDES_ENDOCRINE_IMPULSE mode=SURGICAL_VERIFY]" in imp
    assert "High Cortisol Vigilance Gate" in imp


def test_zero_dopamine_mania_hash_gating_on_repeated_pytest():
    """Re-running the exact same green pytest without a code mutation must NOT farm Dopamine."""
    msgs = [
        {"role": "user", "content": "Fix the bug and run pytest."},
        {
            "role": "assistant",
            "content": '<tool_call>{"name": "edit_file", "arguments": {"path": "app.py", "target": "x=1", "replacement": "x=2"}}</tool_call>',
        },
        {"role": "user", "content": '[TOOL_RESULT name="edit_file"] {"status": "ok"}'},
        {
            "role": "assistant",
            "content": '<tool_call>{"name": "run_shell", "arguments": {"command": "pytest -q"}}</tool_call>',
        },
        {"role": "user", "content": '[TOOL_RESULT name="run_shell"] {"status": "ok", "stdout": "6 passed in 0.03s"}'},
    ]
    st_after_first_green, tel1 = endocrine.evaluate_turn_messages_endocrine(msgs, 0)
    assert tel1.r_pass > 0.30
    da_first = st_after_first_green.da

    # Now repeat pytest -q without any new edit_file
    msgs_repeat = list(msgs) + [
        {
            "role": "assistant",
            "content": '<tool_call>{"name": "run_shell", "arguments": {"command": "pytest -q -v"}}</tool_call>',
        },
        {"role": "user", "content": '[TOOL_RESULT name="run_shell"] {"status": "ok", "stdout": "6 passed in 0.03s"}'},
    ]
    st_after_repeat, tel2 = endocrine.evaluate_turn_messages_endocrine(msgs_repeat, 0)
    assert tel2.r_pass == 0.0
    assert st_after_repeat.da < da_first


def test_markov_loop_triggers_lateral_pivot():
    """Repeating an identical tool call triggers l_loop=1.0 -> LATERAL_PIVOT with frontier leads."""
    msgs = [
        {"role": "user", "content": "Audit the service."},
        {
            "role": "assistant",
            "content": '<tool_call>{"name": "read_file", "arguments": {"path": "a.py"}}</tool_call>',
        },
        {"role": "user", "content": '[TOOL_RESULT name="read_file"] {"status": "ok", "content": "def foo(): pass"}'},
        {
            "role": "assistant",
            "content": '<tool_call>{"name": "read_file", "arguments": {"path": "a.py"}}</tool_call>',
        },
        {"role": "user", "content": '[TOOL_RESULT name="read_file"] {"status": "ok", "content": "def foo(): pass"}'},
    ]
    st, tel = endocrine.evaluate_turn_messages_endocrine(msgs, 0, curiosity_frontier=["file:b.py", "endpoint:/api/admin"])
    assert tel.l_loop == 1.0
    assert st.mode == "LATERAL_PIVOT"
    imp = endocrine.format_endocrine_impulse(st, tel, curiosity_frontier=["file:b.py", "endpoint:/api/admin"])
    assert "mode=LATERAL_PIVOT" in imp
    assert "file:b.py" in imp


def test_adversarial_harden_gate_closes_claude_code_micro_gap():
    """
    When a security/parser surface (e.g. url_ssrf_guard with ipaddress/urlparse) passes basic tests
    without @pytest.mark.parametrize, ADVERSARIAL_HARDEN fires with inet_aton/NAT64/IDNA checklists.
    Once @pytest.mark.parametrize is added and passes, ADVERSARIAL_HARDEN clears.
    """
    msgs = [
        {"role": "user", "content": "Harden url_ssrf_guard.py and run tests."},
        {
            "role": "assistant",
            "content": '<tool_call>{"name": "read_file", "arguments": {"path": "url_ssrf_guard.py"}}</tool_call>',
        },
        {
            "role": "user",
            "content": '[TOOL_RESULT name="read_file"] {"status": "ok", "content": "import ipaddress\\nfrom urllib.parse import urlparse"}',
        },
        {
            "role": "assistant",
            "content": '<tool_call>{"name": "edit_file", "arguments": {"path": "url_ssrf_guard.py", "target": "old", "replacement": "import ipaddress\\nfrom urllib.parse import urlparse\\ndef is_safe_callback_url(u): return True"}}</tool_call>',
        },
        {"role": "user", "content": '[TOOL_RESULT name="edit_file"] {"status": "ok"}'},
        {
            "role": "assistant",
            "content": '<tool_call>{"name": "run_shell", "arguments": {"command": "pytest -q"}}</tool_call>',
        },
        {"role": "user", "content": '[TOOL_RESULT name="run_shell"] {"status": "ok", "stdout": "6 passed in 0.04s"}'},
    ]
    st, tel = endocrine.evaluate_turn_messages_endocrine(msgs, 0)
    assert "NETWORK_URL_PARSER" in st.surface_classes
    assert st.mode == "ADVERSARIAL_HARDEN"
    imp = endocrine.format_endocrine_impulse(st, tel)
    assert "mode=ADVERSARIAL_HARDEN" in imp
    assert "0177.0.0.1" in imp
    assert "64:ff9b::/96" in imp
    assert "@pytest.mark.parametrize" in imp

    # Now add a parametrized test suite and re-run pytest -> ADVERSARIAL_HARDEN must clear!
    msgs_hardened = list(msgs) + [
        {
            "role": "assistant",
            "content": '<tool_call>{"name": "edit_file", "arguments": {"path": "tests/test_ssrf.py", "target": "old", "replacement": "@pytest.mark.parametrize(\\"url\\", [\\"http://0177.0.0.1\\"])\\ndef test_ssrf(url): pass"}}</tool_call>',
        },
        {"role": "user", "content": '[TOOL_RESULT name="edit_file"] {"status": "ok"}'},
        {
            "role": "assistant",
            "content": '<tool_call>{"name": "run_shell", "arguments": {"command": "pytest -q"}}</tool_call>',
        },
        {"role": "user", "content": '[TOOL_RESULT name="run_shell"] {"status": "ok", "stdout": "42 passed in 0.05s"}'},
    ]
    st2, _ = endocrine.evaluate_turn_messages_endocrine(msgs_hardened, 0)
    assert st2.has_parametrize_matrix is True
    assert st2.adversarial_harden_fired is True
    assert st2.mode != "ADVERSARIAL_HARDEN"


def test_tui_render_endocrine_hud_pill_and_checkpoint(tmp_path):
    st = endocrine.EndocrineState(
        da=0.28,
        cort=0.71,
        ne=0.74,
        sht=0.68,
        mode="SURGICAL_VERIFY",
        temperature=0.19,
        surface_classes=["NETWORK_URL_PARSER"],
    )
    board_file = tmp_path / "palamedes_subconscious_board.json"
    board_file.write_text(json.dumps({"palamedes_board": "v11-oracle", "endocrine_state": st.to_dict()}), encoding="utf-8")

    pill = tui.render_endocrine_hud_pill(board_file)
    assert "endocrine [SURGICAL_VERIFY]" in pill
    assert "DA:0.28" in pill
    assert "CORT:0.71" in pill
    assert "NE:0.74" in pill
    assert "5HT:0.68" in pill
    assert "temp:0.19" in pill
    assert "NETWORK_URL_PARSER" in pill

    ckpt = tui.summarize_long_horizon_checkpoint(
        step_idx=12,
        files_read=["url_ssrf_guard.py"],
        files_mutated=["url_ssrf_guard.py"],
        curiosity_frontier=["endpoint:/oob"],
        endocrine_state=st.to_dict(),
    )
    assert "endocrine [SURGICAL_VERIFY]: DA=0.28 CORT=0.71 NE=0.74 5HT=0.68" in ckpt
