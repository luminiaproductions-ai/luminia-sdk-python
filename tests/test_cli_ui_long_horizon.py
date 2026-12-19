import json
from pathlib import Path
from luminia_cloud import tui, cli, tools


def test_format_long_horizon_status_bar():
    """tui.format_long_horizon_status_bar must render step progress, active organ counts, and curiosity frontier count."""
    assert hasattr(tui, "format_long_horizon_status_bar"), "Missing format_long_horizon_status_bar in tui.py"
    bar = tui.format_long_horizon_status_bar(
        step_idx=14,
        max_steps=150,
        organ_dispatches={"shogun_35b_v1": 5, "forge_27b_v1": 6, "judge_9b_v1": 2, "scribe_4b_v1": 8},
        curiosity_frontier=["endpoint:/oob/callback", "file:tui.py"],
    )
    assert "15/150" in bar or "14/150" in bar
    assert "35B:5" in bar or "shogun" in bar.lower()
    assert "27B:6" in bar or "forge" in bar.lower()
    assert "2" in bar and ("curiosity" in bar.lower() or "frontier" in bar.lower() or "leads" in bar.lower())


def test_render_curiosity_hud_pill(tmp_path):
    """tui.render_curiosity_hud_pill must read a subconscious board JSON file and return a clean Rich-formatted status string."""
    assert hasattr(tui, "render_curiosity_hud_pill"), "Missing render_curiosity_hud_pill in tui.py"
    board_p = tmp_path / "board.json"
    board_p.write_text(json.dumps({
        "palamedes_board": "v11-oracle",
        "epistemic_curiosity_engine": True,
        "curiosity_frontier": ["endpoint:/admin/keys", "symbol:verify_webhook()"],
        "epistemic_curiosity_question": "Is /admin/keys authenticated?",
    }), encoding="utf-8")
    pill = tui.render_curiosity_hud_pill(board_p)
    assert "v11-oracle" in pill.lower() or "curiosity" in pill.lower()
    assert "/admin/keys" in pill
    assert "Is /admin/keys authenticated?" in pill


def test_summarize_long_horizon_checkpoint():
    """tui.summarize_long_horizon_checkpoint must summarize completed tool steps, mutated files, and open curiosity leads."""
    assert hasattr(tui, "summarize_long_horizon_checkpoint"), "Missing summarize_long_horizon_checkpoint in tui.py"
    summary = tui.summarize_long_horizon_checkpoint(
        step_idx=20,
        files_read=["a.py", "b.py", "c.py"],
        files_mutated=["b.py"],
        curiosity_frontier=["endpoint:/oob/probe"],
    )
    assert "20" in summary
    assert "b.py" in summary
    assert "/oob/probe" in summary


def test_mutation_intent_word_boundary_no_dutch_substring_false_positive():
    """_prompt_expects_code_mutation must NOT false-trigger on 'ingebouwde' (containing 'bouw') when prompt only asks to inspect."""
    prompt = "Gebruik je ingebouwde nieuwsgierigheid om alle bestanden te lezen voordat je samenvat welke bugs erin zitten."
    assert cli._prompt_expects_code_mutation(prompt, cli.PermissionMode.FULL_AUTO) is False
    assert cli._prompt_expects_code_mutation("Fix alle bugs in tui.py met edit_file", cli.PermissionMode.FULL_AUTO) is True


def test_edit_file_leftover_warning_ignores_unchanged_anchor_lines(tmp_path):
    """_post_edit_context must not emit a false-positive leftover_warning when an unchanged anchor line contains float()."""
    h = tools.CommercialToolHarness(workspace_root=str(tmp_path))
    old_code = """def f(x):
    y = x + 1
    return float(y)
"""
    new_code = """def f(x):
    if x < 0:
        return 1.0
    y = x + 1
    return float(y)
"""
    ctx = h._post_edit_context(old_code, new_code, """    if x < 0:
        return 1.0
    y = x + 1
    return float(y)""")
    assert "leftover_warning" not in ctx


def test_render_curiosity_hud_pill_missing_file(tmp_path):
    """render_curiosity_hud_pill must fall back gracefully when the board file does not exist."""
    pill = tui.render_curiosity_hud_pill(tmp_path / "does_not_exist.json")
    assert "unavailable" in pill.lower()


def test_render_curiosity_hud_pill_corrupt_json(tmp_path):
    """render_curiosity_hud_pill must fall back gracefully on invalid JSON content."""
    board_p = tmp_path / "board.json"
    board_p.write_text("{not valid json!!!", encoding="utf-8")
    pill = tui.render_curiosity_hud_pill(board_p)
    assert "unavailable" in pill.lower()


def test_render_curiosity_hud_pill_non_dict_json(tmp_path):
    """render_curiosity_hud_pill must fall back gracefully when the JSON root is not an object."""
    board_p = tmp_path / "board.json"
    board_p.write_text(json.dumps([1, 2, 3]), encoding="utf-8")
    pill = tui.render_curiosity_hud_pill(board_p)
    assert "unavailable" in pill.lower()


def test_format_long_horizon_status_bar_empty_inputs():
    """format_long_horizon_status_bar must handle empty organ_dispatches and curiosity_frontier."""
    bar = tui.format_long_horizon_status_bar(
        step_idx=0,
        max_steps=150,
        organ_dispatches={},
        curiosity_frontier=[],
    )
    assert "1/150" in bar
    assert "organs" not in bar
    assert "curiosity leads 0" in bar


def test_format_long_horizon_status_bar_multi_organ_ordering():
    """format_long_horizon_status_bar must render every organ as <size>B:<count> in insertion order."""
    bar = tui.format_long_horizon_status_bar(
        step_idx=9,
        max_steps=100,
        organ_dispatches={"shogun_35b_v1": 1, "forge_27b_v1": 2, "judge_9b_v1": 3, "scribe_4b_v1": 4},
        curiosity_frontier=["a", "b", "c"],
    )
    assert "35B:1" in bar and "27B:2" in bar and "9B:3" in bar and "4B:4" in bar
    assert bar.index("35B:1") < bar.index("27B:2") < bar.index("9B:3") < bar.index("4B:4")
    assert "curiosity leads 3" in bar


def test_format_long_horizon_status_bar_organ_without_size_token():
    """format_long_horizon_status_bar must fall back to the raw organ name when no <size>b token exists."""
    bar = tui.format_long_horizon_status_bar(
        step_idx=1,
        max_steps=50,
        organ_dispatches={"custom_worker": 7},
        curiosity_frontier=[],
    )
    assert "custom_worker:7" in bar


def test_summarize_long_horizon_checkpoint_zero_mutations():
    """summarize_long_horizon_checkpoint must report 'none' for zero mutated files and step 0."""
    summary = tui.summarize_long_horizon_checkpoint(
        step_idx=0,
        files_read=["a.py"],
        files_mutated=[],
        curiosity_frontier=[],
    )
    assert "Checkpoint at step 0:" in summary
    assert "files mutated (0): none" in summary
    assert "open curiosity leads (0): none" in summary
    assert "a.py" in summary


def test_summarize_long_horizon_checkpoint_empty_frontier():
    """summarize_long_horizon_checkpoint must report 'none' when the curiosity frontier is empty."""
    summary = tui.summarize_long_horizon_checkpoint(
        step_idx=5,
        files_read=[],
        files_mutated=["b.py"],
        curiosity_frontier=[],
    )
    assert "files read (0): none" in summary
    assert "b.py" in summary
    assert "open curiosity leads (0): none" in summary
