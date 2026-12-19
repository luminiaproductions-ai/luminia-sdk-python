"""
Unit Tests for CommercialTUI (Luminia Cloud Public CLI)
=======================================================
Verifies banner rendering, status bar, paywall alert, reasoning panels,
diff viewers, top-up table, API keys table, and strict OPSEC compliance.
"""

from __future__ import annotations

import io
from pathlib import Path
import re
import sys

# Ensure luminia_public_cli is in sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest
from rich.console import Console
from rich.panel import Panel

from luminia_cloud.tui import (
    CommercialTUI,
    _builtin_animate_7blade_eye,
    _builtin_render_7blade_eye,
)


@pytest.fixture
def string_console():
    return Console(file=io.StringIO(), force_terminal=True, width=100)


@pytest.fixture
def tui(string_console):
    return CommercialTUI(console=string_console)


def test_builtin_eye_render_dimensions():
    """Verify built-in eye renderer returns exactly 13 rows."""
    lines = _builtin_render_7blade_eye(open_amount=1.0, cols=58, rows=13, edition="commercial")
    assert len(lines) == 13
    for line in lines:
        assert len(line.plain) == 58


def test_render_banner_static(tui, string_console):
    """Verify banner panel is rendered and returned."""
    panel = tui.render_banner(animate=False)
    assert isinstance(panel, Panel)
    output = string_console.file.getvalue()
    assert "LUMINIA AETHOS" in output
    assert "NOVA" in output


def test_render_banner_animated(tui):
    """Verify animated banner does not crash."""
    panel = tui.render_banner(animate=True)
    assert isinstance(panel, Panel)


def test_status_bar_tiers(tui, string_console):
    """Verify status bar reflects correct tier badges."""
    # Low tier
    tui.render_status_bar("low", account_info={"balance_eur": 10.0, "is_free_preview": True}, tools_enabled=True)
    out1 = string_console.file.getvalue()
    assert "AETHOS - NOVA Low" in out1
    assert "Free Preview Credit" in out1
    assert "Tools: ON" in out1

    # High tier
    string_console.file.truncate(0)
    string_console.file.seek(0)
    tui.render_status_bar("high", account_info={"balance_eur": 50.0}, tools_enabled=False)
    out2 = string_console.file.getvalue()
    assert "AETHOS - NOVA High" in out2
    assert "€50.00" in out2
    assert "Tools: OFF" in out2

    # Normal tier
    string_console.file.truncate(0)
    string_console.file.seek(0)
    tui.render_status_bar("normal", account_info=None, tools_enabled=True)
    out3 = string_console.file.getvalue()
    assert "AETHOS - NOVA Normal" in out3
    assert "€0.00" in out3


def test_render_response_with_think_tags(tui, string_console):
    """Verify <think> blocks are parsed into Reasoning Stream panel."""
    content = "<think>Initial threat vector evaluation.</think># Summary\nDefense initialized."
    tui.render_response(
        content=content,
        model_id="aethos-nova",
        usage={"prompt_tokens": 20, "completion_tokens": 40, "total_tokens": 60, "cost_eur": 0.0006},
    )
    output = string_console.file.getvalue()
    assert "Reasoning Stream" in output
    assert "Initial threat vector evaluation." in output
    assert "Summary" in output
    assert "Total: 60 tokens" in output


def test_render_response_unclosed_think(tui, string_console):
    """Verify unclosed <think> blocks are safely handled."""
    content = "<think>Streaming chain of thought that was interrupted"
    tui.render_response(content=content, model_id="aethos-nova")
    output = string_console.file.getvalue()
    assert "Reasoning Stream" in output
    assert "interrupted" in output


def test_render_paywall_alert(tui, string_console):
    """Verify HTTP 402 Paywall Alert contains recharge navigation and portal URL."""
    panel = tui.render_paywall_alert("Balance exhausted")
    assert isinstance(panel, Panel)
    output = string_console.file.getvalue()
    assert "HTTP 402" in output
    assert "PAYMENT REQUIRED" in output
    assert "Free Preview Credit or API balance has been exhausted" in output
    assert "/topup" in output
    assert "https://platform.luminiaproductions.com/portal.html" in output
    assert "€3" not in output
    assert "3€" not in output


def test_render_topup_menu(tui, string_console):
    """Verify topup menu displays commercial packs."""
    tui.render_topup_menu()
    output = string_console.file.getvalue()
    assert "topup_10" in output
    assert "topup_25" in output
    assert "topup_50" in output
    assert "topup_100" in output
    assert "topup_250" in output
    assert "developer" in output
    assert "https://platform.luminiaproductions.com/portal.html" in output


def test_render_keys_table(tui, string_console):
    """Verify API keys table handles empty and populated lists."""
    # Empty
    tui.render_keys_table([])
    out1 = string_console.file.getvalue()
    assert "No active API keys found" in out1

    # Populated
    string_console.file.truncate(0)
    string_console.file.seek(0)
    tui.render_keys_table([
        {"id": "k_123", "name": "CI/CD Key", "prefix": "lum_live_abc", "created_at": "2026-10-31", "status": "Active"}
    ])
    out2 = string_console.file.getvalue()
    assert "k_123" in out2
    assert "CI/CD Key" in out2
    assert "lum_live_abc" in out2


def test_render_diff(tui, string_console):
    """Verify unified diff rendering."""
    tui.render_diff("line1\n", "line1\nline2\n", "test.py")
    output = string_console.file.getvalue()
    assert "Diff Preview: test.py" in output
    assert "+line2" in output


def test_render_help_table(tui, string_console):
    """Verify CLI help reference table."""
    tui.render_help_table()
    output = string_console.file.getvalue()
    assert "/low" in output
    assert "/normal" in output
    assert "/high" in output
    assert "/topup" in output
    assert "/tools" in output


def test_strict_opsec_and_zero_euro3_compliance():
    """Verify ZERO occurrences of forbidden internal terms and ZERO mentions of '€3'."""
    tui_file = Path(__file__).resolve().parent.parent / "luminia_cloud" / "tui.py"
    content = tui_file.read_text(encoding="utf-8")

    forbidden_terms = [
        "qwen", "deepseek", "llama", "70b", "72b", "32b", "14b",
        "scribe", "shogun", "bushido", "samurai", "colab", "ollama",
        "11435", "ray-mthos", "goliath"
    ]

    for term in forbidden_terms:
        matches = re.findall(rf"(?i){term}", content)
        assert not matches, f"OPSEC LEAK: Found forbidden term '{term}' in tui.py: {matches}"

    # Standalone 7b
    standalone_7b = re.findall(r"(?i)\b7b\b", content)
    assert not standalone_7b, f"OPSEC LEAK: Found standalone '7b' in tui.py: {standalone_7b}"

    # Euro 3 forbidden variations
    assert "€3" not in content, "Found forbidden '€3' in tui.py!"
    assert "3€" not in content, "Found forbidden '3€' in tui.py!"
    assert "€ 3" not in content, "Found forbidden '€ 3' in tui.py!"
    assert "3 €" not in content, "Found forbidden '3 €' in tui.py!"
    assert not re.findall(r"(?i)\b3\s*eur(?:o|os)?\b", content), "Found forbidden '3 euro' in tui.py!"
