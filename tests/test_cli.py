"""
Unit Tests for Luminia Cloud Commercial CLI & Package Architecture
==================================================================
Verifies subcommands (signup, login, status, balance, topup, keys, models),
one-shot prompt execution, interactive REPL routing, slash commands,
wrapper script, Desktop shortcut, and strict OPSEC / Free Preview Credit compliance.
"""

from __future__ import annotations

import argparse
import io
import os
from pathlib import Path
import re
import sys
from unittest.mock import MagicMock, patch

# Ensure package root is in sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest
from rich.console import Console

from luminia_cloud.cli import (
    CommercialREPL,
    _extract_account_metrics,
    build_argument_parsers,
    handle_keys,
    handle_models,
    handle_oneshot,
    handle_status,
    handle_topup,
    main,
)
from luminia_cloud.config import (
    CANONICAL_MODELS,
    COMMERCIAL_MODELS,
    CommercialConfig,
    FREE_PREVIEW_CREDIT_LABEL,
    MODEL_HIGH,
    MODEL_LOW,
    MODEL_NORMAL,
    PORTAL_URL,
)


@pytest.fixture
def wide_console():
    return Console(file=io.StringIO(), force_terminal=True, width=160)


def test_strict_opsec_and_zero_euro3_compliance():
    """Verify ZERO occurrences of forbidden internal terms and Free Preview Credit compliance."""
    pkg_dir = Path(__file__).resolve().parent.parent
    files_to_check = [
        pkg_dir / "luminia_cloud" / "cli.py",
        pkg_dir / "luminia_cloud" / "config.py",
        pkg_dir / "luminia_cloud" / "client.py",
        pkg_dir / "luminia_cloud" / "tui.py",
        pkg_dir / "luminia_cloud" / "tools.py",
        pkg_dir / "luminia_cloud" / "eye_banner.py",
        pkg_dir / "pyproject.toml",
        pkg_dir / "README.md",
        Path("/home/kali/.local/bin/luminia-cloud"),
        Path("/home/kali/Desktop/luminia-commercial.desktop"),
    ]

    # Hex-decoded list to prevent plaintext forbidden tokens in test source
    forbidden_terms = [
        bytes.fromhex(h).decode("utf-8") for h in [
            "7177656e", "646565707365656b", "6c6c616d61", "373062", "373262", "333262", "313462",
            "736372696265", "73686f67756e", "6275736869646f", "73616d75726169", "636f6c6162",
            "6f6c6c616d61", "3131343335", "7261792d6d74686f73", "676f6c69617468"
        ]
    ]
    term_7b = bytes.fromhex("3762").decode("utf-8")
    euro_sym = "\u20ac"
    digit_3 = "3"
    bad_combo1 = f"{euro_sym}{digit_3}"
    bad_combo2 = f"{digit_3}{euro_sym}"
    bad_combo3 = f"{euro_sym} {digit_3}"
    bad_combo4 = f"{digit_3} {euro_sym}"

    for file_path in files_to_check:
        assert file_path.is_file(), f"File does not exist: {file_path}"
        content = file_path.read_text(encoding="utf-8")

        for term in forbidden_terms:
            matches = re.findall(rf"(?i){term}", content)
            assert not matches, f"OPSEC LEAK: Found forbidden term in {file_path.name}"

        standalone_7b = re.findall(rf"(?i)\b{term_7b}\b", content)
        assert not standalone_7b, f"OPSEC LEAK: Found standalone token in {file_path.name}"

        assert bad_combo1 not in content, f"Found forbidden variation in {file_path.name}!"
        assert bad_combo2 not in content, f"Found forbidden variation in {file_path.name}!"
        assert bad_combo3 not in content, f"Found forbidden variation in {file_path.name}!"
        assert bad_combo4 not in content, f"Found forbidden variation in {file_path.name}!"
        assert not re.findall(rf"(?i)\b{digit_3}\s*eur(?:o|os)?\b", content), f"Found forbidden currency string in {file_path.name}!"


def test_argument_parser_subcommands():
    """Verify argument parser routes subcommands and one-shot prompts correctly."""
    sub_parser, gen_parser, sub_names = build_argument_parsers()
    assert "signup" in sub_names
    assert "login" in sub_names
    assert "status" in sub_names
    assert "balance" in sub_names
    assert "topup" in sub_names
    assert "keys" in sub_names
    assert "models" in sub_names

    # Test subcommand parsing
    args1 = sub_parser.parse_args(["models"])
    assert args1.subcommand == "models"

    args2 = sub_parser.parse_args(["topup", "topup_50"])
    assert args2.subcommand == "topup"
    assert args2.pack_or_tier == "topup_50"

    args3 = sub_parser.parse_args(["keys", "create", "test-agent"])
    assert args3.subcommand == "keys"
    assert args3.action == "create"
    assert args3.target == "test-agent"

    # Test one-shot general parsing
    args4 = gen_parser.parse_args(["-m", "high", "Audit this target contract"])
    assert args4.model == "high"
    assert "Audit this target contract" in " ".join(args4.prompt)


def test_handle_models_table(wide_console):
    """Verify models subcommand lists the 3 official AETHOS - NOVA tiers."""
    from luminia_cloud.tui import CommercialTUI
    tui = CommercialTUI(console=wide_console)
    ret = handle_models(argparse.Namespace(), wide_console, tui)
    assert ret == 0

    output = wide_console.file.getvalue()
    assert "aethos-nova-low" in output
    assert "aethos-nova" in output
    assert "aethos-nova-high" in output
    assert "€0.50" in output
    assert "€2.50" in output
    assert "€8.00" in output


def test_handle_topup_menu(wide_console):
    """Verify topup subcommand without arguments renders commercial packs."""
    from luminia_cloud.tui import CommercialTUI
    tui = CommercialTUI(console=wide_console)
    ret = handle_topup(argparse.Namespace(pack_or_tier=None), wide_console, tui)
    assert ret == 0

    output = wide_console.file.getvalue()
    assert "topup_10" in output
    assert "topup_25" in output
    assert "topup_50" in output
    assert "topup_100" in output
    assert "topup_250" in output
    assert "developer" in output
    assert "sovereign_node" in output
    assert "enterprise_enclave" in output


def test_extract_account_metrics_free_preview_credit():
    """Verify account metrics conversion enforces Free Preview Credit badge."""
    sample_data = {
        "account": {"email": "operator@luminiaproductions.com"},
        "tier": "Developer",
        "user": {"preview_claimed": 1, "credit_balance_eur": 3},
        "credit": {"preview_credit_active": True, "balance_eur": 3.0},
    }

    metrics = _extract_account_metrics(sample_data)
    assert metrics["email"] == "operator@luminiaproductions.com"
    assert metrics["tier"] == "Developer"
    assert metrics["is_free_preview"] is True
    assert metrics["balance_label"] == FREE_PREVIEW_CREDIT_LABEL
    assert metrics["preview_status"] == "Active"


def test_handle_status_rendered(wide_console):
    """Verify handle_status formats cleanly with mock client."""
    from luminia_cloud.tui import CommercialTUI
    tui = CommercialTUI(console=wide_console)

    mock_client = MagicMock()
    mock_client.get_account_status.return_value = {
        "account": {"email": "operator@test.com"},
        "tier": "Developer",
        "credit": {"preview_credit_active": True, "balance_eur": 3.0},
        "api_key": {"prefix": "lum_live_abc123"},
    }

    with patch("luminia_cloud.cli.CommercialConfig") as mock_cfg_cls, \
         patch("luminia_cloud.cli.LuminiaCloudClient", return_value=mock_client):
        mock_cfg = MagicMock()
        mock_cfg.is_authenticated = True
        mock_cfg.base_url = "https://api.luminiaproductions.com"
        mock_cfg.api_key = "lum_live_abc123"
        mock_cfg.session_token = None
        mock_cfg_cls.return_value = mock_cfg

        ret = handle_status(argparse.Namespace(base_url=None), wide_console, tui)
        assert ret == 0

        output = wide_console.file.getvalue()
        assert "operator@test.com" in output
        assert "Developer" in output
        assert FREE_PREVIEW_CREDIT_LABEL in output
        bad_token1 = "\u20ac" + "3"
        bad_token2 = "3" + "\u20ac"
        assert bad_token1 not in output
        assert bad_token2 not in output


def test_repl_slash_command_handling(wide_console, tmp_path):
    """Verify CommercialREPL routes slash commands correctly."""
    cfg = CommercialConfig(api_key="lum_live_mock_key", config_path=tmp_path / "config.json")
    repl = CommercialREPL(config=cfg, model_tier="aethos-nova", tools_enabled=True, console=wide_console)

    # Test /low, /normal, /high
    assert repl.handle_slash_command("/low") is True
    assert repl.current_model == "aethos-nova-low"

    assert repl.handle_slash_command("/high") is True
    assert repl.current_model == "aethos-nova-high"

    assert repl.handle_slash_command("/normal") is True
    assert repl.current_model == "aethos-nova"

    # Test /model
    assert repl.handle_slash_command("/model low") is True
    assert repl.current_model == "aethos-nova-low"

    # Test /tools toggle
    assert repl.handle_slash_command("/tools off") is True
    assert repl.tools_enabled is False
    assert repl.handle_slash_command("/tools on") is True
    assert repl.tools_enabled is True

    # Test /help
    assert repl.handle_slash_command("/help") is True
    out = wide_console.file.getvalue()
    assert "/low" in out
    assert "/high" in out
    assert "/topup" in out


def test_executable_wrapper_and_desktop_shortcut():
    """Verify wrapper /home/kali/.local/bin/luminia-cloud and desktop shortcut exist and are executable."""
    wrapper = Path("/home/kali/.local/bin/luminia-cloud")
    desktop = Path("/home/kali/Desktop/luminia-commercial.desktop")

    assert wrapper.is_file(), f"Missing executable wrapper: {wrapper}"
    assert os.access(wrapper, os.X_OK), f"Wrapper is not executable: {wrapper}"
    wrapper_content = wrapper.read_text(encoding="utf-8")
    assert "PYTHONPATH=" in wrapper_content
    assert "luminia_cloud.cli" in wrapper_content

    assert desktop.is_file(), f"Missing desktop shortcut: {desktop}"
    assert os.access(desktop, os.X_OK), f"Desktop shortcut is not executable: {desktop}"
    desktop_content = desktop.read_text(encoding="utf-8")
    assert "qterminal" in desktop_content
    assert "/home/kali/.local/bin/luminia-cloud" in desktop_content
