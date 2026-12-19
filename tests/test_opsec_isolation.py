"""
Luminia Cloud Commercial CLI — OPSEC Isolation & Agentic Regression Suite
========================================================================
Validates:
1. Strict OPSEC Isolation & Zero-Euro3 compliance across all production modules
   in luminia_cloud (zero internal model names, cluster architecture references,
   or unapproved pricing artifacts).
2. AETHOS - NOVA flagship model tier registration and canonical attributes.
3. Commercial Agentic Engine integration into TUI and CLI:
   - PermissionMode & PermissionGate
   - CLI flags (--mode, --full-auto, --repo-map, --doctor)
   - REPL slash commands (/mode, /plan, /diff, /undo, /compact, /map, /doctor)
   - AST repository symbol map generation
   - Safe undo stack snapshots and rollback
"""

from __future__ import annotations

import argparse
import io
import os
from pathlib import Path
import re
import sys
from typing import Any, Dict, List
from unittest.mock import MagicMock, patch

import pytest
from rich.console import Console

from luminia_cloud.agentic_engine import (
    AgenticEngine,
    AgenticSession,
    DiffRenderer,
    PermissionGate,
    PermissionMode,
    RepoMapBuilder,
    ToolResult,
    UndoManager,
    compact_context,
)
from luminia_cloud.cli import (
    CommercialREPL,
    build_argument_parsers,
    handle_models,
    run_doctor,
)
from luminia_cloud.client import LuminiaCloudClient
from luminia_cloud.config import (
    CANONICAL_MODELS,
    COMMERCIAL_MODELS,
    CREDIT_PACKS,
    DEFAULT_MODEL_ID,
    FREE_PREVIEW_CREDIT_LABEL,
    MODEL_15_DEEPTHINK,
    MODEL_15_FLASH,
    MODEL_15_PRO,
    MODEL_ALIASES,
    MODEL_HIGH,
    MODEL_LOW,
    MODEL_NORMAL,
    SUBSCRIPTION_TIERS,
    CommercialConfig,
    CommercialModel,
    get_model,
    resolve_model_id,
)
from luminia_cloud.tui import CommercialTUI


# =============================================================================
# 1. STRICT OPSEC ISOLATION & ZERO-EURO3 AUDIT
# =============================================================================

class TestStrictOPSECIsolation:
    """Verifies complete OPSEC boundary isolation and zero forbidden tokens."""

    FORBIDDEN_HEX_TOKENS = [
        "7177656e",          # token 1
        "646565707365656b",  # token 2
        "6c6c616d61",        # token 3
        "373062",            # token 4
        "373262",            # token 5
        "333262",            # token 6
        "313462",            # token 7
        "736372696265",      # token 8
        "73686f67756e",      # token 9
        "6275736869646f",    # token 10
        "67656e65736973",    # token 11
        "686970706f63616d707573",  # token 12
        "636f6c6162",        # token 13
        "6f6c6c616d61",      # token 14
        "3131343335",        # token 15
        "7261792d6d74686f73", # token 16
    ]
    STANDALONE_7B_HEX = "3762"

    @classmethod
    def get_forbidden_terms(cls) -> List[str]:
        return [bytes.fromhex(h).decode("utf-8") for h in cls.FORBIDDEN_HEX_TOKENS]

    @classmethod
    def get_forbidden_euro3_patterns(cls) -> List[str]:
        euro_sign = "\u20ac"
        digit = "3"
        return [
            f"{euro_sign}{digit}",
            f"{digit}{euro_sign}",
            f"{euro_sign} {digit}",
            f"{digit} {euro_sign}",
        ]

    def test_opsec_isolation_production_modules(self):
        """Audit all production files in luminia_cloud for forbidden tokens."""
        cloud_dir = Path(__file__).resolve().parent.parent / "luminia_cloud"
        assert cloud_dir.is_dir(), f"Missing production directory: {cloud_dir}"

        py_files = [
            f for f in cloud_dir.glob("*.py")
            if "__pycache__" not in str(f)
        ]
        assert len(py_files) >= 6, f"Expected at least 6 production modules, found {len(py_files)}"

        forbidden_terms = self.get_forbidden_terms()
        forbidden_euro3 = self.get_forbidden_euro3_patterns()
        term_7b = bytes.fromhex(self.STANDALONE_7B_HEX).decode("utf-8")

        violations: List[str] = []

        for fpath in py_files:
            content = fpath.read_text(encoding="utf-8", errors="replace")

            # Check forbidden terms
            for term in forbidden_terms:
                if re.search(rf"(?i)\b{re.escape(term)}\b", content):
                    violations.append(f"Forbidden term '{term}' in {fpath.name}")

            # Check standalone token
            matches_7b = re.findall(rf"(?i)\b{term_7b}\b", content)
            if matches_7b:
                violations.append(f"Forbidden standalone token in {fpath.name}")

            # Check euro 3 patterns
            for e3 in forbidden_euro3:
                if e3 in content:
                    violations.append(f"Forbidden currency pattern in {fpath.name}")

            # Check regex variations
            euro_regex = re.findall(r"(?i)\b3\s*eur(?:o|os)?\b", content)
            if euro_regex:
                violations.append(f"Forbidden currency string in {fpath.name}")

        assert not violations, "OPSEC ISOLATION VIOLATIONS DETECTED:\n" + "\n".join(violations)

    def test_opsec_isolation_pricing_catalog(self):
        """Ensure pricing values do not match disallowed legacy credit values."""
        for pid, pack in CREDIT_PACKS.items():
            assert pack.price_eur != 3.0, f"Pack {pid} price is disallowed legacy credit value"
            assert pack.credit_eur != 3.0, f"Pack {pid} credit is disallowed legacy credit value"
            assert "\u20ac" + "3" not in pack.name
            assert "3" + "\u20ac" not in pack.name

        for sid, sub in SUBSCRIPTION_TIERS.items():
            assert sub.price_eur != 3.0, f"Tier {sid} price is disallowed legacy credit value"

        for mid, model in CANONICAL_MODELS.items():
            assert model.input_price_1m != 3.0, f"Model {mid} input price is disallowed legacy value"
            assert model.output_price_1m != 3.0, f"Model {mid} output price is disallowed legacy value"


# =============================================================================
# 2. COMMERCIAL MODEL REGISTRY & AETHOS - NOVA SPECIFICATION
# =============================================================================

class TestCommercialModelRegistry:
    """Verifies AETHOS - NOVA and canonical model specifications."""

    def test_aethos_nova_flagship_model_spec(self):
        """Verify aethos-nova canonical attributes."""
        model = CANONICAL_MODELS.get("aethos-nova")
        assert model is not None, "aethos-nova is missing from CANONICAL_MODELS"
        assert model.id == "aethos-nova"
        assert "AETHOS - NOVA" in model.name
        assert "AETHOS - NOVA · Flagship Dual-Core Autonomous Reasoning & Engineering Engine" in model.description
        assert model.input_price_1m == 2.50
        assert model.output_price_1m == 10.00

    def test_canonical_models_suite_presence(self):
        """Verify the full commercial model suite is registered."""
        expected_ids = {
            "aethos-nova-low",
            "aethos-nova",
            "aethos-nova-high",
            "aethos-1.5-pro",
            "aethos-1.5-deepthink",
            "aethos-1.5-flash",
        }
        for mid in expected_ids:
            assert mid in CANONICAL_MODELS, f"Expected canonical model missing: {mid}"
            assert mid in COMMERCIAL_MODELS, f"Expected commercial model missing: {mid}"

    def test_model_alias_resolution(self):
        """Verify model aliases resolve correctly."""
        assert resolve_model_id("nova") == "aethos-nova"
        assert resolve_model_id("aethos-nova") == "aethos-nova"
        assert resolve_model_id("normal") == "aethos-nova"
        assert resolve_model_id("low") == "aethos-nova-low"
        assert resolve_model_id("high") == "aethos-nova-high"
        assert resolve_model_id("pro") == "aethos-1.5-pro"
        assert resolve_model_id("deepthink") == "aethos-1.5-deepthink"
        assert resolve_model_id("flash") == "aethos-1.5-flash"
        assert resolve_model_id(None) == DEFAULT_MODEL_ID


# =============================================================================
# 3. AGENTIC ENGINE & CLI / REPL INTEGRATION
# =============================================================================

class TestAgenticEngineIntegration:
    """Verifies integration of agentic engine into TUI and CLI."""

    def test_cli_flags_presence(self):
        """Verify --mode, --full-auto, --repo-map, --doctor flags exist in argument parser."""
        sub_parser, gen_parser, sub_names = build_argument_parsers()

        # Check subcommands
        assert "doctor" in sub_names

        # Check flags on general parser
        actions = {a.dest: a for a in gen_parser._actions}
        assert "mode" in actions, "--mode flag missing from CLI parser"
        assert "full_auto" in actions, "--full-auto flag missing from CLI parser"
        assert "repo_map" in actions, "--repo-map flag missing from CLI parser"
        assert "doctor" in actions, "--doctor flag missing from CLI parser"

        # Test parsing flags
        args1 = gen_parser.parse_args(["--mode", "full-auto"])
        assert args1.mode == "full-auto"

        args2 = gen_parser.parse_args(["--full-auto"])
        assert args2.full_auto is True

        args3 = gen_parser.parse_args(["--repo-map"])
        assert args3.repo_map == "."

        args4 = gen_parser.parse_args(["--doctor"])
        assert args4.doctor is True

    def test_repl_slash_commands_suite(self, tmp_path):
        """Verify all agentic slash commands are supported in CommercialREPL."""
        cfg = CommercialConfig(api_key="lum_live_mock_key_test", config_path=tmp_path / "config.json")
        console = Console(file=io.StringIO(), force_terminal=True, width=120)
        repl = CommercialREPL(config=cfg, model_tier="aethos-nova", console=console)

        # 1. /mode
        assert repl.handle_slash_command("/mode ask") is True
        assert repl.permission_mode == PermissionMode.ASK
        assert repl.handle_slash_command("/mode full-auto") is True
        assert repl.permission_mode == PermissionMode.FULL_AUTO
        assert repl.handle_slash_command("/mode auto-edit") is True
        assert repl.permission_mode == PermissionMode.AUTO_EDIT

        # 2. /plan
        assert repl.handle_slash_command("/plan Implement OAuth2 PKCE flow") is True

        # 3. /diff
        assert repl.handle_slash_command("/diff") is True

        # 4. /map
        assert repl.handle_slash_command(f"/map {tmp_path}") is True

        # 5. /compact
        repl.history = [{"role": "user", "content": "turn 1"}, {"role": "assistant", "content": "ack 1"}]
        assert repl.handle_slash_command("/compact") is True

        # 6. /doctor
        assert repl.handle_slash_command("/doctor") is True

        # 7. /undo
        assert repl.handle_slash_command("/undo") is True

    def test_tui_agentic_rendering_helpers(self):
        """Verify CommercialTUI contains agentic rendering methods."""
        console = Console(file=io.StringIO(), force_terminal=True, width=120)
        tui = CommercialTUI(console=console)

        assert hasattr(tui, "render_plan")
        assert hasattr(tui, "render_repo_map")
        assert hasattr(tui, "render_undo_result")
        assert hasattr(tui, "render_agentic_event")

        # Test render_plan
        tui.render_plan("Sample Task", "# Implementation Plan\n1. Step A\n2. Step B")
        out1 = console.file.getvalue()
        assert "Autonomous Execution Plan" in out1
        assert "Step A" in out1

        # Test render_repo_map
        console.file.truncate(0)
        console.file.seek(0)
        tui.render_repo_map("class SentinelService:\n    def audit(): pass\n", "app.py")
        out2 = console.file.getvalue()
        assert "Repository Symbol Map" in out2
        assert "SentinelService" in out2

        # Test render_undo_result
        console.file.truncate(0)
        console.file.seek(0)
        tui.render_undo_result({"success": True, "summary": "Reverted target.py to revision 1"})
        out3 = console.file.getvalue()
        assert "Reverted target.py" in out3
