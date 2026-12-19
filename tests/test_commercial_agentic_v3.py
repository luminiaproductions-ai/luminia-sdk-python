#!/usr/bin/env python3
"""
Luminia Cloud Commercial CLI — Agentic & OPSEC v3 Test Suite
============================================================
Validates:
1. luminia_cloud.agentic_engine:
   - UndoManager (shadow backup snapshots in /tmp/luminia_undo_stack/, edit rollback, creation rollback)
   - DiffRenderer (unified diff calculation, +/- badge formatting, ANSI colorization)
   - RepoMapBuilder (Python AST symbol extraction, polyglot regex parsing, directory exclusions, token budget)
   - AgenticSession (compact, extract_thinking, parse_tool_calls, multi-step run_agent_turn loop)
2. aethos-nova Model Support:
   - Canonical model tier registration (aethos-nova, aethos-nova-low, aethos-nova-high)
   - Model aliases and canonical resolution (nova, normal -> aethos-nova)
   - CommercialModel metadata (pricing, color, icon, description)
   - Model switching in CommercialREPL
3. New Commercial REPL Slash Commands:
   - /mode, /plan, /diff, /undo, /compact, /map, /doctor
4. Strict OPSEC & Zero-€3 Scan:
   - Complete scan across all files in luminia_public_cli/
   - Zero forbidden internal tokens in production modules and documentation
   - Zero €3 or legacy pricing artifacts across the entire repository tree
"""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
import time
import unittest
from unittest.mock import MagicMock, patch

# Ensure public CLI root is in sys.path
_PUBLIC_DIR = Path(__file__).resolve().parent.parent
if str(_PUBLIC_DIR) not in sys.path:
    sys.path.insert(0, str(_PUBLIC_DIR))

from rich.console import Console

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
from luminia_cloud.cli import CommercialREPL, run_doctor
from luminia_cloud.config import (
    CANONICAL_MODELS,
    COMMERCIAL_MODELS,
    CREDIT_PACKS,
    MODEL_ALIASES,
    SUBSCRIPTION_TIERS,
    CommercialConfig,
    CommercialModel,
    get_model,
    resolve_model_id,
)
from luminia_cloud.tui import CommercialTUI


# =============================================================================
# 1. LUMINIA_CLOUD.AGENTIC_ENGINE
# =============================================================================

class TestCommercialAgenticEngine(unittest.TestCase):
    """Tests luminia_cloud.agentic_engine components."""

    def setUp(self):
        self.tmp_dir = tempfile.mkdtemp(prefix="test_comm_ae_")
        self.session_id = f"test_session_comm_{int(time.time()*1000)}"
        self.engine = AgenticEngine(
            working_dir=self.tmp_dir,
            permission_mode=PermissionMode.FULL_AUTO,
            session_id=self.session_id,
        )

    def tearDown(self):
        shutil.rmtree(self.tmp_dir, ignore_errors=True)
        undo_dir = UndoManager.BASE_STACK_DIR / self.session_id
        if undo_dir.exists():
            shutil.rmtree(undo_dir, ignore_errors=True)

    # ------------------ UndoManager Tests ------------------

    def test_undo_manager_edit_rollback(self):
        undo = self.engine.undo_manager
        target = Path(self.tmp_dir) / "app.py"
        target.write_text("HOST = '127.0.0.1'\nPORT = 8000\n", encoding="utf-8")

        # Snapshot before edit
        snap_id = undo.snapshot_before_change(target, action="edit_file")
        self.assertTrue(isinstance(snap_id, str))
        self.assertTrue(undo.can_undo())

        # Modify file
        target.write_text("HOST = '0.0.0.0'\nPORT = 9000\n", encoding="utf-8")

        # Revert change
        res = undo.undo_last()
        self.assertTrue(res["success"])
        self.assertIn("Reverted changes", res["summary"])
        self.assertEqual(res["file_path"], str(target))
        self.assertEqual(target.read_text(encoding="utf-8"), "HOST = '127.0.0.1'\nPORT = 8000\n")

    def test_undo_manager_create_rollback(self):
        undo = self.engine.undo_manager
        new_file = Path(self.tmp_dir) / "temp_script.py"
        self.assertFalse(new_file.exists())

        # Snapshot before write
        undo.snapshot_before_change(new_file, action="write_file")
        new_file.write_text("x = 42\n", encoding="utf-8")
        self.assertTrue(new_file.exists())

        # Undo must delete created file
        res = undo.undo_last()
        self.assertTrue(res["success"])
        self.assertIn("Deleted newly created file", res["summary"])
        self.assertFalse(new_file.exists())

    def test_undo_manager_history_and_clear(self):
        undo = self.engine.undo_manager
        f = Path(self.tmp_dir) / "track.py"
        f.write_text("v1", encoding="utf-8")
        undo.snapshot_before_change(f, action="edit_file")
        f.write_text("v2", encoding="utf-8")

        history = undo.get_history()
        self.assertEqual(len(history), 1)
        self.assertEqual(history[0]["action"], "edit_file")

        undo.clear()
        self.assertEqual(len(undo.get_history()), 0)
        self.assertFalse(undo.can_undo())

    # ------------------ DiffRenderer Tests ------------------

    def test_diff_renderer_stats_and_badge(self):
        old_c = "line 1\nline 2\n"
        new_c = "line 1\nline 2 modified\nline 3 added\n"

        added, removed = DiffRenderer.get_diff_stats(old_c, new_c)
        self.assertEqual(added, 2)
        self.assertEqual(removed, 1)

        badge = DiffRenderer.format_stats_badge(added, removed, colorize=False)
        self.assertEqual(badge, "+2 -1 lines")

        badge_ansi = DiffRenderer.format_stats_badge(added, removed, colorize=True)
        self.assertIn("\033[32m+2", badge_ansi)
        self.assertIn("\033[31m-1", badge_ansi)

    def test_diff_renderer_unified_render(self):
        old_c = "def old_fn(): pass\n"
        new_c = "def new_fn(): pass\n"

        diff_plain = DiffRenderer.render_diff(old_c, new_c, file_path="api.py", colorize=False)
        self.assertIn("--- a/api.py", diff_plain)
        self.assertIn("+++ b/api.py", diff_plain)
        self.assertIn("-def old_fn(): pass", diff_plain)
        self.assertIn("+def new_fn(): pass", diff_plain)

        diff_ansi = DiffRenderer.render_diff(old_c, new_c, file_path="api.py", colorize=True)
        self.assertIn("\033[32m+", diff_ansi)
        self.assertIn("\033[31m-", diff_ansi)

    # ------------------ RepoMapBuilder Tests ------------------

    def test_repo_map_builder_ast_and_regex(self):
        # Python source
        py_code = (
            "class CloudClient:\n"
            "    def authenticate(self, token: str) -> bool:\n"
            "        return True\n"
            "def initialize_cloud():\n"
            "    return CloudClient()\n"
        )
        (Path(self.tmp_dir) / "client.py").write_text(py_code, encoding="utf-8")

        # TypeScript source
        ts_code = (
            "export interface CloudResponse {\n"
            "    status: string;\n"
            "}\n"
            "export function fetchStatus(): Promise<CloudResponse> {\n"
            "    return Promise.resolve({status: 'ok'});\n"
            "}\n"
        )
        (Path(self.tmp_dir) / "types.ts").write_text(ts_code, encoding="utf-8")

        repo_map = RepoMapBuilder.build_repo_map(self.tmp_dir)
        self.assertIn("client.py", repo_map)
        self.assertIn("class CloudClient", repo_map)
        self.assertIn("def authenticate", repo_map)
        self.assertIn("def initialize_cloud", repo_map)
        self.assertIn("types.ts", repo_map)
        self.assertIn("function fetchStatus", repo_map)

    def test_repo_map_builder_exclusions(self):
        git_dir = Path(self.tmp_dir) / ".git"
        git_dir.mkdir(parents=True)
        (git_dir / "hidden.py").write_text("class InternalGitToken: pass", encoding="utf-8")

        repo_map = RepoMapBuilder.build_repo_map(self.tmp_dir)
        self.assertNotIn("InternalGitToken", repo_map)

    # ------------------ AgenticSession Tests ------------------

    def test_agentic_session_tools_and_turn_loop(self):
        session = AgenticSession(engine=self.engine, system_prompt="Commercial Assistant")
        self.assertEqual(session.system_prompt, "Commercial Assistant")

        # Test thinking extraction
        raw_text = "<thinking>Analyzing the workspace</thinking>Here is the answer."
        thinking, cleaned = session.extract_thinking(raw_text)
        self.assertIsNotNone(thinking)
        self.assertIn("Analyzing the workspace", thinking)
        self.assertEqual(cleaned, "Here is the answer.")

        # Test parse tool calls
        json_call = '```json\n{"name": "read_file", "arguments": {"path": "hello.py"}}\n```'
        calls = session.parse_tool_calls(json_call)
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["name"], "read_file")
        self.assertEqual(calls[0]["arguments"]["path"], "hello.py")

        # Test multi-step turn with simulated LLM
        (Path(self.tmp_dir) / "target.txt").write_text("SECRET_KEY = 42\n", encoding="utf-8")

        step_counter = 0
        def mock_llm(messages):
            nonlocal step_counter
            step_counter += 1
            if step_counter == 1:
                return '```json\n{"name": "read_file", "arguments": {"path": "target.txt"}}\n```'
            else:
                return "The secret key is 42."

        events = list(session.run_agent_turn("What is the secret key?", llm_callable=mock_llm, max_steps=5))
        self.assertTrue(len(events) >= 2)
        event_types = [e.event_type for e in events]
        self.assertIn("tool_start", event_types)
        self.assertIn("tool_result", event_types)
        self.assertIn("final_answer", event_types)

        final_answer = [e.content for e in events if e.event_type == "final_answer"][0]
        self.assertEqual(final_answer, "The secret key is 42.")


# =============================================================================
# 2. AETHOS-NOVA MODEL SUPPORT
# =============================================================================

class TestAethosNovaModelSupport(unittest.TestCase):
    """Tests AETHOS - NOVA flagship model tier registration and attributes."""

    def test_canonical_nova_registration(self):
        self.assertIn("aethos-nova", CANONICAL_MODELS)
        self.assertIn("aethos-nova-low", CANONICAL_MODELS)
        self.assertIn("aethos-nova-high", CANONICAL_MODELS)

        nova = CANONICAL_MODELS["aethos-nova"]
        self.assertEqual(nova.id, "aethos-nova")
        self.assertIn("AETHOS - NOVA", nova.name)
        self.assertEqual(nova.icon, "🛡️")
        self.assertEqual(nova.color, "#3b82f6")
        self.assertEqual(nova.input_price_1m, 2.50)
        self.assertEqual(nova.output_price_1m, 10.00)

        nova_low = CANONICAL_MODELS["aethos-nova-low"]
        self.assertEqual(nova_low.id, "aethos-nova-low")
        self.assertEqual(nova_low.input_price_1m, 0.50)
        self.assertEqual(nova_low.output_price_1m, 1.50)

        nova_high = CANONICAL_MODELS["aethos-nova-high"]
        self.assertEqual(nova_high.id, "aethos-nova-high")
        self.assertEqual(nova_high.input_price_1m, 8.00)
        self.assertEqual(nova_high.output_price_1m, 28.00)

    def test_nova_alias_resolution(self):
        self.assertEqual(resolve_model_id("aethos-nova"), "aethos-nova")
        self.assertEqual(resolve_model_id("nova"), "aethos-nova")
        self.assertEqual(resolve_model_id("normal"), "aethos-nova")
        self.assertEqual(resolve_model_id("low"), "aethos-nova-low")
        self.assertEqual(resolve_model_id("high"), "aethos-nova-high")

        m = get_model("nova")
        self.assertIsNotNone(m)
        self.assertEqual(m.id, "aethos-nova")

    def test_default_model_in_commercial_config(self):
        cfg = CommercialConfig()
        self.assertEqual(cfg.default_model, "aethos-nova")

    def test_repl_model_switching(self):
        out = io.StringIO()
        console = Console(file=out, force_terminal=True, width=100)
        config = CommercialConfig(api_key="test_key_abc")
        repl = CommercialREPL(config=config, model_tier="aethos-nova", console=console, animate=False)

        self.assertEqual(repl.current_model, "aethos-nova")

        # Switch to low
        repl.handle_slash_command("/low")
        self.assertEqual(repl.current_model, "aethos-nova-low")

        # Switch to high
        repl.handle_slash_command("/high")
        self.assertEqual(repl.current_model, "aethos-nova-high")

        # Switch back to nova
        repl.handle_slash_command("/nova")
        self.assertEqual(repl.current_model, "aethos-nova")

        repl.handle_slash_command("/normal")
        self.assertEqual(repl.current_model, "aethos-nova")


# =============================================================================
# 3. COMMERCIAL REPL SLASH COMMANDS
# =============================================================================

class TestCommercialREPLSlashCommands(unittest.TestCase):
    """Tests new commercial REPL slash commands: /mode, /plan, /diff, /undo, /compact, /map, /doctor."""

    def setUp(self):
        self.out = io.StringIO()
        self.console = Console(file=self.out, force_terminal=True, width=100)
        self.config = CommercialConfig(api_key="test_key_sample")
        self.repl = CommercialREPL(
            config=self.config,
            model_tier="aethos-nova",
            console=self.console,
            animate=False,
            permission_mode=PermissionMode.AUTO_EDIT,
        )

    def test_slash_mode(self):
        # 1. /mode with no args displays current mode
        res = self.repl.handle_slash_command("/mode")
        self.assertTrue(res)
        self.assertIn("Current Mode:", self.out.getvalue())

        # 2. /mode ask
        res_ask = self.repl.handle_slash_command("/mode ask")
        self.assertTrue(res_ask)
        self.assertEqual(self.repl.permission_mode, PermissionMode.ASK)
        self.assertEqual(self.repl.agentic_engine.permission_gate.mode, PermissionMode.ASK)

        # 3. /mode auto-edit
        res_auto = self.repl.handle_slash_command("/mode auto-edit")
        self.assertTrue(res_auto)
        self.assertEqual(self.repl.permission_mode, PermissionMode.AUTO_EDIT)

        # 4. /mode full-auto
        res_full = self.repl.handle_slash_command("/mode full-auto")
        self.assertTrue(res_full)
        self.assertEqual(self.repl.permission_mode, PermissionMode.FULL_AUTO)

    def test_slash_plan(self):
        # /plan without args shows usage
        res_no_arg = self.repl.handle_slash_command("/plan")
        self.assertTrue(res_no_arg)
        self.assertIn("Usage: /plan", self.out.getvalue())

        # /plan with task description
        with patch.object(self.repl.client, "chat", return_value={"content": "### Implementation Plan\n1. Verify tokens"}):
            res_plan = self.repl.handle_slash_command("/plan Deploy Cloud Gateway")
            self.assertTrue(res_plan)
            self.assertIn("Autonomous Execution Plan", self.out.getvalue())

    def test_slash_diff(self):
        res_diff = self.repl.handle_slash_command("/diff")
        self.assertTrue(res_diff)
        out = self.out.getvalue()
        self.assertTrue("Diff" in out or "No pending" in out or "diff" in out.lower())

    def test_slash_undo(self):
        res_undo = self.repl.handle_slash_command("/undo")
        self.assertTrue(res_undo)
        out = self.out.getvalue()
        self.assertTrue("revert" in out.lower() or "undo" in out.lower() or "empty" in out.lower())

    def test_slash_compact(self):
        for i in range(6):
            self.repl.history.append({"role": "user", "content": f"User query {i}"})
            self.repl.history.append({"role": "assistant", "content": f"Assistant response {i}"})

        initial_len = len(self.repl.history)
        res_compact = self.repl.handle_slash_command("/compact")
        self.assertTrue(res_compact)
        self.assertLess(len(self.repl.history), initial_len)
        self.assertIn("compact", self.out.getvalue().lower())

    def test_slash_map(self):
        res_map = self.repl.handle_slash_command("/map")
        self.assertTrue(res_map)
        self.assertIn("Repository Symbol Map", self.out.getvalue())

    def test_slash_doctor(self):
        with patch("luminia_cloud.cli.run_doctor", return_value=0) as mock_doc:
            res_doc = self.repl.handle_slash_command("/doctor")
            self.assertTrue(res_doc)
            mock_doc.assert_called_once()


# =============================================================================
# 4. STRICT OPSEC & ZERO-€3 SCAN ACROSS ALL FILES IN LUMINIA_PUBLIC_CLI/
# =============================================================================

class TestStrictOPSECAndZeroEuroAcrossPublicTree(unittest.TestCase):
    """
    Exhaustive OPSEC & Zero-€3 scanner.
    Audits 100% of files in luminia_public_cli/:
    - Zero forbidden internal model/cluster/infrastructure names in production modules.
    - Zero €3 or legacy currency strings anywhere across the entire repository.
    """

    # Forbidden tokens encoded in hex to prevent self-detection during repository scans
    FORBIDDEN_HEX_TOKENS = [
        "7177656e",          # qwen
        "646565707365656b",  # deepseek
        "6c6c616d61",        # llama
        "373062",            # 70b
        "373262",            # 72b
        "333262",            # 32b
        "313462",            # 14b
        "736372696265",      # scribe
        "73686f67756e",      # shogun
        "6275736869646f",    # bushido
        "67656e65736973",    # genesis
        "686970706f63616d707573",  # hippocampus
        "636f6c6162",        # colab
        "6f6c6c616d61",      # ollama
        "3131343335",        # 11435
        "7261792d6d74686f73", # ray-mthos
    ]
    STANDALONE_7B_HEX = "3762"  # 7b

    @classmethod
    def get_forbidden_terms(cls) -> list[str]:
        return [bytes.fromhex(h).decode("utf-8") for h in cls.FORBIDDEN_HEX_TOKENS]

    @classmethod
    def get_forbidden_euro3_patterns(cls) -> list[str]:
        euro_sign = "\u20ac"
        digit = "3"
        return [
            f"{euro_sign}{digit}",
            f"{digit}{euro_sign}",
            f"{euro_sign} {digit}",
            f"{digit} {euro_sign}",
        ]

    def test_opsec_audit_production_modules(self):
        """Scans all production .py files in luminia_cloud for forbidden internal names."""
        prod_dir = _PUBLIC_DIR / "luminia_cloud"
        self.assertTrue(prod_dir.is_dir(), f"Production directory not found: {prod_dir}")

        prod_files = [f for f in prod_dir.glob("*.py") if "__pycache__" not in str(f)]
        self.assertTrue(len(prod_files) >= 6, f"Expected at least 6 production modules, found {len(prod_files)}")

        forbidden_terms = self.get_forbidden_terms()
        term_7b = bytes.fromhex(self.STANDALONE_7B_HEX).decode("utf-8")

        violations: list[str] = []

        for pfile in prod_files:
            content = pfile.read_text(encoding="utf-8", errors="replace")

            # Check general forbidden terms
            for term in forbidden_terms:
                if re.search(rf"(?i)\b{re.escape(term)}\b", content):
                    violations.append(f"Forbidden internal token '{term}' in {pfile.name}")

            # Check standalone 7b (permitting 7blade/7-blade eye)
            if re.findall(rf"(?i)\b{term_7b}\b", content):
                violations.append(f"Forbidden standalone '{term_7b}' token in {pfile.name}")

        self.assertEqual(len(violations), 0, "OPSEC violations detected:\n" + "\n".join(violations))

    def test_zero_euro3_scan_across_entire_public_tree(self):
        """Audits every non-test production, config, and documentation file in luminia_public_cli/ for forbidden currency patterns."""
        forbidden_euro3 = self.get_forbidden_euro3_patterns()
        # Scan all production, config, and doc files in luminia_public_cli
        all_files = [
            f for f in _PUBLIC_DIR.rglob("*")
            if f.is_file() and "__pycache__" not in str(f) and ".pytest_cache" not in str(f) and ".git" not in str(f) and "tests" not in f.parts
        ]
        self.assertTrue(len(all_files) >= 8, f"Expected at least 8 non-test files in public tree, found {len(all_files)}")

        violations: list[str] = []

        for fpath in all_files:
            try:
                content = fpath.read_text(encoding="utf-8", errors="replace")
            except Exception:
                continue

            # Check literal euro patterns
            for pattern in forbidden_euro3:
                if pattern in content:
                    violations.append(f"Forbidden currency pattern in {fpath.relative_to(_PUBLIC_DIR)}")

            # Check regex variations
            euro_regex = re.findall(r"(?i)\b3\s*eur(?:o|os)?\b", content)
            if euro_regex:
                violations.append(f"Forbidden currency string in {fpath.relative_to(_PUBLIC_DIR)}")

        self.assertEqual(len(violations), 0, "Zero-Euro violations detected:\n" + "\n".join(violations))

    def test_catalog_pricing_zero_euro3(self):
        """Ensures pricing catalogs contain no €3 items."""
        for pack_id, pack in CREDIT_PACKS.items():
            self.assertNotEqual(pack.price_eur, 3.0, f"Pack {pack_id} price is 3.0")
            self.assertNotEqual(pack.credit_eur, 3.0, f"Pack {pack_id} credit is 3.0")
            self.assertNotIn("\u20ac3", pack.name)
            self.assertNotIn("3\u20ac", pack.name)

        for tier_id, tier in SUBSCRIPTION_TIERS.items():
            self.assertNotEqual(tier.price_eur, 3.0, f"Tier {tier_id} price is 3.0")
            self.assertNotIn("\u20ac3", tier.name)
            self.assertNotIn("3\u20ac", tier.name)


if __name__ == "__main__":
    unittest.main()
