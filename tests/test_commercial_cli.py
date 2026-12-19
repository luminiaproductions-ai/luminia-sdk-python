"""
Commercial CLI OPSEC Red-Team & Integration Test Suite
======================================================
Comprehensive test suite verifying:
1. Strict OPSEC Red-Team Audit across all .py and .md files in luminia_cloud:
   - ZERO occurrences of forbidden internal terms:
     qwen, deepseek, llama, 70b, 72b, 32b, 14b, 7b, scribe, shogun,
     bushido, colab, ollama, 11435, ray-mthos
   - ZERO occurrences of '€3' or '3€'
2. CommercialConfig:
   - Configuration defaults, custom settings, environment overrides,
     file save/load, update, clear, auth headers, model registry, credit packs
3. CommercialTUI:
   - 7-blade camera aperture iris eye banner rendering (static & animated)
   - Dimensions, TrueColor half-block rendering, status bar tiers,
     EUR balance & Free Preview Credit badge, tools toggle
   - Paywall alert (HTTP 402, portal navigation, zero €3)
   - Response renderer with reasoning stream & token usage
   - Top-up menu, API keys table, diff viewer, help table
4. CommercialToolHarness:
   - Safe workspace operations: read_file (with line slicing), write_file,
     edit_file, undo_last (memory stack & diff generation), list_files, search_text
   - run_shell with timeout & safety policy blocking hazardous commands
   - Multi-format tool call extraction (XML, markdown, inline tags, JSON)
5. LuminiaCloudClient:
   - Authentication (signup, login, account status)
   - Chat completions across AETHOS - NOVA tiers
   - HTTP 402 PaymentRequiredError handling with portal redirect
   - API key management (list, create, revoke)
   - Stripe billing checkout sessions
"""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import re
import sys
from typing import Any, Dict, List, Optional
from unittest import mock

# Ensure luminia_public_cli is in sys.path
BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

import pytest
import requests
from rich.console import Console
from rich.panel import Panel

from luminia_cloud.client import (
    DEFAULT_BASE_URL,
    DEFAULT_PORTAL_URL,
    LuminiaAPIError,
    LuminiaCloudClient,
    PaymentRequiredError,
)
from luminia_cloud.config import (
    CANONICAL_MODELS,
    COMMERCIAL_MODELS,
    CREDIT_PACKS,
    DEFAULT_MODEL_ID,
    FREE_PREVIEW_CREDIT_LABEL,
    MODEL_ALIASES,
    MODEL_HIGH,
    MODEL_LOW,
    MODEL_NORMAL,
    PORTAL_URL,
    SUBSCRIPTION_TIERS,
    CommercialConfig,
    CommercialModel,
    CreditPack,
    SubscriptionTier,
    get_model,
    resolve_model_id,
)
from luminia_cloud.eye_banner import (
    animate_7blade_eye,
    render_7blade_eye,
    render_luminia_banner_panel,
)
from luminia_cloud.tools import (
    COMMERCIAL_TOOLS_SCHEMA,
    CommercialToolHarness,
    edit_file,
    execute_tool,
    extract_tool_calls,
    get_default_harness,
    list_files,
    read_file,
    run_shell,
    search_text,
    undo_last,
    write_file,
)
from luminia_cloud.tui import (
    CommercialTUI,
    _builtin_animate_7blade_eye,
    _builtin_render_7blade_eye,
)


# =============================================================================
# Fixtures
# =============================================================================

@pytest.fixture
def string_console() -> Console:
    """Fixture providing an in-memory Rich Console."""
    return Console(file=io.StringIO(), force_terminal=True, width=100)


@pytest.fixture
def tui(string_console: Console) -> CommercialTUI:
    """Fixture providing a CommercialTUI configured with in-memory console."""
    return CommercialTUI(console=string_console)


@pytest.fixture
def harness(tmp_path: Path) -> CommercialToolHarness:
    """Fixture providing a CommercialToolHarness anchored in a temporary workspace."""
    return CommercialToolHarness(workspace_root=tmp_path)


@pytest.fixture
def clean_config(tmp_path: Path) -> CommercialConfig:
    """Fixture providing an isolated CommercialConfig pointing to tmp_path."""
    cfg_file = tmp_path / "config.json"
    return CommercialConfig(
        api_key="lum_live_test_api_key_12345",
        session_token="sess_test_token_67890",
        email="operator@luminia.io",
        config_path=cfg_file,
    )


# =============================================================================
# 1. STRICT OPSEC RED-TEAM AUDIT
# =============================================================================

class TestStrictOPSECAudit:
    """
    Strict OPSEC red-team verification across all files in luminia_cloud.
    Ensures zero internal model names, cluster architecture references,
    unapproved hardware tiers, or legacy/internal pricing artifacts.
    """

    FORBIDDEN_TERMS = [
        "qwen",
        "deepseek",
        "llama",
        "70b",
        "72b",
        "32b",
        "14b",
        "scribe",
        "shogun",
        "bushido",
        "colab",
        "ollama",
        "11435",
        "ray-mthos",
    ]

    FORBIDDEN_EURO_3 = [
        "€3",
        "3€",
        "€ 3",
        "3 €",
    ]

    def test_opsec_audit_across_all_cloud_files(self):
        """Audit every .py and .md file in luminia_cloud for forbidden terms and €3."""
        cloud_dir = BASE_DIR / "luminia_cloud"
        assert cloud_dir.is_dir(), f"Directory not found: {cloud_dir}"

        files_to_check = [
            f for f in cloud_dir.rglob("*")
            if f.is_file() and f.suffix in (".py", ".md") and "__pycache__" not in str(f)
        ]
        # Assert at least the 6 expected production files are present
        assert len(files_to_check) >= 6, f"Expected at least 6 files, found: {len(files_to_check)}"

        violations: list[str] = []

        for file_path in files_to_check:
            content = file_path.read_text(encoding="utf-8", errors="replace")

            # 1. Check general forbidden terms (case-insensitive)
            for term in self.FORBIDDEN_TERMS:
                matches = re.findall(rf"(?i){re.escape(term)}", content)
                if matches:
                    violations.append(
                        f"FORBIDDEN TERM '{term}' found in {file_path.name}: {matches}"
                    )

            # 2. Check standalone '7b' (word boundary to permit '7blade' / '7-blade' eye)
            standalone_7b = re.findall(r"(?i)\b7b\b", content)
            if standalone_7b:
                violations.append(
                    f"FORBIDDEN STANDALONE '7b' found in {file_path.name}: {standalone_7b}"
                )

            # 3. Check forbidden '€3' or '3€' variations
            for e3 in self.FORBIDDEN_EURO_3:
                if e3 in content:
                    violations.append(
                        f"FORBIDDEN '{e3}' found in {file_path.name}"
                    )

            # 4. Check regex variations for 3 EUR / 3 Euro
            euro_regex_matches = re.findall(r"(?i)\b3\s*eur(?:o|os)?\b", content)
            if euro_regex_matches:
                violations.append(
                    f"FORBIDDEN '3 euro' variant found in {file_path.name}: {euro_regex_matches}"
                )

        assert not violations, "OPSEC AUDIT FAILED with violations:\n" + "\n".join(violations)

    def test_opsec_pricing_audit_no_three_euro(self):
        """Verify official pricing structures in config.py contain NO 3 euro values."""
        # Check credit packs
        for pack_id, pack in CREDIT_PACKS.items():
            assert pack.price_eur != 3.0, f"Pack {pack_id} price is 3.0 EUR!"
            assert pack.credit_eur != 3.0, f"Pack {pack_id} credit is 3.0 EUR!"
            assert "€3" not in pack.name, f"Pack {pack_id} name contains €3: {pack.name}"
            assert "€3" not in pack.description, f"Pack {pack_id} description contains €3: {pack.description}"

        # Check subscription tiers
        for sub_id, sub in SUBSCRIPTION_TIERS.items():
            assert sub.price_eur != 3.0, f"Subscription {sub_id} price is 3.0 EUR!"
            assert "€3" not in sub.description, f"Subscription {sub_id} description contains €3: {sub.description}"

        # Check commercial models
        for model_id, model in CANONICAL_MODELS.items():
            assert model.input_price_1m != 3.0, f"Model {model_id} input price is 3.0 EUR!"
            assert model.output_price_1m != 3.0, f"Model {model_id} output price is 3.0 EUR!"

    def test_opsec_audit_clean_across_public_cli_tree(self):
        """Verify entire luminia_public_cli non-test source files are OPSEC clean."""
        source_dir = BASE_DIR / "luminia_cloud"
        for py_file in source_dir.glob("*.py"):
            text = py_file.read_text(encoding="utf-8")
            assert "€3" not in text, f"Found €3 in {py_file.name}"
            assert "3€" not in text, f"Found 3€ in {py_file.name}"
            assert not re.findall(r"(?i)\b7b\b", text), f"Found standalone 7b in {py_file.name}"


# =============================================================================
# 2. COMMERCIAL CONFIG TESTS
# =============================================================================

class TestCommercialConfig:
    """Test suite for CommercialConfig and tier/model registry."""

    def test_config_defaults(self, tmp_path: Path):
        """Test default values of CommercialConfig."""
        cfg = CommercialConfig(config_path=tmp_path / "nonexistent.json")
        assert cfg.default_model == "aethos-nova"
        assert cfg.base_url == "https://api.luminiaproductions.com"
        assert cfg.tools_enabled is True
        assert cfg.api_key is None
        assert cfg.session_token is None
        assert cfg.email is None
        assert cfg.is_authenticated is False
        assert cfg.auth_headers == {}

    def test_config_custom_initialization(self, tmp_path: Path):
        """Test custom configuration parameters."""
        cfg_file = tmp_path / "custom_config.json"
        cfg = CommercialConfig(
            api_key="lum_live_secret_key_999",
            session_token="token_xyz",
            email="researcher@cybersec.org",
            default_model="aethos-nova-high",
            base_url="https://gateway.internal.luminiaproductions.com",
            tools_enabled=False,
            config_path=cfg_file,
        )
        assert cfg.api_key == "lum_live_secret_key_999"
        assert cfg.session_token == "token_xyz"
        assert cfg.email == "researcher@cybersec.org"
        assert cfg.default_model == "aethos-nova-high"
        assert cfg.base_url == "https://gateway.internal.luminiaproductions.com"
        assert cfg.tools_enabled is False
        assert cfg.is_authenticated is True
        assert cfg.auth_headers == {"Authorization": "Bearer lum_live_secret_key_999"}

    def test_config_session_token_auth_headers(self, tmp_path: Path):
        """Test auth headers when only session_token is present."""
        cfg = CommercialConfig(
            session_token="sess_only_12345",
            config_path=tmp_path / "session_cfg.json",
        )
        assert cfg.is_authenticated is True
        assert cfg.auth_headers == {"Authorization": "Bearer sess_only_12345"}

    def test_config_env_overrides(self, tmp_path: Path):
        """Test environment variables overriding configuration."""
        env_vars = {
            "LUMINIA_API_KEY": "lum_live_env_key_555",
            "LUMINIA_API_URL": "https://env.luminiaproductions.com",
        }
        with mock.patch.dict(os.environ, env_vars):
            cfg = CommercialConfig(config_path=tmp_path / "env_cfg.json")
            assert cfg.api_key == "lum_live_env_key_555"
            assert cfg.base_url == "https://env.luminiaproductions.com"

    def test_config_save_and_load(self, clean_config: CommercialConfig, tmp_path: Path):
        """Test serializing and loading configuration from disk."""
        target_file = tmp_path / "saved_config.json"
        clean_config.save(target_file)
        assert target_file.is_file()

        # Load into a new config instance
        new_cfg = CommercialConfig(config_path=target_file)
        new_cfg.load()

        assert new_cfg.api_key == clean_config.api_key
        assert new_cfg.session_token == clean_config.session_token
        assert new_cfg.email == clean_config.email
        assert new_cfg.default_model == clean_config.default_model
        assert new_cfg.base_url == clean_config.base_url
        assert new_cfg.tools_enabled == clean_config.tools_enabled

    def test_config_update_and_clear(self, clean_config: CommercialConfig, tmp_path: Path):
        """Test updating fields and clearing authentication."""
        clean_config.update(
            default_model="aethos-nova-low",
            tools_enabled=False,
            auto_save=False,
        )
        assert clean_config.default_model == "aethos-nova-low"
        assert clean_config.tools_enabled is False

        clean_config.clear(save=False)
        assert clean_config.api_key is None
        assert clean_config.session_token is None
        assert clean_config.email is None
        assert clean_config.is_authenticated is False
        assert clean_config.auth_headers == {}

    def test_config_dict_access_and_masking(self, clean_config: CommercialConfig):
        """Test dict-like access and key masking in __repr__."""
        assert clean_config["default_model"] == "aethos-nova"
        clean_config["default_model"] = "aethos-nova-high"
        assert clean_config.get("default_model") == "aethos-nova-high"
        assert clean_config.get("nonexistent", "fallback") == "fallback"

        repr_str = repr(clean_config)
        # Verify API key is masked (starts with lum_li... and ends with ...12345)
        assert "lum_live_test_api_key_12345" not in repr_str
        assert "lum_li..." in repr_str

    def test_model_registry_resolution(self):
        """Verify model alias resolution across all canonical tiers."""
        assert resolve_model_id("low") == "aethos-nova-low"
        assert resolve_model_id("aethos-nova-low") == "aethos-nova-low"
        assert resolve_model_id("/low") == "aethos-nova-low"

        assert resolve_model_id("normal") == "aethos-nova"
        assert resolve_model_id("aethos-nova") == "aethos-nova"
        assert resolve_model_id(None) == "aethos-nova"
        assert resolve_model_id("") == "aethos-nova"

        assert resolve_model_id("high") == "aethos-nova-high"
        assert resolve_model_id("aethos-nova-high") == "aethos-nova-high"
        assert resolve_model_id("/high") == "aethos-nova-high"

        # get_model retrieval
        model_low = get_model("low")
        assert model_low.id == "aethos-nova-low"
        assert model_low.name == "AETHOS - NOVA (Low)"
        assert model_low.input_price_1m == 0.50
        assert model_low.output_price_1m == 1.50

        model_normal = get_model("normal")
        assert model_normal.id == "aethos-nova"
        assert model_normal.name == "AETHOS - NOVA (Normal)"

        model_high = get_model("high")
        assert model_high.id == "aethos-nova-high"
        assert model_high.name == "AETHOS - NOVA (High)"
        assert model_high.input_price_1m == 8.00
        assert model_high.output_price_1m == 28.00


# =============================================================================
# 3. COMMERCIAL TUI TESTS
# =============================================================================

class TestCommercialTUI:
    """Test suite for CommercialTUI rendering components."""

    def test_tui_builtin_eye_banner_dimensions(self):
        """Verify 7-blade eye renderer returns exact 13 rows of 58 columns."""
        lines = _builtin_render_7blade_eye(open_amount=1.0, cols=58, rows=13, edition="commercial")
        assert len(lines) == 13
        for line in lines:
            assert len(line.plain) == 58

    def test_tui_builtin_eye_banner_opening_amounts(self):
        """Verify eye renderer handles various aperture opening states."""
        for amt in (0.05, 0.25, 0.5, 0.75, 1.0):
            lines = _builtin_render_7blade_eye(open_amount=amt, cols=58, rows=13, edition="commercial")
            assert len(lines) == 13

    def test_tui_eye_banner_module_renderer(self):
        """Test eye_banner.py's render_7blade_eye and render_luminia_banner_panel."""
        lines = render_7blade_eye(open_amount=0.8, cols=58, rows=13, edition="commercial")
        assert len(lines) == 13

        panel = render_luminia_banner_panel(edition="commercial", version="1.0.0")
        assert isinstance(panel, Panel)

    def test_tui_render_banner_static(self, tui: CommercialTUI, string_console: Console):
        """Verify static banner rendering output."""
        panel = tui.render_banner(animate=False)
        assert isinstance(panel, Panel)
        output = string_console.file.getvalue()
        assert "LUMINIA AETHOS" in output
        assert "NOVA" in output
        assert "Sovereign Commercial Intelligence" in output

    def test_tui_render_banner_animated(self, tui: CommercialTUI):
        """Verify animated banner executes without crashing."""
        with mock.patch("time.sleep"):
            panel = tui.render_banner(animate=True)
            assert isinstance(panel, Panel)

    def test_tui_status_bar_all_tiers(self, tui: CommercialTUI, string_console: Console):
        """Verify status bar reflects all three official commercial tiers."""
        # Low Tier
        tui.render_status_bar("low", account_info={"balance_eur": 15.0}, tools_enabled=True)
        out1 = string_console.file.getvalue()
        assert "AETHOS - NOVA Low" in out1
        assert "€15.00" in out1
        assert "Tools: ON" in out1

        # Normal Tier
        string_console.file.truncate(0)
        string_console.file.seek(0)
        tui.render_status_bar("normal", account_info={"balance_eur": 42.50}, tools_enabled=False)
        out2 = string_console.file.getvalue()
        assert "AETHOS - NOVA Normal" in out2
        assert "€42.50" in out2
        assert "Tools: OFF" in out2

        # High Tier
        string_console.file.truncate(0)
        string_console.file.seek(0)
        tui.render_status_bar("high", account_info={"balance_eur": 100.0, "is_free_preview": True}, tools_enabled=True)
        out3 = string_console.file.getvalue()
        assert "AETHOS - NOVA High" in out3
        assert "€100.00" in out3
        assert "Free Preview Credit" in out3

    def test_tui_render_response_reasoning_and_usage(self, tui: CommercialTUI, string_console: Console):
        """Verify response renderer parses <think> tags into Reasoning Stream and displays token usage."""
        content = (
            "<think>Analyzing target binary security vector.\nFound no vulnerabilities.</think>"
            "# Audit Report\nZero security violations found."
        )
        usage = {
            "prompt_tokens": 120,
            "completion_tokens": 80,
            "total_tokens": 200,
            "cost_eur": 0.0015,
        }
        tui.render_response(
            content=content,
            model_id="aethos-nova",
            usage=usage,
        )
        output = string_console.file.getvalue()
        assert "Reasoning Stream" in output
        assert "Analyzing target binary security vector." in output
        assert "Audit Report" in output
        assert "Prompt: 120" in output
        assert "Completion: 80" in output
        assert "Total: 200 tokens" in output
        assert "Cost: €0.0015" in output

    def test_tui_render_response_unclosed_think(self, tui: CommercialTUI, string_console: Console):
        """Verify unclosed <think> tag handles gracefully without exception."""
        content = "<think>Stream cutoff midway through thinking"
        tui.render_response(content=content, model_id="aethos-nova")
        output = string_console.file.getvalue()
        assert "Reasoning Stream" in output
        assert "Stream cutoff midway" in output

    def test_tui_render_paywall_alert(self, tui: CommercialTUI, string_console: Console):
        """Verify HTTP 402 Paywall Alert contains proper navigation and zero €3."""
        panel = tui.render_paywall_alert("Free credit allowance consumed.")
        assert isinstance(panel, Panel)
        output = string_console.file.getvalue()
        assert "HTTP 402" in output
        assert "PAYMENT REQUIRED" in output
        assert "Free Preview Credit or API balance has been exhausted" in output
        assert "/topup" in output
        assert "https://platform.luminiaproductions.com/portal.html" in output
        # Assert ZERO occurrences of forbidden €3 or 3€
        assert "€3" not in output
        assert "3€" not in output

    def test_tui_topup_menu(self, tui: CommercialTUI, string_console: Console):
        """Verify topup menu table displays commercial credit packs and subscriptions."""
        tui.render_topup_menu()
        output = string_console.file.getvalue()
        assert "topup_10" in output
        assert "topup_25" in output
        assert "topup_50" in output
        assert "topup_100" in output
        assert "topup_250" in output
        assert "developer" in output
        assert "sovereign" in output
        assert "enterprise" in output
        assert "https://platform.luminiaproductions.com/portal.html" in output

    def test_tui_keys_table(self, tui: CommercialTUI, string_console: Console):
        """Verify API keys table handles empty state and populated keys."""
        # Empty
        tui.render_keys_table([])
        out_empty = string_console.file.getvalue()
        assert "No active API keys found" in out_empty

        # Populated
        string_console.file.truncate(0)
        string_console.file.seek(0)
        keys_data = [
            {"id": "key_001", "name": "Production Bot", "prefix": "lum_live_abc123", "created_at": "2026-10-31", "status": "Active"},
            {"id": "key_002", "name": "CI Runner", "prefix": "lum_live_xyz789", "created_at": "2026-10-31", "status": "Active"},
        ]
        tui.render_keys_table(keys_data)
        out_keys = string_console.file.getvalue()
        assert "key_001" in out_keys
        assert "Production Bot" in out_keys
        assert "lum_live_abc123" in out_keys
        assert "key_002" in out_keys
        assert "CI Runner" in out_keys

    def test_tui_diff_viewer(self, tui: CommercialTUI, string_console: Console):
        """Verify unified diff rendering with changes and identical files."""
        # Modified
        tui.render_diff("old line\n", "old line\nnew line\n", "app.py")
        out1 = string_console.file.getvalue()
        assert "Diff Preview: app.py" in out1
        assert "+new line" in out1

        # No changes
        string_console.file.truncate(0)
        string_console.file.seek(0)
        tui.render_diff("same\n", "same\n", "app.py")
        out2 = string_console.file.getvalue()
        assert "No changes detected" in out2

    def test_tui_auxiliary_panels(self, tui: CommercialTUI, string_console: Console):
        """Verify help table, notices, and stream printing."""
        tui.render_help_table()
        out = string_console.file.getvalue()
        assert "/low" in out
        assert "/normal" in out
        assert "/high" in out
        assert "/topup" in out
        assert "/undo" in out

        err_panel = tui.render_error("Fatal connection timeout")
        assert isinstance(err_panel, Panel)
        info_panel = tui.render_info("System status normal")
        assert isinstance(info_panel, Panel)
        succ_panel = tui.render_success("Key generated")
        assert isinstance(succ_panel, Panel)

        tui.print_stream_chunk("token_chunk_test")
        assert "token_chunk_test" in string_console.file.getvalue()


# =============================================================================
# 4. COMMERCIAL TOOL HARNESS TESTS
# =============================================================================

class TestCommercialToolHarness:
    """Test suite for CommercialToolHarness safe workspace developer automation."""

    def test_harness_workspace_initialization(self, tmp_path: Path):
        """Verify harness initializes with resolved workspace root."""
        h = CommercialToolHarness(workspace_root=tmp_path)
        assert h.workspace_root == tmp_path.resolve()
        assert h.undo_count == 0

    def test_write_and_read_file(self, harness: CommercialToolHarness, tmp_path: Path):
        """Verify writing a new file and reading it back."""
        content = "line 1\nline 2\nline 3\nline 4\nline 5"
        res_write = harness.write_file("test.txt", content)
        assert res_write["success"] is True
        assert res_write["action"] == "create"
        assert res_write["bytes_written"] == len(content.encode("utf-8"))
        assert res_write["undo_available"] is True
        assert harness.undo_count == 1

        # Read back full content
        res_read = harness.read_file("test.txt")
        assert res_read["success"] is True
        assert res_read["total_lines"] == 5
        assert res_read["content"] == content

    def test_read_file_line_slicing(self, harness: CommercialToolHarness):
        """Verify 1-based line range slicing in read_file."""
        content = "Line 1\nLine 2\nLine 3\nLine 4\nLine 5"
        harness.write_file("sliced.txt", content)

        # Slice lines 2 to 4
        res = harness.read_file("sliced.txt", start_line=2, end_line=4)
        assert res["success"] is True
        assert res["start_line"] == 2
        assert res["end_line"] == 4
        assert res["content"] == "Line 2\nLine 3\nLine 4"
        assert "    2 | Line 2" in res["formatted_content"]
        assert "    4 | Line 4" in res["formatted_content"]

    def test_read_file_errors(self, harness: CommercialToolHarness, tmp_path: Path):
        """Verify error handling on non-existent files or directories."""
        res_missing = harness.read_file("nonexistent_file.py")
        assert res_missing["success"] is False
        assert "does not exist" in res_missing["error"]

        sub_dir = tmp_path / "somedir"
        sub_dir.mkdir()
        res_dir = harness.read_file("somedir")
        assert res_dir["success"] is False
        assert "not a regular file" in res_dir["error"]

    def test_edit_file_success(self, harness: CommercialToolHarness):
        """Verify surgical text replacement and unified diff generation."""
        original = "def compute():\n    return 42\n"
        harness.write_file("math.py", original)

        res_edit = harness.edit_file("math.py", target="return 42", replacement="return 100")
        assert res_edit["success"] is True
        assert res_edit["action"] == "edit"
        assert "+    return 100" in res_edit["diff"]
        assert "-    return 42" in res_edit["diff"]

        # Verify modified content on disk
        read_res = harness.read_file("math.py")
        assert "return 100" in read_res["content"]

    def test_edit_file_target_not_found(self, harness: CommercialToolHarness):
        """Verify edit_file returns error when target text is missing."""
        harness.write_file("sample.txt", "alpha beta gamma")
        res = harness.edit_file("sample.txt", target="delta", replacement="omega")
        assert res["success"] is False
        assert "Target block not found" in res["error"]

    def test_undo_last_after_write_create(self, harness: CommercialToolHarness, tmp_path: Path):
        """Verify undoing a write_file on a newly created file deletes the file."""
        target_path = tmp_path / "new_created.txt"
        harness.write_file("new_created.txt", "temporary content")
        assert target_path.exists()

        res_undo = harness.undo_last()
        assert res_undo["success"] is True
        assert res_undo["action"] == "deleted"
        assert not target_path.exists()
        assert harness.undo_count == 0

    def test_undo_last_after_write_overwrite(self, harness: CommercialToolHarness, tmp_path: Path):
        """Verify undoing an overwrite restores the previous content."""
        target_path = tmp_path / "existing.txt"
        target_path.write_text("initial state\n", encoding="utf-8")

        harness.write_file("existing.txt", "overwritten state\n")
        assert target_path.read_text(encoding="utf-8") == "overwritten state\n"

        res_undo = harness.undo_last()
        assert res_undo["success"] is True
        assert res_undo["action"] == "restored"
        assert target_path.read_text(encoding="utf-8") == "initial state\n"

    def test_undo_last_after_edit(self, harness: CommercialToolHarness, tmp_path: Path):
        """Verify undoing an edit_file restores pre-edit content."""
        target_path = tmp_path / "code.py"
        target_path.write_text("FLAG = False\n", encoding="utf-8")

        harness.edit_file("code.py", target="FLAG = False", replacement="FLAG = True")
        assert "FLAG = True" in target_path.read_text(encoding="utf-8")

        res_undo = harness.undo_last(path="code.py")
        assert res_undo["success"] is True
        assert res_undo["action"] == "restored"
        assert "FLAG = False" in target_path.read_text(encoding="utf-8")

    def test_undo_last_empty_stack(self, harness: CommercialToolHarness):
        """Verify undo_last fails cleanly on empty undo stack."""
        res = harness.undo_last()
        assert res["success"] is False
        assert "Undo stack is empty" in res["error"]

    def test_list_files(self, harness: CommercialToolHarness, tmp_path: Path):
        """Verify listing files in workspace directory."""
        (tmp_path / "a.txt").write_text("a", encoding="utf-8")
        (tmp_path / "b.py").write_text("b", encoding="utf-8")
        sub = tmp_path / "nested"
        sub.mkdir()
        (sub / "c.md").write_text("c", encoding="utf-8")

        # Non-recursive
        res_non_rec = harness.list_files()
        assert res_non_rec["success"] is True
        assert "a.txt" in res_non_rec["files"]
        assert "b.py" in res_non_rec["files"]

        # Recursive
        res_rec = harness.list_files(recursive=True)
        assert res_rec["success"] is True
        assert any("c.md" in f for f in res_rec["files"])

    def test_search_text(self, harness: CommercialToolHarness, tmp_path: Path):
        """Verify searching text patterns across workspace files."""
        (tmp_path / "one.txt").write_text("SOVEREIGN INTELLIGENCE ACTIVE\n", encoding="utf-8")
        (tmp_path / "two.txt").write_text("recon target found\n", encoding="utf-8")

        res_case = harness.search_text(pattern=r"SOVEREIGN", case_sensitive=True)
        assert res_case["success"] is True
        assert res_case["count"] == 1
        assert "SOVEREIGN INTELLIGENCE ACTIVE" in res_case["matches"][0]["line"]

        res_nocase = harness.search_text(pattern=r"sovereign", case_sensitive=False)
        assert res_nocase["success"] is True
        assert res_nocase["count"] == 1

    def test_run_shell_execution(self, harness: CommercialToolHarness):
        """Verify safe shell command execution."""
        res_ok = harness.run_shell("echo 'commercial test pass'")
        assert res_ok["success"] is True
        assert res_ok["exit_code"] == 0
        assert "commercial test pass" in res_ok["stdout"]

        res_fail = harness.run_shell("exit 42")
        assert res_fail["success"] is False
        assert res_fail["exit_code"] == 42

    def test_run_shell_hazardous_command_blocking(self, harness: CommercialToolHarness):
        """Verify safety policy blocks hazardous commands."""
        blocked_commands = [
            "rm -rf /",
            "rm -rf / ",
            "mkfs.ext4 /dev/sda1",
            ":(){ :|:& };:",
            "dd if=/dev/zero of=/dev/sda bs=1M",
        ]
        for cmd in blocked_commands:
            res = harness.run_shell(cmd)
            assert res["success"] is False
            assert "blocked by workspace security policy" in res["stderr"]

    def test_extract_tool_calls_multi_format(self):
        """Verify extraction of tool calls from XML, Markdown, and inline tags."""
        # 1. XML block
        xml_text = (
            "<tool_call>\n"
            '{"name": "write_file", "arguments": {"path": "a.txt", "content": "hello"}}\n'
            "</tool_call>"
        )
        calls_xml = extract_tool_calls(xml_text)
        assert len(calls_xml) == 1
        assert calls_xml[0]["name"] == "write_file"
        assert calls_xml[0]["arguments"]["path"] == "a.txt"

        # 2. Markdown JSON block
        md_text = (
            "Here is the planned edit:\n"
            "```json\n"
            '{"tool": "edit_file", "args": {"path": "a.txt", "target": "h", "replacement": "H"}}\n'
            "```"
        )
        calls_md = extract_tool_calls(md_text)
        assert len(calls_md) == 1
        assert calls_md[0]["name"] == "edit_file"
        assert calls_md[0]["arguments"]["path"] == "a.txt"

        # 3. Inline XML tag
        tag_text = '<read_file path="config.py" start_line="1" end_line="20" />'
        calls_tag = extract_tool_calls(tag_text)
        assert len(calls_tag) == 1
        assert calls_tag[0]["name"] == "read_file"
        assert calls_tag[0]["arguments"]["path"] == "config.py"

        # 4. Native dictionary with tool_calls
        dict_payload = {
            "content": "Running analysis.",
            "tool_calls": [
                {"function": {"name": "list_files", "arguments": {"directory": "."}}}
            ],
        }
        calls_dict = extract_tool_calls(dict_payload)
        assert len(calls_dict) == 1
        assert calls_dict[0]["name"] == "list_files"

    def test_execute_tool_dispatch(self, harness: CommercialToolHarness, tmp_path: Path):
        """Verify execute_tool dispatches calls and handles aliases."""
        # write_file
        res_w = harness.execute_tool("write_file", {"path": "dispatch.txt", "content": "dispatched"})
        assert res_w["success"] is True

        # read_file via alias 'cat'
        res_r = harness.execute_tool("cat", {"path": "dispatch.txt"})
        assert res_r["success"] is True
        assert res_r["content"] == "dispatched"

        # unknown tool
        res_unknown = harness.execute_tool("unsupported_tool_xyz")
        assert res_unknown["success"] is False
        assert "Unknown tool" in res_unknown["error"]

    def test_convenience_functions_and_schema(self, tmp_path: Path):
        """Verify module-level convenience functions and tool schema definitions."""
        default_harness = get_default_harness()
        assert isinstance(default_harness, CommercialToolHarness)

        # Verify schema exports 7 standard tools
        tool_names = [t["function"]["name"] for t in COMMERCIAL_TOOLS_SCHEMA]
        assert "read_file" in tool_names
        assert "write_file" in tool_names
        assert "edit_file" in tool_names
        assert "list_files" in tool_names
        assert "search_text" in tool_names
        assert "run_shell" in tool_names
        assert "undo_last" in tool_names


# =============================================================================
# 5. LUMINIA CLOUD CLIENT TESTS
# =============================================================================

class TestLuminiaCloudClient:
    """Test suite for LuminiaCloudClient production API interactions."""

    def test_client_init_and_properties(self):
        """Verify client initialization, base URL resolution, and headers."""
        client = LuminiaCloudClient(
            api_key="lum_live_key_999",
            session_token="session_abc",
            base_url="https://api.luminiaproductions.com",
            timeout=45.0,
        )
        assert client.api_key == "lum_live_key_999"
        assert client.session_token == "session_abc"
        assert client.base_url == "https://api.luminiaproductions.com"
        assert client.timeout == 45.0
        assert client.is_authenticated is True

        headers = client._build_headers()
        assert headers["Content-Type"] == "application/json"
        assert headers["Authorization"] == "Bearer lum_live_key_999"
        assert headers["X-Session-Token"] == "session_abc"

    @mock.patch("requests.post")
    def test_client_signup_success(self, mock_post: mock.MagicMock):
        """Verify user signup sets client credentials."""
        mock_resp = mock.MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {
            "api_key": "lum_live_newly_registered_key",
            "session_token": "sess_tok_new",
            "user": {"email": "newuser@test.org", "id": "u_100"},
        }
        mock_resp.headers = {}
        mock_post.return_value = mock_resp

        client = LuminiaCloudClient(base_url="https://api.luminiaproductions.com")
        res = client.signup(email="newuser@test.org", password="StrongPassword123!", name="Security Lead")

        assert client.api_key == "lum_live_newly_registered_key"
        assert client.session_token == "sess_tok_new"
        assert res["user"]["email"] == "newuser@test.org"

    @mock.patch("requests.post")
    def test_client_login_success(self, mock_post: mock.MagicMock):
        """Verify user login sets client credentials."""
        mock_resp = mock.MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {
            "api_key": "lum_live_logged_in_key",
            "session_token": "sess_tok_active",
        }
        mock_resp.headers = {}
        mock_post.return_value = mock_resp

        client = LuminiaCloudClient(base_url="https://api.luminiaproductions.com")
        res = client.login(email="user@test.org", password="Password123!")

        assert client.api_key == "lum_live_logged_in_key"
        assert client.session_token == "sess_tok_active"

    @mock.patch("requests.get")
    def test_client_get_account_status(self, mock_get: mock.MagicMock):
        """Verify retrieving account balance and subscription status."""
        mock_resp = mock.MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {
            "email": "user@test.org",
            "tier": "developer",
            "balance_eur": 49.0,
            "is_free_preview": False,
        }
        mock_resp.headers = {}
        mock_get.return_value = mock_resp

        client = LuminiaCloudClient(api_key="lum_live_test_key")
        info = client.get_account_status()
        assert info["email"] == "user@test.org"
        assert info["balance_eur"] == 49.0
        assert info["tier"] == "developer"

    @mock.patch("requests.post")
    def test_client_chat_success(self, mock_post: mock.MagicMock):
        """Verify chat completion executes and parses response and usage."""
        mock_resp = mock.MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {
            "model": "aethos-nova",
            "choices": [
                {
                    "message": {
                        "content": "Recon complete. Zero vulnerabilities identified.",
                        "reasoning": "Inspected ingress routing headers.",
                    }
                }
            ],
            "usage": {
                "prompt_tokens": 50,
                "completion_tokens": 25,
                "total_tokens": 75,
            },
            "credit_remaining_eur": 24.50,
        }
        mock_resp.headers = {"X-Credit-Remaining-EUR": "24.50"}
        mock_post.return_value = mock_resp

        client = LuminiaCloudClient(api_key="lum_live_test_key")
        result = client.chat(prompt="Assess vulnerability profile", model="aethos-nova")

        assert result["content"] == "Recon complete. Zero vulnerabilities identified."
        assert result["reasoning"] == "Inspected ingress routing headers."
        assert result["model"] == "aethos-nova"
        assert result["credit_remaining_eur"] == 24.50
        assert result["usage"]["total_tokens"] == 75

    @mock.patch("requests.post")
    def test_client_chat_embedded_think_parsing(self, mock_post: mock.MagicMock):
        """Verify chat completion parses <think> blocks embedded in content."""
        mock_resp = mock.MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {
            "model": "aethos-nova-high",
            "choices": [
                {
                    "message": {
                        "content": "<think>Multi-vector attack path analysis.</think># Summary\nNo vectors found.",
                    }
                }
            ],
        }
        mock_resp.headers = {}
        mock_post.return_value = mock_resp

        client = LuminiaCloudClient(api_key="lum_live_test_key")
        result = client.chat(prompt="Perform deep analysis", model="aethos-nova-high")

        assert result["reasoning"] == "Multi-vector attack path analysis."
        assert result["content"] == "# Summary\nNo vectors found."

    @mock.patch("requests.post")
    def test_client_chat_402_payment_required_handling(self, mock_post: mock.MagicMock):
        """
        Verify HTTP 402 raises PaymentRequiredError with diagnostic notice,
        status_code 402, and official portal URL.
        """
        mock_resp = mock.MagicMock()
        mock_resp.status_code = 402
        mock_resp.json.return_value = {
            "error": {
                "message": "Payment required: Free Preview Credit or API balance has been exhausted.",
            },
            "portal_url": "https://platform.luminiaproductions.com/portal.html",
        }
        mock_resp.headers = {}
        mock_post.return_value = mock_resp

        client = LuminiaCloudClient(api_key="lum_live_exhausted_key")

        with pytest.raises(PaymentRequiredError) as exc_info:
            client.chat(prompt="Test prompt", model="aethos-nova")

        err = exc_info.value
        assert err.status_code == 402
        assert "Payment required" in str(err)
        assert err.portal_url == "https://platform.luminiaproductions.com/portal.html"
        assert repr(err).startswith("PaymentRequiredError(")

    @mock.patch("requests.post")
    def test_client_chat_api_errors(self, mock_post: mock.MagicMock):
        """Verify HTTP 401 and 500 raise LuminiaAPIError with corresponding status codes."""
        # 401 Unauthorized
        mock_resp_401 = mock.MagicMock()
        mock_resp_401.status_code = 401
        mock_resp_401.json.return_value = {"error": {"message": "Invalid API key provided."}}
        mock_resp_401.headers = {}
        mock_post.return_value = mock_resp_401

        client = LuminiaCloudClient(api_key="invalid_key")
        with pytest.raises(LuminiaAPIError) as exc_401:
            client.chat(prompt="Hello")
        assert exc_401.value.status_code == 401
        assert "Invalid API key" in str(exc_401.value)

        # 500 Server Error
        mock_resp_500 = mock.MagicMock()
        mock_resp_500.status_code = 500
        mock_resp_500.json.return_value = {"message": "Internal gateway error"}
        mock_resp_500.headers = {}
        mock_post.return_value = mock_resp_500

        with pytest.raises(LuminiaAPIError) as exc_500:
            client.chat(prompt="Hello")
        assert exc_500.value.status_code == 500

    @mock.patch("requests.get")
    @mock.patch("requests.post")
    @mock.patch("requests.delete")
    def test_client_api_key_lifecycle(
        self,
        mock_delete: mock.MagicMock,
        mock_post: mock.MagicMock,
        mock_get: mock.MagicMock,
    ):
        """Verify API key listing, creation, and revocation."""
        # list_keys
        mock_resp_get = mock.MagicMock()
        mock_resp_get.status_code = 200
        mock_resp_get.json.return_value = {
            "keys": [{"id": "k_1", "name": "Key One", "prefix": "lum_live_111"}]
        }
        mock_resp_get.headers = {}
        mock_get.return_value = mock_resp_get

        client = LuminiaCloudClient(api_key="lum_live_master")
        keys = client.list_keys()
        assert len(keys) == 1
        assert keys[0]["id"] == "k_1"

        # create_key
        mock_resp_post = mock.MagicMock()
        mock_resp_post.status_code = 200
        mock_resp_post.json.return_value = {"id": "k_2", "name": "Key Two", "key": "lum_live_222"}
        mock_resp_post.headers = {}
        mock_post.return_value = mock_resp_post

        new_key = client.create_key("Key Two")
        assert new_key["id"] == "k_2"

        # revoke_key
        mock_resp_del = mock.MagicMock()
        mock_resp_del.status_code = 200
        mock_resp_del.json.return_value = {"status": "revoked", "key_id": "k_2"}
        mock_resp_del.headers = {}
        mock_delete.return_value = mock_resp_del

        rev_res = client.revoke_key("k_2")
        assert rev_res["status"] == "revoked"

    @mock.patch("requests.post")
    def test_client_create_checkout_session(self, mock_post: mock.MagicMock):
        """Verify creating a Stripe checkout session."""
        mock_resp = mock.MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {
            "checkout_url": "https://checkout.stripe.com/c/pay/cs_live_12345",
            "session_id": "cs_live_12345",
        }
        mock_resp.headers = {}
        mock_post.return_value = mock_resp

        client = LuminiaCloudClient(api_key="lum_live_test")
        session = client.create_checkout_session(tier_or_pack="topup_50", email="buyer@corp.com")
        assert "checkout.stripe.com" in session["checkout_url"]
        assert session["session_id"] == "cs_live_12345"
