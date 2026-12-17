"""
Luminia Cloud Commercial Terminal User Interface (TUI)
======================================================
Commercial-grade developer interface for the Luminia AETHOS CLI.

Key Features:
- Calm 4-line ``◈ Luminia`` header (eye_banner.render_header).
- One-line footer status line with model, mode, branch, tools and EUR credit /
  Free Preview Credit badge.
- Calm streaming renderer: single-line breathing activity indicator
  (``● Thinking · 2.1s``), left-rail thought trace (``◦ Thought``),
  and borderless Markdown answers with a faint usage footer.
- HTTP 402 paywall card with top-up navigation.
- Credit top-up menu, API keys table, tinted diff cards, and CLI command reference.

Visual presentation is delegated to the "Calm" design system:
``ui_theme`` (tokens), ``eye_banner`` (header), ``ui_conversation`` (turns, thoughts,
tools, diffs, notices) and ``ui_inputbar`` (input box, dock, footer, tables).
All behavioural logic (streaming, parsing, scrubbing, queueing, keys) stays here.

Strict Commercial OPSEC Standards:
- Zero internal model, cluster, or proprietary infrastructure references.
- Exclusive use of official commercial AETHOS tiers.
- Free Preview Credit exclusively identified by proper badge.
"""

from __future__ import annotations

import difflib
import math
import os
import re
import shutil
import subprocess
import sys
import time
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional, Tuple, Union

from rich.align import Align
from rich.box import ROUNDED, SIMPLE, Box
from rich.columns import Columns
from rich.console import Console, Group
from rich.markdown import Markdown
from rich.padding import Padding
from rich.panel import Panel
from rich.rule import Rule
from rich.syntax import Syntax
from rich.table import Table
from rich.text import Text

# Commercial OPSEC scrubber — guarantees zero internal identifiers leak to the UI
try:
    from .opsec_scrubber import scrub_commercial_opsec
except ImportError:  # pragma: no cover - standalone invocation fallback
    try:
        from luminia_cloud.opsec_scrubber import scrub_commercial_opsec
    except ImportError:
        def scrub_commercial_opsec(text: str) -> str:
            """No-op fallback when the OPSEC scrubber module is unavailable."""
            return text

# Try importing configuration; provide resilient fallbacks if invoked standalone
try:
    from luminia_cloud.config import (
        COMMERCIAL_MODELS,
        CREDIT_PACKS,
        PORTAL_URL,
        SUBSCRIPTION_TIERS,
        get_model,
        resolve_model_id,
    )
except ImportError:
    COMMERCIAL_MODELS = {}
    CREDIT_PACKS = {}
    SUBSCRIPTION_TIERS = {}
    PORTAL_URL = "https://platform.luminiaproductions.com/portal.html"

    def resolve_model_id(name_or_alias: Optional[str] = None) -> str:
        if not name_or_alias:
            return "aethos-palamedes"
        c = name_or_alias.strip().lower()
        if "low" in c:
            return "aethos-cerberus"
        if "high" in c:
            return "aethos-sovereign"
        return "aethos-palamedes"

    get_model = None

# Commercial "Calm" design system (3-tier: package-relative → luminia_cloud.* → flat sandbox)
try:
    from . import ui_theme as _th
    from . import eye_banner as _eb
    from . import ui_conversation as _uc
    from . import ui_inputbar as _ui
except ImportError:
    try:
        from luminia_cloud import ui_theme as _th  # type: ignore
        from luminia_cloud import eye_banner as _eb  # type: ignore
        from luminia_cloud import ui_conversation as _uc  # type: ignore
        from luminia_cloud import ui_inputbar as _ui  # type: ignore
    except ImportError:
        import ui_theme as _th  # type: ignore
        import eye_banner as _eb  # type: ignore
        import ui_conversation as _uc  # type: ignore
        import ui_inputbar as _ui  # type: ignore


# =============================================================================
# Calm Typography Tokens — rebound to the single source of truth (ui_theme)
# =============================================================================

LUMINIA_RICH_THEME = _th.LUMINIA_RICH_THEME

# Horizontal-rules-only box: a thin top + bottom rule with no side borders.
_RULE_BOX = _th.HAIRLINE_BOX

_C_ACCENT = _th.EMERALD     # soft emerald accent (status dot, prompt chevron)
_C_TEXT = _th.TEXT          # primary text
_C_MUTED = _th.MUTED        # thought text
_C_DIM = _th.DIM            # meta / timing
_C_FAINT = _th.FAINT        # footers, tier indicator
_C_RULE = _th.RAIL          # left bars & rules
_C_BORDER = _th.BORDER      # hairlines & card borders

# Breathing status-dot colours (same glyph, brightness only — no jumping frames)
_PULSE_COLORS = _th.PULSE_COLORS


def _pulse_dot_style(tick: int) -> str:
    """Return the colour for the breathing ``●`` activity dot at a given tick."""
    return _th.pulse_style(tick)


def _calm_phase_label(phase: Optional[str]) -> str:
    """Normalize a raw phase string into a calm label (strip glyphs, prefixes, ellipses)."""
    if not phase:
        return ""
    s = str(phase).strip()
    s = re.sub(r"^[^\w]+", "", s, flags=re.UNICODE)
    s = re.sub(r"^AETHOS\s*·\s*", "", s, flags=re.IGNORECASE)
    s = re.sub(r"(?:\.{2,}|…)\s*$", "", s).strip()
    s = " ".join(s.split())
    return s[:48]


# =============================================================================
# Built-in 7-Blade Camera Aperture Iris Eye Fallback Renderer
# =============================================================================

def _builtin_render_7blade_eye(
    open_amount: float = 1.0,
    cols: int = 58,
    rows: int = 13,
    edition: str = "commercial",
) -> list[Text]:
    """
    Contract shim for the legacy eye renderer. Delegates to ``eye_banner.render_7blade_eye``
    (which returns the one-line ``◈ Luminia`` wordmark); falls back to a local wordmark.
    """
    try:
        return _eb.render_7blade_eye(open_amount=open_amount, cols=cols, rows=rows, edition=edition)
    except Exception:
        mark = Text()
        mark.append(f"{_th.G_MARK} ", style=f"bold {_th.EMERALD}")
        mark.append("Luminia", style=f"bold {_th.TEXT_STRONG}")
        return [mark]


def _builtin_animate_7blade_eye(
    console: Optional[Console] = None,
    cols: int = 58,
    rows: int = 13,
    edition: str = "commercial",
) -> None:
    """Contract shim: print the ``◈ Luminia`` wordmark once (no animation, no screen clear)."""
    target_console = console or Console()
    for line in _builtin_render_7blade_eye(open_amount=1.0, cols=cols, rows=rows, edition=edition):
        target_console.print(Align.center(line))


# =============================================================================
# Top-Level Fallback Aliases
# =============================================================================

render_7blade_eye = _builtin_render_7blade_eye
animate_7blade_eye = _builtin_animate_7blade_eye


# =============================================================================
# Commercial TUI Class
# =============================================================================

class CommercialTUI:
    """Developer-grade terminal interface for Luminia Cloud commercial CLI."""

    THOUGHTS_MODES: Tuple[str, ...] = ("full", "compact", "off")

    def __init__(self, console: Optional[Console] = None):
        self.console = console or Console()
        # Calm Markdown/heading styles. push_theme layers on top of any caller-supplied
        # console theme, so a custom console keeps its own styles for every other key.
        try:
            self.console.push_theme(LUMINIA_RICH_THEME)
        except Exception:
            pass
        # Reasoning visibility: "full" (entire trace), "compact" (capped), "off" (one-line marker).
        self.thoughts_mode: str = os.environ.get("LUMINIA_THOUGHTS_MODE", "full").strip().lower()
        if self.thoughts_mode not in self.THOUGHTS_MODES:
            self.thoughts_mode = "full"
        self._last_model_id: str = "aethos-palamedes"
        self._last_mode: str = "auto-edit"

    def _thought_kwargs(self, compact_lines: int = 0) -> Dict[str, Any]:
        """Map the active ``thoughts_mode`` to ``_render_thought_block`` keyword arguments (default: 100% full uncapped reasoning)."""
        mode = getattr(self, "thoughts_mode", "full")
        if mode == "off":
            return {"collapsed": True}
        return {"max_lines": 0}

    # -------------------------------------------------------------------------
    # Banner Rendering
    # -------------------------------------------------------------------------

    def render_banner(
        self,
        animate: bool = False,
        model_id: str = "aethos-palamedes",
        mode: str = "auto-edit",
        account_info: Optional[dict[str, Any]] = None,
        git_branch: Optional[str] = None,
        base_url: Optional[str] = None,
    ) -> Panel:
        """
        Render the calm 4-line ``◈ Luminia`` header (model · mode · workspace ⎇ branch),
        delegated to ``eye_banner.render_luminia_banner_panel``.
        """
        if model_id:
            self._last_model_id = str(model_id)
        if mode:
            self._last_mode = str(mode.value if hasattr(mode, "value") else mode).lower().replace("_", "-")
        if not git_branch:
            git_branch = self._detect_git_branch()
        try:
            return _eb.render_luminia_banner_panel(
                console=self.console,
                edition="commercial",
                version="2.1",
                animate=animate,
                model_id=model_id,
                mode=mode,
                account_info=account_info,
                git_branch=git_branch,
                base_url=base_url,
            )
        except Exception:
            try:
                panel = _eb.render_header(
                    model_id=model_id,
                    mode=mode,
                    git_branch=git_branch,
                    base_url=base_url,
                    account_info=account_info,
                    version="2.1",
                    width=_th.term_width(self.console),
                )
            except Exception:
                t = Text(no_wrap=True, overflow="ellipsis")
                t.append(f"{_th.G_MARK} ", style=f"bold {_th.EMERALD}")
                t.append("Luminia", style=f"bold {_th.TEXT_STRONG}")
                t.append(f"{_th.SEP}{model_id}", style=_C_DIM)
                panel = Panel(t, border_style=_C_BORDER, box=_RULE_BOX, padding=(0, 1))
            self.console.print(panel)
            self.console.print()
            return panel

    # -------------------------------------------------------------------------
    # Live Developer Status Bar
    # -------------------------------------------------------------------------

    @staticmethod
    def _detect_git_branch(cwd: Optional[Union[Path, str]] = None) -> str:
        """Detect current git branch or fallback to 'none' in non-git directories."""
        try:
            import subprocess
            res = subprocess.run(
                ["git", "rev-parse", "--abbrev-ref", "HEAD"],
                cwd=cwd or os.getcwd(),
                capture_output=True,
                text=True,
                timeout=2,
            )
            if res.returncode == 0:
                b = res.stdout.strip()
                if b:
                    return b
        except Exception:
            pass
        return "none"

    def render_status_bar(
        self,
        model_key: str,
        account_info: Optional[dict] = None,
        tools_enabled: bool = True,
        mode: Optional[Union[str, Any]] = None,
        git_branch: Optional[str] = None,
        board_head: Optional[int] = None,
    ) -> Panel:
        """
        Print the calm one-line footer status line:
            aethos-palamedes · auto-edit · €12.40 · ⎇ main · tools on            /help
        Returns a hairline Panel wrapping the same line (not printed; contract return type).
        """
        # Map model identifier to its official commercial model id (tier names are no longer displayed)
        k_clean = str(model_key).lower()
        if "low" in k_clean:
            model_id_disp = "aethos-cerberus"
        elif "high" in k_clean:
            model_id_disp = "aethos-sovereign"
        elif "deepthink" in k_clean:
            model_id_disp = "aethos-sovereign"
        elif "flash" in k_clean:
            model_id_disp = "aethos-cerberus"
        elif "pro" in k_clean:
            model_id_disp = "aethos-palamedes"
        elif "cerberus" in k_clean:
            model_id_disp = "aethos-cerberus"
        elif "synergie" in k_clean or "palamedes" in k_clean or "symbiosis" in k_clean or "raijin" in k_clean:
            model_id_disp = "aethos-palamedes"
        elif "apex" in k_clean or "daisanome" in k_clean:
            model_id_disp = "aethos-sovereign"
        else:
            model_id_disp = "aethos-palamedes"

        # Mode label (same ask / full-access / full-auto / auto-edit rules as before)
        mode_label = _th.normalize_mode(mode) if mode else "auto-edit"
        self._last_model_id = model_id_disp
        self._last_mode = mode_label

        # Git branch
        if not git_branch:
            git_branch = self._detect_git_branch()

        # Credit balance & Free Preview Credit badge extraction
        bal_val: Optional[float] = None
        is_free_preview = False

        if account_info and isinstance(account_info, dict):
            for k in ("credit_remaining_eur", "balance_eur", "balance", "credit"):
                if k in account_info and account_info[k] is not None:
                    try:
                        bal_val = float(account_info[k])
                        break
                    except (ValueError, TypeError):
                        pass

            for pk in (
                "is_free_preview",
                "free_preview",
                "preview_credit_active",
                "has_free_credit",
                "preview_credit",
            ):
                if account_info.get(pk):
                    is_free_preview = True
                    break

            tier_str = str(account_info.get("tier", "")).lower()
            if "preview" in tier_str:
                is_free_preview = True

        if bal_val is not None:
            if abs(bal_val - 3.0) < 0.001 or (is_free_preview and bal_val in (0.0, 3.0)):
                credit_label, credit_kind = "Free Preview Credit", "preview"
            elif is_free_preview:
                credit_label, credit_kind = f"€{bal_val:.2f} · Free Preview Credit", "preview"
            else:
                credit_label, credit_kind = f"€{bal_val:.2f}", ("empty" if bal_val <= 0 else "balance")
        elif is_free_preview:
            credit_label, credit_kind = "€0.00 · Free Preview Credit", "preview"
        else:
            credit_label, credit_kind = "€0.00", "empty"

        line = _ui.render_status_line(
            model_label=model_id_disp,
            mode=mode_label,
            git_branch=str(git_branch),
            tools_enabled=bool(tools_enabled),
            credit_label=credit_label,
            credit_kind=credit_kind,
            board_head=board_head,
            width=_th.term_width(self.console),
        )
        self.console.print(line)
        return Panel(line, box=_th.HAIRLINE_BOX, border_style=_th.BORDER, padding=(0, 0))

    # -------------------------------------------------------------------------
    # Response Renderer with Reasoning & Usage Footer
    # -------------------------------------------------------------------------

    _KNOWN_UI_TOOLS = {
        "read_file", "cat", "view", "open_file",
        "write_file", "save_file", "create_file",
        "edit_file", "apply_patch", "patch_file", "replace_in_file", "str_replace",
        "list_files", "ls", "dir", "list_dir", "glob_files", "find_files", "glob",
        "search_text", "grep", "grep_search", "ripgrep", "rg", "search_code", "search",
        "run_shell", "run_command", "bash", "sh", "exec", "terminal",
        "undo_last", "undo", "undo_last_change",
        "robin_search", "robin", "darkweb_search", "osint_search", "robin_investigate", "tor_search",
        "web_search", "clearnet_search", "search_web", "crawl",
        "browser_action", "browser", "chrome", "playwright", "cdp_browser", "pocket_browser",
        "manage_task", "task", "tasks", "background_task", "manage_background_task",
        "invoke_subagent", "subagent", "spawn_subagent", "delegate",
        "define_subagent", "create_subagent", "register_subagent",
        "manage_subagents", "list_subagents",
        "send_message", "message_subagent",
        "swarm", "manage_swarm",
        "post_message", "board_post", "swarm_post",
        "read_board", "board_read", "swarm_board",
        "todowrite", "todo_write", "write_todos",
        "todoread", "todo_read", "read_todos",
        "web_fetch", "fetch_url", "open_url", "read_url", "browse_url", "http_get",
        "mcp_list_servers", "mcp_list_tools", "mcp_call",
        "gmail_status", "gmail_list_labels", "gmail_list_messages",
        "gmail_search", "gmail_read_message", "gmail_create_draft",
        "gmail_send_email", "gmail_mark_read",
        "cve_vault_search", "vault_search", "edb_search", "cve_search", "mitre_search",
        "session_memory", "read_session", "search_sessions", "list_sessions",
        "analyze_image", "view_image", "inspect_image", "vision_analyze", "ocr_image",
        "file_ops", "move_file", "copy_file", "rename_file", "blind_file_ops",
        "consult_aethos_sovereign", "aethos-sovereign", "ask_aethos_sovereign", "cloud_oracle",
        "ask_aethos", "ask_aethos_sovereign", "ask_aethos_sovereign", "consult_aethos", "consult_aethos_sovereign",
        "dispatch_aethos_worker", "aethos_sovereign_exec", "aethos_worker", "aethos_sovereign_worker", "run_aethos_sovereign",
        "verify_code_claim", "aethos_sovereign_verify_code", "verify_cve_code", "aethos_sovereign_audit_code", "verify_finding",
        "net_ops", "network_diag", "http_diff", "dns_diag", "tls_cert", "tcp_health", "local_net",
        "repo_map",
    }

    @staticmethod
    def _clean_reasoning_text(text: str) -> str:
        """Strip internal telemetry boilerplate and Harmony control markers from reasoning traces."""
        if not text:
            return ""
        cleaned = scrub_commercial_opsec(text)
        # Strip gateway boilerplate headers and BDP vector lines
        cleaned = re.sub(
            r"(?im)^\s*(?:◈\s*Initializing\s+AETHOS\s+Symbiosis[^\n]*|BDP\s+Vector\s*:[^\n]*|"
            r"BDP:(?:1BRAIN|v\d+)\|[^\n]*|CRITICAL:\s*File contents have NOT been read[^\n]*|"
            r"◈\s*Enforcing\s+autonomous\s+tool\s+execution[^\n]*|\[Repetition guard[^\]]*\])\s*$",
            "",
            cleaned,
        )
        # Strip raw harmony control markers
        cleaned = re.sub(
            r"<\|(?:start|end|message|channel|call|return|constrain|im_start|im_end|eot_id)\|>"
            r"(?:\s*(?:analysis|commentary|final|assistant|user|system)\b(?=\s|<\|))?",
            "",
            cleaned,
            flags=re.IGNORECASE,
        )
        cleaned = re.sub(r"\n{3,}", "\n\n", cleaned).strip()
        return cleaned

    @staticmethod
    def _shorten_tool_path(raw_path: str, max_len: int = 52) -> str:
        p = str(raw_path or "").strip()
        if p.startswith(str(Path.home()) + "/"):
            p = "~/" + p[len(str(Path.home()) + "/"): ]
        if len(p) > max_len:
            parts = [x for x in p.split("/") if x]
            if len(parts) >= 2:
                p = f"…/{parts[-2]}/{parts[-1]}"
            elif parts:
                p = f"…/{parts[-1]}"
            if len(p) > max_len and parts:
                p = f"…/{parts[-1][-(max_len - 2):]}"
        return p

    @staticmethod
    def _summarize_tool_call_obj(it: Dict[str, Any]) -> str:
        """Format a single parsed tool-call dict into a calm, compact 1-line summary (zero JSON dumps)."""
        tname = str(it.get("tool") or it.get("name") or "tool").strip()
        targs = it.get("args") if "args" in it else (it.get("arguments") or {})
        if not isinstance(targs, dict):
            return f"› `{tname}({str(targs)[:48]})`"
        tn_low = tname.lower()
        if tn_low in ("read_file", "cat", "view", "open_file"):
            p = str(targs.get("path") or targs.get("file_path") or targs.get("file") or "file")
            p = CommercialTUI._shorten_tool_path(p)
            s, e = targs.get("start_line"), targs.get("end_line")
            rng = f":{s}-{e}" if s or e else ""
            return f"› `read_file({p}{rng})`"
        if tn_low in ("write_file", "save_file", "create_file"):
            p = str(targs.get("path") or targs.get("file_path") or targs.get("file") or "file")
            p = CommercialTUI._shorten_tool_path(p)
            content_val = str(targs.get("content") or targs.get("text") or "")
            nlines = len(content_val.splitlines()) if content_val else 0
            return f"› `write_file({p} · {nlines} lines)`"
        if tn_low in ("edit_file", "apply_patch", "patch_file", "replace_in_file", "str_replace"):
            p = str(targs.get("path") or targs.get("file_path") or targs.get("file") or "file")
            p = CommercialTUI._shorten_tool_path(p)
            return f"› `edit_file({p})`"
        if tn_low in ("run_shell", "run_command", "bash", "sh", "exec", "terminal"):
            cmd = " ".join(str(targs.get("command") or targs.get("cmd") or "").split())
            if len(cmd) > 64:
                cmd = cmd[:61] + "..."
            return f"› `run_shell({cmd!r})`"
        if tn_low in ("list_files", "ls", "dir", "list_dir", "glob_files", "find_files", "glob"):
            d = str(targs.get("directory") or targs.get("path") or ".")
            d = CommercialTUI._shorten_tool_path(d)
            return f"› `list_files({d})`"
        if tn_low in ("search_text", "grep", "grep_search", "ripgrep", "rg", "search"):
            pat = str(targs.get("pattern") or targs.get("query") or "")[:40]
            return f"› `search_text({pat!r})`"
        parts = []
        for k, v in list(targs.items())[:2]:
            vs = " ".join(str(v).split())
            if len(vs) > 40:
                vs = vs[:37] + "..."
            parts.append(f"{k}={vs!r}")
        return f"› `{tname}({', '.join(parts)})`"

    @classmethod
    def _format_prose_and_tool_calls(cls, body: str, streaming: bool = False) -> Tuple[str, List[str]]:
        """
        Separate ALL tool-call formats (XML <tool_call>, fenced ```json tool blocks,
        bare JSON tool objects, inline XML tool tags, and incomplete streaming tool blocks)
        from Markdown prose so raw JSON walls NEVER leak into the user terminal window.
        Returns (clean_prose, formatted_tool_dispatch_lines).
        """
        if not body:
            return "", []

        import json as _json

        working = re.sub(r"</?think(?:ing)?>", "", body, flags=re.IGNORECASE)
        # Strip raw Harmony/ChatML control tags if any remain
        if "<|" in working:
            working = re.sub(
                r"<\|channel\|>\s*analysis\s*<\|message\|>.*?(?:<\|end\|>|<\|start\|>|<\|channel\|>|\Z)",
                "",
                working,
                flags=re.DOTALL | re.IGNORECASE,
            )
            working = re.sub(
                r"<\|(?:start|end|message|channel|call|return|constrain|im_start|im_end|eot_id)\|>"
                r"(?:\s*(?:analysis|commentary|final|assistant|user|system)\b(?=\s|<\|))?",
                "",
                working,
                flags=re.IGNORECASE,
            )

        dispatches: List[str] = []

        def _consume_json_items(raw_json: str, require_known: bool = False) -> bool:
            try:
                obj = _json.loads(raw_json, strict=False)
            except Exception:
                return False
            items = obj if isinstance(obj, list) else [obj]
            matched_any = False
            for it in items:
                if not isinstance(it, dict):
                    continue
                tname = str(it.get("tool") or it.get("name") or "").strip()
                if not tname:
                    continue
                if require_known and tname.lower() not in cls._KNOWN_UI_TOOLS:
                    continue
                if require_known and "tool" not in it and "args" not in it and "arguments" not in it:
                    continue
                dispatches.append(cls._summarize_tool_call_obj(it))
                matched_any = True
            return matched_any

        # 1. Closed XML <tool_call>...</tool_call> / <tool-call> / <function_call> (including optional surrounding ```xml / ```json fences)
        tc_re = re.compile(
            r"(?:```(?:xml|json|tool_call|tool)?[ \t]*\n?)?<(?:tool_call|tool-call|function_call)>\s*(.*?)\s*</(?:tool_call|tool-call|function_call)>(?:\n?[ \t]*```)?",
            re.DOTALL | re.IGNORECASE,
        )
        for m in tc_re.finditer(working):
            if not _consume_json_items(m.group(1).strip(), require_known=False):
                m_tn = re.search(r'"(?:tool|name)"\s*:\s*"([^"]+)"', m.group(1))
                tn_hint = m_tn.group(1) if m_tn else "workspace_tool"
                dispatches.append(f"› `{tn_hint}(...)`")
        working = tc_re.sub("", working)

        # 2. Fenced Markdown tool blocks: ```json / ```tool_call / ```tool / untagged ``` containing tool JSON
        fenced_re = re.compile(r"```(?:json|tool_call|tool)?[ \t]*\n(.*?)\n?```", re.DOTALL | re.IGNORECASE)

        def _replace_fenced(m: re.Match) -> str:
            inner = m.group(1).strip()
            if _consume_json_items(inner, require_known=True):
                return ""
            # Also handle multiple JSON tool objects inside one fence
            decoder = _json.JSONDecoder()
            found_local = False
            pos = 0
            while pos < len(inner):
                sm = re.search(r'\{\s*"(?:tool|name)"\s*:', inner[pos:])
                if not sm:
                    break
                st = pos + sm.start()
                try:
                    obj, end = decoder.raw_decode(inner, st)
                    if isinstance(obj, dict):
                        tn = str(obj.get("tool") or obj.get("name") or "").strip().lower()
                        if tn in cls._KNOWN_UI_TOOLS and ("tool" in obj or "args" in obj or "arguments" in obj):
                            dispatches.append(cls._summarize_tool_call_obj(obj))
                            found_local = True
                            pos = end
                            continue
                except Exception:
                    pass
                pos = st + 1
            return "" if found_local else m.group(0)

        working = fenced_re.sub(_replace_fenced, working)

        # 3. Bare top-level JSON tool call objects on their own lines (e.g. {"tool": "edit_file", "args": {...}})
        decoder = _json.JSONDecoder()
        spans_to_remove: List[Tuple[int, int]] = []

        def _bare_ctx_ok(text: str, brace_pos: int) -> bool:
            """True if a `{"tool"|"name": ...` at brace_pos starts a top-level object: either alone at
            line start, or mid-line after prose (never nested in other JSON or inside a code fence)."""
            line_start = text.rfind("\n", 0, brace_pos) + 1
            prefix = text[line_start:brace_pos].rstrip()
            if not prefix:
                return True
            if prefix[-1] in "[{,(" or re.search(r'"\s*:$', prefix):
                return False
            if text.count("```", 0, brace_pos) % 2 == 1:
                return False
            return True

        pos = 0
        while pos < len(working):
            sm = re.search(r'\{\s*"(?:tool|name)"\s*:', working[pos:])
            if not sm:
                break
            brace_pos = pos + sm.start()
            if not _bare_ctx_ok(working, brace_pos):
                pos = brace_pos + 1
                continue
            try:
                obj, end = decoder.raw_decode(working, brace_pos)
                if isinstance(obj, dict):
                    tn = str(obj.get("tool") or obj.get("name") or "").strip().lower()
                    if tn in cls._KNOWN_UI_TOOLS and ("tool" in obj or "args" in obj or "arguments" in obj):
                        dispatches.append(cls._summarize_tool_call_obj(obj))
                        spans_to_remove.append((brace_pos, end))
                        pos = end
                        continue
            except Exception:
                # Fallback for slightly malformed bare JSON tool blobs (e.g. unquoted identifier values)
                depth = 0
                in_str = False
                esc = False
                end_brace = -1
                for idx in range(brace_pos, len(working)):
                    ch = working[idx]
                    if in_str:
                        if esc:
                            esc = False
                        elif ch == "\\":
                            esc = True
                        elif ch == '"':
                            in_str = False
                    else:
                        if ch == '"':
                            in_str = True
                        elif ch == "{":
                            depth += 1
                        elif ch == "}":
                            depth -= 1
                            if depth == 0:
                                end_brace = idx + 1
                                break
                if end_brace > brace_pos:
                    blob = working[brace_pos:end_brace]
                    m_tn = re.search(r'"(?:tool|name)"\s*:\s*"([^"]+)"', blob)
                    if m_tn and m_tn.group(1).strip().lower() in cls._KNOWN_UI_TOOLS:
                        dispatches.append(f"› `{m_tn.group(1).strip()}(...)`")
                        spans_to_remove.append((brace_pos, end_brace))
                        pos = end_brace
                        continue
            pos = brace_pos + 1

        if spans_to_remove:
            rebuilt: List[str] = []
            cur = 0
            for st, en in spans_to_remove:
                rebuilt.append(working[cur:st])
                cur = en
            rebuilt.append(working[cur:])
            working = "".join(rebuilt)

        # 4. Inline XML tool tags (<read_file path="..." />)
        inline_re = re.compile(
            r"<(read_file|write_file|edit_file|list_files|search_text|run_shell|undo_last)\s+([^>]*?)(?:/>|>(.*?)</\1>)",
            re.DOTALL | re.IGNORECASE,
        )

        def _replace_inline(m: re.Match) -> str:
            dispatches.append(f"› `{m.group(1)}(...)`")
            return ""

        working = inline_re.sub(_replace_inline, working)

        # 5. Hide unclosed/partial tool_call XML, fenced JSON, or bare JSON tool blobs (both during streaming AND if a stream was truncated mid-JSON!)
        if True:
            unclosed_xml = re.search(r"<(?:tool_call|tool-call|function_call)\b.*$", working, re.DOTALL | re.IGNORECASE)
            if unclosed_xml:
                frag = unclosed_xml.group(0)
                m_tn = re.search(r'"(?:tool|name)"\s*:\s*"([^"]+)"', frag)
                tn_hint = m_tn.group(1) if m_tn else "tool"
                dispatches.append(f"› preparing `{tn_hint}(...)`" if streaming else f"› `{tn_hint}(...)`")
                working = working[: unclosed_xml.start()]

            unclosed_fence = re.search(
                r"```(?:json|tool_call|tool)?[ \t]*\n[ \t]*\{\s*\"(?:tool|name)\"\s*:.*$",
                working,
                re.DOTALL | re.IGNORECASE,
            )
            if unclosed_fence:
                frag = unclosed_fence.group(0)
                m_tn = re.search(r'"(?:tool|name)"\s*:\s*"([^"]+)"', frag)
                tn_hint = m_tn.group(1) if m_tn else "tool"
                dispatches.append(f"› preparing `{tn_hint}(...)`" if streaming else f"› `{tn_hint}(...)`")
                working = working[: unclosed_fence.start()]

            for ub in re.finditer(r'\{\s*"(?:tool|name)"\s*:\s*"([^"]+)"', working):
                if ub.group(1).strip().lower() not in cls._KNOWN_UI_TOOLS:
                    continue
                if not _bare_ctx_ok(working, ub.start()):
                    continue
                line_start = working.rfind("\n", 0, ub.start()) + 1
                if working[line_start:ub.start()].strip():
                    # Mid-line after prose: only treat as an unclosed streaming fragment if it is not complete JSON
                    try:
                        decoder.raw_decode(working, ub.start())
                        continue
                    except Exception:
                        pass
                    cut = ub.start()
                else:
                    cut = line_start
                dispatches.append(
                    f"› preparing `{ub.group(1)}(...)`" if streaming else f"› `{ub.group(1)}(...)`"
                )
                working = working[:cut]
                break

        # Clean up orphaned redundant "Step N/50: ..." / "Emit the command..." headers left after stripping tool JSON
        if dispatches:
            working = re.sub(
                r"(?im)^\s*(?:\*\*)?(?:Step\s+\d+(?:/\d+)?\s*:|Emit the (?:command|tool call)[^\n]*:)\s*[^\n]*$",
                "",
                working,
            )
            # Strip only empty markdown code fences left behind after removing tool calls
            working = re.sub(
                r"(?ms)^[ \t]*```[a-zA-Z0-9_-]*[ \t]*\n(.*?)^[ \t]*```[ \t]*$",
                lambda m: "" if not m.group(1).strip() else m.group(0),
                working,
            )
            working = re.sub(r"```[a-zA-Z0-9_-]*[ \t]*```", "", working)

        clean_prose = re.sub(r"\n{3,}", "\n\n", working).strip()
        return clean_prose, dispatches

    def render_response(
        self,
        content: str,
        model_id: str,
        usage: Optional[dict] = None,
        reasoning: Optional[str] = None,
    ) -> None:
        """
        Splits <think>/<thinking> blocks if present, renders compact Reasoning panel
        and clean Markdown response panel with token usage footer (zero raw JSON dumps).
        """
        try:
            from .client import _scrub_content_preserving_tool_calls
        except Exception:
            _scrub_content_preserving_tool_calls = scrub_commercial_opsec

        reasoning_text = (reasoning or "").strip()
        body = content or ""

        # Extract <think>...</think> and <thinking>...</thinking> if embedded inside content
        think_pattern = re.compile(r"<think(?:ing)?>(.*?)</think(?:ing)?>", re.DOTALL | re.IGNORECASE)
        think_matches = think_pattern.findall(body)
        if think_matches:
            if not reasoning_text:
                reasoning_text = "\n\n".join(m.strip() for m in think_matches if m.strip())
            body = think_pattern.sub("", body).strip()

        # Handle unclosed <think>/<thinking> tag if model generation was cut off
        unclosed_pattern = re.compile(r"<think(?:ing)?>(.*)$", re.DOTALL | re.IGNORECASE)
        unclosed_match = unclosed_pattern.search(body)
        if unclosed_match:
            if not reasoning_text:
                reasoning_text = unclosed_match.group(1).strip()
            body = unclosed_pattern.sub("", body).strip()

        # Commercial OPSEC + boilerplate + Harmony scrubbing
        reasoning_text = self._clean_reasoning_text(reasoning_text)
        body = _scrub_content_preserving_tool_calls(body).strip()

        # Calm, height-capped left-rail reasoning trace
        if reasoning_text:
            r_tok = max(1, len(reasoning_text) // 4)
            self._render_thought_block(
                reasoning_text,
                title="Thought",
                meta=f"({r_tok} tok)",
                **self._thought_kwargs(10),
            )

        clean_prose, tool_dispatches = self._format_prose_and_tool_calls(body)
        _r_fallback = str(locals().get("raw_r_joined") or reasoning_text or "").strip()
        if not body and _r_fallback:
            r_prose, r_dispatches = self._format_prose_and_tool_calls(_r_fallback)
            if r_dispatches:
                tool_dispatches = r_dispatches
                reasoning_text = self._clean_reasoning_text(r_prose)
                body = _r_fallback
        display_md_parts: List[str] = []
        if clean_prose:
            display_md_parts.append(clean_prose)
        display_body = "\n\n".join(display_md_parts).strip()

        # Render response content (calm Markdown: left-aligned headings, no code slabs)
        md = _uc.make_markdown(display_body if display_body else "_No response content returned._")

        footer_text = _uc.format_usage_footer(usage if isinstance(usage, dict) else None)

        self._render_answer(md, model_id=model_id, footer_text=footer_text)

    # -------------------------------------------------------------------------
    # Calm Thought / Answer Primitives
    # -------------------------------------------------------------------------

    def _render_thought_block(
        self,
        reasoning_text: str,
        title: str = "Thought",
        meta: Optional[str] = None,
        max_lines: Optional[int] = 6,
        collapsed: bool = False,
        force: bool = False,
    ) -> None:
        """
        Render a committed reasoning trace on the calm left rail:

            ◦ Thought · 2.1s (140 tok)
              │ crisp muted reasoning line
              │ … +4 more lines

        ``max_lines`` of ``None`` or ``<= 0`` renders every line (full mode).
        With ``thoughts_mode == "off"`` only a one-line marker is shown unless ``force``.
        """
        is_off = getattr(self, "thoughts_mode", "full") == "off" and not force
        self.console.print(
            _uc.render_thought_block(
                reasoning_text or "",
                title=title,
                meta=meta,
                max_lines=max_lines,
                # "off" with an empty trace keeps the bare header (no "(hidden …)" suffix), as before.
                collapsed=collapsed or (is_off and not reasoning_text),
                hidden=is_off and bool(reasoning_text),
                width=_th.term_width(self.console),
            )
        )

    def _render_answer(
        self,
        body: Any,
        model_id: str,
        footer_text: Optional[str] = None,
    ) -> None:
        """
        Render the final answer: ``◈ AETHOS · model ────`` section rule, Markdown body
        indented two columns, and a single faint usage footer line.
        """
        self.console.print(
            _uc.render_answer(
                body,
                model_id=model_id,
                footer_text=footer_text,
                width=_th.term_width(self.console),
            )
        )

    def render_user_message(self, text: str, timestamp: Optional[str] = None) -> None:
        """
        Echo the user's turn:

            ❯ the message, first line                                   14:02
              continuation lines indented two columns

        Plain lines only (no side borders, no trailing padding) so mouse selection copies cleanly.
        """
        stamp = (timestamp or datetime.now().strftime("%H:%M")).strip()
        self.console.print(
            _uc.render_user_turn(str(text or ""), timestamp=stamp or None, width=_th.term_width(self.console))
        )

    def copy_to_clipboard(self, text: str, label: Optional[str] = None) -> Tuple[bool, str]:
        """
        Copy ``text`` to the system clipboard via wl-copy (Wayland), xsel, or xclip (X11).
        ``label`` is an optional caller tag echoed in the status message.
        Returns ``(ok, message)``, e.g. ``(True, "Copied 42 chars via xsel")``.
        """
        payload = str(text or "")
        tag = f" ({label})" if label else ""
        candidates: List[Tuple[str, List[str]]] = []
        if os.environ.get("WAYLAND_DISPLAY"):
            candidates.append(("wl-copy", ["wl-copy"]))
        # On X11, prefer xsel first (exits in ~10ms without holding stdio pipes open like xclip).
        candidates.append(("xsel", ["xsel", "--clipboard", "--input"]))
        candidates.append(("xclip", ["xclip", "-selection", "clipboard", "-in"]))
        if not os.environ.get("WAYLAND_DISPLAY"):
            candidates.append(("wl-copy", ["wl-copy"]))

        errors: List[str] = []
        for name, cmd in candidates:
            if not shutil.which(cmd[0]):
                continue
            try:
                # xclip forks a background child that inherits open PIPE fds; keep stdout/stderr DEVNULL for xclip.
                err_target = subprocess.DEVNULL if name == "xclip" else subprocess.PIPE
                proc = subprocess.run(
                    cmd,
                    input=payload.encode("utf-8"),
                    stdout=subprocess.DEVNULL,
                    stderr=err_target,
                    timeout=2,
                    check=False,
                )
            except subprocess.TimeoutExpired:
                errors.append(f"{name} timed out")
                continue
            except OSError as exc:
                errors.append(f"{name}: {exc}")
                continue
            if proc.returncode == 0:
                return True, f"Copied {len(payload)} chars via {name}{tag}"
            err = (proc.stderr or b"").decode("utf-8", "replace").strip().splitlines()
            errors.append(f"{name} exited {proc.returncode}" + (f": {err[0]}" if err else ""))
        if errors:
            return False, "Clipboard copy failed (" + "; ".join(errors) + ")"
        return False, (
            "No clipboard utility found. Install wl-clipboard (Wayland), xsel or xclip (X11), "
            "or select the text with the mouse."
        )

    def read_from_clipboard(self) -> Optional[str]:
        """
        Read current text from the system clipboard (Wayland wl-paste, X11 xclip UTF8_STRING /
        text/plain / xsel, tkinter ICCCM/INCR fallback, and X11 primary selection fallback).
        """
        candidates: List[List[str]] = []
        if os.environ.get("WAYLAND_DISPLAY"):
            candidates.append(["wl-paste", "--no-newline"])
        candidates.extend([
            ["xclip", "-o", "-selection", "clipboard", "-t", "UTF8_STRING"],
            ["xclip", "-o", "-selection", "clipboard", "-t", "text/plain;charset=utf-8"],
            ["xclip", "-o", "-selection", "clipboard", "-t", "text/plain"],
            ["xsel", "--clipboard", "--output"],
            ["xclip", "-o", "-selection", "clipboard"],
        ])
        for cmd in candidates:
            if not shutil.which(cmd[0]):
                continue
            try:
                proc = subprocess.run(
                    cmd,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    timeout=1.5,
                    check=False,
                )
                if proc.returncode == 0 and proc.stdout:
                    return proc.stdout.decode("utf-8", errors="replace")
            except Exception:
                continue

        # Native Tk X11 ICCCM/INCR clipboard fallback (handles Chromium/Electron/large pastes)
        if os.environ.get("DISPLAY"):
            try:
                import tkinter as _tk
                root = _tk.Tk()
                root.withdraw()
                try:
                    txt = root.clipboard_get()
                    if txt:
                        return str(txt)
                finally:
                    root.destroy()
            except Exception:
                pass

        # Last resort: X11 PRIMARY selection (mouse-highlighted text)
        for cmd in (["xsel", "--primary", "--output"], ["xclip", "-o", "-selection", "primary", "-t", "UTF8_STRING"]):
            if not shutil.which(cmd[0]):
                continue
            try:
                proc = subprocess.run(
                    cmd,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    timeout=1.5,
                    check=False,
                )
                if proc.returncode == 0 and proc.stdout:
                    return proc.stdout.decode("utf-8", errors="replace")
            except Exception:
                continue
        return None

    # -------------------------------------------------------------------------
    # Live Bottom Input Bar (Antigravity / Codex Non-Blocking UX)
    # -------------------------------------------------------------------------

    def get_live_input_bar(self, tier_label: str = "symbiosis") -> "LiveInputBar":
        if not hasattr(self, "_live_input_bar") or self._live_input_bar is None:
            self._live_input_bar = LiveInputBar(
                queued_messages=getattr(self, "_queued_user_msgs", []),
                tier_label=tier_label,
            )
            self._queued_user_msgs = self._live_input_bar.queued_messages
        else:
            self._live_input_bar.tier_label = tier_label
        return self._live_input_bar

    def _render_live_bottom_dock(
        self,
        status_hint: str = "streaming · ctrl+c to stop",
        model_id: Optional[str] = None,
    ) -> Group:
        """
        Render the calm bottom dock inside Rich ``Live`` frames: hairline, read-only
        composer hint, hairline, ACTIVE swarm tray rows (no idle row), one-line footer.
        """
        term_w = _th.term_width(self.console)

        # Active swarm tray rows directly UNDER the static input bar (1 line per worker; idle → nothing)
        dot_rows: list[Any] = []
        try:
            from .swarm_board import get_global_swarm_tray_rows, SwarmDotRenderer
            tray = get_global_swarm_tray_rows()
            if tray:
                now_m = time.monotonic()
                w_name = min(18, max([len(n) for n, _ in tray] + [6]))
                for n, r in tray[-5:]:
                    dot_rows.append(SwarmDotRenderer._row_text(n, r, w_name, now_m))
        except Exception:
            pass

        active_model = str(model_id or getattr(self, "_last_model_id", "aethos-palamedes") or "aethos-palamedes")
        active_mode = str(getattr(self, "_last_mode", "auto-edit") or "auto-edit")
        thoughts = str(getattr(self, "thoughts_mode", "full") or "full")

        return _ui.render_dock(
            status_hint=status_hint,
            model_id=active_model,
            mode=active_mode,
            thoughts_mode=thoughts,
            extra_rows=dot_rows,
            queued_count=len(getattr(self, "_queued_user_msgs", None) or []),
            width=term_w,
        )

    # -------------------------------------------------------------------------
    # Live Streaming Renderer (calm 6-FPS spinner + height-bounded preview)
    # -------------------------------------------------------------------------

    def run_with_tool_spinner(self, tool_name: str, fn: Any, detail: str = "") -> Any:
        """
        Execute a workspace tool with a calm single-glyph spinner and anchored bottom dock.
        """
        from rich.live import Live
        import threading

        t_clean = (tool_name or "").strip().lower()
        # Tools that manage their own Rich.Live or interactive PTY run directly to avoid nested Live
        if (
            t_clean in ("run_shell", "run_command", "bash", "sh", "exec", "terminal", "invoke_subagent", "swarm", "send_message")
            or not getattr(self.console, "is_terminal", False)
        ):
            return fn()

        done_evt = threading.Event()
        res_box: list[Any] = []
        err_box: list[BaseException] = []

        def _worker() -> None:
            try:
                res_box.append(fn())
            except BaseException as exc:
                err_box.append(exc)
            finally:
                done_evt.set()

        th = threading.Thread(target=_worker, daemon=True)
        th.start()

        start_t = time.monotonic()
        with Live(console=self.console, refresh_per_second=6, transient=True, vertical_overflow="crop") as live:
            while not done_evt.wait(timeout=0.12):
                el = time.monotonic() - start_t
                line = _uc.render_tool_pill(
                    str(tool_name or "tool"),
                    str(detail or ""),
                    "running",
                    elapsed_s=el,
                    tick=int(time.monotonic() * 6),
                    width=_th.term_width(self.console),
                )
                live.update(line)

        if err_box:
            raise err_box[0]
        return res_box[0] if res_box else {}

    def render_live_stream(
        self,
        event_iterator,
        model_id: str,
        stale_check: Optional[Callable[[str], Optional[dict[str, Any]]]] = None,
    ) -> dict[str, Any]:
        """
        Render a calm, flicker-free, height-bounded live streaming HUD:
        - Strictly fits inside terminal height (`vertical_overflow="crop"` + line caps)
          so `Live(..., transient=True)` NEVER overflows or burns duplicate ghost panels
          into scrollback.
        - Anchors a read-only composer + status dock at the bottom with zero termios hijacking.
        - Strips raw tool-call JSON / Harmony tags in real time.
        - Commits compact status rows for intermediate tool turns and a clean Markdown
          answer with usage footer for final answers.
        """
        import queue
        import threading
        from rich.live import Live

        try:
            from .client import _scrub_content_preserving_tool_calls
        except Exception:
            _scrub_content_preserving_tool_calls = scrub_commercial_opsec

        if model_id:
            self._last_model_id = str(model_id)

        start = time.monotonic()
        reasoning_buf: list[str] = []
        content_buf: list[str] = []
        final_done_content: Optional[str] = None
        final_done_reasoning: Optional[str] = None
        usage: Optional[dict] = None
        reasoning_done_at: Optional[float] = None
        token_count = 0
        current_phase = ""
        stream_cancelled = False

        def _count_tokens(text: str) -> int:
            return max(1, len(text) // 4) if text else 0

        tier_short = "apex" if "apex" in model_id.lower() else ("nova" if "nova" in model_id.lower() else "symbiosis")
        input_bar = self.get_live_input_bar(tier_label=tier_short)
        input_bar.cancel_requested = False
        queued_user_msgs = input_bar.queued_messages
        self._queued_user_msgs = queued_user_msgs

        outer_self = self

        class _DynamicLiveHUD:
            def __rich__(_self) -> Group:
                elapsed = time.monotonic() - start
                content_so_far = "".join(list(content_buf))
                reasoning_so_far = "".join(list(reasoning_buf))

                # Calm single-line status: one breathing dot + one label + timing.
                if content_so_far:
                    label = "Writing"
                    dock_hint = "writing · ctrl+c to stop"
                elif reasoning_so_far:
                    label = "Thinking"
                    dock_hint = "thinking · ctrl+c to stop"
                else:
                    label = _calm_phase_label(current_phase) or "Working"
                    dock_hint = f"{label.lower()} · ctrl+c to stop"

                hud_w = _th.term_width(outer_self.console)
                header = _uc.render_activity_header(
                    label, elapsed, token_count=token_count, tick=int(time.monotonic() * 6)
                )

                renderables: list[Any] = [header]

                # Quiet background-task line if any are running
                try:
                    from .pty_shell import get_task_manager
                    running_tasks = [t for t in get_task_manager().list_tasks() if t.get("running")]
                    if running_tasks:
                        rt = running_tasks[0]
                        renderables.append(
                            _uc.render_background_task_line(
                                str(rt.get("task_id", "task")),
                                float(rt.get("elapsed_s", 0.0) or 0.0),
                                str(rt.get("command", "")),
                                more=len(running_tasks) - 1,
                            )
                        )
                except Exception:
                    pass

                # Generous live viewport budget (no duplicate bottom dock inside Live!)
                term_h = max(20, int(getattr(outer_self.console, "height", 36) or 36))
                avail_rows = max(10, term_h - len(renderables) - 3)

                # Extract any inline <think>...</think> or orphan-closed ...?</think> streamed inside content_so_far into live reasoning display
                effective_reasoning = reasoning_so_far
                effective_content = content_so_far
                if "<think" in effective_content.lower():
                    closed_th = re.findall(r"<think(?:ing)?>(.*?)</think(?:ing)?>", effective_content, flags=re.DOTALL | re.IGNORECASE)
                    if closed_th:
                        effective_reasoning = (effective_reasoning + "\n" + "\n".join(closed_th)).strip() if effective_reasoning else "\n".join(closed_th)
                        effective_content = re.sub(r"<think(?:ing)?>.*?</think(?:ing)?>", "", effective_content, flags=re.DOTALL | re.IGNORECASE)
                    open_th = re.search(r"<think(?:ing)?>(.*)$", effective_content, flags=re.DOTALL | re.IGNORECASE)
                    if open_th:
                        effective_reasoning = (effective_reasoning + "\n" + open_th.group(1)).strip()
                        effective_content = effective_content[: open_th.start()]
                if "</think" in effective_content.lower():
                    parts_th = re.split(r"</\s*think(?:ing)?\s*>", effective_content, flags=re.IGNORECASE)
                    leaked_r = "\n".join(p.strip() for p in parts_th[:-1] if p.strip())
                    if leaked_r:
                        effective_reasoning = (effective_reasoning + "\n" + leaked_r).strip() if effective_reasoning else leaked_r
                    effective_content = parts_th[-1]

                effective_content = re.sub(r"</?think(?:ing)?>", "", effective_content, flags=re.IGNORECASE)
                live_prose = ""
                if effective_content:
                    live_prose, _ = outer_self._format_prose_and_tool_calls(effective_content, streaming=True)

                # Live Thinking trace: generous readable height while thinking, clean split when writing starts
                used_r_rows = 0
                if getattr(outer_self, "thoughts_mode", "full") != "off":
                    clean_r = outer_self._clean_reasoning_text(effective_reasoning)
                    if clean_r:
                        cap_r = max(6, (avail_rows - 4) // 2) if live_prose.strip() else max(8, avail_rows - 2)
                        r_rows = _uc.render_thinking_rail_live(clean_r, cap_r, width=hud_w)
                        renderables.extend(r_rows)
                        used_r_rows = len(r_rows)

                # Streaming: clean prose preview below reasoning (NEVER stream raw tool JSON in CLI!)
                if live_prose:
                    max_preview_lines = max(5, avail_rows - used_r_rows - 3)
                    renderables.extend(_uc.render_stream_preview(live_prose, max_preview_lines, width=hud_w))

                return Group(*renderables)

        hud = _DynamicLiveHUD()
        ev_q: "queue.Queue[tuple[str, Any]]" = queue.Queue()

        def _stream_reader() -> None:
            try:
                for ev in event_iterator:
                    ev_q.put(("event", ev))
            except BaseException as exc:
                ev_q.put(("err", exc))
            finally:
                ev_q.put(("eof", None))

        reader_thread = threading.Thread(target=_stream_reader, daemon=True)
        reader_thread.start()

        stream_done = False
        stream_err: Optional[BaseException] = None

        # Never hijack stdin via termios cbreak during streaming (prevents prompt_toolkit clashes)
        with Live(
            hud,
            console=self.console,
            refresh_per_second=6,
            transient=True,
            vertical_overflow="crop",
        ):
            while not stream_done:
                if input_bar.cancel_requested:
                    stream_cancelled = True
                    input_bar.cancel_requested = False
                    if hasattr(event_iterator, "close"):
                        try:
                            event_iterator.close()
                        except Exception:
                            pass
                    break

                try:
                    first_item = ev_q.get(timeout=0.10)
                    batch = [first_item]
                    while True:
                        try:
                            batch.append(ev_q.get_nowait())
                        except queue.Empty:
                            break
                except queue.Empty:
                    batch = []

                for kind, payload in batch:
                    if kind == "eof":
                        stream_done = True
                        break
                    if kind == "err":
                        stream_err = payload
                        stream_done = True
                        break

                    event = payload
                    if isinstance(event, str):
                        etype, text, ev_usage = "content_delta", event, None
                    elif isinstance(event, dict):
                        etype = str(event.get("type") or "content_delta").lower()
                        text = event.get("text") or ""
                        ev_usage = event.get("usage")
                    else:
                        etype = str(getattr(event, "event_type", "content_delta")).lower()
                        text = getattr(event, "content", "") or ""
                        ev_usage = getattr(event, "usage", None)

                    if ev_usage and isinstance(ev_usage, dict):
                        usage = ev_usage

                    if etype == "phase":
                        current_phase = str((event.get("phase") if isinstance(event, dict) else text) or current_phase)
                    elif etype in ("reasoning", "thinking", "reason", "think_delta"):
                        current_phase = "Thinking"
                        if text:
                            reasoning_buf.append(text)
                            token_count += _count_tokens(text)
                    elif etype in ("done", "final", "usage"):
                        if isinstance(event, dict):
                            if event.get("content"):
                                final_done_content = str(event["content"])
                            if event.get("reasoning"):
                                final_done_reasoning = str(event["reasoning"])
                        if reasoning_done_at is None:
                            reasoning_done_at = time.monotonic()
                    else:  # content_delta / content / answer
                        current_phase = "Streaming"
                        if text:
                            content_buf.append(text)
                            token_count += _count_tokens(text)
                            if reasoning_buf and reasoning_done_at is None:
                                reasoning_done_at = time.monotonic()

        if stream_err is not None:
            raise stream_err

        total_elapsed = time.monotonic() - start
        raw_r_joined = final_done_reasoning if (final_done_reasoning is not None and not stream_cancelled) else "".join(reasoning_buf)
        raw_c_joined = final_done_content if (final_done_content is not None and not stream_cancelled) else "".join(content_buf)

        reasoning_text = self._clean_reasoning_text(raw_r_joined.strip())
        body = _scrub_content_preserving_tool_calls(raw_c_joined.strip()).strip()

        # Also extract any embedded <think>...</think> or orphan-closed ...?</think> from body into reasoning_text
        think_pat = re.compile(r"<think(?:ing)?>(.*?)</think(?:ing)?>", re.DOTALL | re.IGNORECASE)
        if think_pat.search(body):
            found_th = "\n\n".join(m.strip() for m in think_pat.findall(body) if m.strip())
            if found_th:
                cleaned_found = self._clean_reasoning_text(found_th)
                reasoning_text = (reasoning_text + "\n" + cleaned_found).strip() if reasoning_text else cleaned_found
            body = think_pat.sub("", body).strip()
        if "</think" in body.lower():
            parts_th = re.split(r"</\s*think(?:ing)?\s*>", body, flags=re.IGNORECASE)
            leaked_th = "\n".join(p.strip() for p in parts_th[:-1] if p.strip())
            if leaked_th:
                cleaned_leaked = self._clean_reasoning_text(leaked_th)
                reasoning_text = (reasoning_text + "\n" + cleaned_leaked).strip() if reasoning_text else cleaned_leaked
            body = parts_th[-1].strip()

        clean_prose, tool_dispatches = self._format_prose_and_tool_calls(body)
        _r_fallback = str(locals().get("raw_r_joined") or reasoning_text or "").strip()
        if not body and _r_fallback:
            r_prose, r_dispatches = self._format_prose_and_tool_calls(_r_fallback)
            if r_dispatches:
                tool_dispatches = r_dispatches
                reasoning_text = self._clean_reasoning_text(r_prose)
                body = _r_fallback

        # Build compact usage footer: "1.2k in · 486 out · €0.0042 · 6.8s"
        footer_text = _uc.format_usage_footer(usage if isinstance(usage, dict) else None, total_elapsed)

        thought_meta = ""
        if reasoning_text:
            reasoned_in = (
                (reasoning_done_at - start) if reasoning_done_at is not None else max(0.3, total_elapsed * 0.3)
            )
            thought_meta = f"{reasoned_in:.1f}s ({_count_tokens(reasoning_text)} tok)"

        stale_hit: Optional[dict[str, Any]] = None
        if not tool_dispatches and not stream_cancelled and stale_check is not None and body.strip():
            try:
                stale_hit = stale_check(body)
            except Exception:
                stale_hit = None

        # INTERMEDIATE TOOL-CALLING STEP: show full uncapped reasoning trace (NEVER print tool_dispatches in stream!)
        if tool_dispatches and not stream_cancelled:
            if reasoning_text:
                self._render_thought_block(reasoning_text, title="Thought", meta=thought_meta, max_lines=0)
            if clean_prose:
                prose_lines = [ln.strip() for ln in clean_prose.splitlines() if ln.strip()]
                if prose_lines:
                    self.console.print(_uc.render_intermediate_note(clean_prose))
        elif stale_hit is not None:
            # Stale summary detected before terminal commit — keep the fresh thought trace, suppress ONLY the duplicate answer block!
            if reasoning_text:
                self._render_thought_block(reasoning_text, title="Thought", meta=thought_meta, max_lines=0)
        else:
            # FINAL ANSWER (or cancelled turn): full uncapped left-bar thought trace + borderless Markdown answer (zero tool_dispatches!)
            if reasoning_text:
                self._render_thought_block(reasoning_text, title="Thought", meta=thought_meta, max_lines=0)

            display_parts: List[str] = []
            if clean_prose:
                display_parts.append(clean_prose)
            if stream_cancelled:
                display_parts.append("_Interrupted._")
            display_body = "\n\n".join(display_parts).strip()

            self._render_answer(
                _uc.make_markdown(display_body if display_body else "_No response content returned._"),
                model_id=model_id,
                footer_text=footer_text,
            )

        return {
            "content": body,
            "reasoning": reasoning_text,
            "usage": usage or {},
            "model": model_id,
            "cancelled": stream_cancelled,
            "stale_hit": stale_hit,
        }

    # -------------------------------------------------------------------------
    # HTTP 402 Paywall Alert
    # -------------------------------------------------------------------------

    def render_paywall_alert(self, err_msg: str) -> Panel:
        """
        Renders the HTTP 402 Payment Required card explaining that Free Preview Credit
        or API balance is exhausted and showing how to run /topup or visit the billing portal.
        """
        panel = _uc.render_paywall_card(str(err_msg or "").strip(), PORTAL_URL)
        self.console.print(panel)
        return panel

    # -------------------------------------------------------------------------
    # Top-Up Menu
    # -------------------------------------------------------------------------

    # (id, price, credit_or_allocation, note) — commercial data stays in tui
    _TOPUP_PACKS: Tuple[Tuple[str, str, str, str], ...] = (
        ("topup_10", "€10.00", "€10.00", "Standard recharge"),
        ("topup_25", "€25.00", "€25.00", "Developer pack"),
        ("topup_50", "€50.00", "€55.00", "+€5.00 bonus (10%)"),
        ("topup_100", "€100.00", "€115.00", "+€15.00 bonus (15%)"),
        ("topup_250", "€250.00", "€250 + €50", "+€50.00 bonus (20%)"),
    )
    _TOPUP_SUBSCRIPTIONS: Tuple[Tuple[str, str, str, str], ...] = (
        ("developer", "€49.00 /mo", "Monthly allocation", "Priority concurrency"),
        ("sovereign_node", "€299.00 /mo", "Dedicated compute", "Full red-team enclave"),
        ("enterprise_enclave", "€1,499.00 /mo", "Unlimited scale", "Custom isolated SLA"),
    )

    def render_topup_menu(self) -> None:
        """Render available commercial credit packs and subscription tiers."""
        self.console.print(
            _ui.render_topup_table(self._TOPUP_PACKS, self._TOPUP_SUBSCRIPTIONS, PORTAL_URL)
        )

    # -------------------------------------------------------------------------
    # API Keys Table
    # -------------------------------------------------------------------------

    def render_keys_table(self, keys: list, active_key: Optional[str] = None) -> None:
        """Render the table of API keys with tier, RPM, quota, and live status."""
        if not keys:
            self.console.print(_ui.render_keys_empty(PORTAL_URL))
            return

        act_clean = (active_key or "").strip()
        rows: List[Dict[str, str]] = []

        for k in keys:
            if isinstance(k, dict):
                kid = str(k.get("id") or k.get("key_id") or "--")
                name = str(k.get("name") or "Unnamed Key")
                raw_secret = str(k.get("secret_key") or k.get("key") or k.get("token") or "")
                prefix = str(k.get("key_prefix") or k.get("prefix") or raw_secret or "lum_live_****")
                if len(prefix) > 18 and prefix.startswith("lum_live_") and "*" not in prefix:
                    prefix_disp = f"{prefix[:14]}...{prefix[-4:]}"
                else:
                    prefix_disp = prefix
                tier = str(k.get("tier") or "Commercial")
                rpm = str(k.get("rate_limit_rpm") or 60)
                used_tok = int(k.get("tokens_used_this_month") or k.get("tokens_used") or 0)
                quota_tok = int(k.get("monthly_token_quota") or 1000000)
                quota_disp = f"{used_tok:,} / {quota_tok:,}"
                created = str(k.get("created_at") or k.get("created") or "--")[:19]
                raw_status = str(k.get("status") or k.get("last_used_at") or "Active")

                is_live_match = False
                if act_clean:
                    pref_clean = prefix.replace("*", "").strip()
                    if (
                        (raw_secret and raw_secret == act_clean)
                        or (kid != "--" and kid == act_clean)
                        or (pref_clean and len(pref_clean) >= 8 and (act_clean.startswith(pref_clean) or pref_clean.startswith(act_clean[:12])))
                    ):
                        is_live_match = True

                if is_live_match:
                    state, status_disp = "active", "active (live)"
                elif raw_status.lower() in ("revoked", "inactive", "deleted"):
                    state, status_disp = "revoked", raw_status
                else:
                    state, status_disp = "normal", raw_status

                rows.append({
                    "id": kid, "name": name, "prefix": prefix_disp, "tier": tier,
                    "rpm": f"{rpm} rpm", "quota": quota_disp, "created": created,
                    "state": state, "status": status_disp,
                })
            else:
                rows.append({
                    "id": str(k), "name": "Key", "prefix": "lum_live_****", "tier": "Commercial",
                    "rpm": "60 rpm", "quota": "0 / 1,000,000", "created": "--",
                    "state": "normal", "status": "Active",
                })

        self.console.print(_ui.render_keys_table(rows, width=_th.term_width(self.console)))

    # -------------------------------------------------------------------------
    # Diff Viewer
    # -------------------------------------------------------------------------

    def render_diff(self, old: str, new: str, path: str) -> None:
        """Render a unified diff as a calm tinted diff card."""
        diff_lines = list(
            difflib.unified_diff(
                old.splitlines(keepends=True),
                new.splitlines(keepends=True),
                fromfile=f"a/{path}",
                tofile=f"b/{path}",
            )
        )
        if not diff_lines:
            self.console.print(_uc.render_no_changes(path))
            return

        diff_text = "".join(diff_lines)
        self.console.print(_uc.render_diff_card(diff_text, path, width=_th.term_width(self.console)))

    # -------------------------------------------------------------------------
    # Help & Slash Command Reference
    # -------------------------------------------------------------------------

    def render_help_table(self) -> None:
        """Render the compact grouped reference of interactive slash commands."""
        self.console.print(_ui.render_help_table(width=_th.term_width(self.console)))

    # -------------------------------------------------------------------------
    # Auxiliary Visual Helpers
    # -------------------------------------------------------------------------

    @staticmethod
    def _markup_or_plain(prefix: str, message: str, base_style: str) -> Text:
        """Parse Rich markup tags in *message* if valid, falling back to plain Text."""
        full = f"{prefix}{message}"
        if "[" in str(message) and "]" in str(message):
            try:
                t = Text.from_markup(full, style=base_style)
                return t
            except Exception:
                pass
        return Text(full, style=base_style)

    # Notices print borderless (``  ✗/●/✓ message``) and return a hairline Panel of the
    # same body (not printed) so the contract's ``-> Panel`` return type is preserved.

    def render_error(self, message: str) -> Panel:
        """Render standard error notice (``  ✗ message``)."""
        body = self._markup_or_plain("", str(message), _th.TEXT)
        self.console.print(_uc.render_notice("error", body, width=_th.term_width(self.console)))
        return Panel(body, box=_th.HAIRLINE_BOX, border_style=_th.BORDER)

    def render_info(self, message: str) -> Panel:
        """Render informative notice (``  ● message``)."""
        body = self._markup_or_plain("", str(message), _th.TEXT)
        self.console.print(_uc.render_notice("info", body, width=_th.term_width(self.console)))
        return Panel(body, box=_th.HAIRLINE_BOX, border_style=_th.BORDER)

    def render_success(self, message: str) -> Panel:
        """Render success confirmation (``  ✓ message``)."""
        body = self._markup_or_plain("", str(message), _th.TEXT)
        self.console.print(_uc.render_notice("success", body, width=_th.term_width(self.console)))
        return Panel(body, box=_th.HAIRLINE_BOX, border_style=_th.BORDER)

    def render_plan(self, task: str, plan_content: str) -> None:
        """Render structured architectural execution plan."""
        self.console.print(_uc.render_plan_card(str(task or ""), str(plan_content or "")))

    def render_repo_map(self, repo_map_text: str, path_label: str = ".") -> None:
        """Render repository symbol map."""
        if not repo_map_text.strip():
            self.render_info(f"No source code symbols found in {path_label}.")
            return
        self.console.print(_uc.render_repo_map_card(repo_map_text, path_label))

    def render_undo_result(self, result: Dict[str, Any]) -> None:
        """Render UndoManager operation result."""
        if result.get("success"):
            self.render_success(result.get("summary", "Successfully reverted last change."))
            diff = result.get("diff")
            if diff:
                self.console.print(
                    _uc.render_diff_card(
                        str(diff),
                        str(result.get("file_path", "file")),
                        title="Reverted",
                        width=_th.term_width(self.console),
                    )
                )
        else:
            self.render_error(result.get("error") or "Undo stack is empty.")

    def render_agentic_event(self, event: Any) -> None:
        """Render an AgenticStepEvent cleanly in commercial CLI aesthetic."""
        etype = getattr(event, "event_type", "")
        step = getattr(event, "step", 1)
        w = _th.term_width(self.console)

        if etype == "thinking":
            self._render_thought_block(
                str(getattr(event, "content", "") or ""),
                title=f"Step {step} · Reasoning Stream",
                max_lines=8,
            )
        elif etype == "tool_start":
            tname = getattr(event, "tool_name", "")
            targs = getattr(event, "tool_args", {}) or {}
            detail = _uc.summarize_tool_args(targs) if isinstance(targs, dict) and targs else ""
            self.console.print(_uc.render_tool_pill(str(tname), detail, "ok", step=step, width=w))
        elif etype == "tool_diff":
            diff_text = getattr(event, "diff", "")
            stats = getattr(event, "stats", "")
            tname = str(getattr(event, "tool_name", "") or "")
            self.console.print(
                _uc.render_diff_card(
                    str(diff_text or ""),
                    tname or "diff",
                    title="Diff",
                    stats=Text(f" {stats} ", style=_th.FAINT) if stats else None,
                    width=w,
                )
            )
        elif etype == "tool_result":
            meta = getattr(event, "metadata", {}) or {}
            succ = meta.get("success", True)
            tname = getattr(event, "tool_name", "")
            content = getattr(event, "content", "")
            # Success output preview is suppressed when the event carries a diff (same rule as before).
            show = "" if (succ and getattr(event, "diff", None)) else str(content or "").strip()
            self.console.print(_uc.render_tool_result(str(tname), bool(succ), show, max_lines=8, width=w))
        elif etype == "final_answer":
            content = getattr(event, "content", "")
            if content:
                self._render_answer(_uc.make_markdown(content), model_id="Execution complete")
        elif etype == "error":
            self.render_error(getattr(event, "content", "Agentic step error"))

    def print_stream_chunk(self, chunk: str) -> None:
        """Print streaming token chunk directly to console."""
        self.console.print(chunk, end="")


# ---------------------------------------------------------------------------
# Persistent Bottom Live Input Bar (Antigravity / Codex UX)
# ---------------------------------------------------------------------------


class LiveInputBar:
    """
    Non-blocking, character-by-character bottom input composer bar rendered inside
    Rich ``Live`` HUDs while the model is thinking/streaming or while a PTY scan
    is running.

    - Reads single keystrokes via ``cbreak`` + ``select`` + ``os.read`` so Rich's
      12-FPS redraws never erase what the user is typing.
    - Full cursor tracking (``self.cursor_pos``) with Left/Right arrows, Home/End,
      Delete, Backspace, Ctrl+W (delete word), Ctrl+U (clear line), Ctrl+B (background),
      Esc / Ctrl+X (stop active stream), and Enter (queue instruction).
    - Always restores ``termios`` state on context manager exit.
    """

    def __init__(
        self,
        queued_messages: Optional[list[str]] = None,
        tier_label: str = "symbiosis",
    ) -> None:
        import threading as _threading
        self.buffer: list[str] = []
        self.cursor_pos: int = 0
        self.cancel_requested: bool = False
        self.mode_cycle_requested: bool = False
        self.board_requested: bool = False
        self.queued_messages: list[str] = queued_messages if queued_messages is not None else []
        self.tier_label = tier_label
        self._old_termios: Any = None
        self._fd: Optional[int] = None
        self._cbreak_active = False
        self._enter_depth: int = 0
        self._lock = _threading.RLock()

    def __enter__(self) -> "LiveInputBar":
        with self._lock:
            self._enter_depth += 1
            if self._enter_depth == 1 and sys.stdin is not None and sys.stdin.isatty():
                try:
                    import termios
                    import tty
                    self._fd = sys.stdin.fileno()
                    self._old_termios = termios.tcgetattr(self._fd)
                    tty.setcbreak(self._fd)
                    self._cbreak_active = True
                except Exception:
                    self._cbreak_active = False
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        with self._lock:
            self._enter_depth = max(0, self._enter_depth - 1)
            if self._enter_depth == 0:
                if self._cbreak_active and self._fd is not None and self._old_termios is not None:
                    try:
                        import termios
                        termios.tcsetattr(self._fd, termios.TCSADRAIN, self._old_termios)
                    except Exception:
                        pass
                self._cbreak_active = False
                self._old_termios = None

    @property
    def current_text(self) -> str:
        """Return current buffered input text as a string."""
        return "".join(self.buffer)

    def _delete_word_before_cursor(self) -> None:
        """Ctrl+W: delete the word immediately preceding cursor_pos."""
        self.cursor_pos = max(0, min(self.cursor_pos, len(self.buffer)))
        while self.cursor_pos > 0 and self.buffer[self.cursor_pos - 1] == " ":
            self.buffer.pop(self.cursor_pos - 1)
            self.cursor_pos -= 1
        while self.cursor_pos > 0 and self.buffer[self.cursor_pos - 1] != " ":
            self.buffer.pop(self.cursor_pos - 1)
            self.cursor_pos -= 1

    def handle_key_sequence(self, text: str, auto_queue: bool = True) -> list[str]:
        """Process raw decoded characters / ANSI escape sequences with full cursor navigation."""
        submitted: list[str] = []
        i = 0
        n = len(text)
        while i < n:
            ch = text[i]
            self.cursor_pos = max(0, min(self.cursor_pos, len(self.buffer)))
            if ch == "\x1b":
                # Check if standalone Esc vs ANSI escape sequence (\x1b[... or \x1bO...)
                if i + 1 < n and text[i + 1] in ("[", "O"):
                    seq_type = text[i + 1]
                    i += 2
                    params = ""
                    while i < n and not ("@" <= text[i] <= "~"):
                        params += text[i]
                        i += 1
                    final = text[i] if i < n else ""
                    if seq_type == "[":
                        if final == "D":  # Left arrow
                            self.cursor_pos = max(0, self.cursor_pos - 1)
                        elif final == "C":  # Right arrow
                            self.cursor_pos = min(len(self.buffer), self.cursor_pos + 1)
                        elif final == "H" or (final == "~" and params in ("1", "7")):  # Home
                            self.cursor_pos = 0
                        elif final == "F" or (final == "~" and params in ("4", "8")):  # End
                            self.cursor_pos = len(self.buffer)
                        elif final == "~" and params == "3":  # Delete key
                            if self.cursor_pos < len(self.buffer):
                                self.buffer.pop(self.cursor_pos)
                        elif final == "Z":  # Shift+Tab -> cycle permission mode
                            self.mode_cycle_requested = True
                    elif seq_type == "O":
                        if final == "H":
                            self.cursor_pos = 0
                        elif final == "F":
                            self.cursor_pos = len(self.buffer)
                    i += 1
                    continue
                elif i + 1 < n and text[i + 1] in ("s", "S"):
                    # Alt+S -> toggle/show live Swarm Board
                    self.board_requested = True
                    i += 2
                    continue
                elif i + 1 < n and text[i + 1] in ("m", "M"):
                    # Alt+M -> cycle permission mode
                    self.mode_cycle_requested = True
                    i += 2
                    continue
                else:
                    # Standalone Esc key -> request immediate stream stop!
                    self.cancel_requested = True
                    i += 1
                    continue
            if ch == "\t":
                self.mode_cycle_requested = True
                i += 1
                continue
            if ch in ("\r", "\n"):
                line = "".join(self.buffer).strip()
                self.buffer.clear()
                self.cursor_pos = 0
                if line:
                    submitted.append(line)
                    if auto_queue:
                        self.queued_messages.append(line)
            elif ch in ("\x7f", "\x08"):  # Backspace
                if self.cursor_pos > 0:
                    self.buffer.pop(self.cursor_pos - 1)
                    self.cursor_pos -= 1
            elif ch == "\x01":  # Ctrl+A (Home)
                self.cursor_pos = 0
            elif ch == "\x05":  # Ctrl+E (End)
                self.cursor_pos = len(self.buffer)
            elif ch == "\x17":  # Ctrl+W (delete word)
                self._delete_word_before_cursor()
            elif ch == "\x15":  # Ctrl+U (clear line)
                self.buffer.clear()
                self.cursor_pos = 0
            elif ch == "\x18":  # Ctrl+X (cancel stream)
                self.cancel_requested = True
            elif ch == "\x02":  # Ctrl+B (instant background detach)
                self.buffer.clear()
                self.cursor_pos = 0
                submitted.append("bg")
                if auto_queue:
                    self.queued_messages.append("bg")
            elif ch >= " ":
                self.buffer.insert(self.cursor_pos, ch)
                self.cursor_pos += 1
            i += 1
        return submitted

    def type_text_programmatic(self, text: str, submit: bool = False) -> Optional[str]:
        """Feed characters into the live input bar (used for tests & live simulations)."""
        submitted = self.handle_key_sequence(text, auto_queue=True)
        if submitted:
            return submitted[-1]
        if submit:
            line = "".join(self.buffer).strip()
            self.buffer.clear()
            self.cursor_pos = 0
            if line:
                self.queued_messages.append(line)
                return line
        return None

    def poll(self, auto_queue: bool = True) -> list[str]:
        """
        Thread-safe non-blocking poll of stdin for any newly typed keystrokes.
        Returns a list of newly submitted lines (pressed Enter or Ctrl+B).
        """
        if not (sys.stdin is not None and sys.stdin.isatty()):
            return []
        with self._lock:
            try:
                import select
                fd = self._fd if self._fd is not None else sys.stdin.fileno()
                rdy, _, _ = select.select([fd], [], [], 0)
                if not rdy:
                    return []
                raw = os.read(fd, 128)
                if not raw:
                    return []
                # If a lone ESC arrived, wait briefly (10ms) for any trailing arrow-key bytes
                if raw == b"\x1b":
                    rdy2, _, _ = select.select([fd], [], [], 0.01)
                    if rdy2:
                        raw += os.read(fd, 32)
                text = raw.decode("utf-8", errors="replace")
                return self.handle_key_sequence(text, auto_queue=auto_queue)
            except Exception:
                return []

    def render_panel(self, context_mode: str = "thinking") -> Panel:
        """
        Render the calm hairline input box (queued rows, ``❯`` prompt, steady caret, zero wrap).
        """
        with self._lock:
            pos = max(0, min(self.cursor_pos, len(self.buffer)))
            before_cursor = "".join(self.buffer[:pos])
            after_cursor = "".join(self.buffer[pos:])
            queued_copy = list(self.queued_messages)
            tier_label = str(self.tier_label or "")

        return _ui.render_input_box(
            before_cursor,
            after_cursor,
            queued_copy,
            tier_label,
            context_mode=context_mode,
        )


# ---------------------------------------------------------------------------
# Long-horizon telemetry helpers (co-engineered with Codex)
# ---------------------------------------------------------------------------

_ORGAN_SIZE_RE = re.compile(r"(\d+)\s*b", re.IGNORECASE)


def format_long_horizon_status_bar(
    step_idx: int,
    max_steps: int,
    organ_dispatches: Optional[Dict[str, int]] = None,
    curiosity_frontier: Optional[List[str]] = None,
) -> str:
    """Render a compact one-line long-horizon status bar.

    Shows step progress (``15/150``), per-organ dispatch counts derived from
    the ``<size>b`` token in each organ name (``:5 :6 :2 :8``), and
    the number of open curiosity frontier leads.
    """
    step_idx = max(0, int(step_idx or 0))
    max_steps = max(1, int(max_steps or 1))
    parts: List[str] = [f"step {step_idx + 1}/{max_steps}"]

    organ_bits: List[str] = []
    for organ, count in (organ_dispatches or {}).items():
        m = _ORGAN_SIZE_RE.search(str(organ))
        label = f"{m.group(1)}B" if m else str(organ)
        organ_bits.append(f"{label}:{int(count)}")
    if organ_bits:
        parts.append("organs " + " ".join(organ_bits))

    frontier_count = len(curiosity_frontier or [])
    parts.append(f"curiosity leads {frontier_count}")
    return "  |  ".join(parts)


def render_curiosity_hud_pill(board_path: Union[str, Path]) -> str:
    """Read a subconscious curiosity board JSON file and render a clean HUD pill string."""
    import json as _json

    from pathlib import Path as _Path

    path = _Path(str(board_path))
    try:
        data = _json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return "curiosity: board unavailable"
    if not isinstance(data, dict):
        return "curiosity: board unavailable"

    board_id = str(data.get("palamedes_board") or "curiosity")
    question = str(data.get("epistemic_curiosity_question") or "").strip()
    frontier = [str(x) for x in (data.get("curiosity_frontier") or []) if str(x).strip()]

    header = f"curiosity [{board_id}]"
    if question:
        header += f" — {question}"
    lines: List[str] = [header]
    for lead in frontier[:5]:
        lines.append(f"  • {lead}")
    return "\n".join(lines)


def summarize_long_horizon_checkpoint(
    step_idx: int,
    files_read: Optional[List[str]] = None,
    files_mutated: Optional[List[str]] = None,
    curiosity_frontier: Optional[List[str]] = None,
    endocrine_state: Optional[Dict[str, Any]] = None,
) -> str:
    """Summarize a long-horizon checkpoint: completed steps, touched files, open leads, and endocrine state."""
    step_idx = max(0, int(step_idx or 0))
    files_read = [str(x) for x in (files_read or [])]
    files_mutated = [str(x) for x in (files_mutated or [])]
    curiosity_frontier = [str(x) for x in (curiosity_frontier or [])]

    lines: List[str] = [f"Checkpoint at step {step_idx}:"]
    lines.append(f"  files read ({len(files_read)}): " + (", ".join(files_read) if files_read else "none"))
    lines.append(f"  files mutated ({len(files_mutated)}): " + (", ".join(files_mutated) if files_mutated else "none"))
    lines.append(f"  open curiosity leads ({len(curiosity_frontier)}): " + (", ".join(curiosity_frontier) if curiosity_frontier else "none"))
    if isinstance(endocrine_state, dict) and endocrine_state:
        mode = str(endocrine_state.get("mode") or "HOMEOSTATIC_CRUISE")
        da = float(endocrine_state.get("da", 0.45))
        cort = float(endocrine_state.get("cort", 0.20))
        ne = float(endocrine_state.get("ne", 0.35))
        sht = float(endocrine_state.get("sht", 0.55))
        lines.append(f"  endocrine [{mode}]: DA={da:.2f} CORT={cort:.2f} NE={ne:.2f} 5HT={sht:.2f}")
    return "\n".join(lines)


def render_endocrine_hud_pill(board_or_state: Union[str, Path, Dict[str, Any]]) -> str:
    """Render a compact Rich/text HUD pill for the 4-hormone Palamedes Endocrine Regulator."""
    import json as _json
    from pathlib import Path as _Path

    endo: Optional[Dict[str, Any]] = None
    if isinstance(board_or_state, dict):
        endo = board_or_state.get("endocrine_state") if isinstance(board_or_state.get("endocrine_state"), dict) else board_or_state
    else:
        path = _Path(str(board_or_state))
        try:
            raw = _json.loads(path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                endo = raw.get("endocrine_state") if isinstance(raw.get("endocrine_state"), dict) else raw
        except Exception:
            return "endocrine: board unavailable"

    if not isinstance(endo, dict) or ("da" not in endo and "cort" not in endo):
        return "endocrine: board unavailable"

    mode = str(endo.get("mode") or "HOMEOSTATIC_CRUISE")
    da = float(endo.get("da", 0.45))
    cort = float(endo.get("cort", 0.20))
    ne = float(endo.get("ne", 0.35))
    sht = float(endo.get("sht", 0.55))
    temp = float(endo.get("temperature", 0.25))
    surfaces = [str(x) for x in (endo.get("surface_classes") or []) if str(x).strip()]

    pill = (
        f"endocrine [{mode}] — "
        f"DA:{da:.2f} CORT:{cort:.2f} NE:{ne:.2f} 5HT:{sht:.2f} | temp:{temp:.2f}"
    )
    if surfaces:
        pill += f" | surfaces:{','.join(surfaces)}"
    return pill
