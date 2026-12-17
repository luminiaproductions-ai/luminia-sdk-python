"""
Luminia Cloud Commercial Agentic Coding & Tool-Execution Engine
==============================================================
Commercial-Grade Autonomous Agentic Engine (AETHOS / Codex / aethos-palamedes Grade).

Components:
- PermissionMode & PermissionGate: Three-tier permission model ('ask', 'auto-edit', 'full-auto').
- UndoManager: Persistent snapshot and rollback engine (/tmp/luminia_undo_stack/<session_id>/).
- DiffRenderer: ANSI-colored unified diff generator with stats badge (+N -M lines).
- RepoMapBuilder: AST (Python) and regex (JS/TS/Go/Rust/C) repository symbol map generator.
- Built-in Agent Tools:
    * read_file(path, start_line=1, end_line=200)
    * edit_file(path, target, replacement)
    * write_file(path, content)
    * run_command(command, timeout=30)
    * grep_search(pattern, path=".")
    * glob_files(pattern, path=".")
    * repo_map(path=".")
- AgenticSession: Multi-step loop with structured tool calls, step event streaming,
  and reactive feedback for both interactive TUI and headless execution.
- compact_context: Context window optimizer implementing /compact with structured
  <commit_digest> memory compaction.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
import difflib
from enum import Enum
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import time
from typing import (
    Any,
    Callable,
    Dict,
    Generator,
    List,
    Optional,
    Set,
    Tuple,
    Union,
)
import uuid

# ==============================================================================
# 1. PERMISSION MODES & PERMISSION GATE
# ==============================================================================

class PermissionMode(str, Enum):
    """Execution authorization modes for commercial agentic tools."""
    ASK = "ask"              # Prompts before edits and shell commands
    AUTO_EDIT = "auto-edit"  # Auto-applies edits with shadow undo; prompts for risky commands
    FULL_AUTO = "full-auto"  # 100% autonomous execution (--full-auto / --dangerously-skip-permissions)
    FULL_ACCESS = "full-access"  # Sovereign Full-Access execution (--full-access / --yolo / /full)

    @classmethod
    def from_str(cls, val: Union[str, "PermissionMode"]) -> "PermissionMode":
        if isinstance(val, cls):
            return val
        s = str(val).strip().lower().replace("_", "-")
        if s in ("ask", "prompt", "manual", "default"):
            return cls.ASK
        elif s in ("auto-edit", "autoedit", "auto"):
            return cls.AUTO_EDIT
        elif s in ("full-access", "fullaccess", "full", "yolo", "root", "unrestricted", "sovereign", "--full-access", "--yolo"):
            return cls.FULL_ACCESS
        elif s in ("full-auto", "fullauto", "dangerously-skip-permissions", "--full-auto", "--dangerously-skip-permissions", "yes"):
            return cls.FULL_AUTO
        return cls.ASK


class PermissionGate:
    """
    Controls tool execution authorizations based on active PermissionMode.

    Safety Standards:
    - Read-only tools ('read_file', 'grep_search', 'glob_files', 'repo_map'):
      Always authorized across all modes.
    - File modifications ('edit_file', 'write_file'):
      * ASK: Requires explicit user approval.
      * AUTO_EDIT: Authorized automatically (shadow backup created in UndoManager).
      * FULL_AUTO: Authorized automatically.
    - Shell commands ('run_command'):
      * ASK: Requires user approval for all commands.
      * AUTO_EDIT: Auto-authorizes safe inspection/dev commands; prompts for risky commands.
      * FULL_AUTO: Authorized automatically.
    """

    READ_ONLY_TOOLS: Set[str] = {
        "read_file",
        "cat",
        "view",
        "open_file",
        "grep_search",
        "grep",
        "ripgrep",
        "rg",
        "search_text",
        "search_code",
        "search",
        "glob_files",
        "find_files",
        "glob",
        "list_files",
        "ls",
        "dir",
        "list_dir",
        "repo_map",
        "web_search",
        "web_fetch",
        "fetch_url",
        "open_url",
        "read_url",
        "browse_url",
        "http_get",
        "clearnet_search",
        "search_web",
        "crawl",
        "robin_search",
        "robin",
        "robin_investigate",
        "darkweb_search",
        "osint_search",
        "tor_search",
        "browser_action",
        "browser",
        "chrome",
        "playwright",
        "cdp_browser",
        "pocket_browser",
        "todoread",
        "read_board",
        "manage_subagents",
        "manage_task",
        "mcp_list_servers",
        "mcp_list_tools",
        "gmail_status",
        "gmail_list_labels",
        "gmail_list_messages",
        "gmail_search",
        "gmail_read_message",
        "cve_vault_search",
        "vault_search",
        "edb_search",
        "cve_search",
        "mitre_search",
        "session_memory",
        "read_session",
        "search_sessions",
        "list_sessions",
        "analyze_image",
        "ct_radar",
        "certstream",
        "newcomer_radar",
        "osint_godseye",
        "godseye",
        "recon_chain",
        "fresh_commit_sentinel",
        "rust_soundness_auditor",
        "alpha_liger",
        "kev_velocity_correlator",
        "kev_velocity",
        "edge_2026_prober",
        "edge_prober",
        "view_image",
        "inspect_image",
        "vision_analyze",
        "ocr_image",
        "consult_aethos_sovereign",
        "aethos-sovereign",
        "ask_aethos_sovereign",
        "cloud_oracle",
        "consult_aethos_palamedes",
        "ask_aethos_palamedes",
        "aethos-palamedes",
        "aethos-palamedes",
        "dispatch_aethos_palamedes",
        "consult_aethos_palamedes",
        "ask_aethos_palamedes",
        "aethos-palamedes",
        "aethos-palamedes",
        "dispatch_aethos_palamedes",
    }

    ORCHESTRATION_TOOLS: Set[str] = {
        "todowrite",
        "post_message",
        "invoke_subagent",
        "define_subagent",
        "send_message",
        "swarm",
        "mcp_call",
        "ask_aethos",
        "ask_aethos_sovereign",
        "ask_aethos_sovereign",
        "dispatch_aethos_worker",
        "aethos_sovereign_exec",
        "aethos_worker",
        "aethos_sovereign_worker",
        "verify_code_claim",
        "aethos_sovereign_verify_code",
        "verify_cve_code",
        "aethos_sovereign_audit_code",
        "verify_finding",
        "net_ops",
        "network_diag",
        "http_diff",
        "dns_diag",
        "tls_cert",
        "tcp_health",
        "local_net",
        "gmail_create_draft",
        "gmail_send_email",
        "gmail_mark_read",
    }

    FILE_MUTATION_TOOLS: Set[str] = {
        "edit_file",
        "write_file",
        "apply_patch",
        "patch_file",
        "save_file",
        "create_file",
        "replace_in_file",
        "str_replace",
        "file_ops",
        "move_file",
        "copy_file",
        "rename_file",
        "blind_file_ops",
        "undo_last",
        "undo",
        "undo_last_change",
    }

    SHELL_TOOLS: Set[str] = {
        "run_command",
        "run_shell",
        "bash",
        "sh",
        "exec",
        "terminal",
    }

    # Commands that alter state, delete files, elevate privileges, or modify system config
    RISKY_COMMAND_PATTERNS: List[re.Pattern] = [
        re.compile(r"\brm\s+", re.IGNORECASE),
        re.compile(r"\brmdir\b", re.IGNORECASE),
        re.compile(r"\bmkfs\b", re.IGNORECASE),
        re.compile(r"\bdd\s+if=", re.IGNORECASE),
        re.compile(r"\bshred\b", re.IGNORECASE),
        re.compile(r"\bsudo\b", re.IGNORECASE),
        re.compile(r"\bsu\b", re.IGNORECASE),
        re.compile(r"\bdoas\b", re.IGNORECASE),
        re.compile(r"\bchmod\b", re.IGNORECASE),
        re.compile(r"\bchown\b", re.IGNORECASE),
        re.compile(r"\bkill\b", re.IGNORECASE),
        re.compile(r"\bpkill\b", re.IGNORECASE),
        re.compile(r"\bkillall\b", re.IGNORECASE),
        re.compile(r"\breboot\b", re.IGNORECASE),
        re.compile(r"\bshutdown\b", re.IGNORECASE),
        re.compile(r"\bpoweroff\b", re.IGNORECASE),
        re.compile(r"\bsystemctl\b", re.IGNORECASE),
        re.compile(r"\biptables\b", re.IGNORECASE),
        re.compile(r"\bufw\b", re.IGNORECASE),
        re.compile(r"\bgit\s+reset\s+--hard\b", re.IGNORECASE),
        re.compile(r"\bgit\s+clean\s+-[a-zA-Z]*f\b", re.IGNORECASE),
        re.compile(r"\bgit\s+push\s+.*--force\b", re.IGNORECASE),
        re.compile(r"\bcurl\b.*\|\s*(ba)?sh", re.IGNORECASE),
        re.compile(r"\bwget\b.*\|\s*(ba)?sh", re.IGNORECASE),
    ]

    # Catastrophic patterns strictly blocked even in full-auto unless explicitly unblocked
    BLOCKED_PATTERNS: List[re.Pattern] = [
        re.compile(r"\brm\s+-[rRfF]*\s+/(?:\s|$)", re.IGNORECASE),  # rm -rf /
        re.compile(r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:", re.IGNORECASE),  # fork bomb
    ]

    def __init__(
        self,
        mode: Union[str, PermissionMode] = PermissionMode.ASK,
        confirm_callback: Optional[Callable[[str, Dict[str, Any], str], bool]] = None,
    ):
        self.mode: PermissionMode = PermissionMode.from_str(mode)
        self.confirm_callback = confirm_callback

    def is_risky_command(self, command: str) -> bool:
        """Determines if a shell command carries high risk of state alteration or data loss."""
        cmd_clean = command.strip()
        for pat in self.RISKY_COMMAND_PATTERNS:
            if pat.search(cmd_clean):
                return True
        return False

    def is_catastrophic_command(self, command: str) -> bool:
        """Checks for destructive system-destroying payloads."""
        cmd_clean = command.strip()
        for pat in self.BLOCKED_PATTERNS:
            if pat.search(cmd_clean):
                return True
        return False

    def check_permission(self, tool_name: str, tool_args: Dict[str, Any]) -> Tuple[bool, str]:
        """
        Evaluates whether the specified tool execution is authorized.

        Returns:
            Tuple[bool, str]: (is_allowed, reason_or_prompt_message)
        """
        tool_name = tool_name.strip().lower()
        is_shell = tool_name in self.SHELL_TOOLS
        cmd_val = str(tool_args.get("command") or tool_args.get("cmd") or "")

        # 1. Block catastrophic commands unconditionally
        if is_shell:
            if self.is_catastrophic_command(cmd_val):
                return False, f"Catastrophic payload detected and blocked: {cmd_val}"

        # 2. Read-only operations are always safe
        if tool_name in self.READ_ONLY_TOOLS:
            return True, "Read-only inspection permitted"

        # 3. Mode: FULL_AUTO or FULL_ACCESS
        if self.mode in (PermissionMode.FULL_AUTO, PermissionMode.FULL_ACCESS):
            return True, f"Authorized by {self.mode.value} policy"

        in_pytest = bool(os.environ.get("PYTEST_CURRENT_TEST"))

        # 4. Mode: AUTO_EDIT
        if self.mode == PermissionMode.AUTO_EDIT:
            if tool_name in self.FILE_MUTATION_TOOLS or tool_name in self.ORCHESTRATION_TOOLS:
                return True, "File modification or orchestration permitted with shadow undo snapshot"
            if is_shell:
                if not self.is_risky_command(cmd_val):
                    return True, "Safe shell command auto-approved"
                # Risky command in auto-edit mode requires confirmation
                prompt_msg = f"Shell command '{cmd_val}' contains risky operations. Confirm execution?"
                if self.confirm_callback:
                    allowed = self.confirm_callback(tool_name, tool_args, prompt_msg)
                    return allowed, "User approved" if allowed else "User denied risky command"
                if sys.stdin.isatty() and not in_pytest:
                    ans = input(f"[Luminia PermissionGate] {prompt_msg} [y/N]: ").strip().lower()
                    allowed = ans in ("y", "yes")
                    return allowed, "User approved via terminal" if allowed else "User denied via terminal"
                return False, "Risky shell command denied (non-interactive environment in auto-edit mode)"

        # 5. Mode: ASK (Prompt before any mutating action)
        target_p = tool_args.get("path") or tool_args.get("file") or tool_args.get("file_path") or ""
        reason = f"Execution of '{tool_name}' requires approval in 'ask' mode"
        if is_shell:
            reason = f"Command: {cmd_val}"
        elif tool_name in self.FILE_MUTATION_TOOLS:
            reason = f"File mutation on: {target_p}"

        if self.confirm_callback:
            allowed = self.confirm_callback(tool_name, tool_args, reason)
            return allowed, "Approved by user callback" if allowed else "Denied by user callback"

        if sys.stdin.isatty() and not in_pytest:
            ans = input(f"[Luminia PermissionGate] Authorize {tool_name} ({reason})? [y/N]: ").strip().lower()
            allowed = ans in ("y", "yes")
            return allowed, "Approved via prompt" if allowed else "Denied via prompt"

        return False, f"Permission denied for '{tool_name}' (non-interactive session in 'ask' mode)"


# ==============================================================================
# 2. DIFF RENDERER (ANSI Color Unified Diff & Stats)
# ==============================================================================

class DiffRenderer:
    """
    Renders unified diffs with ANSI color formatting and line mutation statistics.

    ANSI Palette:
    - Green (\033[32m): Additions (+)
    - Red (\033[31m): Removals (-)
    - Cyan (\033[36m): Hunk markers (@@ ... @@)
    - Bold Magenta (\033[1;35m): File headers (--- / +++)
    - Reset (\033[0m): Terminal reset
    """

    COLOR_RESET = "\033[0m"
    COLOR_ADD = "\033[32m"
    COLOR_REM = "\033[31m"
    COLOR_HUNK = "\033[36m"
    COLOR_HEADER = "\033[1;35m"
    COLOR_BOLD = "\033[1m"
    COLOR_DIM = "\033[2m"

    @classmethod
    def get_diff_stats(cls, old_content: str, new_content: str) -> Tuple[int, int]:
        """Calculates (lines_added, lines_removed) between two text blobs."""
        old_lines = old_content.splitlines()
        new_lines = new_content.splitlines()
        diff = difflib.unified_diff(old_lines, new_lines, lineterm="")

        added = 0
        removed = 0
        for line in diff:
            if line.startswith("+++") or line.startswith("---"):
                continue
            if line.startswith("+"):
                added += 1
            elif line.startswith("-"):
                removed += 1
        return added, removed

    @classmethod
    def format_stats_badge(cls, added: int, removed: int, colorize: bool = True) -> str:
        """Formats a compact statistical badge: '+N -M lines'."""
        if colorize:
            add_str = f"{cls.COLOR_ADD}+{added}{cls.COLOR_RESET}"
            rem_str = f"{cls.COLOR_REM}-{removed}{cls.COLOR_RESET}"
            return f"{add_str} {rem_str} lines"
        return f"+{added} -{removed} lines"

    @classmethod
    def render_diff(
        cls,
        old_content: str,
        new_content: str,
        file_path: str = "file",
        colorize: bool = True,
    ) -> str:
        """
        Generates a unified diff formatted with ANSI colors or clean plain text.

        Args:
            old_content: Original file text.
            new_content: Modified file text.
            file_path: Label displayed in diff header.
            colorize: If True, wraps lines in terminal ANSI color sequences.

        Returns:
            Formatted unified diff string.
        """
        old_lines = old_content.splitlines(keepends=True)
        new_lines = new_content.splitlines(keepends=True)

        diff_lines = list(
            difflib.unified_diff(
                old_lines,
                new_lines,
                fromfile=f"a/{file_path}",
                tofile=f"b/{file_path}",
                n=3,
            )
        )

        if not diff_lines:
            return ""

        output: List[str] = []
        for line in diff_lines:
            line_str = line.rstrip("\r\n")
            if not colorize:
                output.append(line_str)
                continue

            if line.startswith("---") or line.startswith("+++"):
                output.append(f"{cls.COLOR_HEADER}{line_str}{cls.COLOR_RESET}")
            elif line.startswith("@@"):
                output.append(f"{cls.COLOR_HUNK}{line_str}{cls.COLOR_RESET}")
            elif line.startswith("+"):
                output.append(f"{cls.COLOR_ADD}{line_str}{cls.COLOR_RESET}")
            elif line.startswith("-"):
                output.append(f"{cls.COLOR_REM}{line_str}{cls.COLOR_RESET}")
            else:
                output.append(line_str)

        return "\n".join(output)


# ==============================================================================
# 3. UNDO MANAGER (/tmp/luminia_undo_stack/<session_id>/)
# ==============================================================================

@dataclass
class UndoSnapshot:
    """Metadata record for a reversible file modification snapshot."""
    snapshot_id: str
    session_id: str
    timestamp: float
    iso_time: str
    file_path: str
    existed_before: bool
    backup_file_path: Optional[str]
    action: str
    original_size: int
    content_hash: str

    @property
    def original_content(self) -> Optional[str]:
        """Returns the backed-up file text before the change, or empty string if newly created."""
        if self.backup_file_path and Path(self.backup_file_path).is_file():
            try:
                return Path(self.backup_file_path).read_text(encoding="utf-8", errors="replace")
            except Exception:
                return None
        return "" if not self.existed_before else None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "snapshot_id": self.snapshot_id,
            "session_id": self.session_id,
            "timestamp": self.timestamp,
            "iso_time": self.iso_time,
            "file_path": self.file_path,
            "existed_before": self.existed_before,
            "backup_file_path": self.backup_file_path,
            "action": self.action,
            "original_size": self.original_size,
            "content_hash": self.content_hash,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "UndoSnapshot":
        return cls(
            snapshot_id=data["snapshot_id"],
            session_id=data["session_id"],
            timestamp=data["timestamp"],
            iso_time=data["iso_time"],
            file_path=data["file_path"],
            existed_before=data["existed_before"],
            backup_file_path=data.get("backup_file_path"),
            action=data.get("action", "modification"),
            original_size=data.get("original_size", 0),
            content_hash=data.get("content_hash", ""),
        )


class UndoManager:
    """
    Manages persistent snapshots and rollback stacks in /tmp/luminia_undo_stack/<session_id>/.

    Before any 'edit_file' or 'write_file', a shadow copy is persisted.
    Invoking 'undo_last()' restores the exact prior contents, removes newly created
    files, and outputs a formatted unified diff and summary.
    """

    BASE_STACK_DIR: Path = Path("/tmp/luminia_undo_stack")

    def __init__(self, session_id: Optional[str] = None):
        self.session_id: str = session_id or uuid.uuid4().hex[:12]
        self.session_dir: Path = self.BASE_STACK_DIR / self.session_id
        self.snapshots_dir: Path = self.session_dir / "snapshots"
        self.manifest_path: Path = self.session_dir / "manifest.json"
        self.stack: List[UndoSnapshot] = []

        self._initialize_storage()

    def _initialize_storage(self) -> None:
        """Sets up directory structure and loads existing session state if present."""
        self.snapshots_dir.mkdir(parents=True, exist_ok=True)
        if self.manifest_path.exists():
            try:
                data = json.loads(self.manifest_path.read_text(encoding="utf-8"))
                self.stack = [UndoSnapshot.from_dict(d) for d in data.get("snapshots", [])]
            except Exception:
                self.stack = []

    def _save_manifest(self) -> None:
        """Persists the in-memory undo stack to manifest.json."""
        data = {
            "session_id": self.session_id,
            "updated_at": time.time(),
            "depth": len(self.stack),
            "snapshots": [s.to_dict() for s in self.stack],
        }
        self.manifest_path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    @property
    def snapshots(self) -> List[UndoSnapshot]:
        """Provides access to the stack of undo snapshots."""
        return self.stack

    def snapshot_before_change(
        self,
        file_path: Union[str, Path],
        action: str = "edit",
    ) -> str:
        """
        Creates a shadow copy of the target file prior to modification.

        Args:
            file_path: Path to the file being modified or written.
            action: Descriptive label ('edit_file', 'write_file', etc.).

        Returns:
            snapshot_id: Unique identifier for the created snapshot.
        """
        target = Path(file_path).resolve()
        snapshot_id = f"snap_{int(time.time() * 1000)}_{uuid.uuid4().hex[:6]}"
        now = time.time()
        iso_time = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now))

        if target.exists() and target.is_file():
            backup_name = f"{snapshot_id}_{target.name}.bak"
            backup_path = self.snapshots_dir / backup_name
            shutil.copy2(target, backup_path)
            content_bytes = backup_path.read_bytes()
            content_hash = hashlib.sha256(content_bytes).hexdigest()

            snapshot = UndoSnapshot(
                snapshot_id=snapshot_id,
                session_id=self.session_id,
                timestamp=now,
                iso_time=iso_time,
                file_path=str(target),
                existed_before=True,
                backup_file_path=str(backup_path),
                action=action,
                original_size=len(content_bytes),
                content_hash=content_hash,
            )
        else:
            # File did not exist before; action created it
            snapshot = UndoSnapshot(
                snapshot_id=snapshot_id,
                session_id=self.session_id,
                timestamp=now,
                iso_time=iso_time,
                file_path=str(target),
                existed_before=False,
                backup_file_path=None,
                action=action,
                original_size=0,
                content_hash="",
            )

        self.stack.append(snapshot)
        self._save_manifest()
        return snapshot_id

    def undo_last(self, colorize_diff: bool = True) -> Dict[str, Any]:
        """
        Reverts the most recent file change on the undo stack.

        Returns:
            Dict containing:
                success: bool
                file_path: str
                action_undone: str
                summary: str
                diff: str (ANSI rendered diff)
                stats: str (+N -M lines)
                remaining_depth: int
        """
        if not self.stack:
            return {
                "success": False,
                "error": "Undo stack is empty",
                "summary": "No file changes in undo history",
                "remaining_depth": 0,
            }

        snapshot = self.stack.pop()
        target = Path(snapshot.file_path)

        if snapshot.existed_before:
            backup_path = Path(snapshot.backup_file_path) if snapshot.backup_file_path else None
            if not backup_path or not backup_path.exists():
                self._save_manifest()
                return {
                    "success": False,
                    "error": f"Snapshot backup missing: {backup_path}",
                    "summary": f"Could not restore {target.name}: backup file missing",
                    "remaining_depth": len(self.stack),
                }

            current_content = target.read_text(encoding="utf-8", errors="replace") if target.exists() else ""
            restored_content = backup_path.read_text(encoding="utf-8", errors="replace")

            # Restore file content
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(backup_path, target)

            # Clean up backup
            try:
                backup_path.unlink()
            except OSError:
                pass

            added, removed = DiffRenderer.get_diff_stats(current_content, restored_content)
            diff_text = DiffRenderer.render_diff(
                current_content, restored_content, file_path=target.name, colorize=colorize_diff
            )
            stats_badge = DiffRenderer.format_stats_badge(added, removed, colorize=colorize_diff)
            summary = f"Reverted changes to {target} (restored version from {snapshot.iso_time})"

            self._save_manifest()
            return {
                "success": True,
                "file_path": str(target),
                "action_undone": snapshot.action,
                "summary": summary,
                "diff": diff_text,
                "stats": stats_badge,
                "added": added,
                "removed": removed,
                "remaining_depth": len(self.stack),
            }
        else:
            # File was created by this operation; undo deletes it
            current_content = target.read_text(encoding="utf-8", errors="replace") if target.exists() else ""
            if target.exists():
                try:
                    target.unlink()
                except OSError as e:
                    self._save_manifest()
                    return {
                        "success": False,
                        "error": f"Failed to delete created file: {e}",
                        "remaining_depth": len(self.stack),
                    }

            added, removed = DiffRenderer.get_diff_stats(current_content, "")
            diff_text = DiffRenderer.render_diff(
                current_content, "", file_path=target.name, colorize=colorize_diff
            )
            stats_badge = DiffRenderer.format_stats_badge(added, removed, colorize=colorize_diff)
            summary = f"Deleted newly created file {target} (created by {snapshot.action} at {snapshot.iso_time})"

            self._save_manifest()
            return {
                "success": True,
                "file_path": str(target),
                "action_undone": f"delete_created_file ({snapshot.action})",
                "summary": summary,
                "diff": diff_text,
                "stats": stats_badge,
                "added": added,
                "removed": removed,
                "remaining_depth": len(self.stack),
            }

    # Compatibility alias
    def undo_last_change(self, colorize_diff: bool = True) -> Dict[str, Any]:
        return self.undo_last(colorize_diff=colorize_diff)

    def can_undo(self) -> bool:
        return len(self.stack) > 0

    def get_history(self) -> List[Dict[str, Any]]:
        return [s.to_dict() for s in self.stack]

    def clear(self) -> None:
        """Wipes the session stack and snapshot directory."""
        self.stack.clear()
        if self.session_dir.exists():
            shutil.rmtree(self.session_dir, ignore_errors=True)
        self._initialize_storage()


# ==============================================================================
# 4. REPO MAP BUILDER (Aider / aethos-palamedes Style Symbol Map)
# ==============================================================================

class RepoMapBuilder:
    """
    Constructs a compact repository symbol map by extracting classes, functions,
    interfaces, and type signatures across Python, JS/TS, Go, Rust, and C/C++.
    """

    EXCLUDED_DIRS: Set[str] = {
        ".git",
        "__pycache__",
        "node_modules",
        ".next",
        ".open-next",
        ".wrangler",
        ".turbo",
        ".vercel",
        ".expo",
        "coverage",
        "out",
        "android",
        "ios",
        ".venv",
        "venv",
        ".env",
        "env",
        ".tox",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "dist",
        "build",
        "target",
        "vendor",
        ".idea",
        ".vscode",
        ".cache",
    }

    SUPPORTED_EXTENSIONS: Set[str] = {
        ".py",
        ".js",
        ".jsx",
        ".ts",
        ".tsx",
        ".mjs",
        ".cjs",
        ".go",
        ".rs",
        ".c",
        ".cpp",
        ".h",
        ".hpp",
        ".kt",
        ".java",
        ".xml",
    }

    def __init__(self, root_dir: Union[str, Path] = ".") -> None:
        self.root_dir = Path(root_dir).resolve()

    def build_map(self, max_files: int = 20, max_tokens: int = 3000) -> str:
        return self.build_repo_map(self.root_dir, max_tokens=max_tokens)

    @classmethod
    def _parse_python_ast(cls, content: str) -> List[str]:
        """Extracts class hierarchies and function signatures from Python source via AST."""
        symbols: List[str] = []
        try:
            tree = ast.parse(content)
        except Exception:
            # Fallback regex for partial or broken syntax
            for line in content.splitlines():
                line_str = line.strip()
                if line_str.startswith("class ") or line_str.startswith("def "):
                    symbols.append(f"  {line_str.split(':')[0]}")
            return symbols

        for node in tree.body:
            if isinstance(node, ast.ClassDef):
                bases = [ast.unparse(b) for b in node.bases]
                base_str = f"({', '.join(bases)})" if bases else ""
                symbols.append(f"  class {node.name}{base_str}:")
                # Extract methods
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        prefix = "async def" if isinstance(item, ast.AsyncFunctionDef) else "def"
                        args_list: List[str] = []
                        for a in item.args.args:
                            arg_repr = a.arg
                            if a.annotation:
                                try:
                                    arg_repr += f": {ast.unparse(a.annotation)}"
                                except Exception:
                                    pass
                            args_list.append(arg_repr)
                        ret_repr = ""
                        if item.returns:
                            try:
                                ret_repr = f" -> {ast.unparse(item.returns)}"
                            except Exception:
                                pass
                        symbols.append(f"    {prefix} {item.name}({', '.join(args_list)}){ret_repr}")
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                prefix = "async def" if isinstance(node, ast.AsyncFunctionDef) else "def"
                args_list = []
                for a in node.args.args:
                    arg_repr = a.arg
                    if a.annotation:
                        try:
                            arg_repr += f": {ast.unparse(a.annotation)}"
                        except Exception:
                            pass
                    args_list.append(arg_repr)
                ret_repr = ""
                if node.returns:
                    try:
                        ret_repr = f" -> {ast.unparse(node.returns)}"
                    except Exception:
                        pass
                symbols.append(f"  {prefix} {node.name}({', '.join(args_list)}){ret_repr}")
        return symbols

    @classmethod
    def _parse_js_ts_symbols(cls, content: str) -> List[str]:
        """Extracts exported functions, classes, interfaces, and types using regex."""
        symbols: List[str] = []
        patterns = [
            (re.compile(r"^(?:export\s+)?class\s+([A-Za-z0-9_]+(?:\s+extends\s+[A-Za-z0-9_]+)?)", re.MULTILINE), "class"),
            (re.compile(r"^(?:export\s+)?interface\s+([A-Za-z0-9_]+)", re.MULTILINE), "interface"),
            (re.compile(r"^(?:export\s+)?type\s+([A-Za-z0-9_]+)", re.MULTILINE), "type"),
            (re.compile(r"^(?:export\s+)?(?:async\s+)?function\s+([A-Za-z0-9_]+)\s*\((.*?)\)", re.MULTILINE), "function"),
            (re.compile(r"^(?:export\s+)?const\s+([A-Za-z0-9_]+)\s*=\s*(?:async\s*)?\((.*?)\)\s*=>", re.MULTILINE), "arrow"),
        ]
        for pat, kind in patterns:
            for match in pat.finditer(content):
                if kind in ("class", "interface", "type"):
                    symbols.append(f"  {kind} {match.group(1)}")
                elif kind == "function":
                    symbols.append(f"  function {match.group(1)}({match.group(2).strip()})")
                elif kind == "arrow":
                    symbols.append(f"  const {match.group(1)} = ({match.group(2).strip()}) => ...")
        return symbols

    @classmethod
    def _parse_go_symbols(cls, content: str) -> List[str]:
        """Extracts Go structs, interfaces, and function signatures."""
        symbols: List[str] = []
        func_pat = re.compile(r"^func\s+(?:\((.*?)\)\s*)?([A-Za-z0-9_]+)\s*\((.*?)\)(?:\s*(.*?))?\{", re.MULTILINE)
        type_pat = re.compile(r"^type\s+([A-Za-z0-9_]+)\s+(struct|interface)", re.MULTILINE)

        for match in type_pat.finditer(content):
            symbols.append(f"  type {match.group(1)} {match.group(2)}")
        for match in func_pat.finditer(content):
            recv = f"({match.group(1)}) " if match.group(1) else ""
            ret = f" {match.group(4).strip()}" if match.group(4) else ""
            symbols.append(f"  func {recv}{match.group(2)}({match.group(3).strip()}){ret}")
        return symbols

    @classmethod
    def _parse_rust_symbols(cls, content: str) -> List[str]:
        """Extracts Rust structs, enums, traits, impls, and functions."""
        symbols: List[str] = []
        fn_pat = re.compile(r"^(?:pub\s+)?(?:async\s+)?fn\s+([A-Za-z0-9_]+)\s*(?:<.*?>)?\s*\((.*?)\)(?:\s*->\s*(.*?))?(?:\s*where.*?)?\{", re.MULTILINE)
        struct_pat = re.compile(r"^(?:pub\s+)?(?:struct|enum|trait)\s+([A-Za-z0-9_]+)", re.MULTILINE)
        impl_pat = re.compile(r"^impl(?:\s*<.*?>)?\s+(?:([A-Za-z0-9_]+)\s+for\s+)?([A-Za-z0-9_]+)", re.MULTILINE)

        for match in struct_pat.finditer(content):
            symbols.append(f"  {match.group(0).strip()}")
        for match in impl_pat.finditer(content):
            symbols.append(f"  {match.group(0).strip()}")
        for match in fn_pat.finditer(content):
            ret = f" -> {match.group(3).strip()}" if match.group(3) else ""
            symbols.append(f"  fn {match.group(1)}({match.group(2).strip()}){ret}")
        return symbols

    @classmethod
    def build_repo_map(
        cls,
        root_dir: Union[str, Path] = ".",
        max_tokens: int = 4000,
    ) -> str:
        """
        Scans a repository and produces a compact symbol map within the token budget.

        Args:
            root_dir: Directory path to scan.
            max_tokens: Maximum approximate token budget (~4 chars/token).

        Returns:
            Structured symbol map string.
        """
        root = Path(root_dir).resolve()
        if not root.exists() or not root.is_dir():
            return f"Error: Repository root '{root_dir}' does not exist or is not a directory."

        file_symbols: Dict[str, List[str]] = {}
        max_char_budget = max_tokens * 4

        for dirpath, dirnames, filenames in os.walk(root):
            # In-place directory exclusion
            dirnames[:] = [
                d for d in dirnames
                if d not in cls.EXCLUDED_DIRS and not d.startswith(".")
            ]

            for fname in sorted(filenames):
                fpath = Path(dirpath) / fname
                ext = fpath.suffix.lower()

                if ext not in cls.SUPPORTED_EXTENSIONS or fpath.is_symlink():
                    continue

                # Skip files larger than 500KB or binary files
                try:
                    if fpath.stat().st_size > 500 * 1024:
                        continue
                    sample = fpath.read_bytes()[:1024]
                    if b"\x00" in sample:
                        continue
                    content = fpath.read_text(encoding="utf-8", errors="replace")
                except Exception:
                    continue

                rel_path = str(fpath.relative_to(root))
                symbols: List[str] = []

                if ext == ".py":
                    symbols = cls._parse_python_ast(content)
                elif ext in (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"):
                    symbols = cls._parse_js_ts_symbols(content)
                elif ext == ".go":
                    symbols = cls._parse_go_symbols(content)
                elif ext == ".rs":
                    symbols = cls._parse_rust_symbols(content)
                elif ext in (".c", ".cpp", ".h", ".hpp"):
                    # Generic C signature extractor
                    for line in content.splitlines():
                        line_str = line.strip()
                        if line_str.startswith(("class ", "struct ", "typedef struct ")):
                            symbols.append(f"  {line_str.split('{')[0].strip()}")
                elif ext in (".kt", ".java"):
                    for line in content.splitlines():
                        line_str = line.strip()
                        if any(line_str.startswith(p) for p in ("class ", "data class ", "sealed class ", "object ", "interface ", "fun ", "private fun ", "suspend fun ", "public class ", "public interface ")):
                            symbols.append(f"  {line_str.split('{')[0].strip()}")
                elif ext == ".xml":
                    for line in content.splitlines():
                        line_str = line.strip()
                        if any(tag in line_str for tag in ("<manifest", "<application", "<activity", "<service", "<receiver", "<provider", "<uses-permission")):
                            symbols.append(f"  {line_str[:120]}")

                if symbols:
                    file_symbols[rel_path] = symbols

        # Assemble formatted map with budget awareness
        lines: List[str] = []
        current_len = 0
        truncated = False

        for fpath, syms in sorted(file_symbols.items()):
            header = f"{fpath}:"
            entry_lines = [header] + syms[:25]  # Cap symbols per file
            entry_text = "\n".join(entry_lines) + "\n"

            if current_len + len(entry_text) > max_char_budget:
                truncated = True
                break

            lines.append(entry_text)
            current_len += len(entry_text)

        result = "\n".join(lines).strip()
        if truncated:
            result += f"\n\n... [Symbol map truncated for context budget ({max_tokens} tokens). {len(file_symbols)} total files indexed]"

        return result if result else "(No code symbols detected in repository)"


# ==============================================================================
# 5. BUILT-IN AGENT TOOLS
# ==============================================================================

@dataclass
class ToolResult:
    """Standardized result returned by tool execution handlers."""
    tool_name: str
    success: bool
    output: str
    error: Optional[str] = None
    diff: Optional[str] = None
    stats: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tool": self.tool_name,
            "success": self.success,
            "output": self.output,
            "error": self.error,
            "diff": self.diff,
            "stats": self.stats,
            "metadata": self.metadata,
        }

    def format_for_model(self) -> str:
        """Produces clean XML-tagged output to feed into LLM conversation turns."""
        body = self.output if self.success else f"ERROR: {self.error or self.output}"
        if self.diff:
            body += f"\n\n[Diff Preview ({self.stats or ''})]:\n{self.diff}"
        return f"<tool_result name=\"{self.tool_name}\">\n{body}\n</tool_result>"


# ==============================================================================
# 6. AGENTIC SESSION & STEP EVENTS
# ==============================================================================

@dataclass
class AgenticStepEvent:
    """
    Real-time streaming event emitted during multi-step autonomous agent execution.
    Enables rich interactive TUI rendering and headless streaming pipelines.
    """
    event_type: str  # "thinking", "tool_start", "tool_diff", "tool_result", "permission_denied", "final_answer", "error"
    step: int
    content: Any = None
    tool_name: Optional[str] = None
    tool_args: Optional[Dict[str, Any]] = None
    diff: Optional[str] = None
    stats: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)


# ==============================================================================
# 7. CONTEXT COMPACTOR (/compact)
# ==============================================================================

def _is_tool_result_msg(msg: Dict[str, Any]) -> bool:
    """Return True if *msg* is a tool observation / tool-result turn."""
    role = str(msg.get("role", "")).lower()
    if role == "tool":
        return True
    if role == "user":
        c = str(msg.get("content", "")).lstrip()
        if c.startswith(("[TOOL_RESULT", "<tool_result")):
            return True
    return False


def _is_tool_call_msg(msg: Dict[str, Any]) -> bool:
    """Return True if *msg* is an assistant turn containing tool calls."""
    if str(msg.get("role", "")).lower() != "assistant":
        return False
    if msg.get("tool_calls"):
        return True
    c = str(msg.get("content", ""))
    return any(tag in c for tag in ("<tool_call>", "<tool-call>", "<function_call>"))


_TOOL_RESULT_HEADER_RE = re.compile(r"\[TOOL_RESULT tool=([^\]\n]+)\]\n")
_TOOL_RESULT_JSON_DECODER = json.JSONDecoder()

# Bulky payload fields that may be swapped for a 1-line pointer once stale. Every other key —
# notably compact metadata (success, error, exit_code, returncode, path, start_line, end_line,
# total_lines, action, host, url, command, count, reachable_ports, ports, interrupted, no_op) —
# is always preserved verbatim.
_DISPOSE_BULKY_KEYS = (
    "content", "stdout", "stderr", "output", "raw_html", "analysis",
    "results", "matches", "formatted_content",
)


def _iter_tool_result_blocks(content: str) -> Generator[Tuple[str, Dict[str, Any], int, int], None, None]:
    """
    Yield ``(tool_name, parsed_obj, json_start, json_end)`` for every
    ``[TOOL_RESULT tool=<name>]\\n<json>`` block in *content*.

    Uses ``raw_decode`` so trailing guard/warning text after the JSON never breaks parsing.
    Blocks whose payload is not a valid JSON object (e.g. hard-truncated output) are skipped.
    """
    pos = 0
    n = len(content)
    while pos < n:
        hdr = _TOOL_RESULT_HEADER_RE.search(content, pos)
        if not hdr:
            return
        j_start = hdr.end()
        while j_start < n and content[j_start] in " \t\r\n":
            j_start += 1
        try:
            obj, j_end = _TOOL_RESULT_JSON_DECODER.raw_decode(content, j_start)
        except ValueError:
            pos = hdr.end()
            continue
        if isinstance(obj, dict):
            yield hdr.group(1).strip(), obj, j_start, j_end
        pos = j_end


def _tool_result_locator(obj: Dict[str, Any]) -> str:
    """Build a short, single-line locator (path:range / url / host / command / query) for a tool result."""
    path = obj.get("path")
    if path:
        loc = str(path)
        start = obj.get("start_line")
        if start not in (None, ""):
            end = obj.get("end_line")
            loc += f":{start}-{end if end not in (None, '') else ''}"
    elif obj.get("url"):
        loc = str(obj["url"])
    elif obj.get("host"):
        loc = str(obj["host"])
    elif obj.get("command"):
        loc = str(obj["command"])[:60]
    elif obj.get("query"):
        loc = str(obj["query"])
    elif obj.get("pattern"):
        loc = str(obj["pattern"])
    else:
        return ""
    return " ".join(loc.split())[:160]


_SALIENT_LINE_RE = re.compile(
    r"(?:CVE-\d{4}-\d+|CWE-\d+|CANARY|VULN|SECRET|TOKEN|API_KEY|PASSWORD|FIXME|TODO|BUG|"
    r"SELECT\s+.+\s+FROM|INSERT\s+INTO|UPDATE\s+.+\s+SET|DELETE\s+FROM|ORDER\s+BY|"
    r"eval\(|exec\(|subprocess\.|os\.system|pickle\.loads|yaml\.load|"
    r"^\s*(?:\d+[:|]\s*)?(?:async\s+def|def|class)\s+\w+|"
    r"Traceback|Error:|Exception:|FAILED|PASSED)",
    re.IGNORECASE,
)


def _extract_salient_lines_before_dispose(val: str, max_lines: int = 6, max_chars: int = 360) -> str:
    """Extract high-signal code/security/error lines before disposing a bulky tool output."""
    if not isinstance(val, str) or not val:
        return ""
    hits: List[str] = []
    seen: Set[str] = set()
    for raw_ln in val.splitlines():
        ln = raw_ln.strip()
        if not ln or len(ln) > 220:
            continue
        if _SALIENT_LINE_RE.search(ln):
            norm = re.sub(r"^\d+[:|\s]+", "", ln).strip()
            if norm not in seen:
                seen.add(norm)
                hits.append(ln)
                if len(hits) >= max_lines:
                    break
    if not hits:
        return ""
    joined = " | ".join(hits)
    return joined[:max_chars]


def dispose_stale_tool_results(
    messages: List[Dict[str, Any]],
    keep_recent_turns: int = 6,
    max_body_chars: int = 480,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """
    Lightweight, LLM-free context hygiene: replace bulky payloads of *stale* tool results with
    1-line pointers (plus salient code/security landmarks) while keeping their compact metadata.

    - ``system`` messages and the last ``keep_recent_turns * 2`` dialogue messages are untouched.
    - Messages that already contain ``[disposed `` are skipped, and only blocks where a field was
      actually disposed are re-serialized, so repeated calls are fully idempotent.
    """
    stats: Dict[str, Any] = {"disposed_blocks": 0, "chars_saved": 0}
    dialogue_positions = [i for i, m in enumerate(messages) if m.get("role") != "system"]
    recent_len = max(0, keep_recent_turns) * 2
    stale_positions = set(dialogue_positions[: max(0, len(dialogue_positions) - recent_len)])
    if not stale_positions:
        return list(messages), stats

    new_messages: List[Dict[str, Any]] = []
    for i, msg in enumerate(messages):
        content = msg.get("content")
        if (
            i not in stale_positions
            or str(msg.get("role", "")).lower() not in ("user", "tool")
            or not isinstance(content, str)
            or "[TOOL_RESULT tool=" not in content
            or "[disposed " in content
        ):
            new_messages.append(msg)
            continue

        pieces: List[str] = []
        cursor = 0
        msg_disposed = 0
        for tool_name, obj, j_start, j_end in _iter_tool_result_blocks(content):
            locator = _tool_result_locator(obj) or "no locator"
            changed = False
            for key in _DISPOSE_BULKY_KEYS:
                val = obj.get(key)
                if val is None:
                    continue
                if isinstance(val, str):
                    orig_len = len(val)
                else:
                    try:
                        orig_len = len(json.dumps(val, ensure_ascii=False))
                    except (TypeError, ValueError):
                        orig_len = len(str(val))
                if orig_len <= max_body_chars:
                    continue
                salient = _extract_salient_lines_before_dispose(val) if isinstance(val, str) else ""
                salient_suffix = f" | salient: {salient}" if salient else ""
                obj[key] = f"[disposed {orig_len:,} chars from {tool_name} ({locator}){salient_suffix}; re-read if needed]"
                changed = True
            if changed:
                pieces.append(content[cursor:j_start])
                pieces.append(json.dumps(obj, ensure_ascii=False))
                cursor = j_end
                msg_disposed += 1

        if not msg_disposed:
            new_messages.append(msg)
            continue
        pieces.append(content[cursor:])
        new_content = "".join(pieces)
        stats["disposed_blocks"] += msg_disposed
        stats["chars_saved"] += max(0, len(content) - len(new_content))
        new_messages.append({**msg, "content": new_content})

    return new_messages, stats


def compact_context(
    messages: List[Dict[str, Any]],
    keep_recent_turns: int = 2,
    max_tokens: int = 3000,
    llm_summarizer: Optional[Callable[[str], str]] = None,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """
    Implements '/compact' by summarizing older conversational turns into a structured
    <commit_digest> (enhanced with semantic Verified Findings + Dead Ends memory when
    `llm_summarizer` is provided) while preserving recent turns and active workspace states.

    Guarantees:
    - Never orphans a <tool_call> from its [TOOL_RESULT]/<tool_result> pair.
    - Preserves original user goals across repeated compactions (Step 10..50).
    - Maintains strict user/assistant role alternation.
    """
    if len(messages) <= (keep_recent_turns * 2) + 1:
        return messages, {
            "compacted": False,
            "original_count": len(messages),
            "new_count": len(messages),
            "turns_reduced": 0,
            "reason": "Conversation history too short for compaction",
        }

    # Separate system message if present
    system_msgs: List[Dict[str, Any]] = []
    dialogue_msgs: List[Dict[str, Any]] = []

    for m in messages:
        if m.get("role") == "system":
            system_msgs.append(m)
        else:
            dialogue_msgs.append(m)

    recent_slice_len = keep_recent_turns * 2
    if len(dialogue_msgs) <= recent_slice_len:
        return messages, {
            "compacted": False,
            "original_count": len(messages),
            "new_count": len(messages),
            "turns_reduced": 0,
            "reason": "Not enough dialogue turns beyond recent retention window",
        }

    split_idx = len(dialogue_msgs) - recent_slice_len

    # Orphan-guard: never split right between an assistant <tool_call> (split_idx - 1)
    # and its corresponding user [TOOL_RESULT] / <tool_result> (split_idx).
    # Stepping back by -1 keeps the <tool_call> and its [TOOL_RESULT] together in recent_msgs!
    if 0 < split_idx < len(dialogue_msgs) and _is_tool_result_msg(dialogue_msgs[split_idx]):
        if split_idx - 1 > 0:
            split_idx -= 1
        elif split_idx + 1 < len(dialogue_msgs):
            split_idx += 1

    older_msgs = dialogue_msgs[:split_idx]
    recent_msgs = dialogue_msgs[split_idx:]

    # Extract active workspace mutations, files inspected, tools run, todos, and key directives
    modified_files: Set[str] = set()
    inspected_files: Set[str] = set()
    read_ranges: List[str] = []
    salient_landmarks: List[str] = []
    search_hits: List[str] = []
    dead_ends: List[str] = []
    commands_run: List[str] = []
    latest_todos: Optional[Any] = None
    user_goals: List[str] = []
    prev_goal_pat = re.compile(r"### Primary Directives & Tasks Completed:\n((?:- .+\n?)+)")
    prev_mod_pat = re.compile(r"### Active Files Modified & Created:\n((?:- `.+`\n?)+)")
    prev_cmd_pat = re.compile(r"### Key Shell Operations Executed:\n((?:- `\$ .+`\n?)+)")
    prev_dead_pat = re.compile(r"### Dead Ends / Failed Probes[^\n]*\n((?:- .+\n?)+)")

    def _add_dead_end(entry: str) -> None:
        entry = " ".join(entry.split())
        if entry and entry not in dead_ends:
            dead_ends.append(entry)

    try:
        from .tools import extract_tool_calls as _extract_tc
    except Exception:
        _extract_tc = None

    for idx_m, msg in enumerate(older_msgs):
        role = msg.get("role", "")
        content = str(msg.get("content", ""))

        # Carry forward state from any prior <commit_digest> so multi-wave compactions never lose initial goals
        if "<commit_digest" in content:
            m_goals = prev_goal_pat.search(content)
            if m_goals:
                for ln in m_goals.group(1).splitlines():
                    g = ln.strip().lstrip("- ").strip()
                    if g and g not in user_goals and not g.startswith("Multi-step autonomous"):
                        user_goals.append(g)
            m_mods = prev_mod_pat.search(content)
            if m_mods:
                for ln in m_mods.group(1).splitlines():
                    fm = ln.strip().lstrip("- ").strip("`").strip()
                    if fm:
                        modified_files.add(fm)
            m_cmds = prev_cmd_pat.search(content)
            if m_cmds:
                for ln in m_cmds.group(1).splitlines():
                    cm = ln.strip().lstrip("- ").strip("`").lstrip("$ ").strip()
                    if cm and cm not in commands_run:
                        commands_run.append(cm)
            m_dead = prev_dead_pat.search(content)
            if m_dead:
                for ln in m_dead.group(1).splitlines():
                    ln = ln.strip()
                    _add_dead_end(ln[2:] if ln.startswith("- ") else ln)

        if role == "user":
            stripped = content.strip()
            first_line = stripped.splitlines()[0] if stripped else ""
            if (
                first_line
                and not first_line.startswith(("<tool_result", "[TOOL_RESULT", "[Context Optimizer:"))
                and "<commit_digest" not in first_line
            ):
                goal_txt = first_line[:240]
                if goal_txt not in user_goals:
                    user_goals.append(goal_txt)

            # Extract compact ledger of [TOOL_RESULT ...] observations (read ranges, search hits, todos)
            if "[TOOL_RESULT" in content:
                for tr_name, tr_obj, _, _ in _iter_tool_result_blocks(content):
                    tr_tool = tr_name.lower()
                    # Dead-end ledger: failed probes / unreachable hosts the agent must not blindly retry
                    no_ports = (
                        tr_tool == "net_ops"
                        and tr_obj.get("action") == "tcp_health"
                        and tr_obj.get("reachable_ports") == []
                    )
                    if tr_obj.get("success") is False or no_ports:
                        target = _tool_result_locator(tr_obj)
                        if no_ports and tr_obj.get("success") is not False:
                            probed = tr_obj.get("ports")
                            err = f"no reachable ports (probed {probed})" if probed else "no reachable ports"
                        else:
                            rc = tr_obj.get("exit_code", tr_obj.get("returncode"))
                            err = str(
                                tr_obj.get("error")
                                or tr_obj.get("stderr")
                                or (f"exit_code={rc}" if rc is not None else "failed")
                            )
                        err = " ".join(err.split())
                        _add_dead_end(f"{tr_tool}({target}): {err[:90]}" if target else f"{tr_tool}: {err[:90]}")
                    if tr_tool in ("read_file", "cat", "view", "open_file") and tr_obj.get("success"):
                        p_r = str(tr_obj.get("path", ""))
                        s_r = tr_obj.get("start_line", 1)
                        e_r = tr_obj.get("end_line", "")
                        tot_r = tr_obj.get("total_lines", "")
                        entry_r = f"{p_r}:{s_r}-{e_r}/{tot_r}"
                        if p_r and entry_r not in read_ranges:
                            read_ranges.append(entry_r)
                        raw_c = str(tr_obj.get("content") or "")
                        if " | salient: " in raw_c:
                            sal_part = raw_c.split(" | salient: ", 1)[1].split("; re-read if needed]", 1)[0].strip()
                        else:
                            sal_part = _extract_salient_lines_before_dispose(raw_c, max_lines=4, max_chars=260)
                        if sal_part and not sal_part.startswith("1: def helper_"):
                            lm_entry = f"`{p_r}` -> `{sal_part}`"
                            if lm_entry not in salient_landmarks:
                                salient_landmarks.append(lm_entry)
                    elif tr_tool in ("search_text", "grep", "grep_search", "ripgrep", "rg") and tr_obj.get("success"):
                        pat_s = tr_obj.get("pattern", "")
                        cnt_s = tr_obj.get("count", len(tr_obj.get("matches") or []))
                        files_s = sorted({str(m.get("path", "")) for m in (tr_obj.get("matches") or []) if isinstance(m, dict) and m.get("path")})[:5]
                        hit_str = f"{pat_s!r} ({cnt_s} hits in {', '.join(files_s)})"
                        if hit_str not in search_hits:
                            search_hits.append(hit_str)
                    elif tr_tool in ("todowrite", "todo_write") and tr_obj.get("todos"):
                        latest_todos = tr_obj.get("todos")

        # Scan for ALL tool call formats (XML <tool_call>, markdown blocks, bare JSON)
        extracted_calls = _extract_tc(content) if _extract_tc is not None else []
        for tc in extracted_calls:
            tname = str(tc.get("name") or tc.get("tool") or "").strip().lower()
            targs = tc.get("arguments") or tc.get("args") or {}
            if not isinstance(targs, dict):
                targs = {}
            target_p = targs.get("path") or targs.get("file") or targs.get("file_path") or targs.get("directory")
            if tname in ("edit_file", "write_file", "apply_patch", "patch_file", "save_file", "create_file") and target_p:
                modified_files.add(str(target_p))
            elif tname in ("read_file", "search_text", "grep_search", "list_files", "glob_files", "ls", "cat", "rg") and target_p:
                inspected_files.add(str(target_p))
            elif tname in ("run_command", "run_shell", "bash", "sh", "exec"):
                cmd_val = targs.get("command") or targs.get("cmd")
                if cmd_val:
                    commands_run.append(str(cmd_val)[:80])
            elif tname in ("todowrite", "todo_write") and targs.get("todos"):
                latest_todos = targs.get("todos")

    # Build structured <commit_digest>
    timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
    digest_lines = [
        f"<commit_digest version=\"1.0\" timestamp=\"{timestamp}\" compacted_turns=\"{len(older_msgs)}\">",
        "## Summary of Prior Execution History",
        "### Primary Directives & Tasks Completed:",
    ]
    for goal in user_goals[:6]:
        digest_lines.append(f"- {goal}")
    if not user_goals:
        digest_lines.append("- Multi-step autonomous workspace investigation and engineering.")

    digest_lines.append("\n### Active Files Modified & Created:")
    if modified_files:
        for f in sorted(modified_files):
            digest_lines.append(f"- `{f}`")
    else:
        digest_lines.append("- (No file mutations recorded in compacted segment)")

    if inspected_files or read_ranges:
        digest_lines.append("\n### Files & Line Ranges Already Inspected (Do NOT re-read unnecessarily):")
        for rr in read_ranges[:24]:
            digest_lines.append(f"- `{rr}`")
        for f in sorted(inspected_files)[:16]:
            digest_lines.append(f"- `{f}`")

    if salient_landmarks:
        digest_lines.append("\n### Salient Code & Security Landmarks (Verbatim):")
        for slm in salient_landmarks[:12]:
            digest_lines.append(f"- {slm}")

    if search_hits:
        digest_lines.append("\n### Prior Search Hits:")
        for sh in search_hits[:10]:
            digest_lines.append(f"- {sh}")

    if dead_ends:
        digest_lines.append("\n### Dead Ends / Failed Probes (Do NOT repeat unchanged):")
        for de in dead_ends[-16:]:
            digest_lines.append(f"- {de}")

    if latest_todos and isinstance(latest_todos, list):
        digest_lines.append("\n### Current Mission Todo Checklist:")
        for td in latest_todos[:15]:
            if isinstance(td, dict):
                digest_lines.append(f"- [{td.get('status', 'pending')}] {td.get('id', '')}: {td.get('content', '')}")

    digest_lines.append("\n### Key Shell Operations Executed:")
    if commands_run:
        for cmd in commands_run[:8]:
            digest_lines.append(f"- `$ {cmd}`")
    else:
        digest_lines.append("- (None)")

    semantic_summary = ""
    if llm_summarizer is not None:
        try:
            transcript_chunks: List[str] = []
            used_c = 0
            for om in older_msgs:
                r_lbl = str(om.get("role") or "user").upper()
                oc = str(om.get("content") or "").strip()
                if not oc:
                    continue
                cap = 900 if oc.startswith("[TOOL_RESULT") else 2400
                piece = f"[{r_lbl}]: {oc[:cap]}"
                if used_c + len(piece) > 36000:
                    break
                transcript_chunks.append(piece)
                used_c += len(piece)
            if transcript_chunks:
                semantic_summary = str(llm_summarizer("\n\n".join(transcript_chunks)) or "").strip()
        except Exception:
            semantic_summary = ""

    if semantic_summary:
        digest_lines.append("\n### Semantic Working Memory (Verified Facts, Dead Ends & Next Hypotheses):")
        digest_lines.append(semantic_summary[:6000])

    digest_lines.append("\n### Memory State:")
    digest_lines.append("Execution state synchronized. Continuing agent loop with compressed prior history.")
    digest_lines.append("</commit_digest>")

    digest_text = "\n".join(digest_lines)

    compacted_messages: List[Dict[str, Any]] = []
    compacted_messages.extend(system_msgs)

    # Preserve strict user/assistant role alternation regardless of whether recent_msgs[0] is user or assistant
    first_recent_role = recent_msgs[0].get("role") if recent_msgs else "user"
    if first_recent_role == "assistant":
        # recent_msgs starts with assistant (e.g. <tool_call> paired with its following user [TOOL_RESULT])
        compacted_messages.append({
            "role": "user",
            "content": (
                "[Context Optimizer: Older conversation history compacted to preserve context memory.]\n"
                + digest_text
            ),
        })
    else:
        compacted_messages.append({
            "role": "user",
            "content": "[Context Optimizer: Older conversation history compacted to preserve context memory.]",
        })
        compacted_messages.append({
            "role": "assistant",
            "content": digest_text,
        })
    compacted_messages.extend(recent_msgs)

    turns_reduced = len(messages) - len(compacted_messages)
    stats = {
        "compacted": True,
        "original_count": len(messages),
        "new_count": len(compacted_messages),
        "turns_reduced": turns_reduced,
        "files_tracked": len(modified_files),
        "files_inspected": len(inspected_files),
        "commands_tracked": len(commands_run),
        "dead_ends_tracked": min(len(dead_ends), 16),
    }
    return compacted_messages, stats


# ==============================================================================
# 7.5 DETERMINISTIC TOOL LOOP GUARD & TURN-BOUNDARY CONTEXT HYGIENE
# ==============================================================================

class ToolLoopGuard:
    """
    Deterministic circuit breaker preventing runaway, repetitive, oscillating,
    or no-progress tool-calling loops across REPL, one-shot, AgenticSession,
    and subagent execution.

    Key properties:
    - Canonicalizes tool aliases and normalized JSON arguments.
    - Mutation-aware: a successful write_file/edit_file/undo_last resets
      inspection/verification repeat counters (so legitimate edit -> pytest ->
      edit -> pytest cycles never false-trigger!).
    - Graduated response:
        * 'allow' : execute normally
        * 'warn'  : execute with a concise nudge not to repeat unchanged calls
        * 'skip'  : do NOT re-execute; return a synthetic circuit-breaker observation
        * 'abort' : hard-break the agentic loop and request a clean final summary
    - Assistant-repeat detection: breaks immediately if the model emits identical
      or >92% similar responses consecutively (preventing attention-lock loops).
    """

    _CANONICAL_MAP: Dict[str, str] = {
        "cat": "read_file",
        "view": "read_file",
        "open_file": "read_file",
        "save_file": "write_file",
        "create_file": "write_file",
        "apply_patch": "edit_file",
        "patch_file": "edit_file",
        "replace_in_file": "edit_file",
        "str_replace": "edit_file",
        "run_command": "run_shell",
        "bash": "run_shell",
        "sh": "run_shell",
        "exec": "run_shell",
        "terminal": "run_shell",
        "ls": "list_files",
        "dir": "list_files",
        "list_dir": "list_files",
        "glob_files": "list_files",
        "find_files": "list_files",
        "glob": "list_files",
        "grep": "search_text",
        "grep_search": "search_text",
        "ripgrep": "search_text",
        "rg": "search_text",
        "search_code": "search_text",
        "search": "search_text",
        "undo": "undo_last",
        "undo_last_change": "undo_last",
    }

    _MUTATION_TOOLS: Set[str] = {"write_file", "edit_file", "undo_last"}
    _RESET_ON_MUTATION: Set[str] = {"run_shell", "read_file", "list_files", "search_text", "repo_map"}
    _SINGLE_SHOT_DELEGATION_TOOLS: Set[str] = {
        "swarm",
        "manage_swarm",
        "invoke_subagent",
        "subagent",
        "spawn_subagent",
        "delegate",
        "consult_aethos_sovereign",
        "aethos-sovereign",
        "ask_aethos_sovereign",
        "cloud_oracle",
        "consult_aethos_palamedes",
        "ask_aethos_palamedes",
        "aethos-palamedes",
        "aethos-palamedes",
        "dispatch_aethos_palamedes",
        "consult_aethos_palamedes",
        "ask_aethos_palamedes",
        "aethos-palamedes",
        "aethos-palamedes",
        "dispatch_aethos_palamedes",
    }
    _SWARM_POLL_TOOLS: Set[str] = {
        "read_board",
        "board_read",
        "swarm_board",
        "manage_subagents",
        "list_subagents",
        "post_message",
        "board_post",
        "swarm_post",
    }

    def __init__(
        self,
        max_identical_calls: int = 2,
        max_consecutive_errors: int = 3,
        max_blocked_steps: int = 2,
        max_failed_steps: int = 4,
        max_assistant_repeats: int = 1,
    ) -> None:
        self.max_identical_calls = max(2, int(max_identical_calls))
        self.max_consecutive_errors = max(2, int(max_consecutive_errors))
        self.max_blocked_steps = max(1, int(max_blocked_steps))
        self.max_failed_steps = max(2, int(max_failed_steps))
        self.max_assistant_repeats = max(1, int(max_assistant_repeats))

        self._sig_counts: Dict[str, int] = {}
        self._recent_sigs: List[str] = []
        self._last_err_sig: str = ""
        self._consecutive_same_err: int = 0
        self._consecutive_failed_steps: int = 0
        self._blocked_steps: int = 0
        self._last_assistant_norm: str = ""
        self._assistant_repeat_streak: int = 0
        self._seen_assistant_hashes: Dict[str, int] = {}
        self._swarm_poll_streak: int = 0

    @classmethod
    def canonical_tool(cls, tool_name: str) -> str:
        raw = str(tool_name or "").strip().lower()
        return cls._CANONICAL_MAP.get(raw, raw)

    @classmethod
    def make_signature(cls, tool_name: str, tool_args: Any) -> str:
        canon = cls.canonical_tool(tool_name)
        try:
            args_norm = json.dumps(tool_args if isinstance(tool_args, dict) else {}, sort_keys=True, ensure_ascii=False)
        except Exception:
            args_norm = str(tool_args)
        return f"{canon}:{args_norm}"

    def on_mutation_success(self) -> None:
        """Reset verification/read repeat counters after a real file change succeeded."""
        last_sig_repeated = (
            bool(self._recent_sigs)
            and self._sig_counts.get(self._recent_sigs[-1], 0) > 1
        )
        to_remove = [
            sig for sig in self._sig_counts
            if sig.split(":", 1)[0] in self._RESET_ON_MUTATION
        ]
        for sig in to_remove:
            self._sig_counts.pop(sig, None)
        self._recent_sigs.clear()
        self._consecutive_failed_steps = 0
        self._consecutive_same_err = 0
        self._last_err_sig = ""
        self._blocked_steps = 0
        # A real workspace file mutation makes re-emitting the same verify/test call legitimate
        if not last_sig_repeated:
            self._seen_assistant_hashes.clear()
        self._last_assistant_norm = ""
        self._assistant_repeat_streak = 0

    def _detect_oscillation(self) -> Optional[str]:
        """Detect 2-cycle (A,B,A,B) or 3-cycle (A,B,C,A,B,C) call oscillations with no intervening mutation."""
        n = len(self._recent_sigs)
        if n >= 4:
            a, b, c, d = self._recent_sigs[-4:]
            if a == c and b == d and a != b:
                return f"Oscillating 2-step loop detected ({a.split(':', 1)[0]} <-> {b.split(':', 1)[0]})"
        if n >= 6:
            if self._recent_sigs[-6:-3] == self._recent_sigs[-3:] and len(set(self._recent_sigs[-3:])) > 1:
                return "Oscillating 3-step tool loop detected"
        return None

    def check_call(self, tool_name: str, tool_args: Any) -> Tuple[str, str]:
        """Evaluate whether a tool call should proceed, warn, skip, or abort."""
        sig = self.make_signature(tool_name, tool_args)
        canon = sig.split(":", 1)[0]
        prev_count = self._sig_counts.get(sig, 0)
        new_count = prev_count + 1
        self._sig_counts[sig] = new_count
        self._recent_sigs.append(sig)
        if len(self._recent_sigs) > 12:
            self._recent_sigs.pop(0)

        osc = self._detect_oscillation()
        if osc:
            if self._blocked_steps + 1 >= self.max_blocked_steps:
                return "abort", f"[LOOP_CIRCUIT_BREAKER]: {osc} persisted. Stopping tool loop."
            return "skip", (
                f"[LOOP_CIRCUIT_BREAKER]: {osc} without workspace changes. "
                "Call skipped. Take a different action or provide your concise final answer now."
            )

        # Prevent swarm/board/subagent polling loops: swarm and invoke_subagent complete synchronously!
        is_swarm_status_poll = canon in ("swarm", "manage_swarm") and isinstance(tool_args, dict) and str(tool_args.get("action") or "status").strip().lower() in ("status", "models")
        if canon in self._SWARM_POLL_TOOLS or is_swarm_status_poll:
            self._swarm_poll_streak += 1
            if self._swarm_poll_streak >= 3:
                return "abort", (
                    "[LOOP_CIRCUIT_BREAKER]: Repeated swarm/board status polling detected. "
                    "All swarm workers and subagents execute synchronously and have ALREADY finished. Stopping loop."
                )
            if self._swarm_poll_streak == 2:
                return "skip", (
                    "[LOOP_CIRCUIT_BREAKER]: Skipped redundant swarm/board status poll. "
                    "Swarm workers execute synchronously and have ALREADY finished — synthesize their findings for the user now."
                )
        else:
            self._swarm_poll_streak = 0

        # Synchronous delegation tools and identical write_file/edit_file mutations must never be called twice with identical args
        effective_max_identical = 1 if (canon in self._SINGLE_SHOT_DELEGATION_TOOLS or canon in ("write_file", "edit_file")) else self.max_identical_calls

        if new_count > effective_max_identical:
            if self._blocked_steps + 1 >= self.max_blocked_steps or new_count >= effective_max_identical + 2:
                return "abort", (
                    f"[LOOP_CIRCUIT_BREAKER]: Repeated identical '{canon}' call {new_count}x with no intervening file edits. "
                    "Stopping tool loop."
                )
            return "skip", (
                f"[LOOP_CIRCUIT_BREAKER]: Skipped duplicate '{canon}' call (already executed {prev_count}x with unchanged workspace state). "
                "Its complete output is already in your context — do NOT repeat it; deliver your final answer or take a different action now."
            )

        if new_count == self.max_identical_calls and canon in self._RESET_ON_MUTATION:
            return "warn", (
                f"[LOOP_GUARD_HINT]: '{canon}' with these exact arguments already ran in unchanged workspace state. "
                "Next duplicate call will be blocked."
            )

        return "allow", ""

    def record_outcome(
        self,
        tool_name: str,
        tool_args: Any,
        success: bool,
        error: str = "",
        is_no_op: bool = False,
    ) -> Optional[str]:
        """Record execution outcome and return an abort reason if identical errors repeat."""
        canon = self.canonical_tool(tool_name)
        err_str = str(error or "")
        if is_no_op or "DUPLICATE_WRITE_BLOCKED" in err_str or "already_up_to_date" in err_str:
            success = False
            if not error:
                error = "no_op_duplicate_mutation"
        if success:
            self._consecutive_same_err = 0
            self._last_err_sig = ""
            if canon in self._MUTATION_TOOLS:
                self.on_mutation_success()
            return None

        err_norm = " ".join(str(error or "failed").strip().split())[:140]
        err_sig = f"{canon}:{err_norm}"
        if err_sig == self._last_err_sig:
            self._consecutive_same_err += 1
        else:
            self._last_err_sig = err_sig
            self._consecutive_same_err = 1

        if self._consecutive_same_err >= self.max_consecutive_errors:
            return (
                f"[LOOP_CIRCUIT_BREAKER]: '{canon}' failed {self._consecutive_same_err} consecutive times "
                f"with the same error ({err_norm[:90]}). Stopping loop."
            )
        return None

    def record_step_summary(self, *, all_blocked: bool, had_success: bool, had_mutation: bool) -> Optional[str]:
        """Update per-step progress counters and return an abort reason if stuck."""
        if all_blocked:
            self._blocked_steps += 1
            if self._blocked_steps >= self.max_blocked_steps:
                return "[LOOP_CIRCUIT_BREAKER]: Multiple consecutive steps consisted solely of blocked duplicate tool calls."
            return None

        if had_mutation:
            self._consecutive_failed_steps = 0
            self._blocked_steps = 0
            return None

        if had_success:
            self._consecutive_failed_steps = 0
            return None

        self._consecutive_failed_steps += 1
        if self._consecutive_failed_steps >= self.max_failed_steps:
            return (
                f"[LOOP_CIRCUIT_BREAKER]: {self._consecutive_failed_steps} consecutive tool steps failed "
                "with zero workspace progress."
            )
        return None

    def check_assistant_repeat(self, content: str) -> Tuple[bool, str]:
        """Detect true consecutive verbatim runaway repetition without killing long multi-step reasoning."""
        norm = " ".join(str(content or "").strip().split())
        if len(norm) < 48:
            return False, ""
        has_tool_block = "<tool_call" in norm.lower() or "<function=" in norm.lower() or '"tool"' in norm or '"arguments"' in norm
        digest = hashlib.sha256(norm.encode("utf-8", errors="ignore")).hexdigest()[:16]
        seen = self._seen_assistant_hashes.get(digest, 0) + 1
        self._seen_assistant_hashes[digest] = seen

        similar = False
        if self._last_assistant_norm:
            if norm == self._last_assistant_norm:
                similar = True
            elif (
                not has_tool_block
                and len(norm) <= 300
                and abs(len(norm) - len(self._last_assistant_norm)) <= 30
            ):
                ratio = difflib.SequenceMatcher(None, norm, self._last_assistant_norm).ratio()
                if ratio >= 0.96:
                    similar = True

        self._last_assistant_norm = norm
        if similar:
            self._assistant_repeat_streak += 1
        else:
            self._assistant_repeat_streak = 0

        low_norm = norm.lower()
        is_verbatim_read_stuck = has_tool_block and "read_file" in low_norm and norm == self._last_assistant_norm and similar
        is_active_work_tool = has_tool_block and not is_verbatim_read_stuck
        repeat_limit = max(12, self.max_assistant_repeats) if is_active_work_tool else self.max_assistant_repeats
        if self._assistant_repeat_streak >= repeat_limit or seen >= max(16, repeat_limit + 4):
            return True, "Identical/near-identical assistant response repeated consecutively; halting loop."
        return False, ""


def collapse_completed_turn_history(
    history: List[Dict[str, str]],
    turn_start_idx: int,
    user_prompt: str,
    final_answer: str,
    tool_actions: Optional[List[str]] = None,
) -> List[Dict[str, str]]:
    """
    Collapse a completed (or aborted) multi-step tool-calling turn in REPL history
    into a clean 2-message (user, assistant) pair with a compact verified action ledger.

    Prevents massive intermediate [TOOL_RESULT] dumps and failed/looping steps from
    polluting subsequent user turns or causing autoregressive repeat-lock on Turn 2+.
    """
    if turn_start_idx < 0 or turn_start_idx > len(history):
        return history
    added_count = len(history) - turn_start_idx
    if added_count <= 2 and not tool_actions:
        return history

    prefix = list(history[:turn_start_idx])
    clean_user = (user_prompt or "").strip()
    clean_final = (final_answer or "").strip()

    # Strip any raw <tool_call> blocks from stored summary answer so Turn 2 doesn't mimic old tool blobs
    clean_final_prose = re.sub(
        r"<(?:tool_call|tool-call|function_call)>.*?</(?:tool_call|tool-call|function_call)>",
        "",
        clean_final,
        flags=re.DOTALL | re.IGNORECASE,
    ).strip()

    ledger_lines: List[str] = []
    if tool_actions:
        dedup_actions: List[str] = []
        for act in tool_actions:
            if not dedup_actions or dedup_actions[-1] != act:
                dedup_actions.append(act)
        ledger_lines.append("[Completed turn actions: " + "; ".join(dedup_actions[-25:]) + "]")

    if clean_final_prose:
        if len(clean_final_prose) > 12000:
            clean_final_prose = clean_final_prose[:12000] + "\n...[trimmed]"
        ledger_lines.append(clean_final_prose)
    elif not ledger_lines:
        ledger_lines.append("[Turn completed]")

    collapsed_assistant = "\n".join(ledger_lines).strip()

    if clean_user:
        if prefix and prefix[-1].get("role") == "user":
            prefix[-1] = {"role": "user", "content": str(prefix[-1].get("content", "")) + "\n\n" + clean_user}
        else:
            prefix.append({"role": "user", "content": clean_user})
        prefix.append({"role": "assistant", "content": collapsed_assistant})
    return prefix


# ==============================================================================
# 8. AUTONOMOUS AGENTIC ENGINE & SESSION COORDINATOR
# ==============================================================================

class AgenticEngine:
    """
    Commercial-Grade Autonomous Agentic Coding & Tool-Execution Engine.

    Unifies PermissionGate, UndoManager, DiffRenderer, RepoMapBuilder,
    Tool Execution, and AgenticSession.
    """

    DEFAULT_SYSTEM_PROMPT = """You are an Autonomous Agentic Coding & Engineering Engine (Grade: AETHOS / Codex / aethos-palamedes).
You have direct access to tools to inspect, edit, build, and verify the codebase.

AVAILABLE TOOLS:
1. read_file(path, start_line=1, end_line=200): Read file content with line numbers.
2. edit_file(path, target, replacement): Surgically replace exact target block with replacement.
3. write_file(path, content): Create or overwrite file with content.
4. run_command(command, timeout=30): Execute shell command safely and capture output.
5. grep_search(pattern, path="."): Search files for regex or text pattern.
6. glob_files(pattern, path="."): Discover files matching glob pattern.
7. repo_map(path="."): Build compact repository symbol map (AST / classes / functions).

TOOL CALL FORMAT:
Output tool invocations using structured tags:
<tool_call>
{
  "name": "tool_name",
  "arguments": {
    "arg1": "value1"
  }
}
</tool_call>

OPERATIONAL DIRECTIVES:
- Explore first: Use repo_map, grep_search, and read_file to inspect before editing.
- Surgical precision: Keep edits minimal and exact; verify whitespace and indentation.
- Verify work: Run tests or validation commands via run_command after modifying code.
- Explain reasoning: Use <thinking>...</thinking> for internal analysis before tool calls.
- When done, provide a clear, concise final summary without any remaining tool calls.
"""

    def __init__(
        self,
        working_dir: Union[str, Path] = ".",
        permission_mode: Union[str, PermissionMode] = PermissionMode.ASK,
        session_id: Optional[str] = None,
        confirm_callback: Optional[Callable[[str, Dict[str, Any], str], bool]] = None,
    ):
        self.working_dir: Path = Path(working_dir).resolve()
        self.session_id: str = session_id or uuid.uuid4().hex[:12]
        self.permission_gate = PermissionGate(mode=permission_mode, confirm_callback=confirm_callback)
        self.undo_manager = UndoManager(session_id=self.session_id)
        self.diff_renderer = DiffRenderer()

    # --------------------------------------------------------------------------
    # Built-in Tool Implementations
    # --------------------------------------------------------------------------

    def read_file(self, path: str, start_line: int = 1, end_line: int = 200) -> ToolResult:
        """Reads a file with 1-indexed line numbers and line range slicing."""
        target = (self.working_dir / path).resolve()
        if not target.exists():
            return ToolResult(
                tool_name="read_file",
                success=False,
                output="",
                error=f"File not found: {path}",
            )
        if target.is_dir():
            return ToolResult(
                tool_name="read_file",
                success=False,
                output="",
                error=f"Target is a directory: {path}",
            )

        try:
            content = target.read_text(encoding="utf-8", errors="replace")
            lines = content.splitlines()
            total_lines = len(lines)

            start = max(1, int(start_line))
            end = min(total_lines, max(start, int(end_line))) if total_lines > 0 else 0

            slice_lines = lines[start - 1 : end]
            numbered = [f"{start + i:5d} | {l}" for i, l in enumerate(slice_lines)]
            output = f"[{path} (lines {start}-{end} of {total_lines})]\n" + "\n".join(numbered)

            return ToolResult(
                tool_name="read_file",
                success=True,
                output=output,
                metadata={"total_lines": total_lines, "start": start, "end": end},
            )
        except Exception as e:
            return ToolResult(
                tool_name="read_file",
                success=False,
                output="",
                error=f"Failed to read file: {e}",
            )

    def edit_file(self, path: str, target: str, replacement: str) -> ToolResult:
        """Surgically replaces target text in a file with undo snapshot and unified diff."""
        file_path = (self.working_dir / path).resolve()
        if not file_path.exists():
            return ToolResult(
                tool_name="edit_file",
                success=False,
                output="",
                error=f"Cannot edit non-existent file: {path}",
            )

        try:
            original_content = file_path.read_text(encoding="utf-8", errors="replace")
            if target not in original_content:
                # Provide helpful mismatch diagnostics
                return ToolResult(
                    tool_name="edit_file",
                    success=False,
                    output="",
                    error=f"Target string not found in {path}. Check whitespace, indentation, and line breaks.",
                )

            # Save snapshot before mutating
            self.undo_manager.snapshot_before_change(file_path, action="edit_file")

            # Apply surgical replacement (first match)
            new_content = original_content.replace(target, replacement, 1)
            file_path.write_text(new_content, encoding="utf-8")

            added, removed = DiffRenderer.get_diff_stats(original_content, new_content)
            diff_text = DiffRenderer.render_diff(
                original_content, new_content, file_path=path, colorize=True
            )
            stats = DiffRenderer.format_stats_badge(added, removed, colorize=True)

            return ToolResult(
                tool_name="edit_file",
                success=True,
                output=f"Successfully edited {path} ({stats})",
                diff=diff_text,
                stats=stats,
                metadata={"added": added, "removed": removed, "path": path},
            )
        except Exception as e:
            return ToolResult(
                tool_name="edit_file",
                success=False,
                output="",
                error=f"Edit failed on {path}: {e}",
            )

    def write_file(self, path: str, content: str) -> ToolResult:
        """Creates or overwrites a file with undo snapshot and unified diff."""
        file_path = (self.working_dir / path).resolve()
        try:
            old_content = ""
            if file_path.exists() and file_path.is_file():
                old_content = file_path.read_text(encoding="utf-8", errors="replace")

            # Snapshot before write
            self.undo_manager.snapshot_before_change(file_path, action="write_file")

            file_path.parent.mkdir(parents=True, exist_ok=True)
            file_path.write_text(content, encoding="utf-8")

            added, removed = DiffRenderer.get_diff_stats(old_content, content)
            diff_text = DiffRenderer.render_diff(
                old_content, content, file_path=path, colorize=True
            )
            stats = DiffRenderer.format_stats_badge(added, removed, colorize=True)

            return ToolResult(
                tool_name="write_file",
                success=True,
                output=f"Successfully wrote {len(content)} bytes to {path} ({stats})",
                diff=diff_text,
                stats=stats,
                metadata={"added": added, "removed": removed, "bytes": len(content)},
            )
        except Exception as e:
            return ToolResult(
                tool_name="write_file",
                success=False,
                output="",
                error=f"Write failed on {path}: {e}",
            )

    def run_command(self, command: str, timeout: int = 30) -> ToolResult:
        """Executes a shell command safely with timeout guard and clean output capture."""
        try:
            proc = subprocess.run(
                command,
                shell=True,
                cwd=str(self.working_dir),
                capture_output=True,
                text=True,
                timeout=timeout,
            )

            stdout = proc.stdout.strip()
            stderr = proc.stderr.strip()
            exit_code = proc.returncode

            combined: List[str] = []
            if stdout:
                combined.append(stdout)
            if stderr:
                combined.append(f"[STDERR]\n{stderr}")
            output = "\n".join(combined) if combined else "(Command executed with no output)"

            # Cap output to prevent context flooding
            if len(output) > 25000:
                output = output[:25000] + "\n... [Output truncated at 25,000 characters]"

            success = (exit_code == 0)
            return ToolResult(
                tool_name="run_command",
                success=success,
                output=output,
                error=None if success else f"Command exited with code {exit_code}",
                metadata={"exit_code": exit_code, "command": command},
            )
        except subprocess.TimeoutExpired:
            return ToolResult(
                tool_name="run_command",
                success=False,
                output="",
                error=f"Command timed out after {timeout} seconds: {command}",
                metadata={"command": command, "timeout": timeout},
            )
        except Exception as e:
            return ToolResult(
                tool_name="run_command",
                success=False,
                output="",
                error=f"Execution error: {e}",
                metadata={"command": command},
            )

    def grep_search(self, pattern: str, path: str = ".") -> ToolResult:
        """Searches files for regex or text pattern using ripgrep or Python regex fallback."""
        search_root = (self.working_dir / path).resolve()
        if not search_root.exists():
            return ToolResult(
                tool_name="grep_search",
                success=False,
                output="",
                error=f"Search path does not exist: {path}",
            )

        # Check for system ripgrep
        if shutil.which("rg"):
            try:
                cmd = [
                    "rg",
                    "-n",
                    "--no-heading",
                    "--max-count",
                    "100",
                    "--color=never",
                    "-e",
                    pattern,
                    str(search_root),
                ]
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
                matches = proc.stdout.strip()
                if not matches and proc.returncode != 0 and proc.stderr:
                    # Fallback to python
                    pass
                else:
                    count = len(matches.splitlines()) if matches else 0
                    output = matches if matches else "(No matches found)"
                    return ToolResult(
                        tool_name="grep_search",
                        success=True,
                        output=output,
                        metadata={"count": count, "engine": "ripgrep"},
                    )
            except Exception:
                pass

        # Python regex search fallback
        try:
            regex = re.compile(pattern)
            matched_lines: List[str] = []
            for dirpath, dirnames, filenames in os.walk(search_root):
                dirnames[:] = [
                    d for d in dirnames
                    if d not in RepoMapBuilder.EXCLUDED_DIRS and not d.startswith(".")
                ]
                for fname in filenames:
                    fpath = Path(dirpath) / fname
                    if fpath.suffix.lower() not in RepoMapBuilder.SUPPORTED_EXTENSIONS:
                        continue
                    try:
                        content = fpath.read_text(encoding="utf-8", errors="replace")
                        for i, line in enumerate(content.splitlines(), start=1):
                            if regex.search(line):
                                rel = fpath.relative_to(self.working_dir)
                                matched_lines.append(f"{rel}:{i}: {line.strip()}")
                                if len(matched_lines) >= 100:
                                    break
                    except Exception:
                        continue
                if len(matched_lines) >= 100:
                    break

            output = "\n".join(matched_lines) if matched_lines else "(No matches found)"
            return ToolResult(
                tool_name="grep_search",
                success=True,
                output=output,
                metadata={"count": len(matched_lines), "engine": "python_regex"},
            )
        except Exception as e:
            return ToolResult(
                tool_name="grep_search",
                success=False,
                output="",
                error=f"Grep search error: {e}",
            )

    def glob_files(self, pattern: str, path: str = ".") -> ToolResult:
        """Discovers files matching glob pattern, respecting exclusion rules."""
        search_root = (self.working_dir / path).resolve()
        if not search_root.exists():
            return ToolResult(
                tool_name="glob_files",
                success=False,
                output="",
                error=f"Path not found: {path}",
            )

        try:
            found: List[str] = []
            for p in search_root.glob(pattern):
                # Skip excluded directories
                parts = p.parts
                if any(ex in parts for ex in RepoMapBuilder.EXCLUDED_DIRS):
                    continue
                try:
                    rel = p.relative_to(self.working_dir)
                    found.append(str(rel) + ("/" if p.is_dir() else ""))
                except Exception:
                    found.append(str(p))
                if len(found) >= 200:
                    break

            found.sort()
            output = "\n".join(found) if found else "(No matching files found)"
            return ToolResult(
                tool_name="glob_files",
                success=True,
                output=output,
                metadata={"count": len(found)},
            )
        except Exception as e:
            return ToolResult(
                tool_name="glob_files",
                success=False,
                output="",
                error=f"Glob error: {e}",
            )

    def repo_map(self, path: str = ".") -> ToolResult:
        """Generates compact symbol map for the repository."""
        target = (self.working_dir / path).resolve()
        map_text = RepoMapBuilder.build_repo_map(target, max_tokens=4000)
        return ToolResult(
            tool_name="repo_map",
            success=True,
            output=map_text,
            metadata={"path": str(target)},
        )

    # --------------------------------------------------------------------------
    # Central Tool Execution Dispatcher
    # --------------------------------------------------------------------------

    def execute_tool(self, name: str, args: Dict[str, Any]) -> ToolResult:
        """
        Executes a named tool through PermissionGate validation.

        Args:
            name: Tool name ('read_file', 'edit_file', 'write_file', 'run_command', etc.)
            args: Parameter dictionary for the tool.

        Returns:
            ToolResult containing execution status, output, diff, and metadata.
        """
        # 1. Check permissions
        allowed, reason = self.permission_gate.check_permission(name, args)
        if not allowed:
            return ToolResult(
                tool_name=name,
                success=False,
                output="",
                error=f"Permission denied: {reason}",
            )

        # 2. Dispatch to implementation
        handler_map = {
            "read_file": lambda: self.read_file(
                path=args.get("path", ""),
                start_line=args.get("start_line", 1),
                end_line=args.get("end_line", 200),
            ),
            "edit_file": lambda: self.edit_file(
                path=args.get("path", ""),
                target=args.get("target", ""),
                replacement=args.get("replacement", ""),
            ),
            "write_file": lambda: self.write_file(
                path=args.get("path", ""),
                content=args.get("content", ""),
            ),
            "run_command": lambda: self.run_command(
                command=args.get("command", ""),
                timeout=int(args.get("timeout", 30)),
            ),
            "grep_search": lambda: self.grep_search(
                pattern=args.get("pattern", ""),
                path=args.get("path", "."),
            ),
            "glob_files": lambda: self.glob_files(
                pattern=args.get("pattern", "*"),
                path=args.get("path", "."),
            ),
            "repo_map": lambda: self.repo_map(
                path=args.get("path", "."),
            ),
            "run_shell": lambda: self.run_command(
                command=args.get("command", ""),
                timeout=int(args.get("timeout", 30)),
            ),
            "search_text": lambda: self.grep_search(
                pattern=args.get("pattern", args.get("query", "")),
                path=args.get("path", args.get("directory", ".")),
            ),
            "list_files": lambda: self.glob_files(
                pattern=args.get("pattern", "*"),
                path=args.get("path", args.get("directory", ".")),
            ),
        }

        handler = handler_map.get(name)
        if not handler:
            return ToolResult(
                tool_name=name,
                success=False,
                output="",
                error=f"Unknown tool: '{name}'. Supported tools: {list(handler_map.keys())}",
            )

        try:
            return handler()
        except Exception as e:
            return ToolResult(
                tool_name=name,
                success=False,
                output="",
                error=f"Unexpected error executing tool '{name}': {e}",
            )

    # --------------------------------------------------------------------------
    # Undo / Rollback
    # --------------------------------------------------------------------------

    def undo_last(self) -> Dict[str, Any]:
        """Reverts the last file modification made by the engine."""
        return self.undo_manager.undo_last()

    def undo_last_change(self) -> Dict[str, Any]:
        """Compatibility alias for undo_last."""
        return self.undo_last()

    def parse_tool_calls(self, text: Union[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Extracts structured tool calls from raw model text or dict response."""
        session = self.create_session()
        return session.parse_tool_calls(text)

    # --------------------------------------------------------------------------
    # Session Factory
    # --------------------------------------------------------------------------

    def create_session(
        self,
        system_prompt: Optional[str] = None,
        session_id: Optional[str] = None,
    ) -> "AgenticSession":
        """Instantiates an interactive or headless multi-step agent session."""
        return AgenticSession(
            engine=self,
            system_prompt=system_prompt or self.DEFAULT_SYSTEM_PROMPT,
            session_id=session_id or self.session_id,
        )


# ==============================================================================
# 9. AGENTIC SESSION (Multi-Step Event-Streaming Loop)
# ==============================================================================

class AgenticSession:
    """
    Manages a multi-turn conversation and executes autonomous agentic loops.

    Features:
    - Structured tool call parsing: <tool_call> JSON, ```json, and standard schemas.
    - Yields step events: thinking, tool_start, tool_diff, tool_result, final_answer.
    - Feeds <tool_result> back into the conversation for reactive next-step reasoning.
    - Context compaction integration (/compact).
    """

    def __init__(
        self,
        engine: AgenticEngine,
        system_prompt: Optional[str] = None,
        session_id: Optional[str] = None,
    ):
        self.engine = engine
        self.session_id = session_id or engine.session_id
        self.system_prompt = system_prompt or AgenticEngine.DEFAULT_SYSTEM_PROMPT
        self.messages: List[Dict[str, Any]] = [
            {"role": "system", "content": self.system_prompt}
        ]
        self.last_answer: str = ""

    def parse_tool_calls(self, text: Union[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Extracts structured tool calls from raw model text or response objects.

        Supports:
        - <tool_call>{"name": "...", "arguments": {...}}</tool_call>
        - ```tool_call / ```json code blocks
        - Native dictionary with 'tool_calls'
        """
        calls: List[Dict[str, Any]] = []

        # 1. Native dictionary or object
        if isinstance(text, dict):
            if "tool_calls" in text and isinstance(text["tool_calls"], list):
                for tc in text["tool_calls"]:
                    fn = tc.get("function", {})
                    name = fn.get("name") or tc.get("name")
                    args = fn.get("arguments") or tc.get("arguments", {})
                    if isinstance(args, str):
                        try:
                            args = json.loads(args)
                        except Exception:
                            args = {"raw": args}
                    if name:
                        calls.append({"name": name, "arguments": args})
                return calls
            text = str(text.get("content", ""))

        text_str = str(text)

        # 2. XML Tag parsing: <tool_call> ... </tool_call>
        xml_pat = re.compile(r"<tool_call>(.*?)</tool_call>", re.DOTALL)
        for match in xml_pat.finditer(text_str):
            block = match.group(1).strip()
            try:
                data = json.loads(block)
                if isinstance(data, dict) and "name" in data:
                    calls.append({
                        "name": data["name"],
                        "arguments": data.get("arguments", data.get("args", {})),
                    })
            except Exception:
                pass

        if calls:
            return calls

        # 3. Markdown code block parsing: ```tool_call or ```json
        code_pat = re.compile(r"```(?:tool_call|json)\s*\n(.*?)\n```", re.DOTALL)
        for match in code_pat.finditer(text_str):
            block = match.group(1).strip()
            try:
                data = json.loads(block)
                if isinstance(data, dict):
                    name = data.get("name") or data.get("tool")
                    args = data.get("arguments") or data.get("args") or {}
                    if name:
                        calls.append({"name": name, "arguments": args})
            except Exception:
                pass

        return calls

    def extract_thinking(self, text: str) -> Tuple[Optional[str], str]:
        """Extracts <thinking>...</thinking> block and returns (thought, cleaned_text)."""
        think_pat = re.compile(r"<thinking>(.*?)</thinking>", re.DOTALL)
        match = think_pat.search(text)
        if match:
            thought = match.group(1).strip()
            cleaned = think_pat.sub("", text).strip()
            return thought, cleaned
        return None, text

    def run_agent_turn(
        self,
        prompt: str,
        llm_callable: Callable[[List[Dict[str, Any]]], Union[str, Dict[str, Any]]],
        max_steps: int = 10,
    ) -> Generator[AgenticStepEvent, None, str]:
        """
        Executes a multi-step autonomous agent loop for a user prompt.

        Yields:
            AgenticStepEvent objects for real-time TUI updates.

        Returns:
            final_answer: str
        """
        # Append user prompt
        self.messages.append({"role": "user", "content": prompt})

        step = 0
        final_answer = ""
        loop_guard = ToolLoopGuard(max_identical_calls=10, max_consecutive_errors=5, max_blocked_steps=6, max_failed_steps=8, max_assistant_repeats=5)

        while step < max_steps:
            step += 1

            # 1. Invoke LLM with current conversation state
            try:
                response = llm_callable(self.messages)
            except Exception as e:
                yield AgenticStepEvent(
                    event_type="error",
                    step=step,
                    content=f"LLM inference error: {e}",
                )
                final_answer = f"Error during model inference: {e}"
                break

            response_text = response if isinstance(response, str) else str(response.get("content", ""))

            # 2. Check for thinking block
            thought, clean_text = self.extract_thinking(response_text)
            if thought:
                yield AgenticStepEvent(
                    event_type="thinking",
                    step=step,
                    content=thought,
                )

            # 3. Parse tool calls
            tool_calls = self.parse_tool_calls(response)

            # 4. If no tool calls found, this is the final answer!
            if not tool_calls:
                final_answer = clean_text.strip()
                self.messages.append({"role": "assistant", "content": response_text})
                yield AgenticStepEvent(
                    event_type="final_answer",
                    step=step,
                    content=final_answer,
                )
                self.last_answer = final_answer
                return final_answer

            # Guard against consecutive verbatim/near-duplicate assistant replies
            rep_hit, rep_reason = loop_guard.check_assistant_repeat(response_text)
            if rep_hit:
                final_answer = f"(Loop halted: {rep_reason})"
                yield AgenticStepEvent(
                    event_type="final_answer",
                    step=step,
                    content=final_answer,
                )
                self.last_answer = final_answer
                return final_answer

            # 5. Append assistant's turn with tool calls to conversation
            self.messages.append({"role": "assistant", "content": response_text})

            # 6. Execute each tool call with ToolLoopGuard enforcement
            all_blocked = True
            had_success = False
            had_mutation = False
            abort_reason: Optional[str] = None
            for tc in tool_calls:
                tname = tc.get("name", "").strip()
                targs = tc.get("arguments", {})

                action, guard_msg = loop_guard.check_call(tname, targs)
                if action == "abort":
                    abort_reason = guard_msg
                    break
                if action == "skip":
                    yield AgenticStepEvent(
                        event_type="tool_result",
                        step=step,
                        tool_name=tname,
                        content=guard_msg,
                        metadata={"success": False, "loop_blocked": True},
                    )
                    self.messages.append({"role": "user", "content": guard_msg})
                    continue

                all_blocked = False
                yield AgenticStepEvent(
                    event_type="tool_start",
                    step=step,
                    tool_name=tname,
                    tool_args=targs,
                )

                # Execute tool via engine
                result: ToolResult = self.engine.execute_tool(tname, targs)
                if result.success:
                    had_success = True
                    if ToolLoopGuard.canonical_tool(tname) in ToolLoopGuard._MUTATION_TOOLS:
                        had_mutation = True

                err_abort = loop_guard.record_outcome(tname, targs, result.success, result.error or "")

                # Emit diff event if file mutation produced diff
                if result.diff:
                    yield AgenticStepEvent(
                        event_type="tool_diff",
                        step=step,
                        tool_name=tname,
                        diff=result.diff,
                        stats=result.stats,
                    )

                # Emit tool result event
                yield AgenticStepEvent(
                    event_type="tool_result",
                    step=step,
                    tool_name=tname,
                    content=result.output if result.success else result.error,
                    metadata={"success": result.success},
                )

                # Feed result back into conversation
                obs_text = result.format_for_model()
                if guard_msg:
                    obs_text += f"\n{guard_msg}"
                self.messages.append({
                    "role": "user",
                    "content": obs_text,
                })
                if err_abort:
                    abort_reason = err_abort
                    break

            step_abort = abort_reason or loop_guard.record_step_summary(
                all_blocked=all_blocked,
                had_success=had_success,
                had_mutation=had_mutation,
            )
            if step_abort:
                final_answer = f"(Loop circuit breaker triggered: {step_abort})"
                yield AgenticStepEvent(
                    event_type="final_answer",
                    step=step,
                    content=final_answer,
                )
                self.last_answer = final_answer
                return final_answer

        # Step limit reached without final answer
        if not final_answer:
            final_answer = "(Reached maximum autonomous step limit. Tool executions completed.)"
            yield AgenticStepEvent(
                event_type="final_answer",
                step=step,
                content=final_answer,
            )

        self.last_answer = final_answer
        return final_answer

    def compact(self, keep_recent_turns: int = 2) -> Dict[str, Any]:
        """Compacts the session context using compact_context."""
        new_msgs, stats = compact_context(self.messages, keep_recent_turns=keep_recent_turns)
        self.messages = new_msgs
        return stats
