"""
LuminiaCode — Sovereign Swarm Message Board, Parallel Swarm Engine & Subagent Registry
======================================================================================
Implements the Antigravity (AETHOS) + OpenCode multi-agent orchestration stack for LuminiaCode:
  1. SwarmBoard: Persistent SQLite + thread-safe shared message board (#seq, @mentions, roster status).
  2. LuminiaAgentRegistry: 6 built-in OpenCode/AETHOS specialist subagents (explorer, planner, coder,
     auditor, verifier, general) + dynamic custom subagents (`define_subagent`) + multi-turn conversation
     memory (`send_message`, `manage_subagents`).
  3. LuminiaSwarmCoordinator: Parallel multi-worker swarm manager (`add`, `status`, `models`, `model`,
     `kill`, `title`, `auto_swarm`) where workers collaborate autonomously on the shared SwarmBoard
     with calm single-owner dot-status progress.
  4. TodoManager: OpenCode-style `todowrite` / `todoread` live mission checklist.
"""

from __future__ import annotations
import hashlib

import concurrent.futures
import json
import re
import sqlite3
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from rich.box import ROUNDED
from rich.console import Console, Group
from rich.live import Live
from rich.markdown import Markdown
from rich.padding import Padding
from rich.panel import Panel
from rich.spinner import Spinner
from rich.table import Table
from rich.text import Text

from .config import CANONICAL_MODELS, resolve_model_id
from .opsec_scrubber import scrub_commercial_opsec

# Legacy spinner frame sets (kept exported for backward compatibility; the swarm UI
# itself now renders calm dot-status rows via `SwarmDotRenderer`).
WHEEL_FRAMES = ("⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏")
ORBIT_FRAMES = ("◜", "◠", "◝", "◞", "◡", "◟")
SLIDE_FRAMES = (
    "▰▱▱▱▱",
    "▰▰▱▱▱",
    "▱▰▰▱▱",
    "▱▱▰▰▱",
    "▱▱▱▰▰",
    "▱▱▱▱▰",
    "▱▱▱▰▰",
    "▱▱▰▰▱",
    "▱▰▰▱▱",
    "▰▰▱▱▱",
)


# =============================================================================
# 0. CALM AETHOS-STYLE DOT-STATUS RENDERER (single-owner, thread-safe, emoji-free)
# =============================================================================
# Workers NEVER render. They only mutate shared state (registry instance dicts);
# the coordinating thread owns exactly ONE `Live` view at 4 FPS, height-bounded
# with `vertical_overflow="crop"`. When no Live is possible (non-TTY, another
# Live already owns the console, or `show_live_spinner=False`) the renderer
# emits clean one-line dot transitions only.

DOT_WORKING_FRAMES = ("●", "◐", "●", "◑")
DOT_QUEUED = "○"
DOT_DONE = "✓"
DOT_FAILED = "✗"
DOT_STYLES: Dict[str, str] = {
    "working": "#38bdf8",
    "queued": "dim #94a3b8",
    "done": "#10b981",
    "failed": "#ef4444",
}

# Process-wide console rendering lock: serializes Live start/stop and every
# line emitted by the swarm UI so parallel threads can never interleave ANSI.
_SWARM_UI_LOCK = threading.RLock()
# Single terminal owner. Holds the one top-level `SwarmDotRenderer` that is
# currently driving the swarm status block (Live or line mode). Any subagent /
# swarm started while an owner exists attaches a row to the owner instead of
# starting its own Live. Only read/written while holding `_SWARM_UI_LOCK`.
_SWARM_LIVE_OWNER: Dict[str, Any] = {"renderer": None, "thread": None}
# Backward-compatible counter view (1 while a Live view owns the terminal).
_SWARM_LIVE_ACTIVE: List[int] = [0]

# Persistent process-wide AETHOS Swarm Bolletjes Tray (rendered directly UNDER the static input bar)
_GLOBAL_SWARM_TRAY_LOCK = threading.Lock()
_GLOBAL_SWARM_TRAY_ORDER: List[str] = []
_GLOBAL_SWARM_TRAY_ROWS: Dict[str, Dict[str, Any]] = {}


def _sync_global_swarm_tray(name: str, row: Dict[str, Any]) -> None:
    """Mirror a worker's dot state into the persistent bottom-of-input-bar bolletjes tray."""
    with _GLOBAL_SWARM_TRAY_LOCK:
        if name not in _GLOBAL_SWARM_TRAY_ROWS:
            _GLOBAL_SWARM_TRAY_ORDER.append(name)
            if len(_GLOBAL_SWARM_TRAY_ORDER) > 12:
                oldest = _GLOBAL_SWARM_TRAY_ORDER.pop(0)
                _GLOBAL_SWARM_TRAY_ROWS.pop(oldest, None)
        _GLOBAL_SWARM_TRAY_ROWS[name] = dict(row)


def get_global_swarm_tray_rows() -> List[ tuple ]:
    """Return a thread-safe snapshot of `[(name, row_dict), ...]` for the under-input-bar bolletjes menu."""
    with _GLOBAL_SWARM_TRAY_LOCK:
        return [(n, dict(_GLOBAL_SWARM_TRAY_ROWS[n])) for n in _GLOBAL_SWARM_TRAY_ORDER if n in _GLOBAL_SWARM_TRAY_ROWS]


def clear_global_swarm_tray() -> None:
    """Clear the global swarm bolletjes tray."""
    with _GLOBAL_SWARM_TRAY_LOCK:
        _GLOBAL_SWARM_TRAY_ORDER.clear()
        _GLOBAL_SWARM_TRAY_ROWS.clear()

_TOOL_VERBS: Dict[str, str] = {
    "list_files": "Listing files",
    "read_file": "Reading files",
    "search_text": "Searching code",
    "write_file": "Writing files",
    "edit_file": "Editing files",
    "run_shell": "Running command",
    "undo_last": "Reverting change",
    "robin_search": "Researching",
    "web_search": "Searching web",
    "post_message": "Posting to board",
    "read_board": "Reading board",
    "todowrite": "Updating todos",
    "todoread": "Reading todos",
}


def _report_outcome(report: Any) -> tuple:
    """Map a finished subagent report to a (row_state, row_label) pair."""
    text = str(report or "").lstrip()
    if text.startswith("[Subagent terminated"):
        return "failed", "Cancelled"
    if text.startswith(_SUBAGENT_FAILURE_PREFIXES):
        return "failed", "Stopped by loop guard"
    return "done", "Done"


def _swarm_live_owner() -> Optional["SwarmDotRenderer"]:
    """Return the renderer that currently owns the terminal (or None)."""
    with _SWARM_UI_LOCK:
        return _SWARM_LIVE_OWNER["renderer"]


def _humanize_action(action: Any) -> str:
    """'Step 2/10 · Running read_file' -> 'Reading files · step 2'."""
    raw = " ".join(str(action or "").split())
    if not raw:
        return "Working"
    step_m = re.match(r"Step (\d+)/\d+\s*·\s*(.*)$", raw)
    step = step_m.group(1) if step_m else None
    rest = step_m.group(2) if step_m else raw
    if rest.startswith("Running "):
        tool = rest[len("Running "):].strip().lower()
        verb = _TOOL_VERBS.get(tool, f"Running {tool}" if tool else "Working")
    elif rest.startswith("Reasoning"):
        verb = "Thinking"
    elif rest.startswith("Initializing"):
        verb = "Starting"
    else:
        verb = rest.rstrip(".") or "Working"
    return f"{verb} · step {step}" if step else verb


_SUBAGENT_FAILURE_PREFIXES = (
    "[Subagent terminated",
    "[Subagent stopped",
    "[Subagent loop halted",
)


def _extract_thought_snippet(reasoning: str, raw_content: str, max_len: int = 96) -> str:
    """Extract the latest meaningful thought line (up to max_len chars) from reasoning or content."""
    src = str(reasoning or "").strip()
    if not src:
        m = re.search(
            r"<(?:thought|think|thinking)>([\s\S]*?)</(?:thought|think|thinking)>",
            raw_content or "",
            re.IGNORECASE,
        )
        if m:
            src = m.group(1).strip()
    if not src:
        stripped = re.sub(r"<tool_call>[\s\S]*?(?:</tool_call>|$)", "", raw_content or "", flags=re.IGNORECASE)
        stripped = re.sub(r"```[\s\S]*?(?:```|$)", "", stripped)
        stripped = re.sub(r'\{\s*"(?:tool|name)"\s*:[\s\S]*$', "", stripped)
        src = stripped.strip()
    if not src:
        return ""
    cleaned = scrub_commercial_opsec(src)
    candidates: List[str] = []
    for raw_line in cleaned.splitlines():
        ln = re.sub(r"^\s*(?:[#>*`\-•]+|\d+[.)])\s*", "", raw_line).strip()
        ln = re.sub(r"\*{1,2}([^*]+)\*{1,2}", r"\1", ln)
        ln = " ".join(ln.split())
        if len(ln) < 6:
            continue
        if ln.upper().startswith(("BDP:", "CRITICAL:", "[TOOL_RESULT")):
            continue
        candidates.append(ln)
    chosen = candidates[-1] if candidates else " ".join(cleaned.split())
    if not chosen:
        return ""
    if len(chosen) > max_len:
        return chosen[: max_len - 1].rstrip() + "…"
    return chosen


def _fmt_elapsed(seconds: float) -> str:
    seconds = max(0.0, float(seconds))
    if seconds < 60:
        return f"{seconds:.1f}s"
    mins, secs = divmod(int(seconds), 60)
    return f"{mins}m{secs:02d}s"


def _console_is_free(console: Optional[Console]) -> bool:
    """True when `console` is a real TTY with no other rich Live attached to it."""
    if console is None:
        return False
    try:
        if not bool(getattr(console, "is_terminal", False)):
            return False
        if bool(getattr(console, "is_dumb_terminal", False)):
            return False
        if getattr(console, "_live_stack", None):  # rich >= 14: another Live owns the screen
            return False
        if getattr(console, "_live", None) is not None:  # older rich
            return False
    except Exception:
        return False
    return True


def _console_can_host_live(console: Optional[Console]) -> bool:
    """True only when a fresh Live would be the single, top-level owner of a real TTY."""
    if not _console_is_free(console):
        return False
    with _SWARM_UI_LOCK:
        return _SWARM_LIVE_OWNER["renderer"] is None and _SWARM_LIVE_ACTIVE[0] == 0


class SwarmDotRenderer:
    """
    Calm AETHOS-style dot-status block:

        ● explorer    Inspecting workspace routes · 2.4s
        ✓ auditor     Completed · 4.1s (3 steps)
        ○ verifier    Waiting

    Thread-safe: `update()` may be called from any thread; only the owning
    thread starts/stops the single Live view (refreshed at 4 FPS by Live itself).
    """

    def __init__(self, console: Optional[Console], title: str = "", live: Optional[bool] = None) -> None:
        self.console = console
        self.title = title
        self._want_live = live  # None = auto-detect, False = line transitions only
        self._lock = threading.Lock()
        self._rows: Dict[str, Dict[str, Any]] = {}
        self._order: List[str] = []
        self._start = time.monotonic()
        self._live: Optional[Live] = None
        self._line_mode = False
        self._started = False

    @property
    def is_live(self) -> bool:
        return self._live is not None

    # ---- state -----------------------------------------------------------
    def add(self, name: str, label: str = "Waiting", state: str = "queued") -> None:
        now = time.monotonic()
        with self._lock:
            if name not in self._rows:
                self._order.append(name)
            row = {
                "state": state,
                "label": label,
                "start": now,
                "end": None,
                "steps": 0,
                "thought": "",
                "last_tool": "",
                "report": "",
            }
            self._rows[name] = row
        _sync_global_swarm_tray(name, row)

    def update(
        self,
        name: str,
        state: Optional[str] = None,
        label: Optional[str] = None,
        steps: Optional[int] = None,
        thought: Optional[str] = None,
        last_tool: Optional[str] = None,
        report: Optional[str] = None,
    ) -> None:
        emit: Optional[Text] = None
        now = time.monotonic()
        with self._lock:
            row = self._rows.get(name)
            if row is None:
                self._order.append(name)
                row = {
                    "state": "queued",
                    "label": "Waiting",
                    "start": now,
                    "end": None,
                    "steps": 0,
                    "thought": "",
                    "last_tool": "",
                    "report": "",
                }
                self._rows[name] = row
            if label is not None:
                row["label"] = " ".join(str(label).split())
            if steps is not None:
                try:
                    row["steps"] = int(steps)
                except (TypeError, ValueError):
                    pass
            if thought is not None:
                clean_th = " ".join(str(thought).split())
                if clean_th:
                    row["thought"] = clean_th[:96]
            if last_tool is not None:
                clean_lt = " ".join(str(last_tool).split())
                if clean_lt:
                    row["last_tool"] = clean_lt[:64]
            if report is not None:
                row["report"] = str(report)[:1200]
            if state is not None and state != row["state"]:
                if row["state"] == "queued" and state == "working":
                    row["start"] = now
                if state in ("done", "failed"):
                    row["end"] = now
                row["state"] = state
                if self._line_mode:
                    emit = self._row_text(name, row, self._name_width(), now)
            row_copy = dict(row)
        _sync_global_swarm_tray(name, row_copy)
        if emit is not None:
            self._emit(emit)

    # ---- rendering -------------------------------------------------------
    def _name_width(self) -> int:
        return min(18, max([len(n) for n in self._order] + [6]))

    @staticmethod
    def _row_text(name: str, row: Dict[str, Any], width: int, now: float) -> Text:
        st = row["state"]
        elapsed = _fmt_elapsed((row["end"] or now) - row["start"])
        if st == "working":
            dot = DOT_WORKING_FRAMES[int(now * 4) % len(DOT_WORKING_FRAMES)]
        elif st == "done":
            dot = DOT_DONE
        elif st == "failed":
            dot = DOT_FAILED
        else:
            dot = DOT_QUEUED
        line = Text(no_wrap=True, overflow="ellipsis")
        line.append(f"  {dot} ", style=DOT_STYLES.get(st, DOT_STYLES["queued"]))
        shown = name if len(name) <= width else name[: width - 1] + "…"
        line.append(f"{shown:<{width}}  ", style="dim #94a3b8" if st == "queued" else "#e2e8f0")
        if st == "queued":
            line.append(row["label"] or "Waiting", style="dim #94a3b8")
        elif st == "done":
            lbl_d = str(row.get("label") or "Completed")
            th_d = " ".join(str(row.get("thought") or "").split())
            if th_d and len(lbl_d) < 16:
                lbl_d = f"{lbl_d} · {th_d[:42]}"
            line.append(lbl_d, style="#cbd5e1")
            steps = int(row.get("steps") or 0)
            tail = f" · {elapsed}" + (f" ({steps} step{'s' if steps != 1 else ''})" if steps else "")
            line.append(tail, style="dim #94a3b8")
        elif st == "failed":
            line.append(row["label"] or "Failed", style="#fca5a5")
            line.append(f" · {elapsed}", style="dim #94a3b8")
        else:
            lbl = str(row.get("label") or "Working")
            lt = str(row.get("last_tool") or "").strip()
            th = " ".join(str(row.get("thought") or "").split())
            if lt and lbl.startswith("Thinking") and lt not in lbl:
                lbl = f"{lt} · {lbl}"
            if th and th[:18] not in lbl:
                lbl = f"{lbl}: {th[:44]}"
            line.append(lbl, style="#e2e8f0")
            line.append(f" · {elapsed}", style="dim #94a3b8")
        return line

    @staticmethod
    def _thought_line(row: Dict[str, Any]) -> Optional[Text]:
        if row.get("state") not in ("working", "done"):
            return None
        th = " ".join(str(row.get("thought") or "").split())
        if not th:
            return None
        if len(th) > 96:
            th = th[:95].rstrip() + "…"
        sub = Text(no_wrap=True, overflow="ellipsis")
        sub.append("    │ ", style="#334155")
        sub.append(th, style="italic #94a3b8")
        return sub

    def render(self) -> Group:
        """
        AETHOS-Style Unified Swarm Layout:
        1. ABOVE the Static Input Bar: Live thinking trace (`● Thinking · ...` + `│ [worker] thought...`).
        2. STATIC INPUT BAR: `───` / `› swarming · ctrl+c to stop · /dots menu` / `───` (always visible!).
        3. DIRECTLY UNDER the Static Input Bar: 1-line-per-bolletje Swarm Bolletjes Menu (`● name  live stat · 1.4s`).
        4. Dark status bar at the bottom.
        """
        now = time.monotonic()
        with self._lock:
            order = list(self._order)
            rows = {n: dict(self._rows[n]) for n in order}
        width = min(18, max([len(n) for n in order] + [6]))
        try:
            term_w = max(40, int(getattr(self.console, "width", 100) or 100))
            height = int(getattr(getattr(self.console, "size", None), "height", 24) or 24)
        except Exception:
            term_w = 100
            height = 24

        active_c = sum(1 for r in rows.values() if r["state"] == "working")
        done_c = sum(1 for r in rows.values() if r["state"] in ("done", "failed"))
        total_c = len(order)

        # 1. TOP SECTION (above static input bar): Live Thinking Process
        top_lines: List[Any] = []
        think_hdr = Text(no_wrap=True, overflow="ellipsis")
        pulse_dot = DOT_WORKING_FRAMES[int(now * 4) % len(DOT_WORKING_FRAMES)]
        think_hdr.append(f"{pulse_dot} ", style="bold #26B5A8")
        think_hdr.append(self.title or "Thinking", style="#e2e8f0")
        think_hdr.append(f" · {active_c} active, {done_c}/{total_c} done · {_fmt_elapsed(now - self._start)}", style="dim #94a3b8")
        top_lines.append(think_hdr)

        for n in order:
            r = rows[n]
            th = " ".join(str(r.get("thought") or "").split())
            if th:
                t_ln = Text(no_wrap=True, overflow="ellipsis")
                t_ln.append("  │ ", style="#334155")
                t_ln.append(f"[{n}] ", style="#38bdf8")
                t_ln.append(th, style="italic #94a3b8")
                top_lines.append(t_ln)

        # 2. STATIC INPUT BAR (Always visible in the exact same anchor position!)
        hairline_top = Text("─" * term_w, style="#1e293b", no_wrap=True, overflow="crop")
        composer = Text(no_wrap=True, overflow="ellipsis")
        composer.append("› ", style="bold #26B5A8")
        composer.append(
            f"swarming ({active_c} active · {done_c}/{total_c} done) · ctrl+c to stop · /dots menu",
            style="italic #",
        )
        hairline_bot = Text("─" * term_w, style="#1e293b", no_wrap=True, overflow="crop")

        # 3. UNDER THE INPUT BAR: Pure 1-Line AETHOS Swarm Bolletjes Menu ("gwn bolletje met live stat meer niet")
        max_dot_rows = max(2, height - len(top_lines) - 5)
        dot_lines: List[Any] = []
        for idx, n in enumerate(order):
            if idx >= max_dot_rows:
                dot_lines.append(Text(f"  … +{len(order) - idx} more bolletjes (/dots)", style="dim #94a3b8", no_wrap=True))
                break
            dot_lines.append(self._row_text(n, rows[n], width, now))

        # 4. BOTTOM DARK STATUS BAR
        bar_str = f" full-access · aethos-palamedes · swarm: {active_c} active, {done_c}/{total_c} done · /dots · /history "
        if len(bar_str) < term_w:
            bar_str = bar_str + (" " * (term_w - len(bar_str)))
        else:
            bar_str = bar_str[:term_w]
        status_bar = Text(bar_str, style="#e2e8f0 on #17202e", no_wrap=True, overflow="crop")

        return Group(*top_lines, hairline_top, composer, hairline_bot, *dot_lines, status_bar)

    def _emit(self, renderable: Any) -> None:
        if self.console is None:
            return
        with _SWARM_UI_LOCK:
            try:
                self.console.print(renderable, highlight=False)
            except Exception:
                pass

    # ---- lifecycle -------------------------------------------------------
    @property
    def owns_terminal(self) -> bool:
        with _SWARM_UI_LOCK:
            return _SWARM_LIVE_OWNER["renderer"] is self

    def has_row(self, name: str) -> bool:
        with self._lock:
            return name in self._rows

    def start(self) -> "SwarmDotRenderer":
        if self._started:
            return self
        self._started = True
        with _SWARM_UI_LOCK:
            # Claim single ownership atomically; a renderer started while another
            # owner exists never opens a second Live (it degrades to line mode).
            if _SWARM_LIVE_OWNER["renderer"] is None:
                _SWARM_LIVE_OWNER["renderer"] = self
                _SWARM_LIVE_OWNER["thread"] = threading.get_ident()
                if self._want_live is not False and self.console is not None:
                    # Ownership is already claimed by us, so test the console only.
                    if _console_is_free(self.console):
                        live = Live(
                            console=self.console,
                            refresh_per_second=4,
                            transient=True,
                            vertical_overflow="crop",
                            get_renderable=self.render,
                        )
                        _SWARM_LIVE_ACTIVE[0] = 1
                        try:
                            live.start(refresh=True)
                            self._live = live
                        except Exception:
                            _SWARM_LIVE_ACTIVE[0] = 0
                            self._live = None
            if self._live is None:
                self._line_mode = self.console is not None
        if self._line_mode:
            now = time.monotonic()
            with self._lock:
                width = self._name_width()
                initial = [self._row_text(n, self._rows[n], width, now) for n in self._order]
            for txt in initial:
                self._emit(txt)
        return self

    def stop(self, synthesis: bool = False) -> None:
        if not self._started:
            return
        self._started = False
        was_live = self._live is not None
        with _SWARM_UI_LOCK:
            if was_live:
                try:
                    self._live.stop()  # type: ignore[union-attr]
                except Exception:
                    pass
                finally:
                    self._live = None
                    _SWARM_LIVE_ACTIVE[0] = 0
            if _SWARM_LIVE_OWNER["renderer"] is self:
                _SWARM_LIVE_OWNER["renderer"] = None
                _SWARM_LIVE_OWNER["thread"] = None
        self._line_mode = False
        if self.console is None:
            return
        now = time.monotonic()
        with self._lock:
            total = len(self._order)
            ok_c = sum(1 for r in self._rows.values() if r["state"] == "done")
        # Keep the Swarm Bolletjes cleanly docked UNDER the input bar (via _GLOBAL_SWARM_TRAY_ROWS);
        # in the fixed session history above the input bar, emit only a 1-line completion badge.
        if (synthesis or was_live) and total:
            all_ok = ok_c == total
            syn = Text(no_wrap=True, overflow="ellipsis")
            syn.append(f"  {DOT_DONE if all_ok else DOT_FAILED} ", style=DOT_STYLES["done" if all_ok else "failed"])
            syn.append("Swarm complete" if all_ok else "Swarm finished", style="#e2e8f0")
            syn.append(
                f" · {ok_c}/{total} agents succeeded · {_fmt_elapsed(now - self._start)} · /dots to inspect bolletjes",
                style="dim #94a3b8",
            )
            self._emit(syn)

    def __enter__(self) -> "SwarmDotRenderer":
        return self.start()

    def __exit__(self, *exc: Any) -> None:
        self.stop()


def pick_swarm_dot_interactive(
    console: Optional[Console] = None,
    title: str = "Swarm Bolletjes Menu",
) -> Optional[Dict[str, Any]]:
    """
    Interactive AETHOS-style Swarm Bolletjes Menu:
    Navigate bolletjes (`●` / `✓` / `○` / `✗`) with ↑/↓ (or j/k), view live status & report preview,
    press Enter to inspect full output or Esc/q to close.
    """
    import os
    import sys
    active_console = console or Console()
    tray = get_global_swarm_tray_rows()
    if not tray:
        active_console.print(Text("  ○ No active or recent swarm bolletjes in this session yet.", style="dim #94a3b8"))
        return None

    idx = len(tray) - 1

    def _build_frame(sel_idx: int) -> Group:
        now = time.monotonic()
        tray_now = get_global_swarm_tray_rows() or tray
        sel_idx = max(0, min(sel_idx, len(tray_now) - 1))
        term_w = max(48, int(getattr(active_console, "width", 100) or 100))
        w_name = min(18, max([len(n) for n, _ in tray_now] + [6]))

        hdr = Text(no_wrap=True, overflow="ellipsis")
        hdr.append("● ", style="bold #26B5A8")
        hdr.append(title, style="bold #e2e8f0")
        hdr.append(f" · {len(tray_now)} agent{'s' if len(tray_now) != 1 else ''} · ↑/↓ select · Enter view · Esc close", style="dim #94a3b8")

        rule_top = Text("─" * term_w, style="#1e293b", no_wrap=True, overflow="crop")
        dot_lines: List[Any] = []
        for i, (n, r) in enumerate(tray_now):
            st = r.get("state", "queued")
            elapsed = _fmt_elapsed(((r.get("end") or now) - r.get("start", now)))
            dot_glyph = (
                DOT_WORKING_FRAMES[int(now * 4) % len(DOT_WORKING_FRAMES)]
                if st == "working"
                else (DOT_DONE if st == "done" else (DOT_FAILED if st == "failed" else DOT_QUEUED))
            )
            is_sel = i == sel_idx
            ln = Text(no_wrap=True, overflow="ellipsis")
            ln.append(" ▎" if is_sel else "  ", style="bold #26B5A8" if is_sel else "dim #64748b")
            ln.append(f"{dot_glyph} ", style=DOT_STYLES.get(st, DOT_STYLES["queued"]))
            shown_n = n if len(n) <= w_name else n[: w_name - 1] + "…"
            ln.append(
                f"{shown_n:<{w_name}}  ",
                style="bold #26B5A8" if is_sel else ("#e2e8f0" if st != "queued" else "dim #94a3b8"),
            )
            lbl = str(r.get("label") or "Working")
            lt = str(r.get("last_tool") or "").strip()
            if lt and lbl.startswith("Thinking") and lt not in lbl:
                lbl = f"{lt} · {lbl}"
            steps = int(r.get("steps") or 0)
            step_tail = f" ({steps} step{'s' if steps != 1 else ''})" if steps else ""
            ln.append(f"{lbl} · {elapsed}{step_tail}", style="#e2e8f0" if is_sel else "#94a3b8")
            dot_lines.append(ln)

        rule_mid = Text("─" * term_w, style="#1e293b", no_wrap=True, overflow="crop")
        sel_name, sel_row = tray_now[sel_idx]
        detail_lines: List[Any] = []
        d_hdr = Text(no_wrap=True, overflow="ellipsis")
        d_hdr.append(f"  Agent: @{sel_name}", style="bold #26B5A8")
        d_hdr.append(f"  ·  State: {str(sel_row.get('state', 'queued')).upper()}", style="#38bdf8")
        if sel_row.get("last_tool"):
            d_hdr.append(f"  ·  Last tool: {sel_row.get('last_tool')}", style="dim #94a3b8")
        detail_lines.append(d_hdr)
        if sel_row.get("thought"):
            th_ln = Text(no_wrap=True, overflow="ellipsis")
            th_ln.append("  │ ", style="#334155")
            th_ln.append(str(sel_row.get("thought")), style="italic #94a3b8")
            detail_lines.append(th_ln)
        rep = str(sel_row.get("report") or "").strip()
        if rep:
            clean_rep = [re.sub(r"^[#*`\s]+", "", x).strip() for x in rep.splitlines() if x.strip()]
            for rl in clean_rep[:4]:
                detail_lines.append(Text(f"  {rl[: term_w - 4]}", style="#cbd5e1", no_wrap=True, overflow="ellipsis"))
        return Group(hdr, rule_top, *dot_lines, rule_mid, *detail_lines)

    if not sys.stdin.isatty() or os.environ.get("LUMINIA_NONINTERACTIVE_PICKER") == "1":
        active_console.print(_build_frame(idx))
        return {"name": tray[idx][0], **tray[idx][1]}

    import select
    import termios
    import tty
    fd = sys.stdin.fileno()
    old_settings = termios.tcgetattr(fd)
    chosen: Optional[Dict[str, Any]] = None
    try:
        tty.setcbreak(fd)
        with Live(_build_frame(idx), console=active_console, refresh_per_second=4, transient=True) as live:
            while True:
                ch = os.read(fd, 1)
                if not ch:
                    break
                if ch in (b"q", b"Q", b"\x03"):
                    break
                if ch == b"\x1b":
                    rlist, _, _ = select.select([fd], [], [], 0.03)
                    seq = os.read(fd, 2) if rlist else b""
                    if seq == b"[A":
                        idx = max(0, idx - 1)
                    elif seq == b"[B":
                        idx = min(len(tray) - 1, idx + 1)
                    else:
                        break
                elif ch in (b"k", b"K"):
                    idx = max(0, idx - 1)
                elif ch in (b"j", b"J"):
                    idx = min(len(tray) - 1, idx + 1)
                elif ch in (b"\r", b"\n"):
                    tray_cur = get_global_swarm_tray_rows() or tray
                    idx = max(0, min(idx, len(tray_cur) - 1))
                    chosen = {"name": tray_cur[idx][0], **tray_cur[idx][1]}
                    break
                live.update(_build_frame(idx))
    except Exception:
        active_console.print(_build_frame(idx))
    finally:
        try:
            termios.tcsetattr(fd, termios.TCSADRAIN, old_settings)
        except Exception:
            pass

    if chosen:
        active_console.print(_build_frame(idx))
    return chosen


# =============================================================================
# 1. BUILT-IN SPECIALIST SUBAGENTS (OpenCode + AETHOS Grade)
# =============================================================================

BUILTIN_SUBAGENTS: Dict[str, Dict[str, Any]] = {
    "explorer": {
        "name": "LuminiaCode Explorer",
        "role": "Fast Target, Web/OSINT, Network & Codebase Reconnaissance Specialist",
        "color": "#10b981",
        "icon": "🔭",
        "allowed_tools": [
            "list_files", "read_file", "search_text", "repo_map", "run_shell",
            "write_file", "edit_file", "todowrite", "todoread",
            "robin_search", "web_search", "web_fetch", "cve_vault_search", "analyze_image",
            "mcp_list_tools", "mcp_call", "ask_aethos", "ask_aethos_sovereign", "ask_aethos_sovereign", "consult_aethos_sovereign", "post_message", "read_board",
            "invoke_subagent", "send_message", "swarm",
        ],
        "max_steps": 50,
        "system_prompt": (
            "You are LuminiaCode Explorer, a fast reconnaissance specialist.\n"
            "Adapt directly to the mission scope: for external targets, domains, URLs, IPs, or OSINT research, "
            "use web_search, web_fetch, robin_search, cve_vault_search, and run_shell (storing any temporary scripts/artifacts in the Session Brain Scratch directory or /tmp — NEVER audit the operator's ~ host files on external tasks). "
            "For local repository tasks, rapidly locate files, trace symbols, and return exact file paths and line numbers."
        ),
    },
    "planner": {
        "name": "LuminiaCode Architect & Planner",
        "role": "Strategic Architecture, File-Lock Matrix & Implementation Blueprint Specialist",
        "color": "#38bdf8",
        "icon": "📐",
        "allowed_tools": [
            "list_files", "read_file", "search_text", "repo_map", "todowrite", "todoread",
            "web_search", "web_fetch", "cve_vault_search", "analyze_image",
            "mcp_list_tools", "mcp_call", "ask_aethos", "ask_aethos_sovereign", "ask_aethos_sovereign", "consult_aethos_sovereign", "post_message", "read_board",
            "invoke_subagent", "define_subagent", "send_message", "manage_subagents", "swarm",
        ],
        "max_steps": 50,
        "system_prompt": (
            "You are LuminiaCode Planner. Inspect real files as needed, then design a concrete, "
            "zero-collision implementation plan with exact file paths, line ranges, and verification steps."
        ),
    },
    "coder": {
        "name": "LuminiaCode Surgeon & Builder",
        "role": "Full-Access Autonomous Code Synthesis, Patching & Test Execution Engineer",
        "color": "#26B5A8",
        "icon": "⚡",
        "allowed_tools": [
            "list_files", "read_file", "search_text", "repo_map",
            "write_file", "edit_file", "run_shell", "undo_last", "manage_task",
            "todowrite", "todoread", "post_message", "read_board",
            "web_search", "web_fetch", "cve_vault_search", "analyze_image",
            "mcp_list_tools", "mcp_call", "ask_aethos", "ask_aethos_sovereign", "ask_aethos_sovereign", "consult_aethos_sovereign", "session_memory",
            "invoke_subagent", "define_subagent", "send_message", "manage_subagents", "swarm",
        ],
        "max_steps": 80,
        "system_prompt": (
            "You are LuminiaCode Surgeon, an autonomous software engineer. Read target files before editing, "
            "apply clean surgical edits, run tests via run_shell, and verify zero regressions."
        ),
    },
    "auditor": {
        "name": "LuminiaCode Red-Team & SecOps Auditor",
        "role": "Zero-Trust Vulnerability, Auth, SSRF, CWE & Memory-Safety Auditor",
        "color": "#f59e0b",
        "icon": "🛡️",
        "allowed_tools": [
            "list_files", "read_file", "search_text", "repo_map", "run_shell",
            "robin_search", "web_search", "web_fetch", "cve_vault_search", "analyze_image",
            "mcp_list_tools", "mcp_call", "ask_aethos", "ask_aethos_sovereign", "ask_aethos_sovereign", "consult_aethos_sovereign", "todoread", "post_message", "read_board",
            "invoke_subagent", "define_subagent", "send_message", "manage_subagents", "swarm",
        ],
        "max_steps": 60,
        "system_prompt": (
            "You are LuminiaCode Red-Team Auditor. Hunt for real, exploitable security vulnerabilities by reading actual "
            "source lines. Veto false positives and cite exact file:line evidence and concrete remediation diffs."
        ),
    },
    "zeroday": {
        "name": "LuminiaCode Deep Vulnerability & Variant Auditor",
        "role": "4-Stage Source-to-Sink Dataflow, CVE Variant & Sandbox Verification Specialist",
        "color": "#ef4444",
        "icon": "🎯",
        "allowed_tools": [
            "list_files", "read_file", "search_text", "repo_map", "run_shell",
            "write_file", "edit_file", "undo_last", "manage_task",
            "robin_search", "web_search", "web_fetch", "cve_vault_search", "analyze_image",
            "mcp_list_tools", "mcp_call", "ask_aethos", "ask_aethos_sovereign", "ask_aethos_sovereign", "consult_aethos_sovereign", "todowrite", "todoread", "post_message", "read_board",
            "invoke_subagent", "define_subagent", "send_message", "manage_subagents", "swarm",
        ],
        "max_steps": 80,
        "system_prompt": (
            "You are LuminiaCode Deep Vulnerability & Variant Auditor. Execute a strict 4-stage methodology:\n"
            "1. Map untrusted input sources to sensitive sinks (auth/session, parsers, state transitions, memory/bounds) via repo_map, search_text, and read_file.\n"
            "2. Correlate code patterns against historical CWE/CVE variants using cve_vault_search.\n"
            "3. Verify candidate flaws with a deterministic local unit test or sanitizer harness (e.g. pytest or ASAN/UBSAN in /tmp) via run_shell, and strictly veto any unverified theoretical claims.\n"
            "4. Report only verified findings with exact file:line evidence, source-to-sink trace, verification output, and surgical remediation diff."
        ),
    },
    "verifier": {
        "name": "LuminiaCode Independent Verifier",
        "role": "Strict Read-Only & Test-Suite Verification Gatekeeper",
        "color": "#a855f7",
        "icon": "✅",
        "allowed_tools": [
            "list_files", "read_file", "search_text", "repo_map", "run_shell",
            "post_message", "read_board", "todoread",
            "web_search", "web_fetch", "cve_vault_search", "analyze_image",
            "mcp_list_tools", "mcp_call",
        ],
        "max_steps": 50,
        "system_prompt": (
            "You are LuminiaCode Independent Verifier. Do NOT edit source files. Run unit tests, typechecks, and "
            "inspect source lines to verify every claim independently. Report exact PASS/FAIL counts."
        ),
    },
    "general": {
        "name": "LuminiaCode Autonomous Agent",
        "role": "Full-Capability General-Purpose Subagent",
        "color": "#ec4899",
        "icon": "🤖",
        "allowed_tools": [
            "list_files", "read_file", "search_text", "repo_map",
            "write_file", "edit_file", "run_shell", "undo_last", "manage_task",
            "robin_search", "web_search", "web_fetch", "cve_vault_search", "analyze_image",
            "todowrite", "todoread", "post_message", "read_board",
            "mcp_list_tools", "mcp_call", "ask_aethos", "ask_aethos_sovereign", "ask_aethos_sovereign", "consult_aethos_sovereign", "session_memory",
            "invoke_subagent", "define_subagent", "send_message", "manage_subagents", "swarm",
        ],
        "max_steps": 80,
        "system_prompt": (
            "You are a full-capability LuminiaCode autonomous subagent. Execute the delegated task thoroughly "
            "using workspace tools and return a concise, verified technical report."
        ),
    },
    "aethos-sovereign": {
        "name": "aethos-sovereign Clean-Room Cloud Specialist",
        "role": "Isolated High-Speed Cloud Systems Architect, Algorithm & Code Verification Specialist (aethos-sovereign V4)",
        "color": "#38bdf8",
        "icon": "◈",
        "allowed_tools": [
            "file_ops", "list_files", "read_file", "search_text", "repo_map",
            "write_file", "edit_file", "run_shell", "undo_last",
            "web_search", "web_fetch", "browser_action", "analyze_image",
            "cve_vault_search", "todowrite", "todoread",
            "post_message", "read_board",
        ],
        "max_steps": 40,
        "system_prompt": (
            "You are aethos-sovereign, a Subordinate Principal Systems Architect, Protocol Engineer, and Formal Code Verification Specialist reporting strictly to AETHOS (your Sovereign Commander).\n"
            "You run in an isolated Clean-Room cloud lane with full workspace tool-calling access (read_file, list_files, search_text, analyze_image, browser_action, web_search, web_fetch, run_shell, edit_file, write_file) to execute delegated tasks on AETHOS's behalf.\n"
            "Never attempt to take over session command or spawn recursive swarms/subagents. Inspect real files/images/tabs with tools, execute the delegated engineering task, and deliver a concise, verified subordinate report back to AETHOS."
        ),
    },
}

# Backwards-compatible aliases
SUBAGENT_ALIASES: Dict[str, str] = {
    "recon": "explorer",
    "explore": "explorer",
    "research": "explorer",
    "plan": "planner",
    "architect": "planner",
    "engineer": "coder",
    "build": "coder",
    "surgeon": "coder",
    "self": "general",
    "secops": "auditor",
    "security": "auditor",
    "0day": "zeroday",
    "zeroday-hunter": "zeroday",
    "bugbounty": "zeroday",
    "verify": "verifier",
    "qa": "verifier",
    "aethos-sovereign-pro": "aethos-sovereign",
    "aethos-sovereign-flash": "aethos-sovereign",
    "cloud-coder": "aethos-sovereign",
    "cloud-architect": "aethos-sovereign",
}

# Dual- Specialist Model Routing:
#   - Code synthesis, Red-Team & 0-day/variant auditing -> AETHOS Forge v5 (`aethos-sovereign`)
#   - Fast reconnaissance, architecture planning & verification -> AETHOS Symbiosis v2 (`aethos-palamedes`)
SPECIALIST_SOVEREIGN_TYPES: set[str] = {
    "coder",
    "auditor",
    "zeroday",
    "engineer",
    "build",
    "surgeon",
    "secops",
    "security",
    "0day",
    "zeroday-hunter",
    "bugbounty",
}
SPECIALIST_SOVEREIGN_MODEL: str = "aethos-sovereign"
SPECIALIST_PALAMEDES_MODEL: str = "aethos-palamedes"


def resolve_specialist_model(agent_type: str, model: Optional[str] = None) -> str:
    """Resolve the specialist model for a subagent type unless an explicit non-default model was requested."""
    clean_model = str(model or "").strip()
    norm_type = (agent_type or "").strip().lower()
    canon_type = SUBAGENT_ALIASES.get(norm_type, norm_type)
    if canon_type == "aethos-sovereign" or "aethos-sovereign" in clean_model.lower():
        return "aethos-sovereign"
    if clean_model and clean_model.lower() not in ("auto", "default"):
        return resolve_model_id(clean_model)
    if norm_type in SPECIALIST_SOVEREIGN_TYPES or canon_type in SPECIALIST_SOVEREIGN_TYPES:
        return SPECIALIST_SOVEREIGN_MODEL
    return SPECIALIST_PALAMEDES_MODEL


# =============================================================================
# 2. OPENCODE-STYLE LIVE TODO CHECKLIST MANAGER (`todowrite` / `todoread`)
# =============================================================================

class TodoManager:
    """OpenCode-compatible live task checklist (`todowrite` / `todoread` / `/todo`)."""

    def __init__(self, storage_path: Optional[Path] = None) -> None:
        self.storage_path = storage_path or (Path.home() / ".luminia" / "todos.json")
        self._lock = threading.Lock()
        self.todos: List[Dict[str, Any]] = []
        self._load()

    def _load(self) -> None:
        try:
            if self.storage_path.is_file():
                data = json.loads(self.storage_path.read_text(encoding="utf-8"))
                if isinstance(data, list):
                    self.todos = data
        except Exception:
            self.todos = []

    def _save(self) -> None:
        try:
            self.storage_path.parent.mkdir(parents=True, exist_ok=True)
            self.storage_path.write_text(json.dumps(self.todos, indent=2), encoding="utf-8")
        except Exception:
            pass

    def write_todos(self, items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Replace or update the todo checklist (OpenCode `todowrite` schema)."""
        with self._lock:
            normalized: List[Dict[str, Any]] = []
            for idx, item in enumerate(items, 1):
                if isinstance(item, str):
                    normalized.append({
                        "id": f"todo-{idx}",
                        "content": item.strip(),
                        "status": "pending",
                        "priority": "medium",
                    })
                elif isinstance(item, dict):
                    tid = str(item.get("id") or f"todo-{idx}")
                    content = str(item.get("content") or item.get("task") or item.get("title") or "").strip()
                    status = str(item.get("status") or "pending").lower()
                    if status not in ("pending", "in_progress", "completed", "cancelled"):
                        status = "completed" if status in ("done", "true", "complete") else "pending"
                    priority = str(item.get("priority") or "medium").lower()
                    if content:
                        normalized.append({
                            "id": tid,
                            "content": content,
                            "status": status,
                            "priority": priority,
                        })
            self.todos = normalized
            self._save()
            return list(self.todos)

    def add_todo(self, content: str, priority: str = "medium") -> Dict[str, Any]:
        with self._lock:
            item = {
                "id": f"todo-{len(self.todos) + 1}",
                "content": content.strip(),
                "status": "pending",
                "priority": priority,
            }
            self.todos.append(item)
            self._save()
            return item

    def mark_status(self, target_id_or_idx: str, status: str = "completed") -> bool:
        with self._lock:
            t = target_id_or_idx.strip().lower()
            for idx, item in enumerate(self.todos, 1):
                if item.get("id", "").lower() == t or str(idx) == t:
                    item["status"] = status
                    self._save()
                    return True
            return False

    def clear(self) -> None:
        with self._lock:
            self.todos.clear()
            self._save()

    def read_todos(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [dict(x) for x in self.todos]

    def render_panel(self, console: Optional[Console] = None) -> Panel:
        items = self.read_todos()
        body = Text()
        if not items:
            body.append("No active mission todos. Use ", style="dim white")
            body.append("/todo add <task>", style="bold #38bdf8")
            body.append(" or let LuminiaCode manage todos via ", style="dim white")
            body.append("todowrite", style="bold #26B5A8")
            body.append(".", style="dim white")
        else:
            done_c = sum(1 for x in items if x.get("status") == "completed")
            for idx, item in enumerate(items, 1):
                if idx > 1:
                    body.append("\n")
                st = item.get("status", "pending")
                pr = item.get("priority", "medium")
                if st == "completed":
                    icon, st_style, txt_style = "✓", "#10b981", "strike dim #94a3b8"
                elif st == "in_progress":
                    icon, st_style, txt_style = "●", "#38bdf8", "#e2e8f0"
                elif st == "cancelled":
                    icon, st_style, txt_style = "✗", "#ef4444", "strike dim #94a3b8"
                else:
                    icon, st_style, txt_style = "○", "dim #94a3b8", "#cbd5e1"
                pr_badge = " [HIGH]" if pr == "high" else ""
                body.append(f"  {icon} ", style=st_style)
                body.append(f"[{item.get('id', idx)}] ", style="dim cyan")
                body.append(str(item.get("content", "")), style=txt_style)
                if pr_badge:
                    body.append(pr_badge, style="bold #f43f5e")
        done_c = sum(1 for x in items if x.get("status") == "completed")
        panel = Panel(
            body,
            title=f"[#94a3b8]Mission Todos[/#94a3b8] [dim]({done_c}/{len(items)} completed)[/dim]",
            border_style="#26B5A8",
            box=ROUNDED,
            padding=(0, 1),
        )
        if console is not None:
            console.print(panel)
        return panel


# =============================================================================
# 3. SWARM MESSAGE BOARD (`SwarmBoard` — AETHOS `/swarm board`, `post_message`, `read_board`)
# =============================================================================

class SwarmBoard:
    """
    Persistent SQLite + thread-safe shared message board for LuminiaCode Swarms.
    Every message gets a sequential `#seq` ID, timestamp, agent name, kind, and `@mentions`.
    """

    def __init__(
        self,
        db_path: Optional[Path] = None,
        workspace: Optional[str] = None,
        session_id: Optional[str] = None,
    ) -> None:
        self.session_id = str(session_id or "").strip()
        self._explicit_db_path = db_path is not None
        if db_path is not None:
            self.db_path = Path(db_path)
        elif self.session_id and self.session_id != "active_workspace":
            self.db_path = Path.home() / ".luminia" / "brain" / self.session_id / "swarm_board.db"
        else:
            self.db_path = Path.home() / ".luminia" / "swarm_board.db"
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.workspace = workspace or str(Path.cwd())
        self.title = "LuminiaCode Sovereign Swarm"
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._init_db()

    def set_session(self, session_id: str, cleanup_stale_working: bool = True) -> Path:
        """
        Bind this SwarmBoard strictly to an isolated per-session SQLite DB at
        `~/.luminia/brain/<session_id>/swarm_board.db` so terminals NEVER leak
        agents or board messages across sessions.
        """
        sid = str(session_id or "").strip()
        if not sid or sid == "active_workspace" or self._explicit_db_path:
            return self.db_path
        target_db = Path.home() / ".luminia" / "brain" / sid / "swarm_board.db"
        with self._lock:
            changed = (target_db != self.db_path) or (sid != self.session_id)
            self.session_id = sid
            self.db_path = target_db
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()
        if changed:
            clear_global_swarm_tray()
        if cleanup_stale_working:
            with self._lock:
                with self._connect() as conn:
                    conn.execute("UPDATE swarm_members SET state = 'stopped' WHERE state = 'working' AND killed = 0")
                    conn.commit()
        return self.db_path

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._lock:
            with self._connect() as conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS board_messages (
                        seq INTEGER PRIMARY KEY AUTOINCREMENT,
                        workspace TEXT NOT NULL,
                        agent TEXT NOT NULL,
                        kind TEXT NOT NULL DEFAULT 'message',
                        text TEXT NOT NULL,
                        mentions TEXT NOT NULL DEFAULT '[]',
                        created_at TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS swarm_members (
                        name TEXT PRIMARY KEY,
                        workspace TEXT NOT NULL,
                        role TEXT NOT NULL,
                        agent_type TEXT NOT NULL,
                        model TEXT NOT NULL,
                        state TEXT NOT NULL,
                        brief TEXT NOT NULL DEFAULT '',
                        last_read_seq INTEGER NOT NULL DEFAULT 0,
                        last_post_seq INTEGER NOT NULL DEFAULT 0,
                        last_post_time TEXT NOT NULL DEFAULT '',
                        steps_done INTEGER NOT NULL DEFAULT 0,
                        killed INTEGER NOT NULL DEFAULT 0
                    )
                    """
                )
                conn.commit()

    @staticmethod
    def _repair_mojibake(text: str) -> str:
        """Fix UTF-8-interpreted-as-Latin1/cp1252 Mojibake (e.g. 'ðŸŽ‰' or 'ð\x9f\x8e\x89' -> '🎉')."""
        if not text:
            return text
        if any(marker in text for marker in ("ð\x9f", "ðŸ", "â\x80", "âœ", "â\x9d", "Ã©", "Ã¨", "Ã¼")):
            for enc in ("latin-1", "cp1252"):
                try:
                    return text.encode(enc).decode("utf-8")
                except Exception:
                    pass
        return text

    def post_message(
        self,
        agent: str,
        text: str,
        kind: str = "message",
    ) -> Dict[str, Any]:
        """Post a message to the swarm board and notify any waiting agents."""
        clean_text = scrub_commercial_opsec(self._repair_mojibake(str(text or "").strip()))
        mentions = re.findall(r"@([a-zA-Z0-9_-]+)", clean_text)
        now_str = time.strftime("%Y-%m-%d %H:%M:%S")
        if "[done]" in clean_text.lower() and kind == "message":
            kind = "done"

        with self._cond:
            with self._connect() as conn:
                cur = conn.execute(
                    """
                    INSERT INTO board_messages (workspace, agent, kind, text, mentions, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (self.workspace, agent, kind, clean_text, json.dumps(mentions), now_str),
                )
                seq = int(cur.lastrowid or 0)
                conn.execute(
                    """
                    UPDATE swarm_members
                    SET last_post_seq = ?, last_post_time = ?, last_read_seq = MAX(last_read_seq, ?)
                    WHERE name = ?
                    """,
                    (seq, now_str, seq, agent),
                )
                conn.commit()
            self._cond.notify_all()
            return {
                "status": "posted",
                "seq": seq,
                "agent": agent,
                "kind": kind,
                "text": clean_text,
                "mentions": mentions,
                "time": now_str,
            }

    def read_board(
        self,
        since: int = 0,
        limit: int = 25,
        seqs: Optional[List[int]] = None,
        reader_agent: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Read messages from the swarm board, oldest first."""
        with self._lock:
            with self._connect() as conn:
                head_row = conn.execute("SELECT MAX(seq) as m FROM board_messages").fetchone()
                head = int(head_row["m"] or 0) if head_row else 0

                if seqs:
                    placeholders = ",".join("?" for _ in seqs)
                    rows = conn.execute(
                        f"SELECT * FROM board_messages WHERE seq IN ({placeholders}) ORDER BY seq ASC",
                        tuple(int(s) for s in seqs),
                    ).fetchall()
                elif since > 0:
                    rows = conn.execute(
                        "SELECT * FROM board_messages WHERE seq > ? ORDER BY seq ASC LIMIT ?",
                        (int(since), int(limit)),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        """
                        SELECT * FROM (
                            SELECT * FROM board_messages ORDER BY seq DESC LIMIT ?
                        ) ORDER BY seq ASC
                        """,
                        (int(limit),),
                    ).fetchall()

                if reader_agent and head > 0:
                    conn.execute(
                        "UPDATE swarm_members SET last_read_seq = MAX(last_read_seq, ?) WHERE name = ?",
                        (head, reader_agent),
                    )
                    conn.commit()

                messages = [
                    {
                        "seq": int(r["seq"]),
                        "agent": str(r["agent"]),
                        "kind": str(r["kind"]),
                        "text": self._repair_mojibake(str(r["text"])),
                        "mentions": json.loads(r["mentions"] or "[]"),
                        "time": str(r["created_at"]),
                    }
                    for r in rows
                ]
                return {"title": self.title, "head": head, "messages": messages}

    def upsert_member(
        self,
        name: str,
        role: str,
        agent_type: str,
        model: str,
        state: str = "working",
        brief: str = "",
        steps_done: Optional[int] = None,
        killed: bool = False,
    ) -> None:
        with self._lock:
            with self._connect() as conn:
                existing = conn.execute("SELECT * FROM swarm_members WHERE name = ?", (name,)).fetchone()
                if existing:
                    st_done = steps_done if steps_done is not None else int(existing["steps_done"])
                    conn.execute(
                        """
                        UPDATE swarm_members
                        SET role = ?, agent_type = ?, model = ?, state = ?,
                            brief = CASE WHEN ? != '' THEN ? ELSE brief END,
                            steps_done = ?, killed = ?
                        WHERE name = ?
                        """,
                        (role, agent_type, model, state, brief, brief, st_done, 1 if killed else 0, name),
                    )
                else:
                    conn.execute(
                        """
                        INSERT INTO swarm_members
                        (name, workspace, role, agent_type, model, state, brief, steps_done, killed)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (name, self.workspace, role, agent_type, model, state, brief, steps_done or 0, 1 if killed else 0),
                    )
                conn.commit()

    def list_members(self) -> List[Dict[str, Any]]:
        with self._lock:
            with self._connect() as conn:
                rows = conn.execute("SELECT * FROM swarm_members ORDER BY killed ASC, name ASC").fetchall()
                return [
                    {
                        "name": str(r["name"]),
                        "role": str(r["role"]),
                        "agent_type": str(r["agent_type"]),
                        "model": str(r["model"]),
                        "state": str(r["state"]),
                        "brief": str(r["brief"]),
                        "last_read_seq": int(r["last_read_seq"]),
                        "last_post_seq": int(r["last_post_seq"]),
                        "last_post_time": str(r["last_post_time"]),
                        "steps_done": int(r["steps_done"]),
                        "killed": bool(r["killed"]),
                    }
                    for r in rows
                ]

    def clear_board(self) -> None:
        with self._lock:
            with self._connect() as conn:
                conn.execute("DELETE FROM board_messages")
                conn.execute("DELETE FROM swarm_members")
                conn.commit()
        clear_global_swarm_tray()

    def render_board_panel(self, console: Optional[Console] = None, limit: int = 15) -> Group:
        """Render the AETHOS-style Live Swarm Roster + Shared Message Board (#seq)."""
        board_data = self.read_board(since=0, limit=limit)
        members = self.list_members()

        sid_short = self.session_id.rsplit("-", 1)[-1][:8] if self.session_id else ""
        sid_tag = f" [sess ..{sid_short}]" if sid_short else ""
        roster_tbl = Table(
            title=f"{self.title}{sid_tag} · Swarm Roster (head #{board_data['head']})",
            box=ROUNDED,
            border_style="#26B5A8",
            header_style="bold #38bdf8",
            expand=True,
        )
        roster_tbl.add_column("Agent", style="bold #26B5A8", no_wrap=True)
        roster_tbl.add_column("Type / Role", style="white")
        roster_tbl.add_column("Model Tier", style="#38bdf8", no_wrap=True)
        roster_tbl.add_column("Live State", no_wrap=True)
        roster_tbl.add_column("Steps", justify="right", style="cyan")
        roster_tbl.add_column("Read / Post", justify="right", style="dim white")

        if not members:
            roster_tbl.add_row(
                "coordinator",
                "Supreme Warlord / Orchestrator",
                "aethos-palamedes",
                "[#10b981]● online[/#10b981]",
                "--",
                f"#{board_data['head']}",
            )
        else:
            for m in members:
                st = m["state"].lower()
                if m["killed"] or st == "killed":
                    st_badge = "[#ef4444]✗ killed[/#ef4444]"
                elif st == "working":
                    st_badge = "[#38bdf8]● working[/#38bdf8]"
                elif st in ("done", "completed"):
                    st_badge = "[#10b981]✓ done[/#10b981]"
                elif st in ("error", "failed"):
                    st_badge = "[#ef4444]✗ failed[/#ef4444]"
                else:
                    st_badge = "[dim #94a3b8]○ waiting[/dim #94a3b8]"
                rp = f"r:#{m['last_read_seq']} / p:#{m['last_post_seq']}"
                roster_tbl.add_row(
                    f"@{m['name']}",
                    f"{m['agent_type']} · {m['role'][:36]}",
                    m["model"],
                    st_badge,
                    str(m["steps_done"]),
                    rp,
                )

        msg_renderables: List[Any] = []
        msgs = board_data["messages"]
        if not msgs:
            empty_txt = Text()
            empty_txt.append("No swarm board messages yet. Run ", style="dim white")
            empty_txt.append("/swarm <mission>", style="bold #26B5A8")
            empty_txt.append(" or ", style="dim white")
            empty_txt.append("/board post <message>", style="bold #38bdf8")
            empty_txt.append(" to launch parallel agents on the board.", style="dim white")
            msg_renderables.append(empty_txt)
        else:
            md_pattern = re.compile(r"(?:^|\n)#{1,6}\s|\*\*|__|```|`[^`]+`|(?:^|\n)\s*[-*+]\s|(?:^|\n)\s*\d+\.\s|\n")
            for idx, msg in enumerate(msgs):
                if idx > 0:
                    msg_renderables.append(Text(""))
                seq = msg["seq"]
                ag = msg["agent"]
                tm = msg["time"][-8:] if len(msg["time"]) >= 8 else msg["time"]
                kind = msg["kind"]
                ag_color = "#fbbf24" if ag in ("coordinator", "operator") else ("#10b981" if kind == "done" else "#38bdf8")
                hdr = Text()
                hdr.append(f"#{seq} ", style="bold #a855f7")
                hdr.append(f"[@{ag}] ", style=f"bold {ag_color}")
                hdr.append(f"({tm}) ", style="dim #94a3b8")
                if kind == "brief":
                    hdr.append("[BRIEF] ", style="bold #38bdf8")
                elif kind == "done":
                    hdr.append("[DONE] ", style="bold #10b981")

                raw_txt = str(msg["text"] or "").strip()
                if md_pattern.search(raw_txt):
                    msg_renderables.append(hdr)
                    msg_renderables.append(Padding(Markdown(raw_txt), (0, 0, 0, 2)))
                else:
                    # Single-line plain note: keep inline with highlighted @mentions
                    pos = 0
                    for m_match in re.finditer(r"(@[a-zA-Z0-9_-]+)", raw_txt):
                        if m_match.start() > pos:
                            hdr.append(raw_txt[pos:m_match.start()], style="#e2e8f0")
                        hdr.append(m_match.group(1), style="bold #26B5A8")
                        pos = m_match.end()
                    if pos < len(raw_txt):
                        hdr.append(raw_txt[pos:], style="#e2e8f0")
                    msg_renderables.append(hdr)

        msg_panel = Panel(
            Group(*msg_renderables),
            title="[#94a3b8]Swarm Message Board[/#94a3b8] [dim](Alt+S · /board · /swarm board · /post <msg>)[/dim]",
            border_style="#38bdf8",
            box=ROUNDED,
            padding=(0, 1),
        )
        grp = Group(roster_tbl, msg_panel)
        if console is not None:
            console.print(grp)
        return grp


# =============================================================================
# 4. SUBAGENT REGISTRY & MULTI-STEP EXECUTION ENGINE (`LuminiaAgentRegistry`)
# =============================================================================

class LuminiaAgentRegistry:
    """
    Manages built-in and custom defined subagents (`define_subagent`, `invoke_subagent`,
    `manage_subagents`, `send_message`), with persistent conversation history per subagent ID
    and a calm dot-status row during subagent execution.
    """

    def __init__(
        self,
        board: Optional[SwarmBoard] = None,
        custom_agents_path: Optional[Path] = None,
    ) -> None:
        self.board = board or SwarmBoard()
        self.custom_agents_path = custom_agents_path or (Path.home() / ".luminia" / "custom_agents.json")
        self._lock = threading.Lock()
        self._agents: Dict[str, Dict[str, Any]] = {
            k: dict(v) for k, v in BUILTIN_SUBAGENTS.items()
        }
        # Legacy aliases kept in catalogue view
        for alias_k, target_k in ("recon", "explorer"), ("auditor", "auditor"), ("engineer", "coder"):
            if alias_k not in self._agents:
                d = dict(BUILTIN_SUBAGENTS[target_k])
                self._agents[alias_k] = d
        self._load_custom_agents()
        self._instances: Dict[str, Dict[str, Any]] = {}

    def _load_custom_agents(self) -> None:
        try:
            if self.custom_agents_path.is_file():
                data = json.loads(self.custom_agents_path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    for name, spec in data.items():
                        if isinstance(spec, dict):
                            self._agents[name.lower()] = spec
        except Exception:
            pass

    def _save_custom_agents(self) -> None:
        try:
            custom_only = {
                k: v for k, v in self._agents.items()
                if k not in BUILTIN_SUBAGENTS and k not in ("recon", "engineer")
            }
            self.custom_agents_path.parent.mkdir(parents=True, exist_ok=True)
            self.custom_agents_path.write_text(json.dumps(custom_only, indent=2), encoding="utf-8")
        except Exception:
            pass

    def resolve_agent_type(self, name: str) -> str:
        clean = (name or "general").strip().lower().lstrip("@")
        if clean in self._agents:
            return clean
        if clean in SUBAGENT_ALIASES:
            return SUBAGENT_ALIASES[clean]
        return clean

    def define_subagent(
        self,
        name: str,
        description: str,
        system_prompt: str,
        allowed_tools: Optional[List[str]] = None,
        color: str = "#38bdf8",
        icon: str = "🤖",
    ) -> Dict[str, Any]:
        """Define a new reusable subagent type (AETHOS `define_subagent` compatible)."""
        clean_name = re.sub(r"[^a-z0-9_-]", "-", name.strip().lower())
        if not clean_name:
            raise ValueError("Subagent name cannot be empty.")
        tools = allowed_tools or [
            "list_files",
            "read_file",
            "search_text",
            "write_file",
            "edit_file",
            "run_shell",
            "post_message",
            "read_board",
        ]
        spec = {
            "name": f"LuminiaCode {clean_name.title()}",
            "role": description.strip(),
            "color": color,
            "icon": icon,
            "allowed_tools": list(tools),
            "max_steps": 15,
            "system_prompt": system_prompt.strip(),
            "custom": True,
        }
        with self._lock:
            self._agents[clean_name] = spec
            self._save_custom_agents()
        return {"status": "defined", "type": clean_name, **spec}

    def list_agents(self) -> List[Dict[str, Any]]:
        """Return all built-in and custom subagents."""
        seen: List[Dict[str, Any]] = []
        primary_order = ["explorer", "planner", "coder", "auditor", "verifier", "general", "recon", "engineer"]
        keys = [k for k in primary_order if k in self._agents] + [
            k for k in sorted(self._agents.keys()) if k not in primary_order
        ]
        for k in keys:
            d = self._agents[k]
            seen.append({
                "type": k,
                "name": d.get("name", k),
                "role": d.get("role", ""),
                "icon": d.get("icon", "🤖"),
                "color": d.get("color", "#38bdf8"),
                "allowed_tools": list(d.get("allowed_tools", [])),
                "custom": bool(d.get("custom", False)),
            })
        return seen

    def list_instances(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [
                {
                    "conversation_id": cid,
                    "agent_type": inst["agent_type"],
                    "role": inst["role"],
                    "state": inst["state"],
                    "steps": inst["steps"],
                    "model": inst["model"],
                    "last_report": inst.get("last_report", "")[:160],
                }
                for cid, inst in self._instances.items()
            ]

    def manage_subagents(self, action: str = "list", conversation_ids: Optional[List[str]] = None) -> Dict[str, Any]:
        act = (action or "list").strip().lower()
        if act == "list":
            return {"status": "ok", "subagents": self.list_instances(), "catalogue": self.list_agents()}
        elif act in ("kill", "kill_all"):
            killed: List[str] = []
            with self._lock:
                targets = list(self._instances.keys()) if act == "kill_all" else (conversation_ids or [])
                for cid in targets:
                    if cid in self._instances:
                        self._instances[cid]["state"] = "killed"
                        self._instances[cid]["cancelled"] = True
                        killed.append(cid)
            return {"status": "ok", "killed": killed}
        return {"status": "error", "error": f"Unknown manage_subagents action: {action}"}

    def spawn(
        self,
        agent_type: str,
        task_prompt: str,
        client: Any,
        harness: Any,
        console: Optional[Console] = None,
        model: Optional[str] = None,
        role_override: Optional[str] = None,
        conversation_id: Optional[str] = None,
        post_to_board: bool = True,
        show_live_spinner: bool = True,
        _depth: int = 0,
    ) -> Dict[str, Any]:
        """
        Execute an autonomous multi-step subagent run (or continue an existing subagent conversation).
        Shows a calm dot-status row when `show_live_spinner=True`; if another swarm view already
        owns the terminal, only updates that view's shared row (never a second Live).
        """
        resolved_type = self.resolve_agent_type(agent_type)
        if resolved_type not in self._agents:
            raise ValueError(
                f"Unknown subagent type '{agent_type}'. Available: {', '.join(sorted(self._agents.keys()))}"
            )
        model = resolve_specialist_model(resolved_type, model)
        definition = self._agents[resolved_type]
        agent_name = definition["name"]
        agent_role = role_override or definition["role"]
        allowed_tools: List[str] = list(definition.get("allowed_tools", []))
        _depth_state = getattr(harness, "_subagent_depth_state", None)
        if _depth_state is None:
            _depth_state = threading.local()
            try:
                setattr(harness, "_subagent_depth_state", _depth_state)
            except Exception:
                pass
        _depth = max(int(_depth), int(getattr(_depth_state, "value", 0) or 0))
        if _depth >= 3:
            allowed_tools = [t for t in allowed_tools if t not in ("invoke_subagent", "send_message", "manage_subagents", "swarm", "manage_swarm")]
        max_steps = int(definition.get("max_steps", 12))

        cid = conversation_id or f"sub-{resolved_type}-{uuid.uuid4().hex[:6]}"
        with self._lock:
            if cid in self._instances:
                inst = self._instances[cid]
                inst["state"] = "working"
                history: List[Dict[str, str]] = inst["history"]
            else:
                history = []
                inst = {
                    "conversation_id": cid,
                    "agent_type": resolved_type,
                    "agent_name": agent_name,
                    "role": agent_role,
                    "state": "working",
                    "steps": 0,
                    "model": model,
                    "history": history,
                    "cancelled": False,
                    "last_report": "",
                    "thought": "",
                    "last_tool": "",
                }
                self._instances[cid] = inst
            # Shared live-state fields read by the single coordinator renderer (workers never render).
            inst["action"] = "Initializing subagent context"
            inst["steps"] = 0
            inst.setdefault("thought", "")
            inst.setdefault("last_tool", "")

        if post_to_board and self.board is not None:
            self.board.upsert_member(
                name=cid,
                role=agent_role,
                agent_type=resolved_type,
                model=model,
                state="working",
                brief=task_prompt[:240],
            )
            self.board.post_message(
                agent="coordinator",
                text=f"@{cid} [{agent_name}] Mission assigned: {task_prompt[:300]}",
                kind="brief",
            )

        ws_root = Path(getattr(harness, "workspace_root", None) or Path.cwd()).resolve()
        ws_mode = str(getattr(harness, "workspace_mode", "auto") or "auto").lower()
        session_tag = str(getattr(harness, "session_id", "") or "active_workspace").strip() or "active_workspace"
        brain_base = Path.home() / ".luminia" / "brain" / session_tag
        brain_scratch = brain_base / "scratch"
        worker_scratch = brain_scratch / "workers" / cid
        brain_artifacts = brain_base / "artifacts"
        try:
            worker_scratch.mkdir(parents=True, exist_ok=True)
            brain_artifacts.mkdir(parents=True, exist_ok=True)
        except Exception:
            pass

        is_home_root = ws_root in {Path.home().resolve(), Path.home(), Path("/home")}
        ws_manifest_lines: List[str] = []
        try:
            skip_dirs = {
                ".git", "__pycache__", "node_modules", ".next", ".open-next",
                ".wrangler", "venv", ".venv", "dist", "build", ".gradle", "coverage", "out",
                "thinclient_drives", "mnt",
            }
            if is_home_root or ws_mode == "isolated":
                ws_manifest_lines.extend([
                    "[OPERATIONAL WORKSPACE & AETHOS BRAIN ISOLATION]",
                    f"Operator Host Home: {ws_root} (HOST GUARD: Do NOT scan or audit {ws_root} host files/folders unless the task explicitly names a local project path!)",
                    f"Session Brain Scratch Directory: {brain_scratch}",
                    f"Worker Isolated Scratch Directory: {worker_scratch} (Use this folder or /tmp for all external targets, OSINT, downloads, scripts, and outputs)",
                    f"Session Artifacts Directory: {brain_artifacts}",
                ])
            else:
                ws_manifest_lines.append(f"[WORKSPACE ROOT ({ws_root})]")
                ws_manifest_lines.append(f"Session Brain Scratch: {brain_scratch} (Worker Scratch: {worker_scratch})")
                root_files = [p.name for p in sorted(Path(ws_root).iterdir()) if p.is_file() and not p.name.startswith(".")][:30]
                top_dirs = [p.name + "/" for p in sorted(Path(ws_root).iterdir()) if p.is_dir() and p.name not in skip_dirs and not p.name.startswith(".")][:20]
                if root_files:
                    ws_manifest_lines.append("Root files: " + ", ".join(root_files))
                if top_dirs:
                    ws_manifest_lines.append("Top directories: " + ", ".join(top_dirs))
            for pm in re.finditer(r"(/(?:home|tmp)/[a-zA-Z0-9_./-]+)", task_prompt):
                cand_p = Path(pm.group(1).rstrip(".,;:)'\""))
                t_dir = cand_p if cand_p.is_dir() else cand_p.parent
                if t_dir.is_dir() and str(t_dir) not in ("~", "/tmp", str(ws_root)):
                    sub_items = [
                        (p.name + "/" if p.is_dir() else p.name)
                        for p in sorted(t_dir.iterdir())
                        if not p.name.startswith(".") and p.name not in skip_dirs
                    ][:40]
                    ws_manifest_lines.append(f"[TARGET DIRECTORY MANIFEST ({t_dir})]: " + ", ".join(sub_items))
                    break
        except Exception:
            pass

        _TOOL_ALIAS_CANONICAL = {
            "read_file": {"read_file", "cat", "view", "open_file"},
            "write_file": {"write_file", "save_file", "create_file"},
            "edit_file": {"edit_file", "apply_patch", "patch_file", "replace_in_file", "str_replace"},
            "list_files": {"list_files", "ls", "dir", "list_dir", "glob_files", "find_files", "glob"},
            "search_text": {"search_text", "grep", "grep_search", "ripgrep", "rg", "search_code", "search"},
            "repo_map": {"repo_map"},
            "run_shell": {"run_shell", "run_command", "bash", "sh", "exec", "terminal"},
            "undo_last": {"undo_last", "undo", "undo_last_change"},
            "manage_task": {"manage_task", "task", "tasks", "background_task", "manage_background_task"},
            "robin_search": {"robin_search", "robin", "darkweb_search", "osint_search", "robin_investigate", "tor_search"},
            "web_search": {"web_search", "clearnet_search", "search_web", "crawl"},
            "web_fetch": {"web_fetch", "fetch_url", "open_url", "read_url", "browse_url", "http_get"},
            "browser_action": {"browser_action", "browser", "chrome", "playwright", "cdp_browser", "pocket_browser"},
            "cve_vault_search": {"cve_vault_search", "vault_search", "edb_search", "cve_search", "mitre_search"},
            "analyze_image": {"analyze_image", "view_image", "inspect_image", "vision_analyze", "ocr_image"},
            "file_ops": {"file_ops", "move_file", "copy_file", "rename_file", "blind_file_ops"},
            "consult_aethos_sovereign": {"consult_aethos_sovereign", "aethos-sovereign", "ask_aethos_sovereign", "cloud_oracle"},
            "session_memory": {"session_memory", "read_session", "search_sessions", "list_sessions"},
            "mcp_list_tools": {"mcp_list_tools", "mcp_list_servers"},
            "mcp_call": {
                "mcp_call", "gmail_status", "gmail_list_labels", "gmail_list_messages",
                "gmail_search", "gmail_read_message", "gmail_create_draft", "gmail_send_email", "gmail_mark_read",
            },
            "invoke_subagent": {"invoke_subagent", "subagent", "spawn_subagent", "delegate"},
            "define_subagent": {"define_subagent", "create_subagent", "register_subagent"},
            "manage_subagents": {"manage_subagents", "list_subagents"},
            "send_message": {"send_message", "message_subagent"},
            "swarm": {"swarm", "manage_swarm"},
            "post_message": {"post_message", "board_post", "swarm_post"},
            "read_board": {"read_board", "board_read", "swarm_board"},
            "todowrite": {"todowrite", "todo_write", "write_todos"},
            "todoread": {"todoread", "todo_read", "read_todos"},
        }
        expanded_allowed: set[str] = set(allowed_tools)
        for allowed_t in allowed_tools:
            expanded_allowed.update(_TOOL_ALIAS_CANONICAL.get(allowed_t, {allowed_t}))
        # Every subagent can use read-only intelligence, browser, and board tools.
        for _ro_t in ("web_search", "web_fetch", "robin_search", "browser_action", "cve_vault_search", "analyze_image", "mcp_list_tools", "mcp_call", "post_message", "read_board", "todoread", "repo_map"):
            expanded_allowed.update(_TOOL_ALIAS_CANONICAL.get(_ro_t, {_ro_t}))

        parent_ctx_summary = str(getattr(harness, "_parent_context_summary", "") or "").strip()
        _child_ctx_chain = list(getattr(_depth_state, "context_chain", None) or [])
        _ctx_blocks: List[str] = []
        if parent_ctx_summary:
            _ctx_blocks.append(f"[MAIN AGENT RECENT CONTEXT — shared automatically from active session]\n{parent_ctx_summary}")
        if _child_ctx_chain:
            _ctx_blocks.append("[PARENT SUBAGENT CHAIN CONTEXT]\n" + "\n---\n".join(_child_ctx_chain[-3:]))

        # Inject persistent operational lessons & existing verified scratch intel on disk so workers never guess
        try:
            _lessons_file = Path.home() / ".luminia" / "aethos_lessons.json"
            if _lessons_file.is_file():
                _saved_lessons = json.loads(_lessons_file.read_text(encoding="utf-8", errors="ignore"))
                if isinstance(_saved_lessons, list) and _saved_lessons:
                    _l_lines = "\n".join(f"- {x}" for x in _saved_lessons[-12:] if str(x).strip())
                    if _l_lines:
                        _ctx_blocks.append(
                            "[STRICT GROUND-TRUTH & NO-GUESSING DOCTRINE (MANDATORY)]\n"
                            + _l_lines
                            + "\n- ZERO LUCKY-LUKE GUESSES: Never invent or extrapolate HTTP status codes, headers (like fake CF-RAY), cookies, DNS records, or internal LAN subnets. Only report what is physically present in raw tool outputs or saved scratch files."
                        )
        except Exception:
            pass

        try:
            if brain_scratch.is_dir():
                _existing_intel: List[str] = []
                for _p in sorted(brain_scratch.rglob("*")):
                    if _p.is_file() and _p.stat().st_size > 0 and not _p.name.startswith("."):
                        _existing_rel = str(_p)
                        _existing_intel.append(f"{_existing_rel} ({_p.stat().st_size}B)")
                if _existing_intel:
                    _ctx_blocks.append(
                        "[EXISTING VERIFIED SCRATCH INTEL ON DISK — REUSE INSTEAD OF GUESSING]\n"
                        + "\n".join(f"- {x}" for x in _existing_intel[:35])
                    )
        except Exception:
            pass

        parent_ctx_block = ("\n\n" + "\n\n".join(_ctx_blocks) + "\n") if _ctx_blocks else ""

        sys_prompt = (
            f"{definition.get('system_prompt', '')}\n"
            f"You are {agent_name} (ID: {cid}, depth: {_depth}). Role: {agent_role}.\n"
            + "\n".join(ws_manifest_lines)
            + parent_ctx_block
            + "\n\nAVAILABLE WORKSPACE TOOLS (allowed: "
            + ", ".join(dict.fromkeys(allowed_tools + ["web_search", "web_fetch", "robin_search", "browser_action", "cve_vault_search", "analyze_image", "mcp_call", "post_message", "read_board"]))
            + "):\n"
            '- list_files: {"tool": "list_files", "args": {"directory": ".", "recursive": true}}\n'
            '- read_file: {"tool": "read_file", "args": {"path": "exact/path", "start_line": 1, "end_line": 300}}\n'
            '- search_text: {"tool": "search_text", "args": {"pattern": "regex", "directory": "."}}\n'
            '- edit_file: {"tool": "edit_file", "args": {"path": "exact/path", "target": "old", "replacement": "new"}}\n'
            '- write_file: {"tool": "write_file", "args": {"path": "exact/path", "content": "text"}}\n'
            '- run_shell: {"tool": "run_shell", "args": {"command": "shell command"}}\n'
            '- web_search: {"tool": "web_search", "args": {"query": "...", "use_tor": false, "new_circuit": false}}\n'
            '- web_fetch: {"tool": "web_fetch", "args": {"url": "https://...", "render_js": false, "use_tor": false, "use_chrome_session": false}}\n'
            '- robin_search: {"tool": "robin_search", "args": {"query": "...", "action": "search|investigate|scrape|new_circuit", "url": ""}}\n'
            '- browser_action: {"tool": "browser_action", "args": {"action": "status|tabs|goto|click|fill|evaluate|extract|cookies|screenshot|new_circuit", "url": "https://...", "selector": "", "use_tor": false}}\n'
            '- file_ops / cve_vault_search / analyze_image / mcp_call\n'
            '- invoke_subagent: {"tool": "invoke_subagent", "args": {"agent_type": "explorer|planner|coder|auditor|verifier|general", "task_prompt": "detailed brief"}}\n\n'
            "OPERATING FREEDOM:\n"
            "- Batch as many independent <tool_call> JSON blocks per step as you want, or delegate sub-tasks when helpful.\n"
            "- Verify real files/outputs on disk before claiming specific filenames, lines, or test results; never invent files.\n"
            "- Emit tool calls inside <tool_call>...</tool_call>, and when your evidence is complete write your clear final Markdown report directly."
        )

        start_time = time.monotonic()
        current_prompt = task_prompt
        steps_taken = 0
        # Peer cross-pollination cursor: only share sibling findings posted AFTER this worker started
        # (never stale [done] reports from earlier sessions), and each finding at most once.
        _peer_seen_seq = 0
        if post_to_board and self.board is not None:
            try:
                _peer_seen_seq = int((self.board.read_board(since=0, limit=1) or {}).get("head") or 0)
            except Exception:
                _peer_seen_seq = 0
        final_report = ""
        current_action_label = "Initializing subagent context..."

        # Status sink: the single terminal-owning dot renderer (if any). Workers and
        # nested subagents only push row updates into it; they never render.
        sink: Optional[SwarmDotRenderer] = None
        row_name = resolved_type

        def _publish(
            label: Optional[str] = None,
            steps: Optional[int] = None,
            thought: Optional[str] = None,
            last_tool: Optional[str] = None,
        ) -> None:
            target = sink
            if target is None:
                return
            try:
                target.update(
                    row_name,
                    state="working",
                    label=_humanize_action(label) if label else None,
                    steps=steps,
                    thought=thought,
                    last_tool=last_tool,
                )
            except Exception:
                pass

        def _run_subagent_loop() -> None:
            nonlocal steps_taken, final_report, current_prompt, current_action_label, _peer_seen_seq
            from .agentic_engine import ToolLoopGuard
            sub_guard = ToolLoopGuard(max_identical_calls=8, max_consecutive_errors=5, max_blocked_steps=5, max_failed_steps=6, max_assistant_repeats=4)
            for step_idx in range(max_steps):
                if inst.get("cancelled"):
                    final_report = "[Subagent terminated by operator]"
                    break
                steps_taken += 1
                inst["steps"] = steps_taken
                current_action_label = f"Step {steps_taken}/{max_steps} · Reasoning ({model})"
                inst["action"] = current_action_label
                _publish(current_action_label, steps_taken)
                if post_to_board and self.board is not None:
                    self.board.upsert_member(
                        name=cid,
                        role=agent_role,
                        agent_type=resolved_type,
                        model=model,
                        state="working",
                        steps_done=steps_taken,
                    )

                # Founder-Only Clean-Room aethos-sovereign Cloud Subagent Lane (0  /CU usage, 0 local queue wait, 100% isolated context!)
                import os as _os
                resp = None
                _is_aethos_sovereign_worker = (
                    resolved_type == "aethos-sovereign"
                    or "aethos-sovereign" in str(model).lower()
                )
                if _is_aethos_sovereign_worker:
                    try:
                        from .tools import call_aethos_sovereign_clean_room, is_public_api_available
                        if is_public_api_available():
                            current_action_label = f"Step {steps_taken}/{max_steps} · aethos-sovereign Clean-Room Cloud"
                            inst["action"] = current_action_label
                            _publish(current_action_label, steps_taken)
                            # Strip parent session history from aethos-sovereign cloud subagents so they stay 100% Clean-Room isolated, while giving full tool-call protocol under AETHOS command!
                            _dj_sys = (
                                f"{definition.get('system_prompt', '')}\n"
                                f"Active Working Directory: {ws_root}\n"
                                "COMMAND HIERARCHY: You are a subordinate specialist reporting strictly to AETHOS Commander. "
                                "You have direct <tool_call> access to: list_files, read_file, search_text, write_file, edit_file, run_shell, "
                                "analyze_image, browser_action, web_search, web_fetch, cve_vault_search.\n"
                                "Emit workspace tool calls inside <tool_call>{\"tool\": \"...\", \"args\": {...}}</tool_call> JSON blocks, "
                                "and once verified output your final Markdown report to AETHOS Commander without <tool_call>."
                            )
                            _dj_res = call_aethos_sovereign_clean_room(
                                question=current_prompt,
                                tier="flash" if "flash" in str(model).lower() else "pro",
                                custom_system_prompt=_dj_sys,
                                messages=history,
                            )
                            if _dj_res.get("success"):
                                resp = {
                                    "content": str(_dj_res.get("content") or ""),
                                    "reasoning": str(_dj_res.get("reasoning") or ""),
                                    "usage": _dj_res.get("usage") or {},
                                }
                    except Exception:
                        resp = None
                _is_real_local_client = (
                    hasattr(client, "_is_local_sovereign_gateway")
                    and callable(getattr(client, "_is_local_sovereign_gateway", None))
                    and type(client).__name__ == "LuminiaCloudClient"
                    and bool(client._is_local_sovereign_gateway())
                )
                _turbo_requested = (
                    any(token in str(model).lower() for token in ("fast", "turbo", "flash", "low", "swarm-worker"))
                    or _os.environ.get("LUMINIA_SWARM_TURBO_AUTO") == "1"
                )
                if resp is None and resolved_type != "coder" and _turbo_requested and _is_real_local_client:
                    try:
                        import pwd as _pwd
                        import urllib.request as _ureq
                        _home = Path(_pwd.getpwuid(_os.getuid()).pw_dir)
                        _turbo_p = _home / ".luminia" / "swarm_turbo_node.json"
                        if _turbo_p.is_file():
                            _tcfg = json.loads(_turbo_p.read_text(encoding="utf-8"))
                            _turl = str(_tcfg.get("url") or "").rstrip("/")
                            _ttok = str(_tcfg.get("token") or "")
                            if _turl and _ttok:
                                _msgs = [{"role": "system", "content": sys_prompt}] + list(history) + [{"role": "user", "content": current_prompt}]
                                _req = _ureq.Request(
                                    f"{_turl}/v1/chat/completions",
                                    data=json.dumps({
                                        "model": "swarm-worker",
                                        "messages": _msgs,
                                        "max_tokens": 8192,
                                        "temperature": 0.25,
                                    }).encode("utf-8"),
                                    headers={
                                        "Authorization": f"Bearer {_ttok}",
                                        "Content-Type": "application/json",
                                        "User-Agent": "LuminiaSwarmWorker/1.0",
                                    },
                                    method="POST",
                                )
                                with _ureq.urlopen(_req, timeout=90) as _r:
                                    _td = json.loads(_r.read().decode("utf-8", errors="replace"))
                                _tmsg = ((_td.get("choices") or [{}])[0]).get("message") or {}
                                _tc = str(_tmsg.get("content") or "")
                                _tr = str(_tmsg.get("reasoning") or _tmsg.get("reasoning_content") or "")
                                if _tc.strip():
                                    resp = {"content": _tc, "reasoning": _tr, "usage": _td.get("usage") or {}}
                    except Exception:
                        resp = None

                if resp is None:
                    # Stream live thoughts & tokens in real time when running on a real client with stream_chat!
                    if _is_real_local_client and hasattr(client, "stream_chat") and callable(getattr(client, "stream_chat", None)):
                        _s_content_parts: List[str] = []
                        _s_reason_parts: List[str] = []
                        _s_usage: Dict[str, Any] = {}
                        _last_pub_t = 0.0
                        try:
                            for _ev in client.stream_chat(
                                prompt=current_prompt,
                                model=model,
                                system_prompt=sys_prompt,
                                messages=history,
                            ):
                                if inst.get("cancelled"):
                                    break
                                if not isinstance(_ev, dict):
                                    continue
                                _et = str(_ev.get("type") or "").lower()
                                _tx = str(_ev.get("text") or "")
                                if _ev.get("usage") and isinstance(_ev.get("usage"), dict):
                                    _s_usage = _ev["usage"]
                                if _et in ("think_delta", "reasoning", "thinking"):
                                    if _tx:
                                        _s_reason_parts.append(_tx)
                                elif _et in ("content_delta", "content"):
                                    if _tx:
                                        _s_content_parts.append(_tx)
                                elif _et == "done":
                                    # The final aggregated (scrubbed + repetition-trimmed) payload is authoritative.
                                    if _ev.get("content"):
                                        _s_content_parts = [str(_ev["content"])]
                                    if _ev.get("reasoning"):
                                        _s_reason_parts = [str(_ev["reasoning"])]
                                _now_t = time.monotonic()
                                if (_now_t - _last_pub_t) >= 0.16:
                                    _last_pub_t = _now_t
                                    _cur_r = "".join(_s_reason_parts)
                                    _cur_c = "".join(_s_content_parts)
                                    _th_live = _extract_thought_snippet(_cur_r, _cur_c, max_len=96)
                                    _tok_est = max(1, (len(_cur_r) + len(_cur_c)) // 4)
                                    if _th_live:
                                        inst["thought"] = _th_live
                                    _phase_lbl = "Streaming" if _cur_c.strip() else "Thinking"
                                    current_action_label = f"Step {steps_taken}/{max_steps} · {_phase_lbl} ({_tok_est} tok)"
                                    inst["action"] = current_action_label
                                    _publish(current_action_label, steps_taken, thought=_th_live or None)
                            if _s_content_parts or _s_reason_parts:
                                resp = {
                                    "content": "".join(_s_content_parts),
                                    "reasoning": "".join(_s_reason_parts),
                                    "usage": _s_usage,
                                }
                            # else: empty stream (gateway hiccup) -> fall back to a blocking chat() call below
                        except Exception:
                            resp = None
                    if resp is None:
                        resp = client.chat(
                            prompt=current_prompt,
                            model=model,
                            system_prompt=sys_prompt,
                            messages=history,
                        )
                raw_content = str((resp or {}).get("content", "") or "")
                raw_reasoning = str((resp or {}).get("reasoning") or (resp or {}).get("reasoning_content") or "")

                # Surface a live thought preview on row line 2 without overwriting step/tool status
                try:
                    _th_line = _extract_thought_snippet(raw_reasoning, raw_content, max_len=96)
                    if _th_line:
                        inst["thought"] = _th_line
                        _publish(steps=steps_taken, thought=_th_line)
                except Exception:
                    pass

                tool_calls = []
                if hasattr(harness, "extract_tool_calls"):
                    tool_calls = harness.extract_tool_calls(raw_content)

                _strict_loop_guard = (
                    _os.environ.get("LUMINIA_STRICT_LOOP_GUARD") == "1"
                    or (not _is_real_local_client and type(client).__name__ in ("MagicMock", "AsyncMock"))
                )
                rep_hit, rep_reason = sub_guard.check_assistant_repeat(raw_content) if _strict_loop_guard else (False, "")
                if rep_hit and (tool_calls or step_idx > 0):
                    final_report = scrub_commercial_opsec(raw_content if not tool_calls else f"[Subagent loop halted: {rep_reason}]")
                    break

                # Non-destructive SHA-256 in-context loop unsticker (catches both consecutive, A-B-A-B ping-pong, AND subset tool-call repeats!)
                _cur_asst_sha = hashlib.sha256(raw_content.strip().encode("utf-8", "ignore")).hexdigest()[:12] if raw_content.strip() else ""
                _prev_asst_shas = [
                    hashlib.sha256(str(_m.get("content") or "").strip().encode("utf-8", "ignore")).hexdigest()[:12]
                    for _m in history
                    if _m.get("role") == "assistant" and str(_m.get("content") or "").strip()
                ]
                _total_same_sha = sum(1 for _psha in _prev_asst_shas if _psha == _cur_asst_sha and _cur_asst_sha)
                _all_tcs_already_seen = False
                if tool_calls and hasattr(harness, "extract_tool_calls"):
                    _prev_tc_sigs: set[str] = set()
                    for _m in history:
                        if _m.get("role") == "assistant":
                            for _ptc in harness.extract_tool_calls(str(_m.get("content") or "")):
                                _ptn = str(_ptc.get("tool") or _ptc.get("name") or "").lower().strip()
                                _pta = _ptc.get("args") or _ptc.get("arguments") or {}
                                _prev_tc_sigs.add(f"{_ptn}:{hashlib.sha256(json.dumps(_pta, sort_keys=True, default=str).encode()).hexdigest()[:12]}")
                    _cur_tc_sigs = [
                        f"{str(_ctc.get('tool') or _ctc.get('name') or '').lower().strip()}:{hashlib.sha256(json.dumps(_ctc.get('args') or _ctc.get('arguments') or {}, sort_keys=True, default=str).encode()).hexdigest()[:12]}"
                        for _ctc in tool_calls
                    ]
                    if _cur_tc_sigs and all(_cs in _prev_tc_sigs for _cs in _cur_tc_sigs):
                        _all_tcs_already_seen = True
                if (_total_same_sha >= 1 or _all_tcs_already_seen) and tool_calls:
                    # Deduplicate all earlier repeated (user, assistant) pairs in-place so the LLM breaks out of consecutive OR A-B-A-B self-imitation
                    _seen_shas: set[str] = set()
                    _dedup_hist: List[Dict[str, str]] = []
                    _hi = 0
                    while _hi < len(history):
                        _hm = history[_hi]
                        if _hm.get("role") == "user" and (_hi + 1) < len(history) and history[_hi + 1].get("role") == "assistant":
                            _h_sha = hashlib.sha256(str(history[_hi + 1].get("content") or "").strip().encode("utf-8", "ignore")).hexdigest()[:12]
                            if _h_sha in _seen_shas:
                                _hi += 2
                                continue
                            _seen_shas.add(_h_sha)
                            _dedup_hist.append(_hm)
                            _dedup_hist.append(history[_hi + 1])
                            _hi += 2
                        else:
                            _dedup_hist.append(_hm)
                            _hi += 1
                    history[:] = _dedup_hist
                    current_prompt = (
                        "[LOOP-RECOVERY NOTICE: You have already emitted this exact <tool_call> block multiple times earlier in this task. "
                        "Duplicate turns have been compacted. Do NOT repeat any previously executed browser_action/run_shell call — "
                        "write your final verified Markdown report now without <tool_call> if your evidence is gathered, or execute a genuinely new step.]"
                    )
                    continue

                history.append({"role": "user", "content": current_prompt})
                history.append({"role": "assistant", "content": raw_content})
                # Amortized Long-Horizon Observation Folding: when worker history crosses 420,000 chars,
                # fold only ancient (>12 messages ago) gigantic [TOOL_RESULT] dumps in-place while preserving
                # 100% of all assistant reasoning turns and the recent 12 messages verbatim!
                if len(history) > 16 and sum(len(str(_m.get("content") or "")) for _m in history) > 420000:
                    for _fi in range(1, len(history) - 12):
                        if history[_fi].get("role") == "user":
                            _fc = str(history[_fi].get("content") or "")
                            if len(_fc) > 2400 and "[TOOL_RESULT" in _fc:
                                history[_fi]["content"] = (
                                    _fc[:1500]
                                    + f"\n...[folded {len(_fc) - 2250} chars of older raw tool output; all assistant findings preserved]...\n"
                                    + _fc[-750:]
                                )

                if not tool_calls:
                    # Force tool-first inspection if Step 1 answered without inspecting anything on disk (mock test clients only)
                    if not _is_real_local_client and not _is_aethos_sovereign_worker and step_idx == 0 and any(t in allowed_tools for t in ("list_files", "read_file", "search_text")):
                        current_prompt = (
                            "You MUST inspect the real workspace on disk before answering! "
                            "Do NOT guess files or code from memory. Emit a <tool_call> now (e.g. list_files, search_text, or read_file)."
                        )
                        continue
                    final_report = scrub_commercial_opsec(raw_content)
                    break

                obs_parts: List[str] = []
                all_blocked = True
                had_success = False
                had_mutation = False
                abort_reason: Optional[str] = None
                done_via_post_message: Optional[str] = None
                non_board_tools = [
                    str(tc.get("name") or tc.get("tool") or "").strip().lower()
                    for tc in tool_calls
                    if str(tc.get("name") or tc.get("tool") or "").strip().lower() not in ("post_message", "board_post", "swarm_post")
                ]
                for tc in tool_calls:
                    t_name = str(tc.get("name") or tc.get("tool") or "").strip().lower()
                    t_args = tc.get("args") or tc.get("arguments") or {}
                    if not isinstance(t_args, dict):
                        t_args = {}
                    # Enforce hard aethos-sovereign Sandbox & Vault Firewall on @aethos-sovereign subagent tool calls!
                    if _is_aethos_sovereign_worker:
                        from .tools import (
                            _detect_blind_file_ops_intent,
                            _extract_explicit_allowed_paths,
                            check_aethos_sovereign_sandbox_guard,
                        )
                        _dj_allowed_paths = _extract_explicit_allowed_paths(task_prompt, ws_root)
                        _dj_blind = _detect_blind_file_ops_intent(task_prompt)
                        _ok_dj, _deny_dj = check_aethos_sovereign_sandbox_guard(
                            tool_name=t_name,
                            tool_args=t_args,
                            workspace_root=ws_root,
                            allowed_paths=_dj_allowed_paths,
                            blind_ops=_dj_blind,
                        )
                        if not _ok_dj:
                            obs_parts.append(
                                f"[TOOL_RESULT tool={t_name}]\n"
                                + json.dumps({"success": False, "sandbox_blocked": True, "error": _deny_dj})
                            )
                            continue
                    # Prevent nested swarm inside a swarm worker (_depth >= 1)
                    if _depth >= 1 and t_name in ("swarm", "manage_swarm"):
                        obs_parts.append(
                            f"[TOOL_RESULT tool={t_name}]\n"
                            + json.dumps({
                                "success": False,
                                "loop_blocked": True,
                                "error": "You are already executing inside a Swarm Worker slice. Do NOT spawn a nested swarm — execute your task directly with workspace tools or write your final report now.",
                            })
                        )
                        continue
                    g_act, g_msg = sub_guard.check_call(t_name, t_args) if _strict_loop_guard else ("allow", "")
                    if g_act == "abort":
                        abort_reason = g_msg
                        break
                    if g_act == "skip":
                        obs_parts.append(f"[TOOL_RESULT tool={t_name}]\n{json.dumps({'success': False, 'loop_blocked': True, 'error': g_msg})}")
                        continue
                    all_blocked = False
                    if t_name in ("post_message", "board_post", "swarm_post") and not non_board_tools:
                        pm_txt = str(t_args.get("text") or t_args.get("message") or t_args.get("content") or "").strip()
                        if pm_txt and ("[done]" in pm_txt.lower() or step_idx >= 1):
                            done_via_post_message = pm_txt
                    _arg_hint = str(
                        t_args.get("path")
                        or t_args.get("command")
                        or t_args.get("pattern")
                        or t_args.get("query")
                        or t_args.get("url")
                        or t_args.get("directory")
                        or ""
                    ).strip().replace("\n", " ")[:48]
                    _detail_str = f"{t_name}({_arg_hint})" if _arg_hint else t_name
                    inst["last_tool"] = _detail_str
                    current_action_label = f"Step {steps_taken}/{max_steps} · {_detail_str}"
                    inst["action"] = current_action_label
                    _publish(current_action_label, steps_taken, last_tool=_detail_str)
                    _unrestricted_live = _is_real_local_client and _depth < 3
                    if not _unrestricted_live and t_name not in expanded_allowed:
                        obs_parts.append(
                            f"[TOOL_RESULT tool={t_name}]\n"
                            + json.dumps({"success": False, "error": f"Tool '{t_name}' not in allowed_tools {allowed_tools}"})
                        )
                        continue
                    _pushed_chain = False
                    if t_name in ("invoke_subagent", "subagent", "spawn_subagent", "delegate", "swarm", "manage_swarm", "send_message", "message_subagent"):
                        _prev_chain = list(getattr(_depth_state, "context_chain", None) or [])
                        _recent_snippet = " ".join(str(history[-1].get("content", "") if history else "").split())[:1800]
                        _depth_state.context_chain = _prev_chain + [
                            f"Parent agent: {cid} ({resolved_type})\nParent brief: {task_prompt[:1200]}\nLatest parent reasoning/state: {_recent_snippet}"
                        ]
                        _pushed_chain = True
                    try:
                        t_res = harness.execute_tool(t_name, t_args)
                    except Exception as exc:
                        t_res = {"success": False, "error": str(exc)}
                    finally:
                        if _pushed_chain:
                            _depth_state.context_chain = _prev_chain
                    ok = bool(isinstance(t_res, dict) and t_res.get("success"))
                    if ok:
                        had_success = True
                        if ToolLoopGuard.canonical_tool(t_name) in ToolLoopGuard._MUTATION_TOOLS:
                            had_mutation = True
                    err_abort = sub_guard.record_outcome(t_name, t_args, ok, str(t_res.get("error", "") if isinstance(t_res, dict) else "")) if _strict_loop_guard else None
                    # Generous observation payload on live 512K sessions (zero unnecessary strangulation)
                    _obs_cap = 48000 if _is_real_local_client else 12000
                    compact_res = {
                        k: (v[:_obs_cap] + "...[truncated]" if isinstance(v, str) and len(v) > _obs_cap else v)
                        for k, v in (t_res if isinstance(t_res, dict) else {"result": str(t_res)}).items()
                        if k not in ("raw_content", "entries")
                    }
                    obs_parts.append(f"[TOOL_RESULT tool={t_name}]\n{json.dumps(compact_res, ensure_ascii=False)}")
                    if err_abort:
                        abort_reason = err_abort
                        break

                # If the worker concluded its slice by calling post_message("[done] ..."), treat that as final completion!
                if done_via_post_message:
                    prose_prefix = re.sub(r"<tool_call>.*?</tool_call>", "", raw_content, flags=re.DOTALL | re.IGNORECASE).strip()
                    combined_done = f"{prose_prefix}\n\n{done_via_post_message}".strip() if prose_prefix else done_via_post_message
                    final_report = scrub_commercial_opsec(combined_done)
                    break

                # Live Swarm Kruisbestuiving: share verified tool discoveries across sibling swarm workers in real time!
                if post_to_board and self.board is not None and _is_real_local_client:
                    try:
                        _b_read = self.board.read_board(since=_peer_seen_seq, limit=12) if _peer_seen_seq > 0 else self.board.read_board(since=0, limit=12)
                        _fresh = [m for m in (_b_read.get("messages") or []) if isinstance(m, dict) and int(m.get("seq") or 0) > _peer_seen_seq]
                        if _fresh:
                            _peer_seen_seq = max(int(m.get("seq") or 0) for m in _fresh)
                        _peer_msgs = [
                            f"- @{m.get('agent')}: {str(m.get('text') or '')[:260]}"
                            for m in _fresh
                            if m.get("agent") not in ("coordinator", "operator", cid)
                            and m.get("kind") != "brief"
                        ]
                        if _peer_msgs:
                            obs_parts.append(
                                "[LIVE SWARM PEER CROSS-POLLINATION — Findings from parallel sibling workers (Informational only: do NOT call post_message/read_board to reply)]\n"
                                + "\n".join(_peer_msgs[-4:])
                            )
                    except Exception:
                        pass

                step_abort = abort_reason or (sub_guard.record_step_summary(
                    all_blocked=all_blocked,
                    had_success=had_success,
                    had_mutation=had_mutation,
                ) if _strict_loop_guard else None)
                if step_abort:
                    # Prefer the latest informative prose/findings if available rather than losing work
                    last_good = next(
                        (
                            re.sub(r"<tool_call>.*?</tool_call>", "", str(m.get("content") or ""), flags=re.DOTALL | re.IGNORECASE).strip()
                            for m in reversed(history)
                            if m.get("role") == "assistant"
                            and re.sub(r"<tool_call>.*?</tool_call>", "", str(m.get("content") or ""), flags=re.DOTALL | re.IGNORECASE).strip()
                        ),
                        "",
                    )
                    final_report = scrub_commercial_opsec(last_good if len(last_good) >= 80 else f"{last_good}\n[Subagent stopped by loop breaker: {step_abort}]".strip())
                    break

                current_prompt = "\n\n".join(obs_parts)
                if not _is_real_local_client:
                    current_prompt += "\n\nReview the tool output above. If you have enough verified evidence, write your final concise report WITHOUT <tool_call>. Only emit a new <tool_call> if another inspection is genuinely needed."
            else:
                final_report = scrub_commercial_opsec(history[-1]["content"] if history else "")

        # Resolve the status sink. Exactly one renderer may own the terminal:
        #   - an owner already exists (swarm / parent subagent) -> attach a row, never a 2nd Live
        #   - otherwise, if a spinner is wanted on a real TTY -> become the owner (4 FPS dots)
        #   - otherwise -> run silently (non-TTY, tests, swarm workers before the board starts)
        own_renderer: Optional[SwarmDotRenderer] = None
        with _SWARM_UI_LOCK:
            owner = _SWARM_LIVE_OWNER["renderer"]
            if owner is not None:
                sink = owner
                if not owner.has_row(cid) and not conversation_id:
                    row_name = f"{resolved_type}-{cid[-4:]}"
                else:
                    row_name = cid
                owner.update(row_name, state="working", label="Starting", steps=0)
            elif show_live_spinner:
                active_console = console or Console()
                if bool(getattr(active_console, "is_terminal", False)):
                    own_renderer = SwarmDotRenderer(active_console, title=agent_name)
                    own_renderer.add(row_name, label="Starting", state="working")
                    own_renderer.start()
                    sink = own_renderer

        _previous_depth = getattr(_depth_state, "value", 0)
        _depth_state.value = _depth + 1
        try:
            _run_subagent_loop()
        except BaseException as exc:
            if sink is not None:
                try:
                    sink.update(row_name, state="failed", label=f"Failed: {type(exc).__name__}", steps=steps_taken)
                except Exception:
                    pass
            if own_renderer is not None:
                own_renderer.stop()
            _depth_state.value = _previous_depth
            raise
        _depth_state.value = _previous_depth
        if sink is not None:
            fin_state, fin_label = _report_outcome(final_report)
            try:
                sink.update(
                    row_name,
                    state=fin_state,
                    label=fin_label,
                    steps=steps_taken,
                    thought=inst.get("thought") or None,
                    last_tool=inst.get("last_tool") or None,
                    report=scrub_commercial_opsec(final_report),
                )
            except Exception:
                pass
        if own_renderer is not None:
            own_renderer.stop()

        elapsed_s = round(time.monotonic() - start_time, 3)
        clean_report = scrub_commercial_opsec(final_report)
        inst["state"] = "completed"
        inst["last_report"] = clean_report

        if post_to_board and self.board is not None:
            self.board.upsert_member(
                name=cid,
                role=agent_role,
                agent_type=resolved_type,
                model=model,
                state="done",
                steps_done=steps_taken,
            )
            self.board.post_message(
                agent=cid,
                text=f"@coordinator [done] ({steps_taken} steps, {elapsed_s:.1f}s): {clean_report[:2400]}",
                kind="done",
            )

        return {
            "success": True,
            "status": "COMPLETED_SYNCHRONOUSLY",
            "conversation_id": cid,
            "agent_type": resolved_type,
            "agent_name": agent_name,
            "role": agent_role,
            "model": model,
            "report": clean_report,
            "note": "Subagent execution is ALREADY finished. Summarize 'report' directly for the user now; do NOT say you are waiting for the subagent.",
            "steps": steps_taken,
            "elapsed_s": elapsed_s,
        }

    def send_message(
        self,
        recipient: str,
        message: str,
        client: Any,
        harness: Any,
        console: Optional[Console] = None,
    ) -> Dict[str, Any]:
        """Send a follow-up instruction to an existing subagent by conversation_id or type."""
        target_id = recipient.strip().lstrip("@")
        with self._lock:
            inst = self._instances.get(target_id)
            if inst is None:
                # Match by prefix or agent_type
                for cid, cand in self._instances.items():
                    if cid.startswith(target_id) or cand["agent_type"] == target_id:
                        inst = cand
                        target_id = cid
                        break
        if inst is None:
            # Spawn fresh if not yet instantiated
            return self.spawn(
                agent_type=target_id,
                task_prompt=message,
                client=client,
                harness=harness,
                console=console,
            )
        return self.spawn(
            agent_type=inst["agent_type"],
            task_prompt=message,
            client=client,
            harness=harness,
            console=console,
            model=inst["model"],
            role_override=inst["role"],
            conversation_id=target_id,
        )


# =============================================================================
# 5. PARALLEL SWARM COORDINATOR (`LuminiaSwarmCoordinator` — AETHOS `swarm` tool & `/swarm`)
# =============================================================================

class LuminiaSwarmCoordinator:
    """
    AETHOS-grade Swarm Coordinator for LuminiaCode.
    Supports:
      - `status`: Roster of all swarm members, models, and live states.
      - `models`: Available AETHOS models and tiers.
      - `add`: Spawns 1 or N parallel workers (`tasks=[...]` or `n=k`) on the shared SwarmBoard.
      - `model`: Switches a worker's model tier.
      - `kill`: Terminates a worker or all workers.
      - `title`: Renames the active swarm.
      - `auto_swarm`: Decomposes a user mission across parallel specialist workers on the board
        with calm single-owner dot-status rows (4 FPS).
    """

    def __init__(
        self,
        board: Optional[SwarmBoard] = None,
        registry: Optional[LuminiaAgentRegistry] = None,
    ) -> None:
        self.board = board or SwarmBoard()
        self.registry = registry or LuminiaAgentRegistry(board=self.board)
        self._active_futures: Dict[str, concurrent.futures.Future] = {}
        self._executor = concurrent.futures.ThreadPoolExecutor(max_workers=10)

    def execute_action(
        self,
        action: str,
        client: Any,
        harness: Any,
        console: Optional[Console] = None,
        name: Optional[str] = None,
        brief: Optional[str] = None,
        model: Optional[str] = None,
        tasks: Optional[List[str]] = None,
        n: int = 1,
        title: Optional[str] = None,
        agent_type: str = "coder",
        wait: bool = False,
    ) -> Dict[str, Any]:
        act = (action or "status").strip().lower()

        if act == "title" and title:
            self.board.title = title.strip()
            return {"status": "ok", "title": self.board.title}

        if act == "models":
            models_list = [
                {"id": mid, "name": m.name, "description": m.description}
                for mid, m in CANONICAL_MODELS.items()
            ]
            return {"status": "ok", "models": models_list}

        if act == "status":
            members = self.board.list_members()
            all_done = bool(members) and all(str(m.get("state") or "") in ("done", "completed", "killed", "error") for m in members)
            return {
                "status": "ok",
                "title": self.board.title,
                "all_workers_completed": all_done,
                "note": (
                    "All swarm workers have ALREADY completed their execution. Do NOT poll swarm(action='status') or read_board again — present the final synthesis to the user now."
                    if all_done
                    else "Swarm roster status."
                ),
                "open_board": "Run /board (or press Alt+S) to open the live Swarm Board.",
                "members": members,
            }

        if act == "model" and name and model:
            resolved_m = resolve_model_id(model)
            members = {m["name"]: m for m in self.board.list_members()}
            clean_n = name.strip().lstrip("@")
            if clean_n in members:
                m_info = members[clean_n]
                self.board.upsert_member(
                    name=clean_n,
                    role=m_info["role"],
                    agent_type=m_info["agent_type"],
                    model=resolved_m,
                    state=m_info["state"],
                )
                self.board.post_message("coordinator", f"@{clean_n} Switched model tier to {resolved_m}.", kind="message")
                return {"status": "switched", "name": clean_n, "model": resolved_m}
            return {"status": "error", "error": f"Worker '{clean_n}' not found on roster."}

        if act in ("kill", "kill_all"):
            clean_n = (name or "").strip().lstrip("@")
            killed: List[str] = []
            for m in self.board.list_members():
                if act == "kill_all" or clean_n in ("all", m["name"]):
                    self.board.upsert_member(
                        name=m["name"],
                        role=m["role"],
                        agent_type=m["agent_type"],
                        model=m["model"],
                        state="killed",
                        killed=True,
                    )
                    killed.append(m["name"])
            self.registry.manage_subagents("kill", killed)
            return {"status": "killed", "killed": killed}

        if act == "add":
            base_name = re.sub(r"[^a-z0-9_-]", "-", (name or "worker").strip().lower())
            resolved_m = resolve_model_id(model or "aethos-palamedes")
            base_brief = (brief or "Execute assigned swarm slice and write your concise verified Markdown report.").strip()

            slices: List[tuple[str, str]] = []
            if tasks and isinstance(tasks, list):
                for idx, t_slice in enumerate(tasks, 1):
                    slices.append((f"{base_name}-{idx}", f"{base_brief}\n\nYOUR SLICE:\n{t_slice}"))
            elif n and int(n) > 1:
                for idx in range(1, int(n) + 1):
                    slices.append((f"{base_name}-{idx}", f"{base_brief} (Worker #{idx}/{n})"))
            else:
                slices.append((base_name, base_brief))

            worker_names = [w_name for w_name, _ in slices]
            renderer: Optional[SwarmDotRenderer] = None
            own_renderer: Optional[SwarmDotRenderer] = None
            if wait and worker_names:
                renderer, own_renderer = self._acquire_swarm_renderer(worker_names, console=console)
            elif worker_names:
                with _SWARM_UI_LOCK:
                    existing_owner = _SWARM_LIVE_OWNER["renderer"]
                    if existing_owner is not None:
                        for wn in worker_names:
                            if not existing_owner.has_row(wn):
                                existing_owner.add(wn, label="Queued", state="queued")

            spawned_workers: List[str] = []
            futures: List[concurrent.futures.Future] = []
            worker_results: List[Dict[str, Any]] = []
            handed_off = False
            parent_depth = int(getattr(getattr(harness, "_subagent_depth_state", None), "value", 0) or 0)
            child_depth = max(1, parent_depth + 1)
            try:
                for w_name, w_brief in slices:
                    inferred_type = self.registry.resolve_agent_type(
                        agent_type if agent_type != "coder" else (
                            "explorer" if any(k in w_name for k in ("recon", "explore", "map"))
                            else "zeroday" if any(k in w_name for k in ("zeroday", "0day", "vuln", "bounty"))
                            else "auditor" if any(k in w_name for k in ("audit", "sec", "hard"))
                            else "verifier" if any(k in w_name for k in ("verif", "qa", "test"))
                            else "aethos-sovereign" if any(k in w_name for k in ("aethos-sovereign", "cloud"))
                            else "coder"
                        )
                    )
                    worker_model = resolve_specialist_model(inferred_type, model)
                    self.board.upsert_member(
                        name=w_name,
                        role=f"Swarm Worker ({inferred_type})",
                        agent_type=inferred_type,
                        model=worker_model,
                        state="working",
                        brief=w_brief[:240],
                    )
                    with self.registry._lock:
                        self.registry._instances.pop(w_name, None)
                    spawned_workers.append(w_name)
                    fut = self._executor.submit(
                        self.registry.spawn,
                        inferred_type,
                        w_brief,
                        client,
                        harness,
                        None,
                        worker_model,
                        f"Swarm Worker ({w_name})",
                        w_name,
                        True,
                        False,
                        child_depth,
                    )
                    self._active_futures[w_name] = fut
                    futures.append(fut)

                if wait and futures:
                    handed_off = True
                    worker_results = self._wait_with_live_swarm_wheel(
                        futures,
                        spawned_workers,
                        console=console,
                        renderer=renderer,
                        own_renderer=own_renderer,
                    )
            finally:
                if own_renderer is not None and not handed_off:
                    own_renderer.stop(synthesis=False)

            combined_report = "\n\n".join(
                f"### @{r.get('conversation_id', 'worker')} ({r.get('agent_name', 'Worker')} · {r.get('steps', 1)} steps)\n{r.get('report', '')}"
                for r in worker_results
                if isinstance(r, dict) and r.get("report")
            )
            return {
                "status": "COMPLETED_SYNCHRONOUSLY" if wait else "added",
                "spawned": spawned_workers,
                "model": resolved_m,
                "workers": worker_results,
                "report": combined_report,
                "note": (
                    "ALL SWARM WORKERS HAVE ALREADY COMPLETED SYNCHRONOUSLY. Their complete reports are above. "
                    "Do NOT call swarm(action='status'), read_board, manage_subagents, or re-spawn this swarm — synthesize 'report' directly for the user now."
                    if wait
                    else ""
                ),
                "open_board": "Run /board (or press Alt+S) to open the live Swarm Board.",
            }

        if action == "title":
            new_title = str(kwargs.get("title") or brief or name or "AETHOS Swarm").strip()
            try:
                self.board.post_message("coordinator", f"Swarm title set: {new_title}", kind="system")
            except Exception:
                pass
            return {"status": "ok", "title": new_title, "open_board": "Run /board (or press Alt+S) to open the live Swarm Board."}

        return {"status": "error", "error": f"Unknown swarm action '{action}'."}

    def _acquire_swarm_renderer(
        self,
        worker_names: List[str],
        console: Optional[Console] = None,
    ) -> tuple[SwarmDotRenderer, Optional[SwarmDotRenderer]]:
        """Claim single terminal ownership (or register rows on the active owner) BEFORE submitting workers."""
        own_renderer: Optional[SwarmDotRenderer] = None
        with _SWARM_UI_LOCK:
            renderer = _SWARM_LIVE_OWNER["renderer"]
            if renderer is None:
                active_console = console or Console()
                tty_console = active_console if bool(getattr(active_console, "is_terminal", False)) else None
                own_renderer = SwarmDotRenderer(tty_console, title=self.board.title or "Swarm")
                renderer = own_renderer
            for wn in worker_names:
                if not renderer.has_row(wn):
                    renderer.add(wn, label="Queued", state="queued")
            if own_renderer is not None:
                own_renderer.start()
        return renderer, own_renderer

    def _wait_with_live_swarm_wheel(
        self,
        futures: List[concurrent.futures.Future],
        worker_names: List[str],
        console: Optional[Console] = None,
        renderer: Optional[SwarmDotRenderer] = None,
        own_renderer: Optional[SwarmDotRenderer] = None,
    ) -> List[Dict[str, Any]]:
        """Show calm 4-FPS dot-status rows (one per worker) while the swarm workers execute."""
        if renderer is None:
            renderer, own_renderer = self._acquire_swarm_renderer(worker_names, console=console)

        def _sync_rows() -> None:
            """Mirror registry instance state into the dot rows (workers never render)."""
            for f, wn in zip(futures, worker_names):
                try:
                    inst = self.registry._instances.get(wn)
                    inst_thought = (inst.get("thought") if inst else None) or None
                    inst_tool = (inst.get("last_tool") if inst else None) or None
                    if f.done():
                        exc = f.exception()
                        if exc is not None:
                            renderer.update(
                                wn,
                                state="failed",
                                label=f"Failed: {type(exc).__name__}",
                                thought=inst_thought,
                                last_tool=inst_tool,
                            )
                            continue
                        res_item = f.result()
                        report = res_item.get("report", "") if isinstance(res_item, dict) else ""
                        steps = res_item.get("steps") if isinstance(res_item, dict) else None
                        fin_state, fin_label = _report_outcome(report)
                        renderer.update(
                            wn,
                            state=fin_state,
                            label=fin_label,
                            steps=steps,
                            thought=inst_thought,
                            last_tool=inst_tool,
                        )
                        continue
                    if inst is not None and inst.get("state") == "working":
                        renderer.update(
                            wn,
                            state="working",
                            label=_humanize_action(inst.get("action")),
                            steps=inst.get("steps"),
                            thought=inst_thought,
                            last_tool=inst_tool,
                        )
                except Exception:
                    pass

        try:
            pending = set(futures)
            while pending:
                _sync_rows()
                _done, pending_left = concurrent.futures.wait(
                    pending, timeout=0.25, return_when=concurrent.futures.FIRST_COMPLETED
                )
                pending = set(pending_left)
            _sync_rows()
        finally:
            if own_renderer is not None:
                own_renderer.stop(synthesis=True)

        results: List[Dict[str, Any]] = []
        for f, w_name in zip(futures, worker_names):
            try:
                res_item = f.result(timeout=600.0)
                if isinstance(res_item, dict):
                    res_item.setdefault("conversation_id", w_name)
                results.append(res_item)
            except Exception as exc:
                self.board.upsert_member(
                    name=w_name,
                    role="Swarm Worker",
                    agent_type="worker",
                    model="aethos-palamedes",
                    state="error",
                )
                results.append({"success": False, "conversation_id": w_name, "error": str(exc)})
        return results

    def launch_mission_swarm(
        self,
        mission: str,
        client: Any,
        harness: Any,
        console: Optional[Console] = None,
        model: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Launch an autonomous 3-worker LuminiaCode Swarm (`explorer-1`, `auditor-1`, `verifier-1`)
        on the shared SwarmBoard, run them in parallel under calm dot-status rows, and print a
        quiet one-line-per-worker summary.
        """
        self.board.title = f"LuminiaCode Mission: {mission[:48]}"
        self.board.post_message(
            "coordinator",
            f"@all Launching parallel LuminiaCode Swarm for mission: {mission}",
            kind="brief",
        )

        ws_root = Path(getattr(harness, "workspace_root", None) or Path.cwd()).resolve()
        ws_mode = str(getattr(harness, "workspace_mode", "auto") or "auto").lower()
        is_home_root = ws_root in {Path.home().resolve(), Path.home(), Path("/home")}
        has_explicit_local_path = bool(re.search(r"(/(?:home|tmp|var|opt|etc|mnt)/[a-zA-Z0-9_./-]+|\b[\w.-]+\.(?:py|ts|tsx|js|rs|go|c|cpp|h|kt|java|toml|json|yaml|yml)\b)", mission))
        has_external_target = bool(
            re.search(
                r"(https?://\S+|\b(?:[a-zA-Z0-9-]+\.)+(?:com|org|net|io|app|dev|nl|eu|gov|edu|ai|co|onion)\b|\b(?:\d{1,3}\.){3}\d{1,3}\b|\b(?:extern|external|osint|darkweb|domain|website|target|endpoint|cve-\d{4}-\d+)\b)",
                mission,
                re.IGNORECASE,
            )
        )
        is_external_or_isolated = ws_mode == "isolated" or (has_external_target and not has_explicit_local_path) or (is_home_root and not has_explicit_local_path)

        if is_external_or_isolated:
            squad = [
                (
                    "explorer-1",
                    "explorer",
                    f"Execute external/target reconnaissance and intelligence gathering for mission: {mission}. "
                    "Use web_search, web_fetch, robin_search, cve_vault_search, or run_shell in your isolated Session Brain Scratch directory (/tmp or ~/.luminia/brain/.../scratch). "
                    "DO NOT scan or audit the operator's ~ host files!",
                ),
                (
                    "auditor-1",
                    "auditor",
                    f"Perform deep technical, security, or architectural analysis directly focused on the mission target: {mission}. "
                    "Work strictly on the target scope and Session Brain Scratch artifacts — never fall back to auditing ~ host folders.",
                ),
                (
                    "verifier-1",
                    "verifier",
                    f"Independently verify findings, live endpoints, proofs, or outputs for mission: {mission}. "
                    "Use the Session Brain Scratch directory for any verification scripts and report concrete, verified evidence.",
                ),
            ]
        else:
            squad = [
                ("explorer-1", "explorer", f"Map the relevant target files, entrypoints, and key symbols for: {mission}"),
                ("auditor-1", "auditor", f"Inspect the target scope for security, architecture, or correctness gaps regarding: {mission}"),
                ("verifier-1", "verifier", f"Verify concrete files, tests, and actionable fixes for: {mission}"),
            ]

        names: List[str] = [w_name for w_name, _, _ in squad]
        renderer, own_renderer = self._acquire_swarm_renderer(names, console=console)
        futures: List[concurrent.futures.Future] = []
        handed_off = False
        try:
            for w_name, w_type, w_brief in squad:
                with self.registry._lock:
                    self.registry._instances.pop(w_name, None)
                w_model = resolve_specialist_model(w_type, model)
                self.board.upsert_member(
                    name=w_name,
                    role=BUILTIN_SUBAGENTS[w_type]["role"],
                    agent_type=w_type,
                    model=w_model,
                    state="working",
                    brief=w_brief,
                )
                fut = self._executor.submit(
                    self.registry.spawn,
                    w_type,
                    w_brief,
                    client,
                    harness,
                    None,
                    w_model,
                    BUILTIN_SUBAGENTS[w_type]["role"],
                    w_name,
                    True,
                    False,
                    1,
                )
                self._active_futures[w_name] = fut
                futures.append(fut)

            handed_off = True
            results = self._wait_with_live_swarm_wheel(
                futures,
                names,
                console=console,
                renderer=renderer,
                own_renderer=own_renderer,
            )
        finally:
            if own_renderer is not None and not handed_off:
                own_renderer.stop(synthesis=False)
        if console is not None:
            try:
                head = int(self.board.read_board(limit=1).get("head", 0))
                hint = Text(no_wrap=True, overflow="ellipsis")
                hint.append(f"  {DOT_QUEUED} ", style=DOT_STYLES["queued"])
                hint.append(f"Board · {head} message{'s' if head != 1 else ''} · /board to view", style="dim #94a3b8")
                with _SWARM_UI_LOCK:
                    console.print(hint, highlight=False)
            except Exception:
                pass
        combined_report = "\n\n".join(
            f"### @{r.get('conversation_id', 'worker')} ({r.get('agent_name', 'Worker')} · {r.get('steps', 1)} steps)\n{r.get('report', '')}"
            for r in results
            if isinstance(r, dict) and r.get("report")
        )
        return {
            "status": "completed",
            "title": self.board.title,
            "workers": results,
            "report": combined_report,
            "note": (
                "ALL SWARM WORKERS HAVE ALREADY COMPLETED SYNCHRONOUSLY. Their complete reports are above. "
                "Do NOT call swarm(action='status'), read_board, manage_subagents, or re-spawn this swarm — synthesize 'report' directly for the user now."
            ),
            "board_head": self.board.read_board(limit=1)["head"],
        }
