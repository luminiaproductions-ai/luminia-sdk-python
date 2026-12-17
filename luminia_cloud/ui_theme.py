"""Luminia UI theme: single source of truth for palette, glyphs, boxes and helpers."""
from __future__ import annotations

from typing import Optional, Tuple

from rich.box import Box
from rich.console import Console
from rich.text import Text
from rich.theme import Theme

__all__ = [
    "TEXT_STRONG", "TEXT", "MUTED", "DIM", "FAINT", "RAIL", "BORDER", "SURFACE",
    "EMERALD", "EMERALD_DIM", "CYAN", "CYAN_DIM", "AMBER", "ROSE", "ROSE_DEEP",
    "ADD_FG", "ADD_BG", "DEL_FG", "DEL_BG", "PULSE_COLORS", "THOUGHT_STYLE",
    "BANNED_COLORS",
    "G_MARK", "G_PROMPT", "G_DOT", "G_THOUGHT", "G_IDLE", "G_QUEUED", "G_RAIL",
    "G_RESULT", "G_TOOL", "G_OK", "G_ERR", "G_WARN", "G_BRANCH", "G_HUNK",
    "G_CURSOR", "G_HAIR", "G_ELLIPSIS", "G_ARROW", "SEP",
    "HAIRLINE_BOX", "MARKDOWN_CODE_THEME", "LUMINIA_RICH_THEME",
    "term_width", "hairline", "sep", "pulse_style", "fmt_elapsed", "fmt_tokens",
    "normalize_mode", "mode_color", "truncate",
]

# --- palette -------------------------------------------------------------
TEXT_STRONG = "#f1f5f9"
TEXT = "#e2e8f0"
MUTED = "#94a3b8"
DIM = "#64748b"
FAINT = "#475569"
RAIL = "#3f7383"
BORDER = "#2e3848"
SURFACE = "#17202e"
EMERALD = "#4cc79a"
EMERALD_DIM = "#2f7d62"
CYAN = "#6cb6c8"
CYAN_DIM = "#3f7383"
AMBER = "#d9a85b"
ROSE = "#e07a7f"
ROSE_DEEP = "#3a2226"
ADD_FG = "#8fdcb6"
ADD_BG = "#13261f"
DEL_FG = "#eea3a6"
DEL_BG = "#2a1719"
PULSE_COLORS: Tuple[str, ...] = ("#4cc79a", "#4cc79a", "#3ea27e", "#2f7d62", "#3ea27e")
THOUGHT_STYLE = "#a8b8cc"  # crisp, high-legibility ice-slate distinct from bright output
# Colours that must never appear in new code (QA lint list).
BANNED_COLORS: Tuple[str, ...] = (
    "#4a9eff", "#38bdf8", "#a855f7", "#f59e0b", "#ef4444",
    "#10b981", "#f43f5e", "#fbbf24", "#26B5A8", "#34d399", "#7f1d1d", "#0f172a",
)

# --- glyphs --------------------------------------------------------------
G_MARK = "◈"
G_PROMPT = "❯"
G_DOT = "●"
G_THOUGHT = "◦"
G_IDLE = "○"
G_QUEUED = "↳"
G_RAIL = "│"
G_RESULT = "└"
G_TOOL = "▸"
G_OK = "✓"
G_ERR = "✗"
G_WARN = "!"
G_BRANCH = "⎇"
G_HUNK = "⋯"
G_CURSOR = "▎"
G_HAIR = "─"
G_ELLIPSIS = "…"
G_ARROW = "→"
SEP = " · "

# --- boxes ---------------------------------------------------------------
# Top and bottom rules are hairlines; sides and inner rows are blank.
HAIRLINE_BOX: Box = Box(
    "────\n"
    "    \n"
    "    \n"
    "    \n"
    "    \n"
    "    \n"
    "    \n"
    "────\n"
)

# --- rich theme for Markdown --------------------------------------------
MARKDOWN_CODE_THEME = "ansi_dark"
LUMINIA_RICH_THEME: Theme = Theme({
    "markdown.h1": f"bold {TEXT_STRONG}",
    "markdown.h2": f"bold {TEXT_STRONG}",
    "markdown.h3": f"bold {TEXT}",
    "markdown.h4": TEXT,
    "markdown.h5": TEXT,
    "markdown.h6": TEXT,
    "markdown.code": f"{CYAN} on {SURFACE}",
    "markdown.link": CYAN,
    "markdown.link_url": f"underline {CYAN_DIM}",
    "markdown.block_quote": MUTED,
    "markdown.item.bullet": DIM,
    "markdown.item.number": DIM,
    "markdown.hr": BORDER,
    "markdown.emph": f"italic {TEXT}",
    "markdown.strong": f"bold {TEXT_STRONG}",
    "markdown.table.border": BORDER,
    "markdown.table.header": f"bold {TEXT}",
})


# --- helpers (pure) ------------------------------------------------------
def term_width(console: Optional[Console] = None, default: int = 100, min_w: int = 40) -> int:
    """Usable terminal width, clamped to at least ``min_w``."""
    try:
        c = console or Console()
        w = int(getattr(c, "width", 0) or c.size.width)
    except Exception:
        w = default
    if w <= 0:
        w = default
    return max(min_w, w)


def hairline(width: int, style: str = BORDER) -> Text:
    return Text(G_HAIR * max(0, int(width)), style=style, no_wrap=True, overflow="crop")


def sep() -> Text:
    return Text(SEP, style=FAINT)


def pulse_style(tick: int) -> str:
    return PULSE_COLORS[(max(0, int(tick)) // 2) % len(PULSE_COLORS)]


def fmt_elapsed(seconds: float) -> str:
    """0.4s | 12.3s | 1m 04s | 1h 02m"""
    try:
        s = max(0.0, float(seconds))
    except (TypeError, ValueError):
        s = 0.0
    if s < 60:
        return f"{s:.1f}s"
    total = int(s)
    if total < 3600:
        return f"{total // 60}m {total % 60:02d}s"
    return f"{total // 3600}h {(total % 3600) // 60:02d}m"


def fmt_tokens(n: int) -> str:
    """312 tok | 1.2k tok | 18k tok (n <= 0 -> "")."""
    try:
        n = int(n)
    except (TypeError, ValueError):
        return ""
    if n <= 0:
        return ""
    if n < 1000:
        return f"{n} tok"
    k = n / 1000.0
    if k < 10:
        return f"{k:.1f}k tok"
    return f"{int(round(k))}k tok"


def normalize_mode(mode: object) -> str:
    """-> "ask" | "auto-edit" | "full-auto" | "full-access"."""
    raw = getattr(mode, "value", mode)
    m = str(raw if raw is not None else "").strip().lower()
    if "ask" in m:
        return "ask"
    if "access" in m or "yolo" in m:
        return "full-access"
    if "full" in m:
        return "full-auto"
    return "auto-edit"


def mode_color(mode_label: str) -> str:
    return {
        "ask": DIM,
        "auto-edit": MUTED,
        "full-auto": CYAN,
        "full-access": AMBER,
    }.get(mode_label, MUTED)


def truncate(s: str, max_len: int) -> str:
    """Single line, whitespace collapsed, ends with an ellipsis when cut."""
    flat = " ".join(str(s if s is not None else "").split())
    if max_len <= 0:
        return ""
    if len(flat) <= max_len:
        return flat
    if max_len == 1:
        return G_ELLIPSIS
    return flat[: max_len - 1].rstrip() + G_ELLIPSIS
