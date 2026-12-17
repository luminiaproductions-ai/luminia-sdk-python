"""Luminia conversation renderers (calm UI, pure Rich renderables).

Every function returns a Rich renderable and never prints. Inputs are expected
to be already scrubbed by the caller. Depends only on stdlib, rich and ui_theme.
"""
from __future__ import annotations

import re
import textwrap
from typing import Literal, Optional, Sequence, Tuple, Union

from rich import box
from rich.cells import cell_len, set_cell_size
from rich.console import Group, RenderableType
from rich.markdown import Markdown
from rich.padding import Padding
from rich.panel import Panel
from rich.syntax import Syntax
from rich.text import Text

try:
    from .ui_theme import (  # type: ignore
        ADD_BG, ADD_FG, AMBER, BORDER, CYAN, CYAN_DIM, DEL_BG, DEL_FG, DIM,
        EMERALD, EMERALD_DIM, FAINT, G_ARROW, G_DOT, G_ELLIPSIS, G_ERR, G_HUNK,
        G_IDLE, G_OK, G_PROMPT, G_RAIL, G_RESULT, G_THOUGHT, G_TOOL, G_WARN,
        MARKDOWN_CODE_THEME, MUTED, RAIL, ROSE, ROSE_DEEP, SEP, SURFACE, TEXT,
        TEXT_STRONG, THOUGHT_STYLE, fmt_elapsed, fmt_tokens, pulse_style,
        truncate,
    )
except ImportError:
    try:
        from luminia_cloud.ui_theme import (  # type: ignore  # noqa
            ADD_BG, ADD_FG, AMBER, BORDER, CYAN, CYAN_DIM, DEL_BG, DEL_FG, DIM,
            EMERALD, EMERALD_DIM, FAINT, G_ARROW, G_DOT, G_ELLIPSIS, G_ERR,
            G_HUNK, G_IDLE, G_OK, G_PROMPT, G_RAIL, G_RESULT, G_THOUGHT, G_TOOL,
            G_WARN, MARKDOWN_CODE_THEME, MUTED, RAIL, ROSE, ROSE_DEEP, SEP,
            SURFACE, TEXT, TEXT_STRONG, THOUGHT_STYLE, fmt_elapsed, fmt_tokens,
            pulse_style, truncate,
        )
    except ImportError:
        from ui_theme import (  # type: ignore  # noqa
            ADD_BG, ADD_FG, AMBER, BORDER, CYAN, CYAN_DIM, DEL_BG, DEL_FG, DIM,
            EMERALD, EMERALD_DIM, FAINT, G_ARROW, G_DOT, G_ELLIPSIS, G_ERR,
            G_HUNK, G_IDLE, G_OK, G_PROMPT, G_RAIL, G_RESULT, G_THOUGHT, G_TOOL,
            G_WARN, MARKDOWN_CODE_THEME, MUTED, RAIL, ROSE, ROSE_DEEP, SEP,
            SURFACE, TEXT, TEXT_STRONG, THOUGHT_STYLE, fmt_elapsed, fmt_tokens,
            pulse_style, truncate,
        )

ToolStatus = Literal["running", "ok", "error", "queued"]
NoticeKind = Literal["error", "info", "success", "warn"]

__all__ = [
    "ToolStatus", "NoticeKind",
    "render_user_turn", "render_activity_header", "render_background_task_line",
    "render_thinking_rail_live", "render_stream_preview", "render_thought_block",
    "make_markdown", "render_answer", "format_usage_footer",
    "render_intermediate_note", "render_tool_pill", "render_tool_result",
    "parse_dispatch_line", "summarize_tool_args", "diff_stats",
    "render_diff_card", "render_no_changes", "render_notice",
    "render_paywall_card", "render_plan_card", "render_repo_map_card",
]

# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------


def _line(*parts, **kw) -> Text:
    """Single-line Text: no wrap, ellipsis on overflow."""
    t = Text.assemble(*parts)
    t.no_wrap = True
    t.overflow = "ellipsis"
    return t


def _clip(s: str, n: int) -> str:
    """Clip to n terminal cells, ending with an ellipsis when cut."""
    if n <= 0:
        return ""
    if cell_len(s) <= n:
        return s
    if n == 1:
        return G_ELLIPSIS
    return set_cell_size(s, n - 1).rstrip() + G_ELLIPSIS


def _norm(text: str) -> str:
    return (text or "").replace("\r\n", "\n").replace("\r", "\n").replace("\t", "    ")


def _wrap(line: str, width: int, subsequent_indent: str = "") -> list:
    width = max(8, width)
    out = textwrap.wrap(
        line, width=width, subsequent_indent=subsequent_indent,
        break_long_words=True, break_on_hyphens=False,
        replace_whitespace=False, drop_whitespace=True,
    )
    return out or [""]


# --------------------------------------------------------------------------
# user turn
# --------------------------------------------------------------------------


def render_user_turn(text: str, timestamp: Optional[str] = None, width: int = 100) -> Group:
    """Render an unmistakable AETHOS-style User Turn block (bold emerald left bar + dark slate surface)."""
    width = max(28, int(width or 100))
    inner_w = max(16, width - 4)
    rows: list = [Text("")]

    # Header bar inside user card: "┃ YOU                                        18:55 "
    hdr = Text(no_wrap=True, overflow="crop")
    hdr.append("┃ ", style=f"bold {EMERALD} on {SURFACE}")
    hdr.append("YOU", style=f"bold {EMERALD} on {SURFACE}")
    ts_str = str(timestamp or "").strip()
    used_hdr = 5
    if ts_str:
        gap = max(2, width - used_hdr - cell_len(ts_str) - 1)
        hdr.append(" " * gap, style=f"on {SURFACE}")
        hdr.append(ts_str + " ", style=f"{DIM} on {SURFACE}")
    else:
        hdr.append(" " * max(1, width - used_hdr), style=f"on {SURFACE}")
    rows.append(hdr)

    lines: list[str] = []
    for para in _norm(text).split("\n"):
        lines.extend(_wrap(para.rstrip(), inner_w) if para.strip() else [""])
    while lines and not lines[-1]:
        lines.pop()
    if not lines:
        lines = [""]

    for ln in lines:
        row = Text(no_wrap=True, overflow="crop")
        row.append("┃ ", style=f"bold {EMERALD} on {SURFACE}")
        row.append(ln, style=f"bold {TEXT_STRONG} on {SURFACE}")
        pad = max(1, width - 2 - cell_len(ln))
        row.append(" " * pad, style=f"on {SURFACE}")
        rows.append(row)

    rows.append(Text(""))
    return Group(*rows)


# --------------------------------------------------------------------------
# live HUD pieces
# --------------------------------------------------------------------------


def render_activity_header(label: str, elapsed_s: float, token_count: int = 0, tick: int = 0) -> Text:
    t = _line((G_DOT + " ", pulse_style(tick)), (label, TEXT),
              (SEP, FAINT), (fmt_elapsed(elapsed_s), DIM))
    if token_count and token_count > 0:
        t.append(SEP, style=FAINT)
        t.append(fmt_tokens(token_count), style=FAINT)
    return t


def render_background_task_line(task_id: str, elapsed_s: float, command: str, more: int = 0) -> Text:
    cmd = " ".join((command or "").split())[:60]
    t = _line(("  " + G_IDLE + " ", FAINT), (str(task_id), DIM), (SEP, FAINT),
              (fmt_elapsed(elapsed_s), DIM), ("  ", ""), (cmd, FAINT))
    if more and more > 0:
        t.append(f" (+{int(more)} more)", style=FAINT)
    return t


def _tail_lines(text: str, max_lines: int):
    """Return (visible_lines, hidden_count) from the last 16k chars."""
    tail = (text or "")[-16000:]
    lines = [ln.rstrip() for ln in tail.replace("\r", "").replace("\t", "    ").split("\n") if ln.strip()]
    if max_lines <= 0:
        return [], len(lines)
    hidden = max(0, len(lines) - max_lines)
    return lines[-max_lines:], hidden


def render_thinking_rail_live(reasoning_text: str, max_lines: int, width: int = 100) -> list:
    if not reasoning_text or max_lines <= 0:
        return []
    wrap_w = max(16, int(width or 100) - 6)
    wrapped: list[str] = []
    for raw_ln in _norm(reasoning_text)[-24000:].split("\n"):
        s = raw_ln.rstrip()
        if not s.strip():
            continue
        wrapped.extend(_wrap(s, wrap_w))
    if not wrapped:
        return []
    hidden = max(0, len(wrapped) - max_lines)
    vis = wrapped[-max_lines:]
    out = [
        _line(("  ◈ ", CYAN), ("AETHOS Reasoning", f"bold {CYAN}"), (" · live", DIM))
    ]
    if hidden:
        out.append(_line(("  " + G_RAIL + " ", RAIL), (f"{G_ELLIPSIS} +{hidden} earlier lines", DIM)))
    for ln in vis:
        out.append(_line(("  " + G_RAIL + " ", RAIL), (ln, THOUGHT_STYLE)))
    return out


def render_stream_preview(prose: str, max_lines: int, width: int = 100) -> list:
    if not prose or max_lines <= 0:
        return []
    wrap_w = max(16, int(width or 100) - 4)
    wrapped: list[str] = []
    for raw_ln in _norm(prose)[-24000:].split("\n"):
        s = raw_ln.rstrip()
        if not s.strip():
            if wrapped and wrapped[-1] != "":
                wrapped.append("")
            continue
        wrapped.extend(_wrap(s, wrap_w))
    if not wrapped:
        return []
    hidden = max(0, len(wrapped) - max_lines)
    vis = wrapped[-max_lines:]
    out = [
        Text(""),
        _line(("  ◈ ", f"bold {EMERALD}"), ("AETHOS", f"bold {TEXT_STRONG}"), (" · writing", DIM)),
    ]
    if hidden:
        out.append(_line(("  " + G_ELLIPSIS + f" {hidden} earlier lines", DIM)))
    for ln in vis:
        style = DIM if ln.lstrip().startswith("›") else TEXT_STRONG
        out.append(_line(("  ", ""), (ln, style)))
    return out


# --------------------------------------------------------------------------
# committed thought
# --------------------------------------------------------------------------

_LIST_RE = re.compile(r"^(\s*(?:[-*]|\d+\.)\s+)")


def render_thought_block(reasoning_text: str, title: str = "AETHOS Reasoning", meta: Optional[str] = None,
                         max_lines: Optional[int] = 0, collapsed: bool = False, hidden: bool = False,
                         width: int = 100) -> Group:
    disp_title = "AETHOS Reasoning" if title in ("Thought", "Reasoning", "") else title
    head = _line(("  ◈ ", CYAN), (disp_title, f"bold {CYAN}"))
    if meta:
        head.append(SEP, style=DIM)
        head.append(meta, style=DIM)
    if hidden:
        head.append(" (hidden · /thoughts full)", style=FAINT)
        return Group(head)
    raw = _norm(reasoning_text or "").strip("\n")
    if collapsed or not raw.strip():
        return Group(head)

    # build source lines: collapse 2+ blanks into 1
    src: list = []
    blank = False
    for ln in raw.split("\n"):
        if not ln.strip():
            if not blank and src:
                src.append("")
            blank = True
        else:
            src.append(ln.rstrip())
            blank = False
    while src and not src[-1]:
        src.pop()

    total = len(src)
    limit = total
    if max_lines and max_lines > 0 and total > max_lines:
        limit = max_lines
    wrap_w = max(10, width - 6)
    rows = [head]
    in_fence = False
    for ln in src[:limit]:
        if not ln:
            rows.append(_line(("  " + G_RAIL, RAIL)))
            continue
        if ln.lstrip().startswith("```"):
            in_fence = not in_fence
            rows.append(_line(("  " + G_RAIL + " ", RAIL), (_clip(ln, wrap_w), DIM)))
            continue
        if in_fence:
            rows.append(_line(("  " + G_RAIL + " ", RAIL), (_clip(ln, wrap_w), DIM)))
            continue
        m = _LIST_RE.match(ln)
        indent = " " * len(m.group(1)) if m else ""
        for piece in _wrap(ln, wrap_w, indent):
            rows.append(_line(("  " + G_RAIL + " ", RAIL), (piece, THOUGHT_STYLE)))
    if limit < total:
        rows.append(_line(("  " + G_RAIL + " ", RAIL), (f"{G_ELLIPSIS} +{total - limit} more lines", FAINT)))
    return Group(*rows)


# --------------------------------------------------------------------------
# answer / markdown
# --------------------------------------------------------------------------


def _build_markdown_class():
    from rich.markdown import TextElement

    class CalmHeading(TextElement):
        @classmethod
        def create(cls, markdown, token):
            return cls(token.tag)

        def __init__(self, tag: str) -> None:
            self.tag = tag
            self.style_name = f"markdown.{tag}"
            super().__init__()

        def on_enter(self, context) -> None:
            self.text = Text()
            context.enter_style(self.style_name)

        def __rich_console__(self, console, options):
            text = self.text.copy()
            text.justify = "left"
            yield text

    class CalmCodeBlock(TextElement):
        style_name = "markdown.code_block"

        @classmethod
        def create(cls, markdown, token):
            lexer = (token.info or "").partition(" ")[0]
            return cls(lexer or "text", markdown.code_theme)

        def __init__(self, lexer_name: str, theme: str) -> None:
            self.lexer_name = lexer_name
            self.theme = theme

        def __rich_console__(self, console, options):
            code = str(self.text).rstrip()
            if self.lexer_name and self.lexer_name != "text":
                yield Text(f"  {self.lexer_name}", style=FAINT, no_wrap=True)
            yield Syntax(code, self.lexer_name, theme=self.theme,
                         background_color="default", word_wrap=True, padding=0)

    class CalmMarkdown(Markdown):
        elements = {
            **Markdown.elements,
            "heading_open": CalmHeading,
            "fence": CalmCodeBlock,
            "code_block": CalmCodeBlock,
        }

    return CalmMarkdown


try:
    _CalmMarkdown = _build_markdown_class()
except Exception:  # pragma: no cover - Rich internals differ
    _CalmMarkdown = None


def make_markdown(text: str) -> Markdown:
    if _CalmMarkdown is not None:
        try:
            return _CalmMarkdown(text or "", code_theme=MARKDOWN_CODE_THEME,
                                 inline_code_theme=MARKDOWN_CODE_THEME)
        except Exception:
            pass
    return Markdown(text or "", code_theme=MARKDOWN_CODE_THEME)


def render_answer(body: Union[str, RenderableType], model_id: str,
                  footer_text: Optional[str] = None, width: int = 100) -> Group:
    w = max(28, int(width or 100))
    head = _line(("  ◈ ", f"bold {EMERALD}"), ("AETHOS", f"bold {TEXT_STRONG}"))
    if model_id:
        head.append(SEP, style=DIM)
        head.append(str(model_id), style=CYAN_DIM)
    rule_rem = max(4, w - head.cell_len - 2)
    head.append(" " + ("─" * rule_rem), style=BORDER)
    content = make_markdown(body) if isinstance(body, str) else body
    rows: list = [Text(""), head, Text(""), Padding(content, (0, 0, 0, 2))]
    if footer_text:
        rows.append(Text(""))
        rows.append(_line(("  ", ""), (footer_text, DIM)))
    rows.append(Text(""))
    return Group(*rows)


def _count(n: float) -> str:
    n = int(n)
    if n < 1000:
        return str(n)
    v = n / 1000.0
    s = f"{v:.1f}" if v < 10 else f"{v:.0f}"
    if s.endswith(".0"):
        s = s[:-2]
    return s + "k"


def _num(v):
    try:
        if v is None or isinstance(v, bool):
            return None
        return float(v)
    except (TypeError, ValueError):
        return None


def format_usage_footer(usage: Optional[dict], latency_s: Optional[float] = None) -> Optional[str]:
    parts = []
    if isinstance(usage, dict):
        p = _num(usage.get("prompt_tokens", usage.get("input_tokens")))
        c = _num(usage.get("completion_tokens", usage.get("output_tokens")))
        cost = _num(usage.get("cost_eur", usage.get("cost")))
        if p is not None:
            parts.append(f"{_count(p)} in")
        if c is not None:
            parts.append(f"{_count(c)} out")
        if cost is not None:
            parts.append(f"€{cost:.4f}")
    lat = _num(latency_s)
    if lat is not None and lat >= 0:
        parts.append(fmt_elapsed(lat))
    return SEP.join(parts) if parts else None


def render_intermediate_note(prose: str) -> Text:
    lines = [ln.strip() for ln in _norm(prose).split("\n") if ln.strip()]
    return Text("\n".join("  " + ln for ln in lines), style=DIM)


# --------------------------------------------------------------------------
# tools
# --------------------------------------------------------------------------


def render_tool_pill(tool_name: str, detail: str = "", status: ToolStatus = "ok",
                     elapsed_s: Optional[float] = None, tick: int = 0, step: Optional[int] = None,
                     width: int = 100) -> Text:
    width = max(20, int(width or 100))
    if status == "running":
        lead, lead_style = G_DOT, pulse_style(tick)
    elif status == "error":
        lead, lead_style = G_ERR, ROSE
    elif status == "queued":
        lead, lead_style = G_IDLE, FAINT
    else:
        lead, lead_style = G_TOOL, EMERALD_DIM

    meta_parts = []
    if elapsed_s is not None:
        meta_parts.append(fmt_elapsed(elapsed_s))
    if step is not None:
        meta_parts.append(f"step {step}")
    meta = SEP.join(meta_parts)

    name = " ".join(str(tool_name or "tool").split())
    # "  " + lead + " " + " name " ; reserve room for meta
    meta_w = cell_len(meta) + 2 if meta else 0
    name = _clip(name, max(4, width - 6 - meta_w))
    fixed = 3 + cell_len(name) + 2
    room = width - fixed - meta_w - 1
    det = " ".join(str(detail or "").split())
    det = _clip(det, room) if room > 1 else ""

    t = _line(("  ", ""), (lead, lead_style), (f" {name} ", f"{CYAN} on {SURFACE}"))
    if det:
        t.append(" " + det, style=DIM)
    if meta:
        gap = width - t.cell_len - cell_len(meta) - 1
        t.append(" " * max(2, gap))
        t.append(meta, style=FAINT)
    return t


def render_tool_result(tool_name: str, success: bool, content: str = "", max_lines: int = 8,
                       width: int = 100) -> Group:
    width = max(20, int(width or 100))
    name = str(tool_name or "tool")
    body = _norm(content or "")
    if success:
        rows = [_line(("    " + G_RESULT + " ", RAIL), (G_OK + " ", EMERALD_DIM), (name, DIM))]
        lines = [ln.rstrip() for ln in body.split("\n") if ln.strip()]
        if 0 < len(lines) <= max_lines:
            for ln in lines:
                rows.append(_line(("      " + G_RAIL + " ", RAIL), (_clip(ln, width - 8), DIM)))
        return Group(*rows)
    collapsed = " ".join(body.split())
    msg = f"{name} failed" + (f": {collapsed}" if collapsed else "")
    t = _line(("    " + G_RESULT + " ", RAIL), (G_ERR + " ", ROSE), (_clip(msg, width - 8), MUTED))
    return Group(t)


_DISPATCH_RE = re.compile(r"^\s*›?\s*(?:preparing\s+)?`?([\w.\-:/]+)\((.*)\)`?\s*$", re.DOTALL)
_DISPATCH_NAME_RE = re.compile(r"^\s*›?\s*(?:preparing\s+)?`?([\w.\-:/]+)`?\s*$")


def parse_dispatch_line(line: str) -> Tuple[str, str]:
    try:
        s = str(line or "")
        m = _DISPATCH_RE.match(s)
        if m:
            return m.group(1), m.group(2).strip()
        m = _DISPATCH_NAME_RE.match(s)
        if m:
            return m.group(1), ""
        return "tool", s.strip()
    except Exception:
        return "tool", ""


def summarize_tool_args(args: dict, max_len: int = 64) -> str:
    try:
        items = list(args.items())[:3]
    except Exception:
        return ""
    parts = []
    for k, v in items:
        if isinstance(v, str):
            v = " ".join(v.split())
        parts.append(f"{k}={v!r}")
    return truncate(", ".join(parts), max_len)


# --------------------------------------------------------------------------
# diffs
# --------------------------------------------------------------------------


def diff_stats(diff_text: str) -> Tuple[int, int]:
    added = removed = 0
    lines = (diff_text or "").splitlines()
    has_hunk = any(ln.startswith("@@") for ln in lines)
    in_hunk = False
    for ln in lines:
        if ln.startswith("@@"):
            in_hunk = True
            continue
        if has_hunk and not in_hunk:
            continue
        if not has_hunk and (ln.startswith("+++") or ln.startswith("---")):
            continue
        if ln.startswith("+"):
            added += 1
        elif ln.startswith("-"):
            removed += 1
    return added, removed


_HUNK_RE = re.compile(r"^@@\s*-(\d+)(?:,\d+)?\s+\+(\d+)(?:,\d+)?\s*@@(.*)$")


def _tint_row(prefix_gutter: str, rest: str, inner: int, fg: str, bg: Optional[str]) -> Text:
    rest = _clip(rest, max(0, inner - cell_len(prefix_gutter)))
    pad = max(0, inner - cell_len(prefix_gutter) - cell_len(rest))
    style = f"{fg} on {bg}" if bg else fg
    t = Text(no_wrap=True, overflow="crop")
    t.append(prefix_gutter, style=RAIL)
    t.append(rest + " " * pad, style=style)
    return t


def render_diff_card(diff_text: str, path: str, title: str = "Edit", stats: Optional[str] = None,
                     max_lines: int = 400, width: int = 100) -> Panel:
    width = max(30, int(width or 100))
    inner = width - 4
    lines = _norm(diff_text).split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    has_hunk = any(ln.startswith("@@") for ln in lines)

    rows: list = []
    total_rows = 0
    old = new = 0
    in_hunk = False
    for ln in lines:
        row: Optional[Text] = None
        if ln.startswith("@@"):
            in_hunk = True
            m = _HUNK_RE.match(ln)
            if m:
                old, new = int(m.group(1)), int(m.group(2))
            txt = f"{G_HUNK} {ln}"
            row = Text(_clip(txt, inner), style=CYAN_DIM, no_wrap=True, overflow="crop")
        elif has_hunk and not in_hunk:
            continue  # file headers
        elif not has_hunk and (ln.startswith("+++") or ln.startswith("---")):
            continue
        elif ln.startswith("\\"):
            continue  # "\ No newline at end of file"
        elif ln.startswith("+"):
            row = _tint_row(f"{'':>4} {new:>4} ", "+ " + ln[1:], inner, ADD_FG, ADD_BG)
            new += 1
        elif ln.startswith("-"):
            row = _tint_row(f"{old:>4} {'':>4} ", "- " + ln[1:], inner, DEL_FG, DEL_BG)
            old += 1
        else:
            body = ln[1:] if ln.startswith(" ") else ln
            row = _tint_row(f"{old:>4} {new:>4} ", "  " + body, inner, DIM, None)
            old += 1
            new += 1
        total_rows += 1
        if total_rows <= max_lines or max_lines <= 0:
            rows.append(row)
    if max_lines > 0 and total_rows > max_lines:
        rows.append(_line((f"{G_ELLIPSIS} {total_rows - max_lines} more lines", FAINT)))
    if not rows:
        rows.append(_line(("(empty diff)", FAINT)))

    shown_path = str(path or "")
    room = max(10, width - cell_len(title) - 14)
    if cell_len(shown_path) > room:
        shown_path = G_ELLIPSIS + shown_path[-(room - 1):]
    title_t = Text.assemble((title, DIM), (SEP, FAINT), (shown_path, TEXT))
    if stats:
        sub = Text(stats.strip(), style=FAINT) if isinstance(stats, str) else stats
    else:
        a, r = diff_stats(diff_text)
        sub = Text.assemble((f"+{a}", ADD_FG), (" ", ""), (f"−{r}", DEL_FG))
    return Panel(Group(*rows), box=box.ROUNDED, border_style=BORDER, padding=(0, 1),
                 title=title_t, title_align="left", subtitle=sub, subtitle_align="right",
                 width=width)


def render_no_changes(path: str) -> Text:
    return _line(("  " + G_IDLE + " No changes", FAINT), (SEP + str(path or ""), FAINT))


# --------------------------------------------------------------------------
# notices & cards
# --------------------------------------------------------------------------

_NOTICE_LEAD = {
    "error": (G_ERR, ROSE),
    "warn": (G_WARN, AMBER),
    "success": (G_OK, EMERALD),
    "info": (G_DOT, CYAN),
}


def render_notice(kind: NoticeKind, message: Union[str, Text], width: int = 100) -> Group:
    glyph, color = _NOTICE_LEAD.get(kind, _NOTICE_LEAD["info"])
    msg = Text(message, style=TEXT) if isinstance(message, str) else message
    lines = msg.split("\n", allow_blank=True) or [Text("")]
    rows = []
    for i, ln in enumerate(lines):
        if i == 0:
            t = Text.assemble(("  ", ""), (glyph + " ", color))
        elif kind in ("error", "warn"):
            t = Text.assemble(("  " + G_RAIL + " ", ROSE_DEEP if kind == "error" else FAINT))
        else:
            t = Text("    ")
        t.append_text(ln)
        rows.append(t)
    return Group(*rows)


def render_paywall_card(err_msg: str, portal_url: str) -> Panel:
    rows: list = [Text("Your Free Preview Credit or API balance has been used up.", style=TEXT)]
    if err_msg:
        rows.append(Text(""))
        rows.append(Text.assemble(("gateway  ", FAINT), (" ".join(str(err_msg).split()), MUTED)))
    rows.append(Text(""))
    rows.append(Text.assemble((f"{G_ARROW} /topup", CYAN), ("  view credit packs and checkout", MUTED)))
    rows.append(Text.assemble((f"{G_ARROW} {portal_url}", f"underline {CYAN}")))
    rows.append(Text(""))
    rows.append(Text("Your session and workspace are preserved.", style=FAINT))
    return Panel(Group(*rows), box=box.ROUNDED, border_style=ROSE_DEEP, padding=(1, 2),
                 title=Text("Credit exhausted · 402", style=ROSE), title_align="left")


def render_plan_card(task: str, plan_markdown: str) -> Panel:
    return Panel(make_markdown(plan_markdown), box=box.ROUNDED, border_style=BORDER,
                 title=Text(f"Plan · {truncate(task, 50)}", style=DIM), title_align="left")


def render_repo_map_card(repo_map_text: str, path_label: str = ".") -> Panel:
    syn = Syntax(repo_map_text or "", "python", theme=MARKDOWN_CODE_THEME, background_color="default")
    return Panel(syn, box=box.ROUNDED, border_style=BORDER,
                 title=Text(f"Symbol map · {path_label}", style=DIM), title_align="left")
