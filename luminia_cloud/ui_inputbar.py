"""Luminia commercial input bar, live dock, footer line and reference tables.

Pure render helpers: every function returns a Rich renderable and never prints.
Imports only the stdlib, rich and ui_theme.
"""
from __future__ import annotations

from typing import List, Literal, Optional, Sequence, Tuple, TypedDict

from rich import box as _rbox
from rich.cells import cell_len
from rich.console import Group, RenderableType
from rich.padding import Padding
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

try:
    from . import ui_theme as _t
except ImportError:  # flat sandbox / luminia_cloud.* fallback
    try:
        from luminia_cloud import ui_theme as _t  # type: ignore
    except ImportError:
        import ui_theme as _t  # type: ignore

__all__ = [
    "render_input_box",
    "render_dock",
    "render_footer_line",
    "render_status_line",
    "HelpSection",
    "DEFAULT_HELP_SECTIONS",
    "render_help_table",
    "KeyRow",
    "render_keys_table",
    "render_keys_empty",
    "render_topup_table",
]


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def _clip(s: str, max_cells: int) -> str:
    """Trim *s* to at most max_cells terminal cells, ending with an ellipsis."""
    if max_cells <= 0:
        return ""
    if cell_len(s) <= max_cells:
        return s
    out = ""
    for ch in s:
        if cell_len(out) + cell_len(ch) > max_cells - 1:
            break
        out += ch
    return out + _t.G_ELLIPSIS


def _row() -> Text:
    return Text(no_wrap=True, overflow="crop")


def _clean(s: object) -> str:
    return str(s or "").replace("\t", " ").replace("\r", " ").replace("\n", " ")


# ---------------------------------------------------------------------------
# Input box
# ---------------------------------------------------------------------------

def _prompt_row(before: str, after: str, avail: int, context_mode: str) -> Text:
    row = _row()
    row.append(_t.G_PROMPT + " ", style=f"bold {_t.EMERALD}")
    before, after = _clean(before), _clean(after)
    if not before and not after:
        row.append(_t.G_CURSOR, style=_t.EMERALD)
        if context_mode == "pty":
            hint = " type bg to background · or queue a follow-up"
        else:
            hint = " queue a follow-up · esc to stop"
        row.append(_clip(hint, max(0, avail - 1)), style=_t.FAINT)
        return row

    budget = max(1, avail - 1)  # one cell reserved for the caret
    total = cell_len(before) + cell_len(after)
    if total <= budget:
        row.append(before, style=_t.TEXT)
        row.append(_t.G_CURSOR, style=_t.EMERALD)
        row.append(after, style=_t.TEXT)
        return row

    # Horizontal scroll window that always keeps the caret visible.
    right_n = min(len(after), max(1, budget // 4))
    left_n = min(len(before), budget - right_n)
    right_n = min(len(after), budget - left_n)
    left = before[len(before) - left_n:] if left_n else ""
    right = after[:right_n]
    if left_n < len(before) and left:
        left = _t.G_ELLIPSIS + left[1:]
    if right_n < len(after) and right:
        right = right[:-1] + _t.G_ELLIPSIS
    # Wide glyphs can overshoot the budget; trim from the far edges.
    while cell_len(left) + cell_len(right) > budget and (len(left) > 1 or len(right) > 1):
        if len(right) > 1:
            right = right[:-2] + _t.G_ELLIPSIS if len(right) > 2 else right[:-1]
        else:
            left = _t.G_ELLIPSIS + left[2:]
    if left.startswith(_t.G_ELLIPSIS):
        row.append(_t.G_ELLIPSIS, style=_t.FAINT)
        row.append(left[1:], style=_t.TEXT)
    else:
        row.append(left, style=_t.TEXT)
    row.append(_t.G_CURSOR, style=_t.EMERALD)
    if right.endswith(_t.G_ELLIPSIS) and right_n < len(after):
        row.append(right[:-1], style=_t.TEXT)
        row.append(_t.G_ELLIPSIS, style=_t.FAINT)
    else:
        row.append(right, style=_t.TEXT)
    return row


def render_input_box(before_cursor: str, after_cursor: str, queued: Sequence[str],
                     tier_label: str, context_mode: str = "thinking",
                     width: Optional[int] = None) -> Panel:
    """Full-width hairline composer panel with queued-message pills and the ❯ prompt."""
    w_total = int(width) if width else _t.term_width()
    inner = max(10, w_total - 4)  # blank box sides (2) + padding (2)
    rows: List[Text] = []

    queued = [str(q) for q in (queued or [])]
    if len(queued) > 2:
        r = _row()
        r.append(f"{_t.G_QUEUED} +{len(queued) - 2} more queued", style=_t.FAINT)
        rows.append(r)
    for msg in queued[-2:]:
        r = _row()
        r.append(f"{_t.G_QUEUED} ", style=_t.FAINT)
        r.append("queued  ", style=_t.DIM)
        r.append(_t.truncate(msg, max(4, inner - 14)), style=_t.MUTED)
        rows.append(r)

    rows.append(_prompt_row(before_cursor, after_cursor, max(4, inner - 2), context_mode))

    subtitle = Text(f" {tier_label} ", style=_t.FAINT) if tier_label else None
    return Panel(
        Group(*rows),
        box=_t.HAIRLINE_BOX,
        border_style=_t.BORDER,
        padding=(0, 1),
        subtitle=subtitle,
        subtitle_align="right",
        width=int(width) if width else None,
    )


# ---------------------------------------------------------------------------
# Footer / status line
# ---------------------------------------------------------------------------

Segment = Tuple[str, str]  # (text, style)


def _compose_line(left: Sequence[Segment], right: Sequence[Segment], width: int) -> Text:
    """Lay out left + right segments on exactly `width` cells; callers pre-fit."""
    line = _row()
    line.append(" ")
    used = 1
    for i, (txt, style) in enumerate(left):
        if i:
            line.append(_t.SEP, style=_t.FAINT)
            used += cell_len(_t.SEP)
        line.append(txt, style=style)
        used += cell_len(txt)
    right_len = 0
    for i, (txt, _s) in enumerate(right):
        right_len += cell_len(txt) + (cell_len(_t.SEP) if i else 0)
    gap = max(1, width - used - right_len - 1) if right else max(0, width - used)
    line.append(" " * gap)
    for i, (txt, style) in enumerate(right):
        if i:
            line.append(_t.SEP, style=_t.FAINT)
        line.append(txt, style=style)
    if right:
        line.append(" ")
    line.truncate(width, overflow="crop", pad=True)
    return line


def _width_of(left: Sequence[Segment], right: Sequence[Segment]) -> int:
    """Minimum cells needed: ' ' + left + (gap>=1 + right + ' ' when right)."""
    n = 1 + sum(cell_len(t) for t, _ in left) + cell_len(_t.SEP) * max(0, len(left) - 1)
    if right:
        n += 1 + sum(cell_len(t) for t, _ in right) + cell_len(_t.SEP) * (len(right) - 1) + 1
    return n


def _fit_segments(left: List[Segment], right: List[Segment], width: int,
                  drop_order: Optional[Sequence[int]] = None) -> Tuple[List[Segment], List[Segment]]:
    """Drop right items, then left items (by drop_order, default trailing) until it fits."""
    width = max(10, width)
    left, right = list(left), list(right)
    while right and _width_of(left, right) > width:
        right.pop()
    if drop_order is None:
        while len(left) > 1 and _width_of(left, right) > width:
            left.pop()
    else:
        # drop_order holds indexes into the *original* left list, lowest priority first
        keep = list(range(len(left)))
        for idx in drop_order:
            if len(keep) <= 1 or _width_of([left[i] for i in keep], right) <= width:
                break
            if idx in keep:
                keep.remove(idx)
        left = [left[i] for i in keep]
        while len(left) > 1 and _width_of(left, right) > width:
            left.pop()
    if left and _width_of(left, right) > width:
        txt, style = left[0]
        room = width - (_width_of([("", style)], right) - 0)
        left[0] = (_clip(txt, max(1, room)), style)
    return left, right


def render_footer_line(left: Sequence[str], right: Sequence[str] = (), width: int = 100,
                       left_styles: Optional[Sequence[str]] = None) -> Text:
    """Calm single-line footer (no background); exactly `width` cells, never wraps."""
    width = max(10, int(width))
    ls: List[Segment] = []
    for i, item in enumerate(left):
        if left_styles and i < len(left_styles) and left_styles[i]:
            style = left_styles[i]
        else:
            style = _t.TEXT if i == 0 else _t.DIM
        ls.append((str(item), style))
    rs: List[Segment] = [(str(r), _t.FAINT) for r in right]
    if not ls:
        ls = [("", _t.TEXT)]
    ls, rs = _fit_segments(ls, rs, width)
    return _compose_line(ls, rs, width)


def render_status_line(model_label: str, mode: str, git_branch: Optional[str] = None,
                       tools_enabled: bool = True, credit_label: Optional[str] = None,
                       credit_kind: Literal["preview", "balance", "empty"] = "balance",
                       board_head: Optional[int] = None, width: int = 100) -> Text:
    """One-line footer status: model · mode · branch · tools · credit · board  ....  /help"""
    width = max(10, int(width))
    mode_label = _t.normalize_mode(mode)
    # (display order) segment, priority (1 = kept longest)
    items: List[Tuple[Segment, int]] = [
        ((str(model_label), _t.TEXT), 1),
        ((mode_label, _t.mode_color(mode_label)), 2),
    ]
    branch = (git_branch or "").strip()
    if branch and branch.lower() != "none":
        items.append(((f"{_t.G_BRANCH} {branch}", _t.DIM), 4))
    items.append((("tools on", _t.DIM), 5) if tools_enabled else (("tools off", _t.FAINT), 5))
    if credit_label:
        cstyle = {"preview": _t.EMERALD, "empty": _t.DIM}.get(credit_kind, _t.TEXT)
        items.append(((str(credit_label), cstyle), 3))
    if board_head is not None:
        items.append(((f"board #{board_head}", _t.CYAN_DIM), 6))

    left = [seg for seg, _p in items]
    order = sorted(range(len(items)), key=lambda i: -items[i][1])  # lowest priority first
    right: List[Segment] = [("/help", _t.FAINT)]
    left, right = _fit_segments(left, right, width, drop_order=order)
    return _compose_line(left, right, width)


# ---------------------------------------------------------------------------
# Live dock
# ---------------------------------------------------------------------------

def render_dock(status_hint: str, model_id: str, mode: str, thoughts_mode: str,
                extra_rows: Sequence[RenderableType] = (), queued_count: int = 0,
                width: int = 100) -> Group:
    """Bottom dock shown under the live HUD: hairline, composer hint, hairline, rows, footer."""
    width = max(20, int(width))
    composer = _row()
    composer.append(_t.G_PROMPT + " ", style=f"bold {_t.EMERALD}")
    composer.append(_clip(str(status_hint or ""), max(1, width - 4)), style=_t.DIM)
    if queued_count:
        composer.append(f"  {_t.G_QUEUED} {int(queued_count)} queued", style=_t.FAINT)
    parts: List[RenderableType] = [_t.hairline(width), composer, _t.hairline(width)]
    parts.extend(extra_rows or ())
    parts.append(render_footer_line(
        [_t.normalize_mode(mode), str(model_id), f"thoughts {thoughts_mode}"],
        ["esc stop", "/help"], width))
    return Group(*parts)


# ---------------------------------------------------------------------------
# Help table
# ---------------------------------------------------------------------------

HelpSection = Tuple[str, Sequence[Tuple[str, str]]]

DEFAULT_HELP_SECTIONS: Tuple[HelpSection, ...] = (
    ("models", (
        ("/palamedes", "Switch to AETHOS-PALAMEDES (flagship 4-lobe)"),
        ("/cerberus", "Switch to AETHOS-CERBERUS v3 (393K YaRN)"),
        ("/low", "Switch to Nova Low (fast recon)"),
        ("/normal, /nova", "Switch to Nova (flagship reasoning)"),
        ("/high", "Switch to Nova High (deep reasoning)"),
        ("/pro", "Switch to Aethos 1.5 Pro (complex engineering)"),
        ("/deepthink", "Switch to Aethos 1.5 DeepThink"),
        ("/flash", "Switch to Aethos 1.5 Flash (lowest latency)"),
        ("/model [tier]", "Show or switch the model tier"),
        ("/tier [name]", "Show or switch tier (cerberus, palamedes, symbiosis)"),
    )),
    ("modes & agents", (
        ("/mode [mode]", "ask, auto-edit, full-auto or full-access (tab)"),
        ("/full", "Switch to full-access mode immediately"),
        ("/plan <task>", "Draft an implementation plan"),
        ("/todo [list|add|done]", "Manage the live mission checklist"),
        ("/tasks [list|add|done]", "Manage the task queue and backlog"),
        ("/agents [list|instances|define|kill]", "List, define or stop specialist subagents"),
        ("/spawn <type> <task>", "Spawn a subagent (or type @<agent> <task>)"),
        ("@<agent> <task>", "Dispatch directly, e.g. @explorer map auth"),
        ("/brain [query]", "Inspect or query persistent memory"),
    )),
    ("workspace", (
        ("/diff", "Show a unified diff of workspace changes"),
        ("/undo", "Roll back the last file modification"),
        ("/compact", "Compact the context window into a digest"),
        ("/map [path]", "Generate a repository symbol map"),
        ("/tools [on|off]", "Enable or disable workspace file and command tools"),
        ("/shell [cmd]", "Open a PTY shell or run a single command"),
        ("/ps", "List background processes and agents"),
        ("/kill <pid>", "Terminate a background process or agent"),
    )),
    ("swarm & subagents", (
        ("/swarm [status|board|add|kill|<mission>]", "Manage swarm workers or launch a mission"),
        ("/board [post|clear]", "Open the shared swarm board (alt+s)"),
        ("/post <message>", "Post a message with @mentions to the board"),
    )),
    ("search", (
        ("/robin, /d <query>", "Dark web and clearnet OSINT search"),
        ("/web <query>", "Clearnet web search and crawler"),
        ("/reflex, /r <query>", "Fast search over local findings and tools"),
    )),
    ("account & billing", (
        ("/status, /account", "Show account, tier, credits and active key"),
        ("/sync", "Sync credentials, keys and credit balance"),
        ("/topup [pack_id]", "List credit packs or get a checkout link"),
        ("/keys [list|create|use|rotate|revoke]", "Manage API keys with hot-swap"),
        ("/doctor", "Run health checks (API, auth, git, env)"),
    )),
    ("session", (
        ("/sessions", "List saved sessions with timestamps"),
        ("/resume <id>", "Resume a saved session with full context"),
        ("/eye", "Show the Luminia wordmark"),
        ("/clear", "Clear the terminal screen"),
        ("/help", "Show this command reference"),
        ("/exit, /quit", "Exit the interactive session"),
    )),
)


def render_help_table(sections: Sequence[HelpSection] = DEFAULT_HELP_SECTIONS,
                      width: int = 100) -> Group:
    """Compact boxless command reference grouped by section."""
    width = max(40, int(width))
    parts: List[RenderableType] = []
    title = _row()
    title.append(f" {_t.G_MARK} Commands", style=f"bold {_t.TEXT_STRONG}")
    parts.append(title)
    parts.append(_t.hairline(width))
    all_cmds = [cmd for _, entries in sections for cmd, _ in entries]
    cmd_col_w = min(max(24, max((len(c) for c in all_cmds), default=24)), max(22, width // 2 - 4))
    for name, entries in sections:
        parts.append(Text(""))
        parts.append(Text(f"  {str(name).lower()}", style=_t.FAINT, no_wrap=True))
        grid = Table.grid(padding=(0, 3))
        grid.add_column(style=_t.CYAN, no_wrap=True, min_width=cmd_col_w, width=cmd_col_w, overflow="ellipsis")
        grid.add_column(style=_t.MUTED)
        for cmd, desc in entries:
            grid.add_row(Text(cmd), Text(desc))
        parts.append(Padding(grid, (0, 0, 0, 4)))
    parts.append(Text(""))
    parts.append(Text("  tab cycles mode · alt+s board · esc stops a stream",
                      style=_t.FAINT, no_wrap=True, overflow="ellipsis"))
    return Group(*parts)


# ---------------------------------------------------------------------------
# Keys table
# ---------------------------------------------------------------------------

class KeyRow(TypedDict):
    id: str
    name: str
    prefix: str
    tier: str
    rpm: str
    quota: str
    created: str
    state: Literal["active", "revoked", "normal"]
    status: str


def render_keys_table(rows: Sequence[KeyRow], width: int = 100) -> RenderableType:
    """Quiet API-key table (head rule only)."""
    table = Table(box=_rbox.SIMPLE_HEAD, border_style=_t.BORDER, header_style=_t.DIM,
                  show_edge=False, pad_edge=True, width=None)
    table.add_column("id", style=_t.CYAN, no_wrap=True)
    table.add_column("name", style=_t.TEXT, no_wrap=True, overflow="ellipsis")
    table.add_column("prefix", style=_t.MUTED, no_wrap=True)
    table.add_column("tier", style=_t.MUTED, no_wrap=True)
    table.add_column("rpm", style=_t.DIM, justify="right", no_wrap=True)
    table.add_column("quota", style=_t.DIM, justify="right", no_wrap=True)
    table.add_column("created", style=_t.FAINT, no_wrap=True)
    table.add_column("status", no_wrap=True)
    for r in rows:
        state = r.get("state", "normal")
        status = str(r.get("status", ""))
        if state == "active":
            cell = Text(f"{_t.G_DOT} {status or 'active'}", style=_t.EMERALD)
        elif state == "revoked":
            cell = Text(status or "revoked", style=_t.ROSE)
        else:
            cell = Text(status, style=_t.DIM)
        table.add_row(*[Text(str(r.get(k, ""))) for k in
                        ("id", "name", "prefix", "tier", "rpm", "quota", "created")], cell)
    return table


def render_keys_empty(portal_url: str) -> Group:
    """Empty-state for /keys."""
    first = Text(no_wrap=True, overflow="ellipsis")
    first.append(f"  {_t.G_IDLE} No API keys yet", style=_t.MUTED)
    second = Text(no_wrap=True, overflow="ellipsis")
    second.append(f"  {_t.G_ARROW} /keys create <name>", style=_t.CYAN)
    second.append(f"  or {portal_url}", style=_t.FAINT)
    return Group(first, second)


# ---------------------------------------------------------------------------
# Top-up menu
# ---------------------------------------------------------------------------

def _topup_section(label: str, entries: Sequence[Tuple[str, str, str, str]],
                   col3: str) -> RenderableType:
    table = Table(box=_rbox.SIMPLE_HEAD, border_style=_t.BORDER, header_style=_t.DIM,
                  show_edge=False, pad_edge=True)
    table.add_column("id", style=_t.CYAN, no_wrap=True)
    table.add_column("price", style=_t.TEXT, justify="right", no_wrap=True)
    table.add_column(col3, style=_t.TEXT, justify="right", no_wrap=True)
    table.add_column("note", style=_t.MUTED, overflow="ellipsis", no_wrap=True)
    for pid, price, credit, note in entries:
        table.add_row(Text(str(pid)), Text(str(price)), Text(str(credit)), Text(str(note)))
    return Group(Text(f"  {label}", style=_t.FAINT, no_wrap=True), table)


def render_topup_table(packs: Sequence[Tuple[str, str, str, str]],
                       subscriptions: Sequence[Tuple[str, str, str, str]],
                       portal_url: str) -> Group:
    """Credit packs and subscriptions as two quiet tables with action hints."""
    parts: List[RenderableType] = []
    if packs:
        parts.append(_topup_section("credit packs", packs, "credit"))
    if subscriptions:
        if parts:
            parts.append(Text(""))
        parts.append(_topup_section("subscriptions", subscriptions, "allocation"))
    parts.append(Text(""))
    hint = Text(no_wrap=True, overflow="ellipsis")
    hint.append(f"  {_t.G_ARROW} /topup <id>", style=_t.CYAN)
    hint.append("  e.g. /topup topup_25", style=_t.FAINT)
    parts.append(hint)
    parts.append(Text(f"  {_t.G_ARROW} {portal_url}", style=_t.CYAN_DIM,
                      no_wrap=True, overflow="ellipsis"))
    return Group(*parts)
