#!/usr/bin/env python3
"""Luminia commercial header."""

from __future__ import annotations

import os
import sys
from typing import Any, Optional

from rich.align import Align
from rich.console import Console, Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

try:
    from .ui_theme import (  # noqa: F401
        BORDER, DIM, EMERALD, FAINT, G_BRANCH, G_MARK, HAIRLINE_BOX, SEP,
        TEXT, TEXT_STRONG, mode_color, normalize_mode, term_width,
    )
except ImportError:
    try:
        from luminia_cloud.ui_theme import (  # type: ignore # noqa: F401
            BORDER, DIM, EMERALD, FAINT, G_BRANCH, G_MARK, HAIRLINE_BOX, SEP,
            TEXT, TEXT_STRONG, mode_color, normalize_mode, term_width,
        )
    except ImportError:
        from ui_theme import (  # type: ignore # noqa: F401
            BORDER, DIM, EMERALD, FAINT, G_BRANCH, G_MARK, HAIRLINE_BOX, SEP,
            TEXT, TEXT_STRONG, mode_color, normalize_mode, term_width,
        )

__all__ = [
    "render_7blade_eye",
    "animate_7blade_eye",
    "render_compact_leica_emblem",
    "render_luminia_banner_panel",
    "render_header",
]

_NO_BRANCH = ("branch", "none", "no-git", "standalone", "n/a")
_DEFAULT_GATEWAY = "api.luminiaproductions.com"


def _wordmark() -> Text:
    t = Text(no_wrap=True)
    t.append(G_MARK, style=f"bold {EMERALD}")
    t.append(" Luminia", style=f"bold {TEXT_STRONG}")
    return t


def render_header(
    model_id: str = "aethos-palamedes",
    mode: str = "auto-edit",
    git_branch: Optional[str] = None,
    base_url: Optional[str] = None,
    account_info: Optional[dict[str, Any]] = None,
    version: str = "2.1",
    width: Optional[int] = None,
) -> Panel:
    """Pure: return the 4-line header Panel (rule, wordmark row, info row, rule)."""
    row1 = Table.grid(expand=True)
    row1.add_column(justify="left", no_wrap=True, overflow="ellipsis")
    row1.add_column(justify="right", no_wrap=True)
    row1.add_row(_wordmark(), Text(f"v{version}", style=FAINT, no_wrap=True))

    mode_label = normalize_mode(mode)
    row2 = Text(no_wrap=True, overflow="ellipsis")
    row2.append(str(model_id), style=TEXT)
    row2.append(SEP, style=FAINT)
    row2.append(mode_label, style=mode_color(mode_label))
    row2.append(SEP, style=FAINT)
    row2.append(_format_workspace_display(), style=DIM)
    branch = str(git_branch).strip() if git_branch else ""
    if branch and branch.lower() not in _NO_BRANCH:
        row2.append(f" {G_BRANCH} {branch}", style=DIM)
    gateway = _format_gateway_display(base_url=base_url, account_info=account_info)
    if gateway != _DEFAULT_GATEWAY:
        gw_short = gateway.replace("127.0.0.1:", "local :").replace("localhost:", "local :").replace(" [Cloud-Synced]", "")
        row2.append(SEP, style=FAINT)
        row2.append(gw_short, style=FAINT)

    return Panel(
        Group(row1, row2),
        box=HAIRLINE_BOX,
        border_style=BORDER,
        padding=(0, 1),
        subtitle=Text(" /help · tab mode ", style=FAINT),
        subtitle_align="right",
        width=width,
    )


def render_luminia_banner_panel(
    console: Optional[Console] = None,
    edition: str = "commercial",
    version: str = "2.1",
    animate: bool = False,
    model_id: str = "aethos-palamedes",
    mode: str = "auto-edit",
    account_info: Optional[dict[str, Any]] = None,
    git_branch: Optional[str] = None,
    base_url: Optional[str] = None,
) -> Panel:
    """Build the header; print it (plus a blank line) when a console is given.

    ``edition`` and ``animate`` are accepted for compatibility and ignored.
    """
    panel = render_header(
        model_id=model_id,
        mode=mode,
        git_branch=git_branch,
        base_url=base_url,
        account_info=account_info,
        version=version,
        width=term_width(console) if console is not None else None,
    )
    if console is not None:
        console.print(panel)
        console.print()
    return panel


def render_7blade_eye(
    open_amount: float = 1.0,
    cols: int = 58,
    rows: int = 13,
    edition: str = "commercial",
) -> list[Text]:
    """Compatibility shim: returns the one-line wordmark. Arguments are ignored."""
    return [_wordmark()]


def animate_7blade_eye(
    console: Optional[Console] = None,
    cols: int = 58,
    rows: int = 13,
    edition: str = "commercial",
) -> None:
    """Compatibility shim: print the wordmark once (no animation)."""
    c = console or Console()
    c.print(Align.center(_wordmark()))


def render_compact_leica_emblem() -> Text:
    """Compatibility shim: a single mark glyph."""
    return Text(G_MARK, style=f"bold {EMERALD}")


def _format_workspace_display(cwd: Optional[str] = None) -> str:
    """Format current working directory relative to home (~) or as absolute path."""
    try:
        from pathlib import Path
        curr = Path(cwd or os.getcwd()).resolve()
        home = Path.home().resolve()
        if curr == home:
            return "~"
        try:
            rel = curr.relative_to(home)
            return f"~/{rel}"
        except ValueError:
            return str(curr)
    except Exception:
        base = os.path.basename(os.getcwd()) or "~"
        return f"~/{base}" if base != "~" else "~"


def _format_gateway_display(base_url: Optional[str] = None, account_info: Optional[dict[str, Any]] = None) -> str:
    """Format the active gateway endpoint for the banner so --url overrides are accurately shown."""
    raw_url = base_url
    if not raw_url and isinstance(account_info, dict):
        raw_url = account_info.get("base_url")
    if not raw_url:
        return "api.luminiaproductions.com"
    cleaned = str(raw_url).strip().rstrip("/")
    if cleaned in ("https://api.luminiaproductions.com", "http://api.luminiaproductions.com", "api.luminiaproductions.com"):
        return "api.luminiaproductions.com"
    host_part = cleaned.replace("https://", "").replace("http://", "")
    if host_part.startswith(("127.0.0.1", "localhost", "0.0.0.0")):
        return f"{host_part} [Cloud-Synced]"
    return host_part


if __name__ == "__main__":
    c = Console()
    render_luminia_banner_panel(console=c)
