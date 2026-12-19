"""
Luminia AETHOS - Interactive Session Picker
===========================================
Minimal, keyboard-driven session picker used by `/resume`, `/sessions` and
`luminiacode --resume`.

  - Up/Down (or j/k while the filter is empty, Ctrl+P/Ctrl+N) move the selection
  - typing live-filters by title, prompt, workspace, tier or id
  - Enter resumes, Esc / Ctrl+C cancels
  - falls back to a numbered prompt when stdin is not a TTY or termios is missing
"""

from __future__ import annotations

import codecs
import os
import re
import shutil
import sys
from datetime import datetime, timezone
from typing import Any, Callable, Iterable, Optional, TextIO

try:  # POSIX raw-mode input
    import select
    import termios
    import tty

    HAS_TERMIOS = True
except Exception:  # pragma: no cover - non-POSIX platforms
    HAS_TERMIOS = False

try:  # terminal cell width (wide CJK / symbol glyphs take two columns)
    from rich.cells import cell_len as _cell_len
    from rich.cells import set_cell_size as _set_cell_size
except Exception:  # pragma: no cover - rich is a hard dependency of the CLI
    def _cell_len(text: str) -> int:
        return len(text)

    def _set_cell_size(text: str, total: int) -> str:
        return text[:total].ljust(total)

PreviewLoader = Callable[[str], list]

# Palette (truecolor, dark-mode friendly)
_ACCENT = "\x1b[38;2;38;181;168m"   # #26B5A8
_TEXT = "\x1b[38;2;226;232;240m"    # #e2e8f0
_MUTED = "\x1b[38;2;100;116;139m"   # #64748b
_SOFT = "\x1b[38;2;148;163;184m"    # #94a3b8
_BOLD = "\x1b[1m"
_RESET = "\x1b[0m"
_HIDE_CURSOR = "\x1b[?25l"
_SHOW_CURSOR = "\x1b[?25h"

DOT_ON = "●"        # filled dot: highlighted row
DOT_OFF = "○"       # hollow dot: other rows
ELLIPSIS = "…"
_MID_DOT = "·"
_PROMPT_MARK = "›"
_FOOTER_HINT = f"↑↓ move {_MID_DOT} enter resume {_MID_DOT} esc cancel"
_FILTER_HINT = "filter by title, prompt, workspace or id"
_CURRENT_TAG = " (current)"


# -----------------------------------------------------------------------------
# Formatting helpers
# -----------------------------------------------------------------------------

def _parse_iso(value: Any) -> Optional[datetime]:
    if not value:
        return None
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        try:
            dt = datetime.strptime(text[:19], "%Y-%m-%dT%H:%M:%S")
        except ValueError:
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def relative_time(value: Any, now: Optional[datetime] = None) -> str:
    """Render an ISO timestamp as `just now`, `12m ago`, `3h ago`, `2d ago`, `5w ago`, `2026-01-04`."""
    dt = _parse_iso(value)
    if dt is None:
        return "-"
    ref = now or datetime.now(timezone.utc)
    if ref.tzinfo is None:
        ref = ref.replace(tzinfo=timezone.utc)
    secs = int((ref - dt).total_seconds())
    if secs < 45:
        return "just now"
    mins = secs // 60
    if mins < 60:
        return f"{max(1, mins)}m ago"
    hours = mins // 60
    if hours < 24:
        return f"{hours}h ago"
    days = hours // 24
    if days < 7:
        return f"{days}d ago"
    if days < 60:
        return f"{days // 7}w ago"
    return dt.strftime("%Y-%m-%d")


def short_session_id(session_id: Any) -> str:
    """Short, still-resolvable id (the random suffix of `YYYYmmdd-HHMMSS-xxxxxxxx`)."""
    sid = str(session_id or "")
    tail = sid.rsplit("-", 1)[-1]
    if len(tail) >= 6 and tail != sid:
        return tail[:8]
    return sid[:8]


def trim(text: Any, width: int) -> str:
    """Collapse whitespace and fit `text` into `width` terminal cells (ellipsis when cut)."""
    flat = " ".join(str(text or "").split())
    if width <= 0:
        return ""
    if _cell_len(flat) <= width:
        return flat
    if width == 1:
        return ELLIPSIS
    return _set_cell_size(flat, width - 1).rstrip() + ELLIPSIS


def pad(text: str, width: int) -> str:
    """Right-pad `text` to `width` terminal cells."""
    return text + " " * max(0, width - _cell_len(text))


def workspace_label(path: Any) -> str:
    p = str(path or "").rstrip("/\\")
    if not p:
        return "-"
    return os.path.basename(p) or p


def session_display_title(session: dict) -> str:
    title = str(session.get("title") or "").strip()
    generic = (not title) or title == "Sovereign Session" or title.startswith("Workspace ")
    if generic:
        preview = session.get("first_user_preview") or session.get("last_user_preview")
        if preview:
            return str(preview)
    return title or "Untitled session"


def message_count(session: dict) -> int:
    for key in ("message_count", "turn_count"):
        try:
            val = session.get(key)
            if val is not None:
                n = int(val)
                return n * 2 if key == "turn_count" and session.get("message_count") is None else n
        except (TypeError, ValueError):
            continue
    return 0


def resumed_message_count(session: dict, fallback: int = 0) -> int:
    """Stored conversation size for the header (loaded history may be compacted; the DB count is not)."""
    n = message_count(session or {})
    return n if n > 0 else int(fallback or 0)


# -----------------------------------------------------------------------------
# Fuzzy filtering
# -----------------------------------------------------------------------------

def _subsequence(needle: str, hay: str) -> bool:
    it = iter(hay)
    return all(ch in it for ch in needle)


def fuzzy_score(query: str, session: dict) -> Optional[int]:
    """Lower is better; None means no match. Every whitespace token must match."""
    q = (query or "").strip().lower()
    if not q:
        return 0
    fields = [
        (session_display_title(session).lower(), 0),
        (str(session.get("title") or "").lower(), 0),
        (str(session.get("session_id") or "").lower(), 1),
        (str(session.get("last_user_preview") or "").lower(), 2),
        (str(session.get("first_user_preview") or "").lower(), 2),
        (str(session.get("workspace") or "").lower(), 3),
        (str(session.get("tier") or "").lower(), 4),
    ]
    total = 0
    for tok in q.split():
        best: Optional[int] = None
        for hay, weight in fields:
            idx = hay.find(tok)
            if idx >= 0:
                cand = weight * 10 + min(idx, 9)
                best = cand if best is None else min(best, cand)
        if best is None:
            if _subsequence(tok, fields[0][0]):
                best = 60
            elif _subsequence(tok, fields[2][0]):
                best = 70
        if best is None:
            return None
        total += best
    return total


def filter_sessions(sessions: Iterable[dict], query: str) -> list[dict]:
    """Return matching sessions ordered by score, keeping recency order for ties."""
    scored = []
    for idx, s in enumerate(sessions):
        sc = fuzzy_score(query, s)
        if sc is not None:
            scored.append((sc, idx, s))
    scored.sort(key=lambda t: (t[0], t[1]))
    return [s for _, _, s in scored]


# -----------------------------------------------------------------------------
# Row layout
# -----------------------------------------------------------------------------

def format_row_parts(session: dict, width: int, now: Optional[datetime] = None) -> tuple[str, str]:
    """
    Return (title, meta) fitted to `width` cells (excluding the 4-col dot gutter).
    `title + "  " + meta` never exceeds `width`; meta columns drop away on narrow terminals.
    """
    when = relative_time(session.get("updated_at") or session.get("created_at"), now)
    msgs = f"{message_count(session):>4} msgs"
    sid = short_session_id(session.get("session_id"))
    ws = pad(trim(workspace_label(session.get("workspace")), 16), 16)
    if width >= 72:
        meta = f"{when:>9}  {ws}  {msgs}  {sid:<8}"
    elif width >= 50:
        meta = f"{when:>9}  {msgs}  {sid:<8}"
    else:
        meta = f"{when:>9}"
    title_w = max(4, width - _cell_len(meta) - 2)
    title = trim(session_display_title(session), title_w)
    return pad(title, title_w), meta


def format_row_plain(session: dict, selected: bool, width: int, now: Optional[datetime] = None) -> str:
    title, meta = format_row_parts(session, max(30, width - 4), now)
    dot = DOT_ON if selected else DOT_OFF
    return f"  {dot} {title}  {meta}"


_MD_HEADING_RE = re.compile(r"(?m)^[ \t]*#{1,6}[ \t]+")
_MD_FENCE_RE = re.compile(r"```[a-zA-Z0-9_-]*")
_MD_QUOTE_RE = re.compile(r"(?m)^[ \t]*>[ \t]*")


def _strip_preview_markdown(text: Any) -> str:
    """Strip raw Markdown formatting markers so 1-line picker previews read cleanly."""
    s = str(text or "")
    if not s:
        return ""
    s = _MD_FENCE_RE.sub("", s)
    s = _MD_HEADING_RE.sub("", s)
    s = _MD_QUOTE_RE.sub("", s)
    s = s.replace("**", "").replace("__", "").replace("`", "")
    s = re.sub(r"(?:^|\s)#{1,6}\s+", " ", s)
    return " ".join(s.split())


def _preview_lines(session: dict, exchanges: list, width: int) -> list[str]:
    """Up to two lines: last user prompt and the reply it got."""
    user_txt = ""
    asst_txt = ""
    if exchanges:
        last = exchanges[-1] if isinstance(exchanges[-1], dict) else {}
        user_txt = str(last.get("user") or "")
        asst_txt = str(last.get("assistant") or "")
    if not user_txt:
        user_txt = str(session.get("last_user_preview") or session.get("first_user_preview") or "")
    user_txt = _strip_preview_markdown(user_txt)
    asst_txt = _strip_preview_markdown(asst_txt)
    inner = max(10, width - 8)
    lines = []
    if user_txt:
        lines.append(f"    {_PROMPT_MARK} {trim(user_txt, inner)}")
    if asst_txt:
        lines.append(f"      {trim(asst_txt, inner - 2)}")
    if not lines:
        lines.append("    (no messages yet)")
    return lines


# -----------------------------------------------------------------------------
# Public entry point
# -----------------------------------------------------------------------------

def is_interactive(stdin: Optional[TextIO] = None, stdout: Optional[TextIO] = None) -> bool:
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    if not HAS_TERMIOS or os.environ.get("LUMINIA_PICKER_PLAIN") == "1":
        return False
    try:
        return bool(stdin.isatty() and stdout.isatty())
    except Exception:
        return False


def pick_session_interactive(
    sessions: list[dict],
    console: Any = None,
    title: str = "Resume a session",
    current_session_id: Optional[str] = None,
    preview_loader: Optional[PreviewLoader] = None,
    stdin: Optional[TextIO] = None,
    stdout: Optional[TextIO] = None,
    now: Optional[datetime] = None,
    max_visible: int = 10,
) -> Optional[dict]:
    """
    Let the user pick one of `sessions` (list of dicts from BrainSessionManager.list_sessions_rich).
    Returns the chosen session dict, or None when cancelled / nothing to pick.
    """
    rows = [s for s in (sessions if isinstance(sessions, (list, tuple)) else []) if isinstance(s, dict) and s.get("session_id")]
    if not rows:
        _emit(console, stdout, "  No saved sessions yet.", style="dim")
        return None
    if is_interactive(stdin, stdout):
        try:
            return _TerminalPicker(
                rows,
                title=title,
                current_session_id=current_session_id,
                preview_loader=preview_loader,
                stdin=stdin or sys.stdin,
                stdout=stdout or sys.stdout,
                now=now,
                max_visible=max_visible,
            ).run()
        except (termios.error, OSError, ValueError):  # type: ignore[name-defined]
            pass  # fall back to the numbered prompt
    return _numbered_pick(rows, console, title, current_session_id, stdin, stdout, now)


def _emit(console: Any, stdout: Optional[TextIO], text: str, style: Optional[str] = None) -> None:
    if console is not None:
        try:
            from rich.text import Text

            console.print(Text(text, style=style or ""))
            return
        except Exception:
            pass
    out = stdout or sys.stdout
    try:
        out.write(text + "\n")
        out.flush()
    except Exception:
        pass


def _numbered_pick(
    rows: list[dict],
    console: Any,
    title: str,
    current_session_id: Optional[str],
    stdin: Optional[TextIO],
    stdout: Optional[TextIO],
    now: Optional[datetime],
) -> Optional[dict]:
    width = 100
    try:
        if console is not None and getattr(console, "width", None):
            width = int(console.width)
        else:
            width = shutil.get_terminal_size((100, 24)).columns
    except Exception:
        pass
    width = max(60, min(width, 140))
    shown = rows[:30]
    has_current = bool(current_session_id) and any(s.get("session_id") == current_session_id for s in shown)
    _emit(console, stdout, f"  {title}", style="bold")
    _emit(console, stdout, "")
    num_w = len(str(len(shown)))
    row_w = width - 4 - num_w - (len(_CURRENT_TAG) if has_current else 0)
    for i, s in enumerate(shown, 1):
        t, meta = format_row_parts(s, row_w, now)
        active = _CURRENT_TAG if has_current and s.get("session_id") == current_session_id else ""
        _emit(console, stdout, f"  {i:>{num_w}}  {t}  {meta}{active}", style=None)
    _emit(console, stdout, "")

    prompt = f"  Select 1-{len(shown)} or id prefix (enter to cancel): "
    try:
        if stdin is not None and stdin is not sys.stdin:
            out = stdout or sys.stdout
            out.write(prompt)
            out.flush()
            answer = stdin.readline()
            if not answer:
                return None
        else:
            answer = input(prompt)
    except (EOFError, KeyboardInterrupt, OSError, RuntimeError):
        return None
    answer = (answer or "").strip()
    if not answer:
        return None
    if answer.isdigit():
        idx = int(answer)
        if 1 <= idx <= len(shown):
            return shown[idx - 1]
    low = answer.lower()
    for s in rows:
        sid = str(s.get("session_id") or "").lower()
        if sid.startswith(low) or short_session_id(sid).startswith(low):
            return s
    matches = filter_sessions(rows, answer)
    return matches[0] if matches else None


class _TerminalPicker:
    """Raw-mode, in-place redrawing picker (no alternate screen, no boxes)."""

    def __init__(
        self,
        rows: list[dict],
        title: str,
        current_session_id: Optional[str],
        preview_loader: Optional[PreviewLoader],
        stdin: TextIO,
        stdout: TextIO,
        now: Optional[datetime],
        max_visible: int,
    ):
        self.rows = rows
        self.title = title
        self.current_session_id = current_session_id
        self.preview_loader = preview_loader
        self.stdin = stdin
        self.stdout = stdout
        self.now = now
        self.max_visible = max(3, max_visible)
        self.query = ""
        self.filtered = list(rows)
        self.index = 0
        self.offset = 0
        self.drawn_lines = 0
        self._preview_cache: dict[str, list] = {}
        self._decoder = codecs.getincrementaldecoder("utf-8")(errors="ignore")

    # -- data -----------------------------------------------------------------
    def _exchanges(self, session: dict) -> list:
        sid = str(session.get("session_id") or "")
        if sid in self._preview_cache:
            return self._preview_cache[sid]
        data: list = []
        if self.preview_loader is not None:
            try:
                got = self.preview_loader(sid)
                data = list(got) if isinstance(got, (list, tuple)) else []
            except Exception:
                data = []
        self._preview_cache[sid] = data
        return data

    def _refilter(self) -> None:
        self.filtered = filter_sessions(self.rows, self.query)
        self.index = 0
        self.offset = 0

    def _move(self, delta: int) -> None:
        if not self.filtered:
            return
        self.index = max(0, min(len(self.filtered) - 1, self.index + delta))

    # -- rendering --------------------------------------------------------------
    def _size(self) -> tuple[int, int]:
        try:
            sz = os.get_terminal_size(self.stdout.fileno())
            return sz.columns, sz.lines
        except Exception:
            sz = shutil.get_terminal_size((100, 24))
            return sz.columns, sz.lines

    def render_lines(self, width: int, height: int) -> list[str]:
        """Build the frame (ANSI-styled lines, each at most `width` cells wide)."""
        visible = max(3, min(self.max_visible, height - 9))
        if self.index < self.offset:
            self.offset = self.index
        elif self.index >= self.offset + visible:
            self.offset = self.index - visible + 1

        out: list[str] = []
        count = f"{len(self.filtered)} of {len(self.rows)}"
        head = trim(self.title, width - len(count) - 4)
        gap = " " * max(1, width - _cell_len(head) - len(count) - 2)
        out.append(f"  {_BOLD}{_TEXT}{head}{_RESET}{gap}{_MUTED}{count}{_RESET}")
        if self.query:
            out.append(
                f"  {_ACCENT}{_PROMPT_MARK}{_RESET} "
                f"{_TEXT}{trim(self.query, max(1, width - 6))}{_RESET}"
                f"{_ACCENT}▎{_RESET}"
            )
        else:
            out.append(f"  {_ACCENT}{_PROMPT_MARK}{_RESET} {_MUTED}{trim(_FILTER_HINT, max(1, width - 6))}{_RESET}")
        out.append("")

        # Reserve room for the "(current)" tag on every row so columns stay aligned and nothing wraps.
        has_current = bool(self.current_session_id) and any(
            r.get("session_id") == self.current_session_id for r in self.filtered
        )
        row_w = width - 4 - (len(_CURRENT_TAG) if has_current else 0)
        window = self.filtered[self.offset : self.offset + visible]
        if not window:
            out.append(f"    {_MUTED}No sessions match.{_RESET}")
        for i, s in enumerate(window):
            sel = (self.offset + i) == self.index
            t, meta = format_row_parts(s, row_w, self.now)
            mark = ""
            if has_current and s.get("session_id") == self.current_session_id:
                mark = f"{_MUTED}{_CURRENT_TAG}{_RESET}"
            if sel:
                out.append(f"  {_ACCENT}{DOT_ON}{_RESET} {_BOLD}{_TEXT}{t}{_RESET}  {_SOFT}{meta}{_RESET}{mark}")
            else:
                out.append(f"  {_MUTED}{DOT_OFF}{_RESET} {_SOFT}{t}{_RESET}  {_MUTED}{meta}{_RESET}{mark}")
        hidden_below = len(self.filtered) - (self.offset + len(window))
        if self.offset > 0 or hidden_below > 0:
            out.append(f"    {_MUTED}{self.offset} above {_MID_DOT} {max(0, hidden_below)} below{_RESET}")

        out.append("")
        if self.filtered:
            sel_s = self.filtered[self.index]
            for ln in _preview_lines(sel_s, self._exchanges(sel_s), width):
                out.append(f"{_MUTED}{ln}{_RESET}")
        out.append("")
        out.append(f"  {_MUTED}{trim(_FOOTER_HINT, width - 2)}{_RESET}")
        return out

    def _render(self) -> None:
        cols, lines_avail = self._size()
        width = max(40, min(cols - 1, 140))
        out = self.render_lines(width, lines_avail)
        buf = []
        if self.drawn_lines:
            buf.append(f"\x1b[{self.drawn_lines}F")
        buf.append("\x1b[J")
        buf.append("\r\n".join(out))
        buf.append("\r\n")
        self.drawn_lines = len(out)
        self.stdout.write("".join(buf))
        self.stdout.flush()

    def _clear(self) -> None:
        if self.drawn_lines:
            self.stdout.write(f"\x1b[{self.drawn_lines}F\x1b[J")
            self.stdout.flush()
            self.drawn_lines = 0

    # -- input ------------------------------------------------------------------
    def _read_byte(self, fd: int, timeout: Optional[float] = None) -> Optional[bytes]:
        if timeout is not None:
            ready, _, _ = select.select([fd], [], [], timeout)
            if not ready:
                return None
        b = os.read(fd, 1)
        return b or None

    def _read_key(self, fd: int) -> str:
        b = self._read_byte(fd)
        if b is None:
            return "eof"
        if b == b"\x1b":
            nxt = self._read_byte(fd, 0.05)
            if nxt is None:
                return "esc"
            if nxt in (b"[", b"O"):
                seq = b""
                while True:
                    c = self._read_byte(fd, 0.05)
                    if c is None:
                        break
                    seq += c
                    if c.isalpha() or c == b"~":
                        break
                return {
                    b"A": "up", b"B": "down", b"5~": "pgup", b"6~": "pgdn",
                    b"H": "home", b"F": "end", b"1~": "home", b"4~": "end",
                }.get(seq, "noop")
            return "esc"
        if b in (b"\r", b"\n"):
            return "enter"
        if b in (b"\x03", b"\x04"):
            return "cancel"
        if b in (b"\x7f", b"\x08"):
            return "backspace"
        if b == b"\x15":
            return "clear"
        if b == b"\x10":
            return "up"
        if b == b"\x0e":
            return "down"
        ch = self._decoder.decode(b)
        if not ch or not ch.isprintable():
            return "noop"
        return "char:" + ch

    def handle_key(self, key: str) -> tuple[bool, Optional[dict]]:
        """Apply one key. Returns (done, chosen)."""
        if key in ("esc", "cancel", "eof"):
            return True, None
        if key == "enter":
            chosen = self.filtered[self.index] if self.filtered else None
            if chosen is not None or not self.query:
                return True, chosen
            return False, None
        if key == "up":
            self._move(-1)
        elif key == "down":
            self._move(1)
        elif key == "pgup":
            self._move(-self.max_visible)
        elif key == "pgdn":
            self._move(self.max_visible)
        elif key == "home":
            self.index = 0
        elif key == "end":
            self.index = max(0, len(self.filtered) - 1)
        elif key == "backspace":
            if self.query:
                self.query = self.query[:-1]
                self._refilter()
        elif key == "clear":
            if self.query:
                self.query = ""
                self._refilter()
        elif key.startswith("char:"):
            ch = key[5:]
            if not self.query and ch in ("j", "k"):
                self._move(1 if ch == "j" else -1)
            else:
                self.query += ch
                self._refilter()
        return False, None

    def run(self) -> Optional[dict]:
        fd = self.stdin.fileno()
        old_attrs = termios.tcgetattr(fd)
        chosen: Optional[dict] = None
        try:
            tty.setraw(fd)
            self.stdout.write(_HIDE_CURSOR)
            self._render()
            while True:
                key = self._read_key(fd)
                if key == "noop":
                    continue
                done, chosen = self.handle_key(key)
                if done:
                    break
                self._render()
        finally:
            try:
                self._clear()
                self.stdout.write(_SHOW_CURSOR)
                self.stdout.flush()
            finally:
                termios.tcsetattr(fd, termios.TCSADRAIN, old_attrs)
        return chosen


# -----------------------------------------------------------------------------
# Conversation rendering helpers (resume header + /history)
# -----------------------------------------------------------------------------

_YOU_LABEL = "You"
_AI_LABEL = "AETHOS"
_HAIRLINE = "─"

# Rich styles (hex) mirroring the ANSI palette above
_S_ACCENT = "#26B5A8"
_S_TEXT = "#e2e8f0"
_S_SOFT = "#94a3b8"
_S_MUTED = "#64748b"
_S_FAINT = "#475569"
_S_RULE = "#334155"


def _console_width(console: Any, default: int = 100) -> int:
    try:
        return max(40, min(int(console.width), 140))
    except Exception:
        return default


def clock_label(value: Any, now: Optional[datetime] = None) -> str:
    """`HH:MM` (local time) for today, `YYYY-MM-DD HH:MM` for older timestamps, `""` when unknown."""
    dt = _parse_iso(value)
    if dt is None:
        return ""
    try:
        local = dt.astimezone()
        ref = (now or datetime.now(timezone.utc)).astimezone()
    except Exception:
        local, ref = dt, (now or datetime.now(timezone.utc))
    if local.date() == ref.date():
        return local.strftime("%H:%M")
    return local.strftime("%Y-%m-%d %H:%M")


def _tool_steps(ex: dict) -> int:
    for key in ("tool_steps", "tool_calls", "steps"):
        val = ex.get(key)
        if isinstance(val, (list, tuple)):
            val = len(val)
        try:
            n = int(val or 0)
        except (TypeError, ValueError):
            continue
        if n > 0:
            return n
    return 0


def _wrap_cells(console: Any, text: Any, width: int, max_lines: Optional[int] = None) -> tuple[list[str], int]:
    """
    Wrap `text` to `width` terminal cells, keeping its own line breaks.
    Returns (lines, hidden_count) where hidden_count is how many wrapped lines were cut by `max_lines`.
    """
    from rich.text import Text

    raw = str(text or "").replace("\r\n", "\n").replace("\t", "    ").strip("\n")
    out: list[str] = []
    width = max(8, width)
    for para in raw.split("\n"):
        para = para.rstrip()
        if not para.strip():
            if out and out[-1] != "":
                out.append("")
            continue
        try:
            wrapped = [ln.plain.rstrip() for ln in Text(para).wrap(console, width)]
        except Exception:
            import textwrap

            wrapped = textwrap.wrap(para, width=width) or [""]
        out.extend(wrapped or [""])
    while out and out[-1] == "":
        out.pop()
    hidden = 0
    if max_lines is not None and max_lines > 0 and len(out) > max_lines:
        hidden = len(out) - max_lines
        out = out[:max_lines]
    return out, hidden


def _meta_suffix(ex: dict, now: Optional[datetime] = None) -> str:
    parts = []
    when = clock_label(ex.get("created_at") or ex.get("timestamp"), now)
    if when:
        parts.append(when)
    steps = _tool_steps(ex)
    if steps:
        parts.append(f"{steps} tool {'step' if steps == 1 else 'steps'}")
    return f" {_MID_DOT} ".join(parts)


def _print_user_lines(console: Any, text: Any, width: int, max_lines: Optional[int], meta: str = "") -> None:
    """`› first line` (teal chevron, light text) + continuation lines indented 4; no right-hand borders."""
    from rich.text import Text

    lines, hidden = _wrap_cells(console, text, width - 4, max_lines)
    if not lines:
        return
    for i, ln in enumerate(lines):
        row = Text(no_wrap=True, overflow="ellipsis")
        if i == 0:
            row.append(f"  {_PROMPT_MARK} ", style=f"bold {_S_ACCENT}")
            row.append(ln, style=f"bold {_S_TEXT}")
            if meta and len(lines) == 1 and _cell_len(ln) + _cell_len(meta) + 9 <= width:
                row.append(f"  {_MID_DOT} {meta}", style=_S_FAINT)
        else:
            row.append(f"    {ln}", style=_S_TEXT)
        console.print(row)
    if hidden:
        console.print(Text(f"    {ELLIPSIS} +{hidden} more lines", style=f"italic {_S_FAINT}", no_wrap=True))
    if meta and len(lines) > 1:
        console.print(Text(f"    {meta}", style=_S_FAINT, no_wrap=True, overflow="ellipsis"))


def _print_ai_lines(console: Any, text: Any, width: int, max_lines: Optional[int], meta: str = "") -> None:
    """`● AETHOS · meta` header, then the reply indented 4 columns (borderless, copy-paste friendly)."""
    from rich.text import Text

    head = Text(no_wrap=True, overflow="ellipsis")
    head.append(f"  {DOT_ON} ", style=_S_ACCENT)
    head.append(_AI_LABEL, style=f"bold {_S_SOFT}")
    if meta:
        head.append(f" {_MID_DOT} {meta}", style=_S_FAINT)
    console.print(head)
    lines, hidden = _wrap_cells(console, text, width - 4, max_lines)
    if not lines:
        console.print(Text("    (no reply recorded)", style=f"italic {_S_FAINT}"))
        return
    for ln in lines:
        console.print(Text(f"    {ln}", style=_S_SOFT, no_wrap=True, overflow="ellipsis"))
    if hidden:
        console.print(Text(f"    {ELLIPSIS} +{hidden} more lines", style=f"italic {_S_FAINT}", no_wrap=True))


# -----------------------------------------------------------------------------
# Resume header rendering (shared by /resume and --resume)
# -----------------------------------------------------------------------------

def render_resume_header(
    console: Any,
    session: dict,
    loaded_messages: int,
    exchanges: Optional[list] = None,
    max_exchanges: int = 6,
) -> None:
    """
    Print `● Resumed <short_id> · <title> · <N> messages`, then the last exchanges as a
    readable transcript (who said what, wrapped, no side borders):

        › Audit the auth middleware  · You · 10:02
        ● AETHOS · 2 tool steps
          Middleware checks bearer tokens.
    """
    from rich.text import Text

    width = _console_width(console)
    sid = short_session_id(session.get("session_id"))
    count = int(loaded_messages or 0)
    tail = f" {_MID_DOT} {count} {'message' if count == 1 else 'messages'}"
    title = trim(session_display_title(session), max(12, width - len(sid) - len(tail) - 14))
    head = Text(no_wrap=True, overflow="ellipsis")
    head.append(f"{DOT_ON} ", style=f"bold {_S_ACCENT}")
    head.append("Resumed ", style=_S_TEXT)
    head.append(sid, style=f"bold {_S_TEXT}")
    head.append(f" {_MID_DOT} {title}{tail}", style=_S_SOFT)
    console.print()
    console.print(head)
    shown = [ex for ex in (exchanges or []) if isinstance(ex, dict)]
    shown = shown[-max_exchanges:] if max_exchanges and max_exchanges > 0 else []
    total = len([ex for ex in (exchanges or []) if isinstance(ex, dict)])
    if shown and total > len(shown):
        console.print(Text(f"  {ELLIPSIS} {total - len(shown)} earlier exchanges", style=f"italic {_S_FAINT}"))
    for ex in shown:
        console.print()
        u = str(ex.get("user") or "").strip()
        a = str(ex.get("assistant") or "").strip()
        when = clock_label(ex.get("created_at") or ex.get("timestamp"))
        steps = _tool_steps(ex)
        if u:
            you_meta = f"{_YOU_LABEL} {_MID_DOT} {when}" if when else _YOU_LABEL
            _print_user_lines(console, u, width, 4, meta=you_meta)
        if a or steps:
            ai_meta = f"{steps} tool {'step' if steps == 1 else 'steps'}" if steps else ""
            _print_ai_lines(console, a, width, 5, meta=ai_meta)
    console.print()


# -----------------------------------------------------------------------------
# Full session history (/history [N])
# -----------------------------------------------------------------------------

def render_session_history(
    console: Any,
    session: dict,
    exchanges: Optional[list],
    show_thoughts: bool = False,
) -> None:
    """
    Render a full, scrollable session transcript for `/history [N]`:

        ● Session History · ab12cd34 · Audit the auth middleware · 3 exchanges

        › You · 10:02
          the user's message, line breaks preserved

        · Thought                      (only with show_thoughts=True)
          │ reasoning line

        ● AETHOS · 2 tool steps
          Markdown reply, borderless

        ────────────────
    """
    from rich.markdown import Markdown
    from rich.padding import Padding
    from rich.text import Text

    width = _console_width(console)
    session = session if isinstance(session, dict) else {}
    rows = [ex for ex in (exchanges or []) if isinstance(ex, dict)]
    sid = short_session_id(session.get("session_id"))
    n = len(rows)
    tail = f" {_MID_DOT} {n} {'exchange' if n == 1 else 'exchanges'}"
    title = trim(session_display_title(session), max(12, width - len(sid) - len(tail) - 26))

    head = Text(no_wrap=True, overflow="ellipsis")
    head.append(f"{DOT_ON} ", style=f"bold {_S_ACCENT}")
    head.append("Session History", style=f"bold {_S_TEXT}")
    if sid:
        head.append(f" {_MID_DOT} ", style=_S_FAINT)
        head.append(sid, style=_S_TEXT)
    head.append(f" {_MID_DOT} {title}{tail}", style=_S_SOFT)
    console.print()
    console.print(head)

    if not rows:
        console.print(Text("  No exchanges recorded yet.", style=f"italic {_S_FAINT}"))
        console.print()
        return

    divider = Text("  " + _HAIRLINE * max(8, min(width - 4, 64)), style=_S_RULE, no_wrap=True)
    for i, ex in enumerate(rows):
        console.print()
        user_txt = str(ex.get("user") or "").rstrip()
        reply = str(ex.get("assistant") or "").strip()
        when = clock_label(ex.get("created_at") or ex.get("timestamp"))
        steps = _tool_steps(ex)

        # › You · HH:MM  + message (line structure preserved, indented 2, no side borders)
        you = Text(no_wrap=True, overflow="ellipsis")
        you.append(f"{_PROMPT_MARK} ", style=f"bold {_S_ACCENT}")
        you.append(_YOU_LABEL, style=f"bold {_S_TEXT}")
        if when:
            you.append(f" {_MID_DOT} {when}", style=_S_MUTED)
        console.print(you)
        u_lines, _ = _wrap_cells(console, user_txt, width - 2)
        for ln in u_lines or ["(empty)"]:
            console.print(Text(f"  {ln}" if ln else "", style=_S_TEXT, no_wrap=True, overflow="ellipsis"))

        # Optional reasoning trace
        thought = str(ex.get("reasoning") or ex.get("thought") or ex.get("thinking") or "").strip()
        if show_thoughts and thought:
            console.print()
            console.print(Text(f"{_MID_DOT} Thought", style=_S_MUTED))
            t_lines, _ = _wrap_cells(console, thought, width - 6)
            for ln in t_lines:
                if not ln:
                    continue
                row = Text(no_wrap=True, overflow="ellipsis")
                row.append("  │ ", style=_S_RULE)
                row.append(ln, style=f"italic {_S_SOFT}")
                console.print(row)

        # ● AETHOS · meta  + borderless Markdown reply
        console.print()
        ai = Text(no_wrap=True, overflow="ellipsis")
        ai.append(f"{DOT_ON} ", style=_S_ACCENT)
        ai.append(_AI_LABEL, style=f"bold {_S_TEXT}")
        model = str(ex.get("model") or "").strip()
        if model:
            ai.append(f" {_MID_DOT} {model}", style=_S_MUTED)
        if steps:
            ai.append(f" {_MID_DOT} {steps} tool {'step' if steps == 1 else 'steps'}", style=_S_FAINT)
        console.print(ai)
        if reply:
            console.print(Padding(Markdown(reply), (0, 0, 0, 2)))
        else:
            console.print(Text("  (no reply recorded)", style=f"italic {_S_FAINT}"))

        if i < n - 1:
            console.print()
            console.print(divider)
    console.print()
