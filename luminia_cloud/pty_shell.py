"""
Luminia Cloud Interactive PTY Shell
===================================
Real POSIX pseudo-terminal process runner with live Rich visualisation,
plus a persistent background task manager for long-running / daemon processes.

Key Features:
- Genuine PTY execution via ``pty.openpty()`` + ``subprocess.Popen`` so that
  child processes believe they are attached to a real terminal (colours,
  progress bars, ``isatty()`` checks and interactive prompts all work).
- Non-blocking multiplexed I/O with ``select.select`` on the master fd.
- Live Rich ``Panel`` rendering the last 18 lines of terminal output
  (ANSI-aware via ``Text.from_ansi``) with PID and elapsed-time header.
- Interactive input forwarding: when the child appears to wait for input
  (``[y/N]``, ``password``, ``confirm``, ``Press Enter`` or >2.5s of silence
  while ``sys.stdin.isatty()``) keystrokes/lines are forwarded from stdin.
- Graceful ``KeyboardInterrupt`` handling: ``SIGINT``/``SIGTERM`` are sent to
  the child process group, the panel closes with status ``INTERRUPTED`` and
  the CLI never crashes.
- **Activity-Based Stall Watchdog**: foreground commands are NOT killed by a
  blind wall-clock timer.  A command is only terminated when it has produced
  *zero output* for ``stall_timeout = max(timeout, 120.0)`` seconds.  Every
  new chunk of output resets the watchdog, so long-running but chatty builds,
  scans and installs are allowed to finish.
- **BackgroundTaskManager**: start long-running / daemon processes that keep
  running after the call returns.  Each task owns a PTY master fd and a
  dedicated daemon reader thread that appends live output to a bounded
  ring-buffer (max 400 lines).  Tasks can be listed, inspected, fed stdin and
  killed by id (``task-1``, ``task-2``, ...).

Strict Commercial OPSEC Standards:
- Zero internal model, cluster, or proprietary infrastructure references.
"""

from __future__ import annotations

import errno
import os
import pty
import re
import select
import shlex
import signal
import subprocess
import sys
import threading
import time
from collections import deque
from typing import Any, Deque, Dict, List, Optional

from rich.console import Console, Group
from rich.live import Live
from rich.panel import Panel
from rich.text import Text

__all__ = [
    "InteractivePTYShell",
    "BackgroundTaskManager",
    "get_task_manager",
]

#: Number of trailing terminal lines rendered inside the live panel.
TAIL_LINES: int = 18

#: Seconds of child silence before we consider it "waiting for input".
IDLE_INPUT_THRESHOLD: float = 2.5

#: Read chunk size for the PTY master fd.
READ_CHUNK: int = 4096

#: Poll interval (seconds) for the select loop.
POLL_INTERVAL: float = 0.05

#: Minimum stall window (seconds without ANY output) before a foreground
#: command is considered stalled and terminated.
MIN_STALL_TIMEOUT: float = 120.0

#: Maximum number of output lines retained per background task ring-buffer.
TASK_RING_BUFFER_LINES: int = 400

#: Patterns that strongly suggest the child is prompting for input.
PROMPT_PATTERNS: tuple = (
    r"\[y/n\]",
    r"\[y/N\]",
    r"\[Y/n\]",
    r"\(y/n\)",
    r"\(yes/no\)",
    r"password",
    r"passphrase",
    r"confirm",
    r"press\s+enter",
    r"press\s+any\s+key",
    r"continue\?",
    r"are\s+you\s+sure",
    r"proceed\?",
    r"overwrite\?",
    r"\[.*\]\s*:?\s*$",
    r":\s*$",
)

_PROMPT_RE = re.compile("|".join(PROMPT_PATTERNS), re.IGNORECASE)

#: Network / protocol timeout patterns that indicate a scan is hitting a dead or stealth-dropped port (e.g. SMB 445 on CDN/MX).
_REPEATED_NET_TIMEOUT_RE = re.compile(
    r"(?:NT_STATUS_IO_TIMEOUT|NT_STATUS_HOST_UNREACHABLE|NT_STATUS_CONNECTION_REFUSED|"
    r"do_connect:\s*Connection\s+to\s+\S+\s+failed|"
    r"Connection\s+timed\s+out|Operation\s+timed\s+out|"
    r"No\s+route\s+to\s+host|Network\s+is\s+unreachable|"
    r"Temporary\s+failure\s+in\s+name\s+resolution)",
    re.IGNORECASE,
)


def _count_net_timeout_hits(text: str) -> int:
    """Count how many lines in *text* match repeated network/protocol timeout errors."""
    if not text:
        return 0
    return len(_REPEATED_NET_TIMEOUT_RE.findall(text[-8000:]))

#: Shell metacharacters that require execution through ``/bin/sh -c``.
_SHELL_META_RE = re.compile(r"[|&;<>()$`*?\[\]{}~!#\n]")

#: ANSI escape sequence stripper (CSI, OSC, single-char escapes).
_ANSI_RE = re.compile(
    r"""
    \x1B\[[0-?]*[ -/]*[@-~]      # CSI sequences
    | \x1B\][^\x07\x1B]*(?:\x07|\x1B\\)  # OSC sequences
    | \x1B[@-Z\\-_]              # single character escapes
    | \r                          # carriage returns
    """,
    re.VERBOSE,
)


def _strip_ansi(text: str) -> str:
    """Remove ANSI escape sequences and carriage returns from *text*."""
    return _ANSI_RE.sub("", text)


_SHELL_BUILTINS = {
    "exit", "cd", "export", "unset", "source", ".", "alias", "ulimit",
    "eval", "exec", "set", "shift", "trap", "wait", "read", "umask",
}


def _build_command(command: str) -> List[str]:
    """Build the argv for *command*.

    Commands containing shell metacharacters (``&&``, ``||``, ``|``, ``;``,
    redirections, globs, ``$VAR``, backticks, subshells) or POSIX shell
    builtins (``exit``, ``cd``, ``export``) are executed via a shell exactly
    like a real terminal would: ``/bin/bash -o pipefail -c`` when bash is
    available (so ``failing_cmd | tail`` propagates the failing exit code),
    falling back to ``/bin/sh -c`` otherwise. Simple external commands are
    split with :func:`shlex.split` and executed directly.
    """
    if not isinstance(command, str) or not command.strip():
        raise ValueError("command must be a non-empty string")

    if _SHELL_META_RE.search(command):
        return _shell_argv(command)

    try:
        argv = shlex.split(command)
    except ValueError:
        return _shell_argv(command)
    if not argv or argv[0] in _SHELL_BUILTINS or "=" in argv[0]:
        return _shell_argv(command)
    return argv


def _shell_argv(command: str) -> List[str]:
    """Shell argv for *command*: bash without pipefail so `cmd | head -10` never fails with exit code 141 (SIGPIPE)."""
    if os.path.exists("/bin/bash"):
        return ["/bin/bash", "-c", command]
    return ["/bin/sh", "-c", command]


def _child_env() -> Dict[str, str]:
    """Environment for the child: force a colour-capable terminal."""
    env = dict(os.environ)
    env["TERM"] = "xterm-256color"
    env["COLORTERM"] = "truecolor"
    env.setdefault("LANG", "C.UTF-8")
    env.setdefault("LC_ALL", "C.UTF-8")
    env["PYTHONUNBUFFERED"] = "1"
    env.setdefault("PIP_BREAK_SYSTEM_PACKAGES", "1")
    return env


def _terminate(proc: subprocess.Popen, sig: int = signal.SIGINT) -> None:
    """Send *sig* to the child process group, escalating to SIGKILL."""
    if proc.poll() is not None:
        return
    try:
        os.killpg(os.getpgid(proc.pid), sig)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.send_signal(sig)
        except (ProcessLookupError, OSError):
            pass


def _spawn_pty(
    command: str,
    cwd: str = ".",
) -> tuple[int, subprocess.Popen]:
    """Spawn *command* attached to a fresh PTY.

    Returns ``(master_fd, proc)``.  The slave fd is closed in the parent.
    """
    argv = _build_command(command)
    workdir = os.path.abspath(os.path.expanduser(cwd or "."))

    master_fd, slave_fd = pty.openpty()
    try:
        import fcntl
        import struct
        import termios

        # Give the PTY a generous window so wrapped output stays sane.
        fcntl.ioctl(
            slave_fd,
            termios.TIOCSWINSZ,
            struct.pack("HHHH", 40, 120, 0, 0),
        )
    except Exception:  # pragma: no cover - non-critical
        pass

    try:
        proc = subprocess.Popen(
            argv,
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            cwd=workdir,
            env=_child_env(),
            close_fds=True,
            start_new_session=True,  # own process group → clean signal delivery
        )
    except Exception:
        try:
            os.close(master_fd)
        except OSError:
            pass
        raise
    finally:
        try:
            os.close(slave_fd)
        except OSError:
            pass

    return master_fd, proc


# =========================================================================
# Background Task Manager
# =========================================================================

class _BackgroundTask:
    """Internal record for a single background PTY task."""

    __slots__ = (
        "task_id",
        "command",
        "cwd",
        "master_fd",
        "proc",
        "thread",
        "buffer",
        "lock",
        "started_at",
        "last_output_at",
        "exit_code",
        "status",
        "total_bytes",
        "_notified",
    )

    def __init__(
        self,
        task_id: str,
        command: str,
        cwd: str,
        master_fd: int,
        proc: subprocess.Popen,
    ) -> None:
        self.task_id = task_id
        self.command = command
        self.cwd = cwd
        self.master_fd = master_fd
        self.proc = proc
        self.thread: Optional[threading.Thread] = None
        self.buffer: Deque[str] = deque(maxlen=TASK_RING_BUFFER_LINES)
        self.lock = threading.Lock()
        self.started_at = time.monotonic()
        self.last_output_at = self.started_at
        self.exit_code: Optional[int] = None
        self.status: str = "running"
        self.total_bytes: int = 0
        self._notified: bool = False

    # -- helpers ---------------------------------------------------------
    def append_output(self, text: str) -> None:
        """Append *text* to the ring-buffer, splitting into lines."""
        if not text:
            return
        with self.lock:
            self.total_bytes += len(text)
            self.last_output_at = time.monotonic()
            # Split on newlines but keep partial trailing content visible.
            for line in text.splitlines():
                self.buffer.append(line)
            if text.endswith("\n") and self.buffer and self.buffer[-1] == "":
                # Avoid accumulating empty trailing lines.
                self.buffer.pop()

    def snapshot_output(self, tail: Optional[int] = None) -> str:
        """Return the current ring-buffer content as a single string."""
        with self.lock:
            lines = list(self.buffer)
        if tail is not None and tail > 0:
            lines = lines[-tail:]
        return "\n".join(lines)

    def is_alive(self) -> bool:
        return self.proc.poll() is None

    def to_dict(self, include_output: bool = True, tail: int = 80) -> Dict[str, Any]:
        """Serialise the task state into a plain dictionary."""
        alive = self.is_alive()
        with self.lock:
            status = self.status
            exit_code = self.exit_code
            total_bytes = self.total_bytes
            last_output_at = self.last_output_at
        if not alive and status == "running":
            status = "exited"
        payload: Dict[str, Any] = {
            "task_id": self.task_id,
            "id": self.task_id,
            "command": self.command,
            "cmd": self.command,
            "cwd": self.cwd,
            "pid": self.proc.pid,
            "status": status,
            "running": alive,
            "exit_code": exit_code,
            "elapsed_s": round(time.monotonic() - self.started_at, 3),
            "idle_s": round(time.monotonic() - last_output_at, 3),
            "total_bytes": total_bytes,
            "buffer_lines": len(self.buffer),
        }
        if include_output:
            payload["output"] = self.snapshot_output(tail=tail)
        return payload


class BackgroundTaskManager:
    """Manage long-running / daemon PTY processes in the background.

    Each task is spawned inside its own PTY and drained by a dedicated daemon
    reader thread.  Output is stored in a bounded ring-buffer of at most
    :data:`TASK_RING_BUFFER_LINES` (400) lines so memory usage stays flat even
    for very chatty processes.

    Task ids are assigned sequentially as ``task-1``, ``task-2``, ...
    """

    def __init__(self, ring_buffer_lines: int = TASK_RING_BUFFER_LINES) -> None:
        self.ring_buffer_lines = max(1, int(ring_buffer_lines))
        self._tasks: Dict[str, _BackgroundTask] = {}
        self._lock = threading.RLock()
        self._counter = 0

    # ------------------------------------------------------------------ #
    # Internal
    # ------------------------------------------------------------------ #
    def _next_task_id(self) -> str:
        with self._lock:
            self._counter += 1
            return f"task-{self._counter}"

    def _reader_loop(self, task: _BackgroundTask) -> None:
        """Daemon thread body: drain the PTY master fd into the ring-buffer."""
        fd = task.master_fd
        while True:
            try:
                ready, _, _ = select.select([fd], [], [], 0.2)
            except (OSError, ValueError):
                break
            if ready:
                try:
                    data = os.read(fd, READ_CHUNK)
                except OSError as exc:
                    if exc.errno in (errno.EIO, errno.EBADF):
                        break
                    break
                if not data:
                    break
                task.append_output(data.decode("utf-8", errors="replace"))
                if _count_net_timeout_hits(task.snapshot_output(tail=30)) >= 3 and task.proc.poll() is None:
                    task.append_output(
                        "\n[AETHOS SMART WATCHDOG: Auto-aborted background task after >=3 network/protocol timeouts "
                        "(port closed/filtered or CDN/MX drop). Check open ports first (nc -zw2) and pivot!]"
                    )
                    _terminate(task.proc, signal.SIGTERM)
                    time.sleep(0.15)
                    _terminate(task.proc, signal.SIGKILL)
                    with task.lock:
                        task.status = "auto_aborted_timeout"
                    break
            else:
                # No data this cycle; exit if the child has finished.
                if task.proc.poll() is not None:
                    # Final drain attempt before leaving.
                    try:
                        while True:
                            r, _, _ = select.select([fd], [], [], 0)
                            if not r:
                                break
                            chunk = os.read(fd, READ_CHUNK)
                            if not chunk:
                                break
                            task.append_output(chunk.decode("utf-8", errors="replace"))
                    except (OSError, ValueError):
                        pass
                    break

        # Finalise task state.
        try:
            exit_code = task.proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:  # pragma: no cover
            exit_code = task.proc.poll()
        with task.lock:
            task.exit_code = exit_code
            if task.status == "running":
                task.status = "exited" if exit_code is not None else "unknown"
        try:
            os.close(fd)
        except OSError:
            pass

    # ------------------------------------------------------------------ #
    # Public API
    # ------------------------------------------------------------------ #
    def start_task(self, command: str, cwd: str = ".") -> Dict[str, Any]:
        """Start *command* as a background PTY task.

        Args:
            command: Shell command line to execute.
            cwd: Working directory for the child process.

        Returns:
            ``{"success", "task_id", "pid", "command", "cwd", "status",
            "output"}`` where ``output`` holds the first captured output.
        """
        if not isinstance(command, str) or not command.strip():
            return {
                "success": False,
                "error": "command must be a non-empty string",
                "task_id": None,
            }

        try:
            master_fd, proc = _spawn_pty(command, cwd=cwd)
        except FileNotFoundError as exc:
            return {
                "success": False,
                "error": f"command not found: {exc}",
                "task_id": None,
                "command": command,
            }
        except Exception as exc:
            return {
                "success": False,
                "error": f"failed to start background task: {exc}",
                "task_id": None,
                "command": command,
            }

        task_id = self._next_task_id()
        task = _BackgroundTask(
            task_id=task_id,
            command=command,
            cwd=os.path.abspath(os.path.expanduser(cwd or ".")),
            master_fd=master_fd,
            proc=proc,
        )
        task.buffer = deque(maxlen=self.ring_buffer_lines)

        thread = threading.Thread(
            target=self._reader_loop,
            args=(task,),
            name=f"aethos-{task_id}-reader",
            daemon=True,
        )
        task.thread = thread

        with self._lock:
            self._tasks[task_id] = task

        thread.start()

        # Give the child a brief moment to emit its first output.
        deadline = time.monotonic() + 0.35
        while time.monotonic() < deadline:
            if task.snapshot_output():
                break
            if not task.is_alive():
                break
            time.sleep(0.02)

        return {
            "success": True,
            "task_id": task_id,
            "pid": proc.pid,
            "command": command,
            "cwd": task.cwd,
            "status": "running" if task.is_alive() else "exited",
            "output": task.snapshot_output(tail=40),
        }


    def adopt_pty(
        self,
        command: str,
        cwd: str,
        master_fd: int,
        proc: subprocess.Popen,
        initial_output: str = "",
        started_at: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Seamlessly promote an already-running foreground PTY into a background task (0ms handoff)."""
        task_id = self._next_task_id()
        task = _BackgroundTask(
            task_id=task_id,
            command=command,
            cwd=cwd,
            master_fd=master_fd,
            proc=proc,
        )
        if started_at is not None:
            task.started_at = started_at
        if initial_output:
            task.append_output(initial_output)
        with self._lock:
            self._tasks[task_id] = task

        reader = threading.Thread(
            target=self._reader_loop,
            args=(task,),
            name=f"luminia-pty-{task_id}",
            daemon=True,
        )
        task.thread = reader
        reader.start()

        snap = task.to_dict(include_output=True, tail=40)
        snap["success"] = True
        snap["auto_backgrounded"] = True
        return snap

    def pop_completed_notifications(self) -> List[Dict[str, Any]]:
        """Return tasks that recently finished and have not yet notified the REPL."""
        notifs: List[Dict[str, Any]] = []
        with self._lock:
            for t in self._tasks.values():
                if not t.is_alive() and not getattr(t, "_notified", False):
                    setattr(t, "_notified", True)
                    notifs.append(t.to_dict(include_output=True, tail=15))
        return notifs

    def list_tasks(self) -> List[Dict[str, Any]]:
        """Return a summary list of all known background tasks."""
        with self._lock:
            tasks = list(self._tasks.values())
        return [t.to_dict(include_output=False) for t in tasks]

    def get_task_status(self, task_id: str) -> Dict[str, Any]:
        """Return the full status (including recent output) for *task_id*."""
        task = self._get(task_id)
        if task is None:
            return {
                "success": False,
                "error": f"Unknown task_id: {task_id}",
                "task_id": task_id,
            }
        payload = task.to_dict(include_output=True, tail=80)
        payload["success"] = True
        return payload

    def send_task_input(self, task_id: str, text: str) -> Dict[str, Any]:
        """Write *text* to the stdin of the background task's PTY."""
        task = self._get(task_id)
        if task is None:
            return {
                "success": False,
                "error": f"Unknown task_id: {task_id}",
                "task_id": task_id,
            }
        if not task.is_alive():
            return {
                "success": False,
                "error": f"Task {task_id} is not running.",
                "task_id": task_id,
                "status": task.to_dict(include_output=False)["status"],
            }
        if text is None:
            text = ""
        payload = text if text.endswith("\n") else text + "\n"
        try:
            os.write(task.master_fd, payload.encode("utf-8"))
        except OSError as exc:
            return {
                "success": False,
                "error": f"Failed to write to task stdin: {exc}",
                "task_id": task_id,
            }
        return {
            "success": True,
            "task_id": task_id,
            "sent": payload,
            "output": task.snapshot_output(tail=40),
        }

    def kill_task(self, task_id: str) -> Dict[str, Any]:
        """Terminate the background task (SIGTERM → SIGKILL escalation)."""
        task = self._get(task_id)
        if task is None:
            return {
                "success": False,
                "error": f"Unknown task_id: {task_id}",
                "task_id": task_id,
            }

        was_alive = task.is_alive()
        if was_alive:
            _terminate(task.proc, signal.SIGTERM)
            try:
                task.proc.wait(timeout=1.5)
            except subprocess.TimeoutExpired:
                _terminate(task.proc, signal.SIGKILL)
                try:
                    task.proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:  # pragma: no cover
                    pass

        with task.lock:
            task.status = "killed"
            if task.exit_code is None:
                task.exit_code = task.proc.poll()

        return {
            "success": True,
            "task_id": task_id,
            "killed": was_alive,
            "exit_code": task.exit_code,
            "status": "killed",
            "output": task.snapshot_output(tail=40),
        }

    def cleanup_finished(self) -> int:
        """Remove finished tasks from the registry. Returns count removed."""
        with self._lock:
            finished = [
                tid for tid, t in self._tasks.items()
                if not t.is_alive() and t.status != "running"
            ]
            for tid in finished:
                self._tasks.pop(tid, None)
        return len(finished)

    # Backwards-compatible aliases used by CLI slash commands (/task, /kill, /watch)
    def status(self, task_id: str) -> Dict[str, Any]:
        return self.get_task_status(task_id)

    def kill(self, task_id: str) -> Dict[str, Any]:
        return self.kill_task(task_id)

    def send_input(self, task_id: str, text: str) -> Dict[str, Any]:
        return self.send_task_input(task_id, text)

    # ------------------------------------------------------------------ #
    def _get(self, task_id: str) -> Optional[_BackgroundTask]:
        if not task_id:
            return None
        with self._lock:
            return self._tasks.get(str(task_id).strip())


#: Module-level singleton for the background task manager.
_TASK_MANAGER: Optional[BackgroundTaskManager] = None
_TASK_MANAGER_LOCK = threading.Lock()


def get_task_manager() -> BackgroundTaskManager:
    """Return the process-wide :class:`BackgroundTaskManager` singleton."""
    global _TASK_MANAGER
    if _TASK_MANAGER is None:
        with _TASK_MANAGER_LOCK:
            if _TASK_MANAGER is None:
                _TASK_MANAGER = BackgroundTaskManager()
    return _TASK_MANAGER


# =========================================================================
# Interactive PTY Shell
# =========================================================================

class InteractivePTYShell:
    """Run commands inside a real POSIX PTY with live Rich visualisation."""

    def __init__(self, tail_lines: int = TAIL_LINES) -> None:
        self.tail_lines = max(1, int(tail_lines))

    # ------------------------------------------------------------------ #
    # Internal helpers
    # ------------------------------------------------------------------ #
    @staticmethod
    def _build_command(command: str) -> List[str]:
        """Backwards-compatible wrapper around :func:`_build_command`."""
        return _build_command(command)

    @staticmethod
    def _child_env() -> Dict[str, str]:
        """Backwards-compatible wrapper around :func:`_child_env`."""
        return _child_env()

    def _render_panel(
        self,
        pid: int,
        elapsed: float,
        buffer: str,
        status: Optional[str] = None,
        waiting: bool = False,
        input_bar: Optional[Any] = None,
    ) -> Any:
        """Build the live Rich panel for the current terminal state (+ persistent bottom input bar while running)."""
        title = (
            f"[bold #10b981]🐚 AETHOS Live Terminal[/bold #10b981] · "
            f"[cyan]PID {pid}[/cyan] · [dim]{elapsed:.1f}s[/dim]"
        )

        cleaned = _strip_ansi(buffer)
        lines = cleaned.splitlines()
        tail = lines[-self.tail_lines :] if lines else []

        body = Text()
        if not tail:
            body.append("(waiting for output…)", style="dim")
        else:
            for idx, line in enumerate(tail):
                if idx:
                    body.append("\n")
                # Preserve colour where possible, degrade gracefully otherwise.
                try:
                    body.append_text(Text.from_ansi(line))
                except Exception:  # pragma: no cover - defensive
                    body.append(line)

        footer_parts: List[Text] = []
        if waiting:
            footer_parts.append(
                Text("⌨  awaiting input — type in Live Input Bar below and press Enter", style="bold yellow")
            )
        if status:
            style = {
                "INTERRUPTED": "bold yellow",
                "TIMEOUT": "bold red",
                "STALLED": "bold red",
                "OK": "bold #10b981",
                "FAILED": "bold red",
            }.get(status, "bold white")
            footer_parts.append(Text(f"● {status}", style=style))

        if status is None:
            footer_parts.append(
                Text("◈ Live Stream · Type 'bg' + Enter (or Ctrl+B) in Input Bar below to push to background (/ps)", style="dim #6cb6c8")
            )
        if footer_parts:
            footer = Text("\n")
            for i, part in enumerate(footer_parts):
                if i:
                    footer.append("  ")
                footer.append_text(part)
            renderable: Any = Group(body, footer)
        else:
            renderable = body

        border = "yellow" if waiting else ("red" if status in ("FAILED", "TIMEOUT", "STALLED") else "#10b981")
        term_panel = Panel(
            renderable,
            title=title,
            title_align="left",
            border_style=border,
            padding=(0, 1),
        )
        if status is None and input_bar is not None:
            return Group(term_panel, input_bar.render_panel(context_mode="pty"))
        return term_panel

    @staticmethod
    def _looks_like_prompt(buffer: str) -> bool:
        """Heuristic: does the tail of *buffer* look like an input prompt?"""
        if not buffer:
            return False
        tail = _strip_ansi(buffer)[-400:]
        last_line = tail.splitlines()[-1] if tail.splitlines() else tail
        return bool(_PROMPT_RE.search(last_line))

    @staticmethod
    def _terminate(proc: subprocess.Popen, sig: int = signal.SIGINT) -> None:
        """Backwards-compatible wrapper around :func:`_terminate`."""
        _terminate(proc, sig)

    @staticmethod
    def _drain(fd: int, sink: List[str]) -> bool:
        """Read all currently available bytes from *fd* into *sink*.

        Returns ``True`` while the fd is still open, ``False`` on EOF.
        """
        while True:
            try:
                ready, _, _ = select.select([fd], [], [], 0)
            except (OSError, ValueError):
                return False
            if not ready:
                return True
            try:
                chunk = os.read(fd, READ_CHUNK)
            except OSError as exc:
                if exc.errno in (errno.EIO, errno.EBADF):
                    return False
                return False
            if not chunk:
                return False
            sink.append(chunk.decode("utf-8", errors="replace"))

    # ------------------------------------------------------------------ #
    # Public API
    # ------------------------------------------------------------------ #
    def run_live(
        self,
        command: str,
        cwd: str = ".",
        timeout: float = 120.0,
        console: Optional[Console] = None,
        interactive: bool = True,
        background: bool = False,
        is_daemon: bool = False,
        auto_background_after: Optional[float] = None,
        input_bar: Optional[Any] = None,
        transient: bool = False,
    ) -> Dict[str, Any]:
        """Execute *command* in a real PTY with a live Rich panel + Persistent Bottom Live Input Bar."""
        # ---- Background / daemon fast-path -------------------------------
        if background or is_daemon:
            started = get_task_manager().start_task(command, cwd=cwd)
            started["background"] = True
            started["is_daemon"] = bool(is_daemon)
            return started

        console = console or Console()
        workdir = os.path.abspath(os.path.expanduser(cwd or "."))

        if input_bar is None and os.environ.get("LUMINIA_PTY_STANDALONE_BAR") == "1":
            try:
                from .tui import LiveInputBar
                input_bar = LiveInputBar()
            except Exception:
                input_bar = None

        # Activity-based stall watchdog window (never below MIN_STALL_TIMEOUT).
        try:
            requested = float(timeout) if timeout else 0.0
        except (TypeError, ValueError):
            requested = 0.0
        stall_timeout = max(requested, MIN_STALL_TIMEOUT)

        start = time.monotonic()
        master_fd: Optional[int] = None
        proc: Optional[subprocess.Popen] = None
        chunks: List[str] = []
        status: Optional[str] = None
        exit_code: int = -1
        pid: int = -1
        stalled = False
        interrupted = False

        can_type = bool(interactive and sys.stdin.isatty())

        try:
            master_fd, proc = _spawn_pty(command, cwd=workdir)
            pid = proc.pid

            last_output = time.monotonic()
            waiting = False

            from contextlib import nullcontext
            bar_ctx = input_bar if input_bar is not None else nullcontext()

            with bar_ctx:
                with Live(
                    self._render_panel(pid, 0.0, "", input_bar=input_bar),
                    console=console,
                    refresh_per_second=6,
                    transient=bool(transient),
                    screen=False,
                    vertical_overflow="crop",
                ) as live:
                    # Auto-detect long network scans / daemons if auto_background_after not explicitly set
                    scan_keywords = ("nmap ", "masscan ", "gobuster ", "ffuf ", "nikto ", "sqlmap ", "hydra ", "tcpdump ", "airodump")
                    effective_auto_bg = auto_background_after
                    if effective_auto_bg is None and any(k in command.lower() for k in scan_keywords):
                        effective_auto_bg = 35.0

                    while True:
                        elapsed = time.monotonic() - start

                        # ---- Antigravity WaitMsBeforeAsync Auto-Background Handoff ----
                        if effective_auto_bg is not None and effective_auto_bg > 0 and elapsed >= effective_auto_bg and proc.poll() is None:
                            if master_fd is not None:
                                self._drain(master_fd, chunks)
                            cur_buf = "".join(chunks)
                            # Never auto-background a command that is already failing with repeated network timeouts!
                            if _count_net_timeout_hits(cur_buf) >= 2:
                                stalled = True
                                status = "AUTO_ABORTED_TIMEOUT"
                                chunks.append(
                                    "\n[AETHOS SMART WATCHDOG: Auto-aborted hanging scan after repeated network/protocol timeouts "
                                    "(target port closed/filtered or CDN/MX firewall drop). Verify open ports with a fast 2s probe (nc -zw2) and pivot!]\n"
                                )
                                _terminate(proc, signal.SIGTERM)
                                time.sleep(0.15)
                                _terminate(proc, signal.SIGKILL)
                                break
                            adopted = get_task_manager().adopt_pty(
                                command=command,
                                cwd=workdir,
                                master_fd=master_fd,
                                proc=proc,
                                initial_output="".join(chunks),
                                started_at=start,
                            )
                            master_fd = None  # Ownership transferred to BackgroundTaskManager!
                            proc = None       # Prevent finally: from terminating the backgrounded process!
                            live.update(
                                self._render_panel(
                                    pid,
                                    elapsed,
                                    "".join(chunks) + f"\n[◈ Auto-detached to Background Task {adopted['task_id']} after {elapsed:.1f}s — use /ps or /watch {adopted['task_id']}]",
                                    status=f"BACKGROUNDED ({adopted['task_id']})",
                                    waiting=False,
                                    input_bar=input_bar,
                                ),
                                refresh=True,
                            )
                            adopted["stdout"] = adopted.get("output", "") + (
                                f"\n\n[NOTICE: Command is STILL RUNNING in the background as {adopted['task_id']}. "
                                f"Do NOT read output files yet — poll manage_task(action='status', task_id='{adopted['task_id']}') until running==False!]"
                            )
                            adopted["stderr"] = ""
                            adopted["returncode"] = 0
                            adopted["exit_code"] = 0
                            adopted["background"] = True
                            return adopted

                        # ---- Poll character-by-character LiveInputBar ----
                        if input_bar is not None and proc.poll() is None and master_fd is not None:
                            submitted_lines = input_bar.poll(auto_queue=False)
                            for uline in submitted_lines:
                                if uline.strip().lower() in ("bg", "/bg", "&"):
                                    self._drain(master_fd, chunks)
                                    adopted = get_task_manager().adopt_pty(
                                        command=command,
                                        cwd=workdir,
                                        master_fd=master_fd,
                                        proc=proc,
                                        initial_output="".join(chunks),
                                        started_at=start,
                                    )
                                    master_fd = None
                                    proc = None       # Prevent finally: from terminating the backgrounded process!
                                    live.update(
                                        self._render_panel(
                                            pid,
                                            elapsed,
                                            "".join(chunks) + f"\n[◈ Moved to Background Task {adopted['task_id']} by user — prompt unlocked!]",
                                            status=f"BACKGROUNDED ({adopted['task_id']})",
                                            waiting=False,
                                            input_bar=input_bar,
                                        ),
                                        refresh=True,
                                    )
                                    adopted["stdout"] = adopted.get("output", "")
                                    adopted["stderr"] = ""
                                    adopted["returncode"] = 0
                                    adopted["exit_code"] = 0
                                    adopted["background"] = True
                                    return adopted
                                elif uline:
                                    if self._looks_like_prompt("".join(chunks)):
                                        try:
                                            os.write(master_fd, (uline + "\n").encode("utf-8"))
                                        except OSError:
                                            pass
                                        last_output = time.monotonic()
                                        waiting = False
                                    else:
                                        input_bar.queued_messages.append(uline)

                        # ---- activity-based stall watchdog -----------------
                        # Only fires when NO output has arrived for the whole
                        # stall window.  Any output resets ``last_output``.
                        idle = time.monotonic() - last_output
                        if stall_timeout and idle > stall_timeout:
                            stalled = True
                            status = "STALLED"
                            _terminate(proc, signal.SIGTERM)
                            time.sleep(0.15)
                            _terminate(proc, signal.SIGKILL)
                            break

                        # ---- multiplexed read -----------------------------
                        alive = True
                        if master_fd is not None:
                            try:
                                ready, _, _ = select.select([master_fd], [], [], POLL_INTERVAL)
                            except (OSError, ValueError):
                                ready = []
                                alive = False
                            if ready:
                                try:
                                    data = os.read(master_fd, READ_CHUNK)
                                except OSError as exc:
                                    if exc.errno in (errno.EIO, errno.EBADF):
                                        alive = False
                                    data = b""
                                if data:
                                    chunks.append(data.decode("utf-8", errors="replace"))
                                    last_output = time.monotonic()
                                    waiting = False
                                    if _count_net_timeout_hits("".join(chunks[-16:])) >= 3 and proc.poll() is None:
                                        stalled = True
                                        status = "AUTO_ABORTED_TIMEOUT"
                                        chunks.append(
                                            "\n[AETHOS SMART WATCHDOG: Auto-aborted command after >=3 consecutive network/protocol timeouts "
                                            "(target port is closed/filtered or dropped by CDN/MX firewall). Do NOT repeat this scan blindly — "
                                            "verify open ports first with a 2s probe (nc -zw2) and pivot to open services!]\n"
                                        )
                                        _terminate(proc, signal.SIGTERM)
                                        time.sleep(0.15)
                                        _terminate(proc, signal.SIGKILL)
                                        break
                                elif alive:
                                    alive = False
                        else:
                            time.sleep(POLL_INTERVAL)

                        buffer = "".join(chunks)
                        idle = time.monotonic() - last_output

                        if can_type and proc.poll() is None:
                            if self._looks_like_prompt(buffer) or idle > IDLE_INPUT_THRESHOLD:
                                waiting = True

                        # ---- refresh panel --------------------------------
                        live.update(
                            self._render_panel(
                                pid,
                                elapsed,
                                buffer,
                                status=status,
                                waiting=waiting,
                                input_bar=input_bar,
                            ),
                            refresh=True,
                        )

                        # ---- exit detection -------------------------------
                        if proc.poll() is not None:
                            # Drain any remaining buffered output.
                            if master_fd is not None:
                                self._drain(master_fd, chunks)
                            break
                        if not alive and proc.poll() is not None:
                            break

                    # ---- finalise -----------------------------------------
                    try:
                        exit_code = proc.wait(timeout=5.0)
                    except subprocess.TimeoutExpired:  # pragma: no cover
                        _terminate(proc, signal.SIGKILL)
                        exit_code = proc.wait(timeout=5.0)

                    # Normalize SIGPIPE (141 / -13) when a pipe consumer like `| head` or `| grep -q` closes early after producing output
                    if exit_code in (141, -13) and "|" in command and "".join(chunks).strip():
                        exit_code = 0

                    if status is None:
                        status = "OK" if exit_code == 0 else "FAILED"

                    live.update(
                        self._render_panel(
                            pid,
                            time.monotonic() - start,
                            "".join(chunks),
                            status=status,
                            waiting=False,
                            input_bar=input_bar,
                        ),
                        refresh=True,
                    )

        except KeyboardInterrupt:
            interrupted = True
            status = "INTERRUPTED"
            if proc is not None:
                _terminate(proc, signal.SIGINT)
                time.sleep(0.2)
                _terminate(proc, signal.SIGTERM)
                time.sleep(0.2)
                _terminate(proc, signal.SIGKILL)
                try:
                    exit_code = proc.wait(timeout=5.0)
                except subprocess.TimeoutExpired:  # pragma: no cover
                    exit_code = 130
            else:
                exit_code = 130
            try:
                console.print(
                    Panel(
                        Text("⛔ Interrupted by user (Ctrl+C)", style="bold yellow"),
                        title="[bold yellow]🐚 AETHOS Live Terminal[/bold yellow]",
                        border_style="yellow",
                        padding=(0, 1),
                    )
                )
            except Exception:  # pragma: no cover - never crash the CLI
                pass

        except FileNotFoundError as exc:
            status = "FAILED"
            exit_code = 127
            chunks.append(f"command not found: {exc}\n")
        except Exception as exc:  # pragma: no cover - defensive
            status = "FAILED"
            exit_code = 1
            chunks.append(f"pty_shell error: {exc}\n")
        finally:
            if master_fd is not None:
                try:
                    os.close(master_fd)
                except OSError:
                    pass
            if proc is not None and proc.poll() is None:
                _terminate(proc, signal.SIGKILL)
                try:
                    proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:  # pragma: no cover
                    pass

        elapsed_s = round(time.monotonic() - start, 3)
        full_output = "".join(chunks)

        return {
            "success": (exit_code == 0) and not interrupted and not stalled,
            "exit_code": exit_code,
            "stdout": full_output,
            "stderr": "",
            "elapsed_s": elapsed_s,
            "pid": pid,
            "status": status,
            "stalled": stalled,
            "stall_timeout": stall_timeout,
        }


# ---------------------------------------------------------------------- #
# Manual smoke test
# ---------------------------------------------------------------------- #
if __name__ == "__main__":  # pragma: no cover
    shell = InteractivePTYShell()
    result = shell.run_live(
        "echo 'hello from pty' && printf '\\033[32mgreen line\\033[0m\\n' && ls -1 | head -3",
        cwd=".",
        timeout=30.0,
        interactive=False,
    )
    print("\n--- RESULT ---")
    for key, value in result.items():
        if key == "stdout":
            print(f"{key}: {value!r}")
        else:
            print(f"{key}: {value}")

    # Background task smoke test
    mgr = get_task_manager()
    bg = mgr.start_task("for i in 1 2 3; do echo tick $i; sleep 0.2; done", cwd=".")
    print("\n--- BACKGROUND ---")
    print(bg)
    time.sleep(1.0)
    print(mgr.get_task_status(bg["task_id"]))
    print(mgr.list_tasks())
