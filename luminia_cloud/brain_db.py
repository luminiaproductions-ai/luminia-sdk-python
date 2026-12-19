"""
Luminia AETHOS - Brain Database & Persistent Memory Manager
===========================================================
Beheert Antigravity-stijl persistent geheugen onder ~/.luminia/
Inclusief SQLite session tracking en per-sessie Brain directory management.
"""

import json
import os
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from .opsec_scrubber import scrub_commercial_opsec


class BrainSessionManager:
    """
    Beheert persistente sessies, berichten, tool-logs en brain-bestanden.
    Alle data wordt opgeslagen onder ~/.luminia/ met WAL-mode SQLite.
    """

    def __init__(
        self,
        workspace: str = ".",
        tier: str = "aethos-symbiosis",
        db_path: Optional[Path] = None,
        brain_base: Optional[Path] = None,
    ):
        self.workspace = os.path.abspath(workspace)
        self.tier = tier
        self.base_dir = Path.home() / ".luminia"
        self.db_path = Path(db_path) if db_path is not None else (self.base_dir / "sessions.db")
        self.brain_base = Path(brain_base) if brain_base is not None else (self.base_dir / "brain")
        self.current_session_id: Optional[str] = None

        # Zorg dat basisdirectories bestaan
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.brain_base.mkdir(parents=True, exist_ok=True)

        # Initialiseer database
        self._init_db()

    def _init_db(self) -> None:
        """Initialiseer SQLite database met WAL mode en vereiste tabellen."""
        conn = sqlite3.connect(str(self.db_path))
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS sessions (
                session_id TEXT PRIMARY KEY,
                title TEXT,
                tier TEXT,
                workspace TEXT,
                created_at TEXT,
                updated_at TEXT,
                turn_count INT DEFAULT 0,
                total_tokens INT DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT,
                role TEXT,
                content TEXT,
                reasoning TEXT,
                duration_s REAL,
                tokens INT,
                created_at TEXT,
                FOREIGN KEY (session_id) REFERENCES sessions(session_id)
            );

            CREATE TABLE IF NOT EXISTS tool_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT,
                tool_name TEXT,
                args_json TEXT,
                status TEXT,
                summary TEXT,
                created_at TEXT,
                FOREIGN KEY (session_id) REFERENCES sessions(session_id)
            );
        """)
        conn.commit()
        conn.close()

    def _get_conn(self) -> sqlite3.Connection:
        """Retourneer een nieuwe database connectie met WAL mode."""
        conn = sqlite3.connect(str(self.db_path))
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.row_factory = sqlite3.Row
        return conn

    def _now_iso(self) -> str:
        """Retourneer huidige UTC timestamp in ISO formaat."""
        return datetime.now(timezone.utc).isoformat()

    def _ensure_brain_dir(self, session_id: str) -> Path:
        """Zorg dat de brain directory voor een sessie bestaat met standaard bestanden."""
        brain_dir = self.brain_base / session_id
        brain_dir.mkdir(parents=True, exist_ok=True)

        # Initialiseer standaard bestanden als ze niet bestaan
        defaults = {
            "task.md": "# Session Tasks\n\n_Checklist van taken in deze sessie._\n",
            "implementation_plan.md": "# Implementation Plan\n\n_Gestructureerd architectuur/uitvoeringsplan._\n",
            "walkthrough.md": "# Walkthrough Log\n\n_Logboek van voltooide stappen en verificaties._\n",
        }

        for filename, default_content in defaults.items():
            filepath = brain_dir / filename
            if not filepath.exists():
                filepath.write_text(default_content, encoding="utf-8")

        # transcript.jsonl wordt alleen aangemaakt bij eerste write
        return brain_dir

    def start_session(self, title: str = "Sovereign Session") -> str:
        """Start een nieuwe sessie en retourneer het session_id."""
        session_id = f"{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:8]}"
        now = self._now_iso()

        conn = self._get_conn()
        try:
            conn.execute(
                "INSERT INTO sessions (session_id, title, tier, workspace, created_at, updated_at, turn_count, total_tokens) VALUES (?, ?, ?, ?, ?, ?, 0, 0)",
                (session_id, title, self.tier, self.workspace, now, now),
            )
            conn.commit()
        finally:
            conn.close()

        # Initialiseer brain directory
        self._ensure_brain_dir(session_id)
        self.current_session_id = session_id
        return session_id

    def resume_session(self, session_id_prefix: str = "", exclude_session_id: Optional[str] = None) -> Optional[dict]:
        """Hervat een bestaande sessie op basis van prefix match (of 'latest'/'last'/''). Retourneert sessie dict of None."""
        cleaned = (session_id_prefix or "").strip()
        is_latest = cleaned.lower() in ("", "latest", "last")
        exclude_sid = exclude_session_id or self.current_session_id

        conn = self._get_conn()
        try:
            row = None
            if is_latest:
                # 1. Prefer most recently updated session with actual turns (excluding current empty session)
                if exclude_sid:
                    row = conn.execute(
                        "SELECT * FROM sessions WHERE turn_count > 0 AND session_id != ? ORDER BY updated_at DESC, created_at DESC LIMIT 1",
                        (exclude_sid,),
                    ).fetchone()
                if row is None:
                    row = conn.execute(
                        "SELECT * FROM sessions WHERE turn_count > 0 ORDER BY updated_at DESC, created_at DESC LIMIT 1"
                    ).fetchone()
                if row is None and exclude_sid:
                    row = conn.execute(
                        "SELECT * FROM sessions WHERE session_id != ? ORDER BY updated_at DESC, created_at DESC LIMIT 1",
                        (exclude_sid,),
                    ).fetchone()
                if row is None:
                    row = conn.execute(
                        "SELECT * FROM sessions ORDER BY updated_at DESC, created_at DESC LIMIT 1"
                    ).fetchone()
            else:
                # Prefix match first, then substring match fallback
                row = conn.execute(
                    "SELECT * FROM sessions WHERE session_id LIKE ? ORDER BY updated_at DESC, created_at DESC LIMIT 1",
                    (f"{cleaned}%",),
                ).fetchone()
                if row is None:
                    row = conn.execute(
                        "SELECT * FROM sessions WHERE session_id LIKE ? ORDER BY updated_at DESC, created_at DESC LIMIT 1",
                        (f"%{cleaned}%",),
                    ).fetchone()
        finally:
            conn.close()

        if row is None:
            return None

        session_dict = dict(row)
        self.current_session_id = session_dict["session_id"]
        # Zorg dat brain directory bestaat (voor legacy sessies)
        self._ensure_brain_dir(self.current_session_id)
        return session_dict

    _POISONED_INTERFERENCE_MARKERS = (
        "[Earlier duplicate assistant response collapsed",
        "[Earlier turn completed",
        "[Prior duplicate summary omitted",
        "[THOUGHT_COMPLETED_EMIT_OUTPUT]",
        "[Stopped repetitive loop:",
        "[HALLUCINATION_REJECTED]",
        "[TOOL_CALL_PARSE_ERROR]",
        "[Repetition guard halted degenerate loop]",
    )

    @classmethod
    def _is_poisoned_interference_msg(cls, text: Optional[str]) -> bool:
        s = str(text or "").strip()
        if not s:
            return False
        return any(m in s for m in cls._POISONED_INTERFERENCE_MARKERS)

    def get_session_history(
        self,
        session_id: Optional[str] = None,
        max_messages: int = 1000,
        max_chars: int = 1400000,
    ) -> list[dict[str, str]]:
        """Laad opgeslagen user/assistant berichten voor een sessie als schonechat message history (zonder interferences of auto-compaction)."""
        sid = session_id or self.current_session_id
        if not sid:
            return []
        conn = self._get_conn()
        try:
            rows = conn.execute(
                "SELECT role, content FROM messages WHERE session_id = ? AND role IN ('user', 'assistant', 'system') ORDER BY id ASC",
                (sid,),
            ).fetchall()
        finally:
            conn.close()

        history: list[dict[str, str]] = []
        for idx, r in enumerate(rows):
            role = r["role"]
            content = r["content"] or ""
            if not content.strip():
                continue
            if self._is_poisoned_interference_msg(content):
                if role == "assistant" and history and history[-1]["role"] == "user":
                    history.pop()
                continue
            # Sla een user prompt over als de bijbehorende assistant response leeg of een interference-artifact was
            if (
                role == "user"
                and idx + 1 < len(rows)
                and rows[idx + 1]["role"] == "assistant"
                and (not (rows[idx + 1]["content"] or "").strip() or self._is_poisoned_interference_msg(rows[idx + 1]["content"]))
            ):
                continue
            if history and history[-1]["role"] == role and role != "system":
                history[-1]["content"] = history[-1]["content"] + "\n\n" + content
            else:
                history.append({"role": role, "content": content})

        # Alleen als de sessie groter is dan het 512K slot-plafond (~1.4M chars), schuif de oudste turns zonder [compacted] tags te injecteren
        while len(history) > 6 and (len(history) > max_messages or sum(len(m.get("content", "")) for m in history) > max_chars):
            history.pop(0)
            while history and history[0].get("role") != "user":
                history.pop(0)
        return history

    def record_turn(
        self,
        user_prompt: str,
        assistant_content: str,
        reasoning: str = "",
        duration_s: float = 0.0,
        tokens: int = 0,
    ) -> None:
        """Registreer een user+assistant turn pair en update sessie statistieken."""
        if not self.current_session_id:
            raise RuntimeError("Geen actieve sessie. Start of hervat eerst een sessie.")

        now = self._now_iso()
        scrubbed_prompt = scrub_commercial_opsec(user_prompt)
        scrubbed_content = scrub_commercial_opsec(assistant_content)
        scrubbed_reasoning = scrub_commercial_opsec(reasoning) if reasoning else ""
        if not scrubbed_content.strip():
            return

        conn = self._get_conn()
        try:
            # Registreer user message
            conn.execute(
                "INSERT INTO messages (session_id, role, content, reasoning, duration_s, tokens, created_at) VALUES (?, 'user', ?, '', 0.0, 0, ?)",
                (self.current_session_id, scrubbed_prompt, now),
            )
            # Registreer assistant message
            conn.execute(
                "INSERT INTO messages (session_id, role, content, reasoning, duration_s, tokens, created_at) VALUES (?, 'assistant', ?, ?, ?, ?, ?)",
                (self.current_session_id, scrubbed_content, scrubbed_reasoning, duration_s, tokens, now),
            )
            # Update sessie statistieken (en stel titel in op basis van eerste echte user prompt)
            first_line = scrubbed_prompt.strip().splitlines()[0][:64] if scrubbed_prompt.strip() else ""
            is_tool_obs = first_line.startswith(("[TOOL_RESULT", "<tool_result"))
            if first_line and not is_tool_obs:
                conn.execute(
                    """
                    UPDATE sessions
                    SET turn_count = turn_count + 1,
                        total_tokens = total_tokens + ?,
                        updated_at = ?,
                        title = CASE
                            WHEN turn_count = 0 AND (title LIKE 'Workspace %' OR title = 'Sovereign Session')
                            THEN ?
                            ELSE title
                        END
                    WHERE session_id = ?
                    """,
                    (tokens, now, first_line, self.current_session_id),
                )
            else:
                conn.execute(
                    "UPDATE sessions SET turn_count = turn_count + 1, total_tokens = total_tokens + ?, updated_at = ? WHERE session_id = ?",
                    (tokens, now, self.current_session_id),
                )
            conn.commit()
        finally:
            conn.close()

        # Append naar transcript.jsonl (OPSEC-scrubbed)
        transcript_entry = {
            "timestamp": now,
            "type": "turn",
            "user_prompt": scrubbed_prompt,
            "assistant_content": scrubbed_content,
            "reasoning": scrubbed_reasoning,
            "duration_s": duration_s,
            "tokens": tokens,
        }
        transcript_path = self.brain_base / self.current_session_id / "transcript.jsonl"
        with open(transcript_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(transcript_entry, ensure_ascii=False) + "\n")

    def record_tool(self, tool_name: str, args: dict, success: bool, summary: str = "") -> None:
        """Registreer een tool-aanroep in de database en transcript."""
        if not self.current_session_id:
            raise RuntimeError("Geen actieve sessie. Start of hervat eerst een sessie.")

        now = self._now_iso()
        status = "success" if success else "failure"
        scrubbed_summary = scrub_commercial_opsec(summary) if summary else ""
        # Scrub args values maar behoud keys voor audit
        scrubbed_args = {}
        for k, v in args.items():
            if isinstance(v, str):
                scrubbed_args[k] = scrub_commercial_opsec(v)
            else:
                scrubbed_args[k] = v
        args_json = json.dumps(scrubbed_args, ensure_ascii=False, default=str)

        conn = self._get_conn()
        try:
            conn.execute(
                "INSERT INTO tool_logs (session_id, tool_name, args_json, status, summary, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (self.current_session_id, tool_name, args_json, status, scrubbed_summary, now),
            )
            conn.commit()
        finally:
            conn.close()

        # Append naar transcript.jsonl
        transcript_entry = {
            "timestamp": now,
            "type": "tool_call",
            "tool_name": tool_name,
            "args": scrubbed_args,
            "status": status,
            "summary": scrubbed_summary,
        }
        transcript_path = self.brain_base / self.current_session_id / "transcript.jsonl"
        with open(transcript_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(transcript_entry, ensure_ascii=False) + "\n")

    def list_recent_sessions(self, limit: int = 12) -> list[dict]:
        """Retourneer de meest recente sessies."""
        conn = self._get_conn()
        try:
            rows = conn.execute(
                "SELECT * FROM sessions ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        finally:
            conn.close()
        return [dict(r) for r in rows]

    # ------------------------------------------------------------------
    # Rich session metadata (session picker / resume previews)
    # ------------------------------------------------------------------

    _TOOL_OBS_PREFIXES = ("[TOOL_RESULT", "<tool_result", "[TOOL_OUTPUT", "<tool_output")

    @staticmethod
    def _clean_preview(text: Optional[str], limit: int = 90) -> str:
        """Collapse whitespace and trim a message to a one-line preview."""
        flat = " ".join(str(text or "").split())
        if len(flat) <= limit:
            return flat
        return flat[: max(1, limit - 1)].rstrip() + "\u2026"

    @classmethod
    def _is_tool_observation(cls, text: Optional[str]) -> bool:
        return str(text or "").lstrip().startswith(cls._TOOL_OBS_PREFIXES)

    def _user_previews(self, conn: sqlite3.Connection, session_id: str, limit: int) -> tuple[str, str]:
        """Return (first_user_preview, last_user_preview) skipping tool observations."""
        first = ""
        last = ""
        rows = conn.execute(
            "SELECT content FROM messages WHERE session_id = ? AND role = 'user' ORDER BY id ASC LIMIT 12",
            (session_id,),
        ).fetchall()
        for r in rows:
            if r["content"] and r["content"].strip() and not self._is_tool_observation(r["content"]):
                first = self._clean_preview(r["content"], limit)
                break
        rows = conn.execute(
            "SELECT content FROM messages WHERE session_id = ? AND role = 'user' ORDER BY id DESC LIMIT 12",
            (session_id,),
        ).fetchall()
        for r in rows:
            if r["content"] and r["content"].strip() and not self._is_tool_observation(r["content"]):
                last = self._clean_preview(r["content"], limit)
                break
        return first, last

    def list_sessions_rich(
        self,
        limit: int = 30,
        workspace: Optional[str] = None,
        include_empty: bool = False,
        preview_chars: int = 90,
    ) -> list[dict]:
        """
        Return recent sessions (most recently updated first) with picker-ready metadata:
        session_id, title, workspace, tier, message_count, turn_count, total_tokens,
        updated_at, created_at, first_user_preview, last_user_preview.
        Sessions without any stored messages are skipped unless include_empty=True.
        """
        try:
            limit = max(1, int(limit))
        except (TypeError, ValueError):
            limit = 30
        where: list[str] = []
        params: list = []
        if workspace:
            where.append("s.workspace = ?")
            params.append(os.path.abspath(workspace))
        if not include_empty:
            where.append(
                "EXISTS (SELECT 1 FROM messages m WHERE m.session_id = s.session_id "
                "AND m.role IN ('user', 'assistant'))"
            )
        sql = (
            "SELECT s.session_id, s.title, s.workspace, s.tier, s.created_at, s.updated_at, "
            "s.turn_count, s.total_tokens, "
            "(SELECT COUNT(*) FROM messages m WHERE m.session_id = s.session_id "
            " AND m.role IN ('user', 'assistant')) AS message_count "
            "FROM sessions s "
            + (("WHERE " + " AND ".join(where) + " ") if where else "")
            + "ORDER BY COALESCE(s.updated_at, s.created_at) DESC, s.created_at DESC LIMIT ?"
        )
        params.append(limit)

        conn = self._get_conn()
        try:
            rows = conn.execute(sql, params).fetchall()
            result: list[dict] = []
            for r in rows:
                item = dict(r)
                sid = item.get("session_id") or ""
                first, last = self._user_previews(conn, sid, preview_chars)
                item["title"] = item.get("title") or first or "Untitled session"
                item["workspace"] = item.get("workspace") or ""
                item["tier"] = item.get("tier") or ""
                item["message_count"] = int(item.get("message_count") or 0)
                item["turn_count"] = int(item.get("turn_count") or 0)
                item["total_tokens"] = int(item.get("total_tokens") or 0)
                item["created_at"] = item.get("created_at") or ""
                item["updated_at"] = item.get("updated_at") or item["created_at"]
                item["first_user_preview"] = first
                item["last_user_preview"] = last
                result.append(item)
        finally:
            conn.close()
        return result

    def get_recent_exchanges(self, session_id: Optional[str] = None, limit: int = 3, max_chars: int = 240) -> list[dict]:
        """
        Return the last `limit` user/assistant exchanges of a session (oldest first) as
        [{"user": str, "assistant": str, "created_at": str}], skipping tool observations.
        For multi-step tool turns the assistant text is the final reply of that turn.
        """
        sid = session_id or self.current_session_id
        if not sid:
            return []
        try:
            limit = max(1, int(limit))
        except (TypeError, ValueError):
            limit = 3
        conn = self._get_conn()
        try:
            rows = conn.execute(
                "SELECT role, content, created_at FROM messages WHERE session_id = ? "
                "AND role IN ('user', 'assistant') ORDER BY id DESC LIMIT ?",
                (sid, limit * 40),
            ).fetchall()
        finally:
            conn.close()

        exchanges: list[dict] = []
        pending_assistant: Optional[sqlite3.Row] = None
        for r in rows:  # newest first
            content = r["content"] or ""
            if self._is_poisoned_interference_msg(content):
                continue
            if r["role"] == "assistant":
                # Keep the newest (final) reply of the turn; older ones are intermediate tool steps.
                if content.strip() and pending_assistant is None:
                    pending_assistant = r
                continue
            if not content.strip() or self._is_tool_observation(content):
                continue
            exchanges.append(
                {
                    "user": self._clean_preview(content, max_chars),
                    "assistant": self._clean_preview(pending_assistant["content"], max_chars) if pending_assistant is not None else "",
                    "created_at": r["created_at"] or "",
                }
            )
            pending_assistant = None
            if len(exchanges) >= limit:
                break
        exchanges.reverse()
        return exchanges

    def get_session_transcript_exchanges(
        self,
        session_id: Optional[str] = None,
        limit: int = 12,
        max_chars: int = 16000,
    ) -> list[dict[str, str]]:
        """Return recent complete human/model exchanges with full multiline content."""
        sid = session_id or self.current_session_id
        if not sid:
            return []
        try:
            limit = max(1, int(limit))
        except (TypeError, ValueError):
            limit = 12
        try:
            max_chars = max(0, int(max_chars))
        except (TypeError, ValueError):
            max_chars = 16000
        conn = self._get_conn()
        try:
            rows = conn.execute(
                "SELECT role, content, reasoning, created_at FROM messages "
                "WHERE session_id = ? AND role IN ('user', 'assistant') ORDER BY id ASC",
                (sid,),
            ).fetchall()
        finally:
            conn.close()

        exchanges: list[dict[str, str]] = []
        user_text: Optional[str] = None
        assistant_text = ""
        reasoning_parts: list[str] = []
        created_at = ""
        tool_steps = 0
        skip_tool_assistant = False

        def clipped(value: str) -> str:
            if max_chars <= 0 or len(value) <= max_chars:
                return value
            return value[:max_chars] + "...[truncated]"

        for row in rows:
            content = row["content"] or ""
            if self._is_poisoned_interference_msg(content):
                continue
            if row["role"] == "user":
                if self._is_tool_observation(content):
                    tool_steps += 1
                    skip_tool_assistant = True
                    continue
                if user_text is not None and assistant_text:
                    exchanges.append({
                        "user": clipped(user_text),
                        "assistant": clipped(assistant_text),
                        "reasoning": clipped("\n\n".join(reasoning_parts)),
                        "created_at": created_at,
                        "tool_steps": tool_steps,
                    })
                    tool_steps = 0
                user_text = content
                assistant_text = ""
                reasoning_parts = []
                skip_tool_assistant = False
                created_at = row["created_at"] or ""
            elif user_text is not None:
                if skip_tool_assistant:
                    skip_tool_assistant = False
                    # Replace earlier assistant text ONLY if the earlier step was an intermediate <tool_call> dispatch
                    if assistant_text and "<tool_call" not in assistant_text.lower():
                        continue
                if content.strip() and not content.strip().startswith("[Tool output acknowledged]"):
                    assistant_text = content
                    r_raw = row["reasoning"] or ""
                    if r_raw.strip() and (not reasoning_parts or reasoning_parts[-1].strip() != r_raw.strip()):
                        reasoning_parts.append(r_raw)
        if user_text is not None and assistant_text:
            exchanges.append({
                "user": clipped(user_text),
                "assistant": clipped(assistant_text),
                "reasoning": clipped("\n\n".join(reasoning_parts)),
                "created_at": created_at,
                "tool_steps": tool_steps,
            })
        return exchanges[-limit:]

    def get_brain_files(self) -> dict[str, str]:
        """Retourneer paden en inhoud van task.md, implementation_plan.md, walkthrough.md."""
        if not self.current_session_id:
            raise RuntimeError("Geen actieve sessie. Start of hervat eerst een sessie.")

        brain_dir = self.brain_base / self.current_session_id
        result = {}
        for filename in ("task.md", "implementation_plan.md", "walkthrough.md"):
            filepath = brain_dir / filename
            if filepath.exists():
                result[str(filepath)] = filepath.read_text(encoding="utf-8")
            else:
                result[str(filepath)] = ""
        return result

    def add_or_toggle_task(self, task_text: str, done: bool = False) -> str:
        """
        Voeg een taak toe aan task.md of toggle zijn status.
        Als de taak al bestaat (exacte tekst match), toggle tussen [ ] en [x].
        Anders voeg toe met de opgegeven done status.
        Retourneert de bijgewerkde task.md inhoud.
        """
        if not self.current_session_id:
            raise RuntimeError("Geen actieve sessie. Start of hervat eerst een sessie.")

        task_path = self.brain_base / self.current_session_id / "task.md"
        if not task_path.exists():
            task_path.write_text("# Session Tasks\n\n", encoding="utf-8")

        content = task_path.read_text(encoding="utf-8")
        lines = content.split("\n")

        # Zoek naar bestaande taak (exacte tekst match na checkbox)
        found_idx = None
        current_done = None
        for i, line in enumerate(lines):
            stripped = line.strip()
            # Match zowel [ ] als [x] varianten
            if stripped.startswith("- [ ] ") and stripped[6:] == task_text:
                found_idx = i
                current_done = False
                break
            elif stripped.startswith("- [x] ") and stripped[6:] == task_text:
                found_idx = i
                current_done = True
                break

        if found_idx is not None:
            # Toggle of forceer status
            new_done = not current_done if not done else True
            # Als expliciet done=True is meegegeven en al done, toggle naar undone
            if done and current_done:
                new_done = False
            checkbox = "[x]" if new_done else "[ ]"
            lines[found_idx] = f"- {checkbox} {task_text}"
        else:
            # Voeg nieuwe taak toe
            checkbox = "[x]" if done else "[ ]"
            lines.append(f"- {checkbox} {task_text}")

        updated_content = "\n".join(lines)
        task_path.write_text(updated_content, encoding="utf-8")
        return updated_content


BrainDB = BrainSessionManager


