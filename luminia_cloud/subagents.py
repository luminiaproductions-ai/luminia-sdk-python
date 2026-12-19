"""
Luminia AETHOS – Commercial Black-Box Subagent System
======================================================
Defines the three official Luminia AETHOS subagents (``recon``, ``auditor``,
``engineer``) and the :class:`CommercialSubagentManager` that orchestrates
autonomous, tool-scoped subagent runs.

Every subagent is a *black box* from the public perspective: no internal model
or weight identifiers are ever exposed.  All subagent output is passed through
``scrub_commercial_opsec`` before it reaches the caller.
"""

from __future__ import annotations

import json
import time
import uuid
from typing import Any, Dict, List, Optional

from luminia_cloud.opsec_scrubber import scrub_commercial_opsec
from luminia_cloud.tools import extract_tool_calls

# ---------------------------------------------------------------------------
# Rich imports (optional at import time; console rendering degrades gracefully)
# ---------------------------------------------------------------------------
try:
    from rich.box import ROUNDED
    from rich.console import Console
    from rich.panel import Panel
    _RICH_AVAILABLE = True
except Exception:  # pragma: no cover - rich is a hard dependency in practice
    _RICH_AVAILABLE = False


# =============================================================================
# 1. OFFICIAL SUBAGENT DEFINITIONS
# =============================================================================
# NOTE: These are the *only* public-facing descriptors.  No internal model or
# weight names are present anywhere in this module.
# =============================================================================

_SUBAGENT_DEFINITIONS: Dict[str, Dict[str, Any]] = {
    "recon": {
        "name": "LuminiaCode Explorer",
        "role": "Fast Workspace & AST Reconnaissance Specialist",
        "allowed_tools": ["list_files", "read_file", "search_text", "todoread"],
    },
    "auditor": {
        "name": "LuminiaCode Red-Team & SecOps Auditor",
        "role": "Zero-Trust Vulnerability, CWE & Memory-Safety Auditor",
        "allowed_tools": ["list_files", "read_file", "search_text", "run_shell", "post_message", "read_board"],
    },
    "zeroday": {
        "name": "LuminiaCode Deep Vulnerability & Variant Auditor",
        "role": "Zero-Day, Exploit Primitive & Variant Vulnerability Hunting Specialist",
        "allowed_tools": ["list_files", "read_file", "search_text", "run_shell", "cve_vault_search", "web_search", "web_fetch", "robin_search", "browser_action", "post_message", "read_board"],
    },
    "engineer": {
        "name": "LuminiaCode Surgeon & Patch Engineer",
        "role": "Autonomous Code Synthesis & Verification Specialist",
        "allowed_tools": ["list_files", "read_file", "write_file", "edit_file", "run_shell", "todowrite", "todoread", "post_message", "read_board"],
    },
    "explorer": {
        "name": "LuminiaCode Explorer",
        "role": "Fast Codebase, File Tree & AST Reconnaissance Specialist",
        "allowed_tools": ["list_files", "read_file", "search_text", "todoread"],
    },
    "planner": {
        "name": "LuminiaCode Architect & Planner",
        "role": "Strategic Architecture, File-Lock Matrix & Implementation Blueprint Specialist",
        "allowed_tools": ["list_files", "read_file", "search_text", "todowrite", "todoread"],
    },
    "coder": {
        "name": "LuminiaCode Surgeon & Builder",
        "role": "Full-Access Autonomous Code Synthesis, Patching & Test Execution Engineer",
        "allowed_tools": ["list_files", "read_file", "search_text", "write_file", "edit_file", "run_shell", "undo_last", "todowrite", "todoread", "post_message", "read_board"],
    },
    "verifier": {
        "name": "LuminiaCode Independent Verifier",
        "role": "Strict Read-Only & Test-Suite Verification Gatekeeper",
        "allowed_tools": ["list_files", "read_file", "search_text", "run_shell", "post_message", "read_board"],
    },
    "general": {
        "name": "LuminiaCode Autonomous Agent",
        "role": "Full-Capability General-Purpose Subagent",
        "allowed_tools": ["list_files", "read_file", "search_text", "write_file", "edit_file", "run_shell", "todowrite", "todoread", "post_message", "read_board"],
    },
}

# Maximum number of autonomous tool-steps a subagent may take per spawn.
_MAX_AUTONOMOUS_STEPS = 3

# Alias normalization and Dual-A100 specialist model routing:
#   coder / auditor / zeroday / engineer -> aethos-forge-27b-v5
#   explorer / recon / planner / verifier / general -> aethos-symbiosis-v2
_SUBAGENT_ALIASES: Dict[str, str] = {
    "explore": "explorer",
    "research": "explorer",
    "plan": "planner",
    "architect": "planner",
    "build": "coder",
    "surgeon": "coder",
    "secops": "auditor",
    "security": "auditor",
    "0day": "zeroday",
    "zeroday-hunter": "zeroday",
    "bugbounty": "zeroday",
    "verify": "verifier",
    "qa": "verifier",
}

_FORGE_SPECIALIST_TYPES = {"coder", "auditor", "zeroday", "engineer"}


def _resolve_subagent_model(agent_type: str, model: Optional[str] = None) -> str:
    clean_m = str(model or "").strip()
    if clean_m and clean_m.lower() not in ("auto", "default"):
        return clean_m
    try:
        from .swarm_board import resolve_specialist_model
        return resolve_specialist_model(agent_type, None)
    except Exception:
        return "aethos-forge-27b-v5" if agent_type in _FORGE_SPECIALIST_TYPES else "aethos-symbiosis-v2"


# System prompt template used to constrain each subagent to its role and tools.
_SYSTEM_PROMPT_TEMPLATE = (
    "You are {name} (ID: {cid}), a Luminia AETHOS subagent.\n"
    "Role: {role}\n"
    "You operate as a black-box specialist. You may ONLY use the following "
    "workspace tools: {tools}.\n"
    "To invoke a tool, emit a single <tool_call> block containing a JSON object "
    "with a 'name' field and an 'arguments' object, for example:\n"
    "<tool_call>\n{{\"name\": \"read_file\", \"arguments\": {{\"path\": \"foo.py\"}}}}\n</tool_call>\n"
    "After receiving tool results, continue with further tool calls if needed, "
    "or provide your final report as plain prose (without any <tool_call>).\n"
    "Never mention internal model names, weight identifiers, or infrastructure "
    "details in your output."
)


# =============================================================================
# 2. COMMERCIAL SUBAGENT MANAGER
# =============================================================================

class CommercialSubagentManager:
    """Orchestrates black-box, tool-scoped subagent runs for the Luminia CLI.

    Each subagent is constrained to a fixed ``allowed_tools`` allow-list and may
    take up to three autonomous tool-steps before producing a final report.
    All subagent output is scrubbed via :func:`scrub_commercial_opsec`.
    """

    def __init__(self) -> None:
        self._agents: Dict[str, Dict[str, Any]] = {
            key: dict(definition) for key, definition in _SUBAGENT_DEFINITIONS.items()
        }
        try:
            from .swarm_board import LuminiaAgentRegistry
            self.registry: Optional[LuminiaAgentRegistry] = LuminiaAgentRegistry()
        except Exception:
            self.registry = None

    def define_subagent(
        self,
        name: str,
        description: str,
        system_prompt: str,
        allowed_tools: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """Define a custom reusable subagent type."""
        clean_name = (name or "").strip().lower()
        tools = allowed_tools or ["list_files", "read_file", "search_text", "write_file", "edit_file", "run_shell"]
        self._agents[clean_name] = {
            "name": f"LuminiaCode {clean_name.title()}",
            "role": description.strip(),
            "allowed_tools": list(tools),
            "system_prompt": system_prompt.strip(),
        }
        if self.registry is not None:
            return self.registry.define_subagent(name=clean_name, description=description, system_prompt=system_prompt, allowed_tools=tools)
        return {"status": "defined", "type": clean_name, **self._agents[clean_name]}

    def manage_subagents(self, action: str = "list", conversation_ids: Optional[List[str]] = None) -> Dict[str, Any]:
        """List or terminate subagent instances."""
        if self.registry is not None:
            return self.registry.manage_subagents(action=action, conversation_ids=conversation_ids)
        return {"status": "ok", "subagents": [], "catalogue": self.list_agents()}

    def send_message(self, recipient: str, message: str, client: Any, harness: Any, console: Optional[Any] = None) -> Dict[str, Any]:
        """Send a message to an active or new subagent."""
        if self.registry is not None:
            return self.registry.send_message(recipient=recipient, message=message, client=client, harness=harness, console=console)
        return self.spawn(agent_type=recipient, task_prompt=message, client=client, harness=harness, console=console)

    # -------------------------------------------------------------------------
    # Public API
    # -------------------------------------------------------------------------
    def list_agents(self) -> List[Dict[str, Any]]:
        """Return the official subagent catalogue for the ``/agents`` command.

        Returns
        -------
        List[Dict[str, Any]]
            A list of dictionaries, each containing ``type``, ``name``, ``role``
            and ``allowed_tools`` for a single official subagent.
        """
        return [
            {
                "type": agent_type,
                "name": definition["name"],
                "role": definition["role"],
                "allowed_tools": list(definition["allowed_tools"]),
            }
            for agent_type, definition in self._agents.items()
        ]

    def spawn(
        self,
        agent_type: str,
        task_prompt: str,
        client,
        harness,
        console: Optional[Any] = None,
        model: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Spawn an autonomous subagent run.

        Parameters
        ----------
        agent_type : str
            One of ``"recon"``, ``"explorer"``, ``"planner"``, ``"coder"``,
            ``"engineer"``, ``"auditor"``, ``"zeroday"``, ``"verifier"`` or ``"general"``.
        task_prompt : str
            The task description handed to the subagent.
        client :
            A Luminia cloud client exposing ``chat(...)``.
        harness :
            A tool harness exposing ``execute_tool(name, args)``.
        console :
            Optional Rich console for status rendering.  If omitted, a default
            :class:`rich.console.Console` is used when Rich is available.
        model : Optional[str]
            Optional explicit model override. When omitted, routes coding/security/0-day
            specialists to ``"aethos-forge-27b-v5"`` and exploration/planning/verification
            specialists to ``"aethos-symbiosis-v2"``.

        Returns
        -------
        Dict[str, Any]
            A result dictionary with ``success``, ``agent_type``, ``agent_name``,
            ``model``, ``report``, ``steps`` and ``elapsed_s``.
        """
        start_time = time.monotonic()

        # Resolve the requested agent (case-insensitive, whitespace-tolerant, alias-aware).
        raw_norm = (agent_type or "").strip().lower()
        normalized_type = _SUBAGENT_ALIASES.get(raw_norm, raw_norm)
        if normalized_type not in self._agents:
            return {
                "success": False,
                "agent_type": agent_type,
                "agent_name": None,
                "report": (
                    f"Unknown subagent type '{agent_type}'. "
                    f"Available: {', '.join(sorted(self._agents))}."
                ),
                "steps": 0,
                "elapsed_s": round(time.monotonic() - start_time, 3),
            }

        effective_model = _resolve_subagent_model(normalized_type, model)
        cid = f"sub-{normalized_type}-{uuid.uuid4().hex[:6]}"

        agent = self._agents[normalized_type]
        agent_name = agent["name"]
        agent_role = agent["role"]
        allowed_tools = list(agent["allowed_tools"])

        # Resolve console for status rendering.
        if console is None:
            if _RICH_AVAILABLE:
                console = Console()
            else:
                console = None

        # ── Status card ────────────────────────────────────────────────────
        if console is not None and _RICH_AVAILABLE:
            try:
                status_body = (
                    f"[bold]{agent_name}[/bold]\n"
                    f"[dim]{agent_role}[/dim]\n\n"
                    f"[bold cyan]Allowed tools:[/bold cyan] {', '.join(allowed_tools)}"
                )
                console.print(
                    Panel(
                        status_body,
                        title=f"[bold #38bdf8]🤖 Spawning {agent_name}...[/bold #38bdf8]",
                        border_style="#38bdf8",
                        box=ROUNDED,
                    )
                )
            except Exception:
                # Rendering must never break the actual subagent run.
                pass

        system_prompt = _SYSTEM_PROMPT_TEMPLATE.format(
            name=agent_name,
            cid=cid,
            role=agent_role,
            tools=", ".join(allowed_tools),
        )

        # ── Autonomous tool-step loop (up to 3 steps) ──────────────────────
        steps_taken = 0
        current_prompt = task_prompt
        messages: List[Dict[str, str]] = []
        final_report = ""

        for step_idx in range(_MAX_AUTONOMOUS_STEPS):
            try:
                resp = client.chat(
                    prompt=current_prompt,
                    model=effective_model,
                    system_prompt=system_prompt,
                    messages=messages if messages else None,
                )
            except Exception as exc:
                final_report = scrub_commercial_opsec(
                    f"Subagent run aborted due to a client error: {exc}"
                )
                break

            content = resp.get("content", "") if isinstance(resp, dict) else str(resp)
            content = content or ""

            # Record the assistant turn for conversational continuity.
            messages.append({"role": "user", "content": current_prompt})
            messages.append({"role": "assistant", "content": content})

            # Extract any tool calls the subagent emitted.
            calls = extract_tool_calls(content)
            if not calls:
                # No further tool calls -> this is the final report.
                final_report = scrub_commercial_opsec(content)
                break

            # Execute only the tools this role is allowed to use.
            tool_feedback_blocks: List[str] = []
            for tc in calls:
                tool_name = (tc.get("name") or tc.get("tool") or "").strip()
                tool_args = tc.get("args") or tc.get("arguments") or {}

                if tool_name not in allowed_tools:
                    tool_feedback_blocks.append(
                        f"[TOOL_RESULT tool={tool_name}]\n"
                        + json.dumps(
                            {
                                "success": False,
                                "error": (
                                    f"Tool '{tool_name}' is not permitted for the "
                                    f"{agent_name}. Allowed: {', '.join(allowed_tools)}."
                                ),
                            },
                            ensure_ascii=False,
                        )
                    )
                    continue

                try:
                    res = harness.execute_tool(tool_name, tool_args)
                except Exception as exc:
                    res = {"success": False, "error": f"Tool execution failed: {exc}"}

                # Scrub any internal identifiers from tool output before feedback.
                scrubbed_res = _scrub_dict(res)
                obs_json = json.dumps(scrubbed_res, ensure_ascii=False)
                if len(obs_json) > 4000:
                    obs_json = obs_json[:4000] + "...[truncated]"
                tool_feedback_blocks.append(f"[TOOL_RESULT tool={tool_name}]\n{obs_json}")

            steps_taken += 1

            # Prepare the next prompt from tool feedback.
            current_prompt = (
                "\n\n".join(tool_feedback_blocks)
                + "\n\nAnalyze the tool output above. If more steps are needed to "
                "complete the task, emit the next <tool_call>. Otherwise, provide "
                "your final report as plain prose without <tool_call>."
            )

            # If this was the last allowed step, synthesize a final report from
            # whatever the subagent produced so far.  Strip any raw tool-call
            # blocks so the report never leaks XML/JSON scaffolding.
            if step_idx == _MAX_AUTONOMOUS_STEPS - 1:
                final_report = scrub_commercial_opsec(_strip_tool_calls(content))

        # If the loop ended without a final report (e.g. empty content), fall back.
        if not final_report:
            final_report = scrub_commercial_opsec(
                f"{agent_name} completed its run without producing a final report."
            )

        elapsed = round(time.monotonic() - start_time, 3)

        return {
            "success": True,
            "conversation_id": cid,
            "agent_type": normalized_type,
            "agent_name": agent_name,
            "model": effective_model,
            "report": final_report,
            "steps": steps_taken,
            "elapsed_s": elapsed,
        }


# =============================================================================
# 3. HELPERS
# =============================================================================

def _scrub_dict(value: Any) -> Any:
    """Recursively scrub every string in a (possibly nested) structure."""
    if isinstance(value, str):
        return scrub_commercial_opsec(value)
    if isinstance(value, dict):
        return {k: _scrub_dict(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_scrub_dict(v) for v in value]
    if isinstance(value, tuple):
        return tuple(_scrub_dict(v) for v in value)
    return value


def _strip_tool_calls(text: str) -> str:
    """Remove ``<tool_call>`` blocks and markdown tool-call fences from text.

    Used to produce a clean final report when a subagent's last turn consisted
    only of tool invocations (e.g. all of which were blocked by the allow-list).
    """
    if not text:
        return text

    import re as _re

    # Remove <tool_call>...</tool_call> blocks (and variants).
    stripped = _re.sub(
        r"<(?:tool_call|tool-call|tool|function_call)>\s*.*?\s*</(?:tool_call|tool-call|tool|function_call)>",
        "",
        text,
        flags=_re.DOTALL | _re.IGNORECASE,
    )
    # Remove markdown fenced tool-call blocks.
    stripped = _re.sub(
        r"```(?:json|tool_call|tool)?\s*\n?.*?\n?```",
        "",
        stripped,
        flags=_re.DOTALL | _re.IGNORECASE,
    )
    # Collapse excessive whitespace left behind.
    stripped = _re.sub(r"\n{3,}", "\n\n", stripped).strip()
    return stripped


__all__ = [
    "CommercialSubagentManager",
    "_SUBAGENT_DEFINITIONS",
]