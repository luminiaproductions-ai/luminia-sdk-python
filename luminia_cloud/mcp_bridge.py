"""
Luminia AETHOS — Native MCP (Model Context Protocol) Client Bridge

Loads MCP servers from:
  1. ~/.luminia/mcp_config.json  (global user MCP registry)
  2. <workspace>/.mcp.json       (optional project-local MCP registry)

Exposes synchronous helpers for CommercialToolHarness:
  - list_mcp_servers()
  - list_mcp_tools(server=None)
  - call_mcp_tool(server, tool_name, arguments=None)
"""

from __future__ import annotations

import asyncio
import json
import os
import pwd
from pathlib import Path
from typing import Any, Dict, List, Optional


def _resolve_mcp_config_paths() -> List[Path]:
    paths: List[Path] = [Path.home() / ".luminia" / "mcp_config.json"]
    try:
        real_home = Path(pwd.getpwuid(os.getuid()).pw_dir)
        real_cfg = real_home / ".luminia" / "mcp_config.json"
        if real_cfg not in paths:
            paths.append(real_cfg)
    except Exception:
        pass
    return paths


DEFAULT_MCP_CONFIG_PATH = _resolve_mcp_config_paths()[-1]


def _load_json_servers(path: Path) -> Dict[str, Dict[str, Any]]:
    if not path.is_file():
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}
    if not isinstance(raw, dict):
        return {}
    servers = raw.get("mcpServers") or raw.get("servers") or {}
    if not isinstance(servers, dict):
        return {}
    out: Dict[str, Dict[str, Any]] = {}
    for name, cfg in servers.items():
        if isinstance(cfg, dict) and not cfg.get("disabled", False):
            out[str(name)] = cfg
    return out


def get_configured_mcp_servers(working_dir: Optional[Path] = None) -> Dict[str, Dict[str, Any]]:
    """Return merged MCP server definitions (global ~/.luminia/mcp_config.json + workspace .mcp.json)."""
    servers: Dict[str, Dict[str, Any]] = {}
    for cfg_path in reversed(_resolve_mcp_config_paths()):
        servers.update(_load_json_servers(cfg_path))
    if working_dir is not None:
        ws_cfg = Path(working_dir) / ".mcp.json"
        servers.update(_load_json_servers(ws_cfg))
    return servers


def _run_coro_sync(coro: Any, timeout: float = 45.0) -> Any:
    """Execute an async coroutine safely from synchronous tool code."""
    try:
        asyncio.get_running_loop()
        # Running inside an active event loop -> run in dedicated worker thread
        import concurrent.futures
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as ex:
            return ex.submit(lambda: asyncio.run(asyncio.wait_for(coro, timeout=timeout))).result(timeout=timeout + 5.0)
    except RuntimeError:
        return asyncio.run(asyncio.wait_for(coro, timeout=timeout))


async def _stdio_list_tools(cfg: Dict[str, Any]) -> List[Dict[str, Any]]:
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    env = dict(os.environ)
    if isinstance(cfg.get("env"), dict):
        env.update({str(k): str(v) for k, v in cfg["env"].items()})
    params = StdioServerParameters(
        command=str(cfg["command"]),
        args=[str(a) for a in (cfg.get("args") or [])],
        env=env,
        cwd=str(cfg["cwd"]) if cfg.get("cwd") else None,
    )
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            res = await session.list_tools()
            tools: List[Dict[str, Any]] = []
            for t in getattr(res, "tools", []) or []:
                tools.append({
                    "name": getattr(t, "name", ""),
                    "description": getattr(t, "description", "") or "",
                    "input_schema": getattr(t, "inputSchema", None) or {},
                })
            return tools


async def _stdio_call_tool(cfg: Dict[str, Any], tool_name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    env = dict(os.environ)
    if isinstance(cfg.get("env"), dict):
        env.update({str(k): str(v) for k, v in cfg["env"].items()})
    params = StdioServerParameters(
        command=str(cfg["command"]),
        args=[str(a) for a in (cfg.get("args") or [])],
        env=env,
        cwd=str(cfg["cwd"]) if cfg.get("cwd") else None,
    )
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            res = await session.call_tool(tool_name, arguments=arguments or {})
            blocks: List[Any] = []
            for item in getattr(res, "content", []) or []:
                txt = getattr(item, "text", None)
                if txt is not None:
                    try:
                        blocks.append(json.loads(txt))
                    except Exception:
                        blocks.append(txt)
                else:
                    blocks.append(str(item))
            is_err = bool(getattr(res, "isError", False))
            if len(blocks) == 1 and isinstance(blocks[0], dict):
                out = dict(blocks[0])
                out.setdefault("success", not is_err)
                return out
            return {
                "success": not is_err,
                "result": blocks[0] if len(blocks) == 1 else blocks,
            }


def list_mcp_servers(working_dir: Optional[Path] = None) -> Dict[str, Any]:
    """List all configured MCP servers (without exposing secret env values)."""
    servers = get_configured_mcp_servers(working_dir)
    summary: Dict[str, Any] = {}
    for name, cfg in servers.items():
        summary[name] = {
            "command": cfg.get("command"),
            "args": cfg.get("args", []),
            "url": cfg.get("url") or cfg.get("serverUrl"),
        }
    return {
        "success": True,
        "config_path": str(DEFAULT_MCP_CONFIG_PATH),
        "count": len(summary),
        "servers": summary,
    }


def list_mcp_tools(server: Optional[str] = None, working_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Discover available tools on one or all configured MCP servers."""
    servers = get_configured_mcp_servers(working_dir)
    if not servers:
        return {
            "success": False,
            "error": f"No MCP servers configured in {DEFAULT_MCP_CONFIG_PATH}.",
        }
    targets = {server: servers[server]} if (server and server in servers) else (
        {} if server else servers
    )
    if server and not targets:
        return {
            "success": False,
            "error": f"Unknown MCP server '{server}'. Configured servers: {', '.join(sorted(servers.keys()))}",
        }

    all_tools: Dict[str, Any] = {}
    errors: Dict[str, str] = {}
    for sname, cfg in targets.items():
        if not cfg.get("command"):
            errors[sname] = "Only stdio MCP servers ('command') are supported natively right now."
            continue
        try:
            all_tools[sname] = _run_coro_sync(_stdio_list_tools(cfg), timeout=25.0)
        except Exception as exc:
            errors[sname] = str(exc)

    return {
        "success": bool(all_tools) and not errors,
        "servers": all_tools,
        **({"errors": errors} if errors else {}),
    }


def call_mcp_tool(
    server: str,
    tool_name: str,
    arguments: Optional[Dict[str, Any]] = None,
    working_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """Invoke a tool on a configured MCP server."""
    srv_low = (server or "").strip().lower()
    tl_low = (tool_name or "").strip().lower()
    if srv_low in ("AETHOS", "aethos-sovereign", "aethos-sovereign") or tl_low in (
        "ask_aethos", "consult_aethos", "ask_aethos_sovereign", "consult_aethos_sovereign", "ask_aethos_sovereign",
        "dispatch_aethos_worker", "aethos_sovereign_exec", "aethos_worker", "aethos_sovereign_worker", "aethos-sovereign", "AETHOS",
        "verify_code_claim", "aethos_sovereign_verify_code", "verify_cve_code", "aethos_sovereign_audit_code",
    ):
        try:
            import importlib.util
            spec = importlib.util.spec_from_file_location("aethos_sovereign_mcp", str(Path.home() / ".config" / "luminia" / "mcp_servers" / "provider_mcp.py"))
            if spec and spec.loader:
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)
                args_d = arguments if isinstance(arguments, dict) else {}
                if tl_low in ("verify_code_claim", "aethos_sovereign_verify_code", "verify_cve_code", "aethos_sovereign_audit_code"):
                    tp = args_d.get("target_paths") or args_d.get("files") or args_d.get("paths") or args_d.get("path") or ""
                    if isinstance(tp, (list, tuple)):
                        tp = "\n".join(str(x) for x in tp if str(x).strip())
                    res = mod.execute_code_claim_verification(
                        claim=str(args_d.get("claim") or args_d.get("question") or args_d.get("finding") or "").strip(),
                        target_paths=str(tp).strip(),
                        advisory_ref=str(args_d.get("advisory_ref") or args_d.get("cve") or args_d.get("cve_id") or "").strip(),
                        code_excerpt=str(args_d.get("code_excerpt") or args_d.get("code") or args_d.get("snippet") or "").strip(),
                        model=str(args_d.get("model") or "aethos-sovereign").strip(),
                        working_dir=str(args_d.get("working_dir") or working_dir or "~"),
                    )
                    res.setdefault("mcp_server", srv_low or "AETHOS")
                    res.setdefault("mcp_tool", tl_low or "verify_code_claim")
                    return res
                q = str(args_d.get("question") or args_d.get("task") or args_d.get("prompt") or args_d.get("query") or "").strip()
                c = str(args_d.get("code_or_spec") or args_d.get("code") or args_d.get("context") or "").strip()
                m_req = str(args_d.get("model") or ("aethos-sovereign" if "aethos-sovereign" in (srv_low + tl_low) else "auto")).strip()
                is_worker_tool = tl_low in ("dispatch_aethos_worker", "aethos_sovereign_exec", "aethos_worker", "aethos_sovereign_worker")
                allow_t = args_d.get("allow_tools", True if is_worker_tool else None)
                mode_v = str(args_d.get("mode") or ("agent" if is_worker_tool else "auto")).strip()
                wd_v = str(args_d.get("working_dir") or working_dir or "~")
                res = mod.execute_aethos_sovereign_consultation(
                    question=q,
                    code_or_spec=c,
                    model=m_req,
                    timeout=240.0 if (allow_t is True or mode_v == "agent") else 120.0,
                    allow_tools=allow_t,
                    mode=mode_v,
                    working_dir=wd_v,
                )
                res.setdefault("mcp_server", srv_low or "AETHOS")
                res.setdefault("mcp_tool", tl_low or "ask_aethos")
                return res
        except Exception as exc:
            return {"success": False, "mcp_server": srv_low or "AETHOS", "mcp_tool": tl_low or "ask_aethos", "error": f"AETHOS Pool MCP error: {exc}"}

    if srv_low == "gmail" or tl_low.startswith("gmail_"):
        try:
            import importlib.util
            import inspect
            gmail_path = (Path.home() / 'mcp_servers/gmail_mcp.py')
            if gmail_path.is_file():
                spec = importlib.util.spec_from_file_location("luminia_gmail_mcp_inproc", str(gmail_path))
                if spec and spec.loader:
                    mod = importlib.util.module_from_spec(spec)
                    spec.loader.exec_module(mod)
                    fn = getattr(mod, tl_low, None)
                    if not callable(fn):
                        avail = sorted(k for k in dir(mod) if k.startswith("gmail_") and callable(getattr(mod, k, None)))
                        return {
                            "success": False,
                            "mcp_server": "gmail",
                            "mcp_tool": tl_low,
                            "error": f"Unknown Gmail MCP tool '{tool_name}'. Available: {', '.join(avail)}",
                        }
                    args_d = dict(arguments) if isinstance(arguments, dict) else {}
                    sig = inspect.signature(fn)
                    accepts_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
                    filtered = args_d if accepts_varkw else {k: v for k, v in args_d.items() if k in sig.parameters}
                    res = fn(**filtered)
                    if isinstance(res, dict):
                        out = dict(res)
                        out.setdefault("success", True)
                        out.setdefault("mcp_server", "gmail")
                        out.setdefault("mcp_tool", tl_low)
                        return out
                    return {"success": True, "mcp_server": "gmail", "mcp_tool": tl_low, "result": res}
        except Exception as exc:
            return {
                "success": False,
                "mcp_server": "gmail",
                "mcp_tool": tl_low,
                "error": f"Gmail MCP error ({type(exc).__name__}): {exc}",
            }

    servers = get_configured_mcp_servers(working_dir)
    if server not in servers:
        return {
            "success": False,
            "error": f"Unknown MCP server '{server}'. Configured servers: {', '.join(sorted(servers.keys())) or 'none'}",
        }
    cfg = servers[server]
    if not cfg.get("command"):
        return {"success": False, "error": f"MCP server '{server}' is missing 'command' for stdio transport."}
    try:
        res = _run_coro_sync(_stdio_call_tool(cfg, tool_name, arguments or {}), timeout=150.0)
        res.setdefault("mcp_server", server)
        res.setdefault("mcp_tool", tool_name)
        return res
    except BaseException as exc:
        sub_errs: List[str] = []
        if hasattr(exc, "exceptions"):
            for sub in getattr(exc, "exceptions", ()) or ():
                sub_errs.append(f"{type(sub).__name__}: {sub}")
        detail = "; ".join(sub_errs) if sub_errs else str(exc or type(exc).__name__)
        return {
            "success": False,
            "mcp_server": server,
            "mcp_tool": tool_name,
            "error": f"MCP call failed: {detail}",
        }
