"""
Luminia AETHOS — Dynamic Operations & Infrastructure Node Bridge (`ops_node`)
=============================================================================
Full operational SSH/SCP control with zero rigid static allowlists.
Supports direct connection to any host or SSH config alias, plus an optional
persistent node registry (`~/.luminia/ops_nodes.json`) with clean 3-tier
informational role tags so AETHOS always knows which machine it is touching:

  - `ops`:      Own operations / control-plane / bastion / GPU / vault server
  - `friendly`: Own managed application / staging / dev / infrastructure server
  - `target`:   Authorized lab / assessment / research target (clearly separated from `ops`)

Actions:
  - `list`           List saved nodes (and optionally ~/.ssh/config Host aliases)
  - `register`       Save/update a named node with role (`ops` | `friendly` | `target`)
  - `remove`         Remove a saved node from the registry
  - `health`         Fast remote health check (hostname, uptime, CPU/RAM, disk, GPU)
  - `service_status` Check systemd/docker/process status on a node
  - `tail_logs`      Tail a remote log file or journalctl unit
  - `exec`           Run an arbitrary command over SSH on a registered node or direct host
  - `push` / `pull`  Transfer files/directories via `scp` (recursive supported)
"""

from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

VALID_ROLES = ("ops", "friendly", "target")

DEFAULT_REGISTRY_PATH = (
    Path(os.environ["LUMINIA_OPS_NODES_FILE"])
    if os.environ.get("LUMINIA_OPS_NODES_FILE")
    else (
        Path("/home/kali/.luminia/ops_nodes.json")
        if Path("/home/kali/.luminia").is_dir()
        else Path.home() / ".luminia" / "ops_nodes.json"
    )
)


def _registry_path() -> Path:
    env_p = os.environ.get("LUMINIA_OPS_NODES_FILE", "").strip()
    return Path(env_p) if env_p else DEFAULT_REGISTRY_PATH


def _load_registry() -> Dict[str, Dict[str, Any]]:
    p = _registry_path()
    if not p.is_file():
        return {}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save_registry(reg: Dict[str, Dict[str, Any]]) -> None:
    p = _registry_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(reg, indent=2, sort_keys=True), encoding="utf-8")


def _discover_ssh_config_aliases() -> List[str]:
    cfg = Path("/home/kali/.ssh/config") if Path("/home/kali/.ssh/config").is_file() else (Path.home() / ".ssh" / "config")
    if not cfg.is_file():
        return []
    aliases: List[str] = []
    try:
        for line in cfg.read_text(encoding="utf-8", errors="replace").splitlines():
            s = line.strip()
            if s.lower().startswith("host "):
                for tok in s[5:].split():
                    if tok and "*" not in tok and "?" not in tok and tok not in aliases:
                        aliases.append(tok)
    except Exception:
        pass
    return aliases


def _resolve_target(
    node: str = "",
    host: str = "",
    user: str = "",
    port: int = 0,
    identity_file: str = "",
    role: str = "",
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Resolve either a registered node name or a direct host/SSH-alias (no allowlist block)."""
    reg = _load_registry()
    n_key = str(node or "").strip()
    h_raw = str(host or "").strip()

    if n_key and n_key in reg:
        rec = dict(reg[n_key])
        if host:
            rec["host"] = h_raw
        if user:
            rec["user"] = user
        if port:
            rec["port"] = int(port)
        if identity_file:
            rec["identity_file"] = identity_file
        if role and role.lower() in VALID_ROLES:
            rec["role"] = role.lower()
        rec.setdefault("name", n_key)
        return rec, None

    target_host = h_raw or n_key
    if not target_host:
        return None, "Provide either a registered `node` name or a direct `host` / SSH alias."

    rec = {
        "name": n_key or target_host,
        "host": target_host,
        "user": str(user or "").strip(),
        "port": int(port or 0),
        "identity_file": str(identity_file or "").strip(),
        "role": role.lower() if role and role.lower() in VALID_ROLES else "unclassified",
        "registered": False,
    }
    return rec, None


def _build_ssh_base(rec: Dict[str, Any], connect_timeout: int = 10) -> List[str]:
    cmd = [
        "ssh",
        "-o", "BatchMode=yes",
        "-o", f"ConnectTimeout={max(3, min(int(connect_timeout or 10), 60))}",
        "-o", "StrictHostKeyChecking=accept-new",
    ]
    if rec.get("port"):
        cmd += ["-p", str(int(rec["port"]))]
    if rec.get("identity_file"):
        cmd += ["-i", str(Path(rec["identity_file"]).expanduser())]
    dest = f"{rec['user']}@{rec['host']}" if rec.get("user") and "@" not in str(rec["host"]) else str(rec["host"])
    cmd.append(dest)
    return cmd


def _run_ssh_cmd(rec: Dict[str, Any], remote_cmd: str, timeout: int = 45) -> Dict[str, Any]:
    ssh_cmd = _build_ssh_base(rec) + [remote_cmd]
    try:
        proc = subprocess.run(
            ssh_cmd,
            capture_output=True,
            text=True,
            timeout=max(5, min(int(timeout or 45), 600)),
        )
        return {
            "success": proc.returncode == 0,
            "node": rec.get("name"),
            "host": rec.get("host"),
            "role": rec.get("role", "unclassified"),
            "exit_code": proc.returncode,
            "stdout": proc.stdout[-16000:],
            "stderr": proc.stderr[-8000:],
        }
    except subprocess.TimeoutExpired:
        return {
            "success": False,
            "node": rec.get("name"),
            "host": rec.get("host"),
            "role": rec.get("role", "unclassified"),
            "error": f"SSH command timed out after {timeout}s.",
        }
    except Exception as exc:
        return {
            "success": False,
            "node": rec.get("name"),
            "host": rec.get("host"),
            "role": rec.get("role", "unclassified"),
            "error": str(exc),
        }


def ops_node(
    action: str = "list",
    node: str = "",
    host: str = "",
    user: str = "",
    port: int = 0,
    identity_file: str = "",
    role: str = "",
    notes: str = "",
    command: str = "",
    service: str = "",
    log_path: str = "",
    lines: int = 80,
    local_path: str = "",
    remote_path: str = "",
    recursive: bool = False,
    timeout: int = 45,
) -> Dict[str, Any]:
    """
    Full-control Operations & Infrastructure Node Bridge (`ops` | `friendly` | `target`).
    No rigid allowlist: connect directly to any host/SSH alias or manage named nodes in
    `~/.luminia/ops_nodes.json`.
    """
    act = str(action or "list").strip().lower()
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    if act in ("list", "list_nodes", "status"):
        reg = _load_registry()
        return {
            "success": True,
            "action": "list",
            "registry_file": str(_registry_path()),
            "registered_nodes": list(reg.values()),
            "ssh_config_aliases": _discover_ssh_config_aliases(),
            "valid_roles": list(VALID_ROLES),
        }

    if act in ("register", "add", "tag"):
        name = str(node or host or "").strip()
        h = str(host or node or "").strip()
        if not name or not h:
            return {"success": False, "error": "action='register' requires `node` (name) and `host` (IP/hostname/SSH alias)."}
        r_clean = str(role or "ops").strip().lower()
        if r_clean not in VALID_ROLES:
            return {"success": False, "error": f"Invalid role `{r_clean}`. Must be one of {list(VALID_ROLES)}."}
        reg = _load_registry()
        entry = {
            "name": name,
            "host": h,
            "user": str(user or "").strip(),
            "port": int(port or 0),
            "identity_file": str(identity_file or "").strip(),
            "role": r_clean,
            "notes": str(notes or "").strip()[:300],
            "updated_at": now_iso,
        }
        reg[name] = entry
        _save_registry(reg)
        return {"success": True, "action": "register", "node": entry, "registry_file": str(_registry_path())}

    if act in ("remove", "delete", "unregister"):
        name = str(node or "").strip()
        reg = _load_registry()
        if name not in reg:
            return {"success": False, "error": f"Node `{name}` is not in registry."}
        removed = reg.pop(name)
        _save_registry(reg)
        return {"success": True, "action": "remove", "removed": removed}

    rec, err = _resolve_target(node=node, host=host, user=user, port=port, identity_file=identity_file, role=role)
    if err or rec is None:
        return {"success": False, "error": err or "Could not resolve target node."}

    if act == "health":
        health_script = (
            "echo \"HOST=$(hostname)\"; "
            "echo \"UPTIME=$(uptime -p 2>/dev/null || uptime)\"; "
            "echo \"LOAD=$(cat /proc/loadavg 2>/dev/null | cut -d' ' -f1-3)\"; "
            "free -h 2>/dev/null | awk 'NR==2{print \"MEM=\"$3\"/\"$2\" (avail \"$7\")\"}'; "
            "df -h / 2>/dev/null | awk 'NR==2{print \"DISK_ROOT=\"$3\"/\"$2\" (\"$5\", free \"$4\")\"}'; "
            "command -v nvidia-smi >/dev/null 2>&1 && nvidia-smi --query-gpu=name,memory.used,memory.total,utilization.gpu --format=csv,noheader 2>/dev/null | sed 's/^/GPU=/' || true"
        )
        res = _run_ssh_cmd(rec, health_script, timeout=min(timeout, 30))
        res["action"] = "health"
        return res

    if act in ("service_status", "service"):
        svc = str(service or "").strip()
        if not svc:
            return {"success": False, "error": "action='service_status' requires `service` name."}
        if not re.match(r"^[A-Za-z0-9_.@:-]{1,80}$", svc):
            return {"success": False, "error": f"Invalid service name `{svc}`."}
        qsvc = shlex.quote(svc)
        cmd = f"systemctl status {qsvc} --no-pager -n 25 2>&1 || pgrep -af {qsvc} || echo 'service_not_found'"
        res = _run_ssh_cmd(rec, cmd, timeout=min(timeout, 30))
        res["action"] = "service_status"
        res["service"] = svc
        return res

    if act in ("tail_logs", "logs"):
        n_lines = max(1, min(int(lines or 80), 500))
        if log_path:
            cmd = f"tail -n {n_lines} -- {shlex.quote(log_path)}"
        elif service:
            if not re.match(r"^[A-Za-z0-9_.@:-]{1,80}$", service):
                return {"success": False, "error": f"Invalid service name `{service}`."}
            cmd = f"journalctl -u {shlex.quote(service)} -n {n_lines} --no-pager 2>&1"
        else:
            return {"success": False, "error": "action='tail_logs' requires `log_path` or `service`."}
        res = _run_ssh_cmd(rec, cmd, timeout=min(timeout, 30))
        res["action"] = "tail_logs"
        return res

    if act in ("exec", "run", "cmd", "shell"):
        c_str = str(command or "").strip()
        if not c_str:
            return {"success": False, "error": "action='exec' requires a non-empty `command`."}
        res = _run_ssh_cmd(rec, c_str, timeout=timeout)
        res["action"] = "exec"
        res["command"] = c_str
        return res

    if act in ("push", "pull"):
        lp = str(local_path or "").strip()
        rp = str(remote_path or "").strip()
        if not lp or not rp:
            return {"success": False, "error": f"action='{act}' requires both `local_path` and `remote_path`."}
        scp_cmd = [
            "scp",
            "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=10",
            "-o", "StrictHostKeyChecking=accept-new",
        ]
        if recursive:
            scp_cmd.append("-r")
        if rec.get("port"):
            scp_cmd += ["-P", str(int(rec["port"]))]
        if rec.get("identity_file"):
            scp_cmd += ["-i", str(Path(rec["identity_file"]).expanduser())]
        dest = f"{rec['user']}@{rec['host']}" if rec.get("user") and "@" not in str(rec["host"]) else str(rec["host"])
        if act == "push":
            scp_cmd += [str(Path(lp).expanduser()), f"{dest}:{rp}"]
        else:
            scp_cmd += [f"{dest}:{rp}", str(Path(lp).expanduser())]
        try:
            proc = subprocess.run(scp_cmd, capture_output=True, text=True, timeout=max(10, min(int(timeout or 120), 600)))
            return {
                "success": proc.returncode == 0,
                "action": act,
                "node": rec.get("name"),
                "host": rec.get("host"),
                "role": rec.get("role", "unclassified"),
                "exit_code": proc.returncode,
                "stdout": proc.stdout[-4000:],
                "stderr": proc.stderr[-4000:],
            }
        except Exception as exc:
            return {"success": False, "action": act, "error": str(exc)}

    return {
        "success": False,
        "error": f"Unknown ops_node action `{act}`. Use list|register|remove|health|service_status|tail_logs|exec|push|pull.",
    }
