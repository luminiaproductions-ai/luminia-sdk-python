"""
Universal browser controller helpers for ``CommercialToolHarness.browser_action``.

This module is dependency-free (stdlib only) and works with both real Playwright
``Page`` objects and lightweight unit-test fakes.

Public helpers:
  * ``normalize_puppeteer_call(raw_args)``   -> canonical browser_action kwargs
  * ``discover_all_operator_browsers()``     -> installed / running local browsers
  * ``extract_snss_session_urls(profile)``   -> recently active tab URLs of a Chromium profile
  * ``smart_resolve_and_interact(page, ...)``-> multi-strategy element resolution + interaction
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

__all__ = [
    "AUTO_PRIMARY_INPUT",
    "INTERACTIVE_CSS",
    "normalize_puppeteer_call",
    "discover_all_operator_browsers",
    "extract_snss_session_urls",
    "smart_resolve_and_interact",
]

AUTO_PRIMARY_INPUT = "__AUTO_PRIMARY_INPUT__"

INTERACTIVE_CSS = (
    "input, button, a[href], select, textarea, [role='button'], [role='link'], "
    "[role='textbox'], [contenteditable='true']"
)

FOCUSED_INPUT_CSS = (
    "input:focus, textarea:focus, [contenteditable='true']:focus, [role='textbox']:focus"
)

PRIMARY_INPUT_CSS = (
    "input[type='search'], input[type='text'], input[type='email'], input[type='url'], "
    "input[type='tel'], input[type='password'], input:not([type]), textarea, "
    "[contenteditable='true'], [role='textbox'], [role='searchbox'], [role='combobox']"
)

# ---------------------------------------------------------------------------
# 1. Parameter normalization
# ---------------------------------------------------------------------------

_ACTION_KEYS = ("action", "act", "command", "cmd", "operation", "op", "method", "browser_action", "do")

_ACTION_ALIASES: Dict[str, str] = {
    "navigate": "goto",
    "open": "goto",
    "open_url": "goto",
    "visit": "goto",
    "go": "goto",
    "go_to": "goto",
    "load": "goto",
    "browse": "goto",
    "doubleclick": "double_click",
    "dblclick": "double_click",
    "double-click": "double_click",
    "rightclick": "right_click",
    "right-click": "right_click",
    "context_click": "right_click",
    "contextclick": "right_click",
    "tap": "click",
    "press_button": "click",
    "click_element": "click",
    "fill_input": "fill",
    "fill_field": "fill",
    "input_text": "fill",
    "enter_text": "fill",
    "set_value": "fill",
    "type_text": "type",
    "typing": "type",
    "send_keys": "type",
    "keypress": "press",
    "key_press": "press",
    "press_key": "press",
    "keyboard": "press",
    "mouse_move": "hover",
    "mouseover": "hover",
    "move": "hover",
    "select_option": "select",
    "choose": "select",
    "dropdown": "select",
    "clear_input": "clear",
    "clear_field": "clear",
    "scroll_down": "scroll",
    "scroll_up": "scroll",
    "scroll_left": "scroll",
    "scroll_right": "scroll",
    "scroll_to": "scroll",
    "scroll_page": "scroll",
    "go_back": "back",
    "history_back": "back",
    "navigate_back": "back",
    "go_forward": "forward",
    "history_forward": "forward",
    "navigate_forward": "forward",
    "refresh": "reload",
    "reload_page": "reload",
    "sleep": "wait",
    "pause": "wait",
    "wait_for": "wait",
    "wait_for_selector": "wait",
    "javascript": "evaluate",
    "execute_js": "evaluate",
    "run_js": "evaluate",
    "execute_script": "evaluate",
    "read": "extract",
    "get_text": "extract",
    "snapshot": "extract",
    "scrape": "extract",
    "capture": "screenshot",
    "list_tabs": "tabs",
    "select_tab": "switch_tab",
    "focus_tab": "switch_tab",
    "activate_tab": "switch_tab",
}

_SELECTOR_KEYS = (
    "selector", "css", "element", "target", "locator", "xpath", "field", "input_selector",
    "target_selector", "button", "label", "placeholder", "id", "name", "control", "query",
    "aria_label", "title", "role", "link_text", "uid",
)

_TEXT_KEYS = (
    "text", "value", "input", "content", "keys", "typing", "fill_text", "string", "search_query",
)

_URL_KEYS = ("url", "href", "link", "address", "uri", "website", "site", "page_url")
_SCRIPT_KEYS = ("script", "js", "code", "expression", "javascript", "function", "eval")
_KEY_KEYS = ("key", "key_name", "keyboard_key", "hotkey", "shortcut", "press", "keycode")
_TAB_KEYS = ("tab_index", "tab", "tab_id", "tabindex", "tab_number", "tab_idx")
_MODE_KEYS = ("mode", "browser_mode", "connection_mode")
_TOR_KEYS = ("use_tor", "tor", "via_tor", "use_tor_proxy", "over_tor")
_CIRCUIT_KEYS = ("new_circuit", "rotate_circuit", "new_identity", "rotate_tor")
_HEADLESS_KEYS = ("headless", "hidden", "invisible")
_WAIT_MS_KEYS = ("wait_ms", "delay_ms", "timeout_ms", "sleep_ms", "wait_time_ms", "duration_ms", "ms")
_WAIT_S_KEYS = ("wait", "wait_s", "wait_seconds", "seconds", "delay", "sleep", "timeout", "duration")
_MAX_CHARS_KEYS = ("max_chars", "limit", "max_length", "max_len", "char_limit", "max_characters")
_PATH_KEYS = ("path", "file", "filename", "file_path", "output", "save_path", "screenshot_path", "output_path")
_SUBMIT_KEYS = ("submit", "enter", "press_enter", "submit_form", "and_submit", "hit_enter")
_DIRECTION_KEYS = ("direction", "dir", "scroll_direction", "towards")
_AMOUNT_KEYS = ("amount", "pixels", "delta", "dy", "distance", "scroll_amount", "by", "px")
_OPTION_KEYS = ("option", "choice", "select_value", "selected", "values", "option_label", "option_value")
_STEPS_KEYS = ("steps", "actions", "sequence", "plan", "batch")
_REF_KEYS = ("ref", "control_index", "element_index", "element_ref", "ref_id")

_INDEXABLE_ACTIONS = ("click", "double_click", "right_click", "fill", "type", "hover", "press", "clear", "select")
_POINTER_ACTIONS = ("click", "double_click", "right_click", "hover")
_TAB_ACTIONS = ("switch_tab", "close_tab", "tabs")

_TRUE_STRINGS = ("true", "1", "yes", "y", "on", "enable", "enabled")

_REF_PATTERN = re.compile(r"^\s*(?:@|\[?\s*ref\s*[=:]\s*|#?ref-?|e)(\d{1,4})\s*\]?\s*$", re.IGNORECASE)


def _is_blank(val: Any) -> bool:
    if val is None:
        return True
    if isinstance(val, str):
        return not val.strip()
    if isinstance(val, (list, tuple, dict)):
        return len(val) == 0
    return False


def _to_bool(val: Any) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)):
        return val != 0
    return str(val or "").strip().lower() in _TRUE_STRINGS


def _to_int(val: Any, default: int) -> int:
    try:
        return int(float(str(val).strip()))
    except Exception:
        return default


def _to_float(val: Any) -> Optional[float]:
    if val is None or isinstance(val, bool):
        return None
    try:
        return float(str(val).strip())
    except Exception:
        return None


def _first(raw: Dict[str, Any], keys: Tuple[str, ...]) -> Tuple[Optional[str], Any]:
    for k in keys:
        if k in raw and not _is_blank(raw[k]):
            return k, raw[k]
    return None, None


def _css_attr(attr: str, value: str) -> str:
    return '[%s="%s"]' % (attr, value.replace("\\", "\\\\").replace('"', '\\"'))


def _ref_from_value(val: Any) -> Optional[str]:
    if isinstance(val, bool) or val is None:
        return None
    if isinstance(val, int):
        return str(val) if val >= 0 else None
    sval = str(val).strip()
    if sval.isdigit():
        return sval
    m = _REF_PATTERN.match(sval)
    if m:
        return m.group(1)
    return None


def _canon_action(action: Any) -> str:
    act = str(action or "").strip().lower().replace(" ", "_")
    return _ACTION_ALIASES.get(act, act)


def normalize_puppeteer_call(raw_args: Dict[str, Any]) -> Dict[str, Any]:
    """Forgivingly map arbitrary LLM parameter naming onto canonical browser_action kwargs."""
    raw: Dict[str, Any] = {}
    for k, v in dict(raw_args or {}).items():
        raw[str(k).strip().lower().replace("-", "_")] = v

    out: Dict[str, Any] = {}
    consumed: set = set()

    # --- action -----------------------------------------------------------
    a_key, a_val = _first(raw, _ACTION_KEYS)
    raw_action = str(a_val or "").strip().lower().replace(" ", "_")
    act = _canon_action(raw_action) or "status"
    if a_key:
        consumed.add(a_key)
    out["action"] = act

    # direction implied by the alias (scroll_up / scroll_down ...)
    if raw_action.startswith("scroll_") and raw_action.split("_", 1)[1] in ("up", "down", "left", "right", "top", "bottom"):
        out["direction"] = raw_action.split("_", 1)[1]

    # --- simple scalar groups ---------------------------------------------
    def _take(keys: Tuple[str, ...]) -> Tuple[Optional[str], Any]:
        k, v = _first(raw, keys)
        if k:
            consumed.add(k)
        return k, v

    _, url = _take(_URL_KEYS)
    if url is not None:
        out["url"] = str(url).strip()

    _, script = _take(_SCRIPT_KEYS)
    if script is not None:
        out["script"] = str(script)

    # --- text --------------------------------------------------------------
    t_key, text = _take(_TEXT_KEYS)
    if text is not None:
        if isinstance(text, (list, tuple)):
            text = "".join(str(t) for t in text)
        out["text"] = str(text)

    # --- key ---------------------------------------------------------------
    k_key, key_val = _first(raw, _KEY_KEYS)
    if k_key and not (k_key == "press" and isinstance(raw.get(k_key), bool)):
        consumed.add(k_key)
        if isinstance(key_val, (list, tuple)):
            key_val = "+".join(str(x) for x in key_val)
        out["key"] = str(key_val).strip()
    elif k_key == "press" and raw.get("press") is True:
        consumed.add(k_key)
        out.setdefault("key", "Enter")

    # --- tab index ---------------------------------------------------------
    _, tab_val = _take(_TAB_KEYS)
    if tab_val is not None:
        out["tab_index"] = max(0, _to_int(tab_val, 0))

    _, mode_val = _take(_MODE_KEYS)
    if mode_val is not None:
        out["mode"] = str(mode_val).strip().lower()

    _, tor_val = _take(_TOR_KEYS)
    if tor_val is not None:
        out["use_tor"] = _to_bool(tor_val)

    _, circ_val = _take(_CIRCUIT_KEYS)
    if circ_val is not None:
        out["new_circuit"] = _to_bool(circ_val)

    h_key, h_val = _take(_HEADLESS_KEYS)
    if h_key is not None:
        out["headless"] = _to_bool(h_val)
    elif "visible" in raw and not _is_blank(raw["visible"]):
        consumed.add("visible")
        out["headless"] = not _to_bool(raw["visible"])
    elif "show" in raw and not _is_blank(raw["show"]):
        consumed.add("show")
        out["headless"] = not _to_bool(raw["show"])

    # --- wait --------------------------------------------------------------
    _, wms = _take(_WAIT_MS_KEYS)
    if wms is not None:
        out["wait_ms"] = max(0, _to_int(wms, 1200))
    else:
        ws_key, ws_val = _first(raw, _WAIT_S_KEYS)
        if ws_key is not None and not isinstance(ws_val, bool):
            consumed.add(ws_key)
            num = _to_float(ws_val)
            if num is not None:
                # Values above 120 are almost certainly already milliseconds.
                out["wait_ms"] = int(num if num > 120 else num * 1000)

    _, mc_val = _take(_MAX_CHARS_KEYS)
    if mc_val is not None:
        out["max_chars"] = _to_int(mc_val, 16000)

    _, path_val = _take(_PATH_KEYS)
    if path_val is not None:
        out["path"] = str(path_val).strip()

    s_key, s_val = _first(raw, _SUBMIT_KEYS)
    if s_key is not None:
        consumed.add(s_key)
        out["submit"] = _to_bool(s_val)

    # --- coordinates -------------------------------------------------------
    x_val = _to_float(raw.get("x")) if "x" in raw else None
    y_val = _to_float(raw.get("y")) if "y" in raw else None
    consumed.update(k for k in ("x", "y") if k in raw)
    for ck in ("coords", "coordinates", "position", "point", "xy", "at"):
        if (x_val is None or y_val is None) and ck in raw and not _is_blank(raw[ck]):
            cv = raw[ck]
            consumed.add(ck)
            if isinstance(cv, dict):
                x_val = _to_float(cv.get("x", cv.get("left")))
                y_val = _to_float(cv.get("y", cv.get("top")))
            elif isinstance(cv, (list, tuple)) and len(cv) >= 2:
                x_val, y_val = _to_float(cv[0]), _to_float(cv[1])
            elif isinstance(cv, str):
                nums = re.findall(r"-?\d+(?:\.\d+)?", cv)
                if len(nums) >= 2:
                    x_val, y_val = float(nums[0]), float(nums[1])
    if x_val is not None and y_val is not None:
        out["x"], out["y"] = x_val, y_val

    # --- scroll ------------------------------------------------------------
    _, dir_val = _take(_DIRECTION_KEYS)
    if dir_val is not None:
        out["direction"] = str(dir_val).strip().lower()
    _, amt_val = _take(_AMOUNT_KEYS)
    if amt_val is not None:
        amt = _to_int(amt_val, 600)
        if amt < 0 and "direction" not in out:
            out["direction"] = "up"
        out["amount"] = abs(amt)

    # --- select option -----------------------------------------------------
    _, opt_val = _take(_OPTION_KEYS)
    if opt_val is not None:
        if isinstance(opt_val, (list, tuple)):
            opt_val = opt_val[0] if opt_val else ""
        out["option"] = str(opt_val)

    # --- steps (recursive) -------------------------------------------------
    _, steps_val = _take(_STEPS_KEYS)
    if isinstance(steps_val, str):
        try:
            steps_val = json.loads(steps_val)
        except Exception:
            steps_val = None
    if isinstance(steps_val, (list, tuple)):
        out["steps"] = [normalize_puppeteer_call(s) for s in steps_val if isinstance(s, dict)]

    # --- ref / index -------------------------------------------------------
    ref: Optional[str] = None
    for rk in _REF_KEYS:
        if rk in raw and not _is_blank(raw[rk]):
            consumed.add(rk)
            ref = _ref_from_value(raw[rk])
            if ref is not None:
                break
    if ref is None and "index" in raw and not _is_blank(raw["index"]):
        consumed.add("index")
        if act in _INDEXABLE_ACTIONS:
            ref = _ref_from_value(raw["index"])
        elif act in _TAB_ACTIONS and "tab_index" not in out:
            out["tab_index"] = max(0, _to_int(raw["index"], 0))

    # --- selector ----------------------------------------------------------
    selector = ""
    sel_source = ""

    # Mouse-button semantics: button="left"|"right"|"middle" is not a selector.
    btn = raw.get("button")
    if isinstance(btn, str) and btn.strip().lower() in ("left", "right", "middle"):
        consumed.add("button")
        if btn.strip().lower() == "right" and act == "click":
            act = out["action"] = "right_click"
        raw = {k: v for k, v in raw.items() if k != "button"}

    role_val = raw.get("role")
    if isinstance(role_val, str) and role_val.strip():
        consumed.add("role")
        role_name = ""
        for nk in ("name", "label", "aria_label", "title", "link_text"):
            if nk in raw and isinstance(raw[nk], str) and raw[nk].strip():
                role_name = raw[nk].strip()
                consumed.add(nk)
                break
        if role_name:
            selector = 'role=%s[name="%s"]' % (role_val.strip().lower(), role_name.replace('"', '\\"'))
        else:
            selector = "role=%s" % role_val.strip().lower()
        sel_source = "role"

    if not selector:
        for sk in _SELECTOR_KEYS:
            if sk == "role" or sk not in raw or _is_blank(raw[sk]):
                continue
            sv_raw = raw[sk]
            consumed.add(sk)
            if isinstance(sv_raw, bool):
                continue
            sv = str(sv_raw).strip()
            sel_source = sk
            if sk in ("selector", "css", "locator", "element", "target", "target_selector", "input_selector", "control", "field", "uid"):
                rr = _ref_from_value(sv_raw) if sk in ("uid", "element", "control") or sv.startswith("@") or sv.lower().startswith(("ref", "[ref")) else None
                if rr is not None:
                    ref = ref or rr
                    selector = ""
                else:
                    selector = sv
            elif sk == "xpath":
                selector = sv if sv.startswith(("xpath=", "//", "(")) else "xpath=" + sv
            elif sk == "id":
                rr = _ref_from_value(sv_raw)
                if rr is not None and isinstance(sv_raw, int):
                    ref = ref or rr
                elif sv.startswith(("#", "[", ".")):
                    selector = sv
                elif re.match(r"^[A-Za-z_][\w-]*$", sv):
                    selector = "#" + sv
                else:
                    selector = _css_attr("id", sv)
            elif sk == "name":
                selector = sv if sv.startswith(("[", "#", ".")) else _css_attr("name", sv)
            elif sk == "placeholder":
                selector = sv if sv.startswith("[") else _css_attr("placeholder", sv)
            elif sk == "aria_label":
                selector = _css_attr("aria-label", sv)
            elif sk == "title":
                selector = _css_attr("title", sv)
            else:
                # button / label / link_text / query: keep as plain text (semantic fallbacks resolve it)
                selector = sv
            if selector or ref is not None:
                break

    # `selector="@3"` / `selector="ref=3"` -> canonical ref form
    if selector:
        rr = _ref_from_value(selector) if (selector.startswith("@") or selector.lower().startswith(("ref", "[ref"))) else None
        if rr is not None:
            ref = rr
            selector = ""

    if ref is not None:
        out["ref"] = ref
        if not selector:
            selector = "@" + ref

    text_now = str(out.get("text", ""))

    # Fill/type with `query="laptops"` and no text: the query is the text to type.
    if act in ("fill", "type") and not text_now and sel_source == "query" and ref is None:
        out["text"] = selector
        text_now = selector
        selector = ""

    # CRITICAL: pointer actions with only `text` -> promote text to selector.
    if act in _POINTER_ACTIONS and not selector and text_now.strip() and not ("x" in out and "y" in out):
        selector = text_now.strip()

    # CRITICAL: fill/type with no selector -> auto-target the primary input.
    if act in ("fill", "type") and not selector:
        selector = AUTO_PRIMARY_INPUT

    # select: `value` arrives as text -> it is the option
    if act == "select" and "option" not in out and text_now:
        out["option"] = text_now

    if selector:
        out["selector"] = selector

    extra = {k: v for k, v in raw.items() if k not in consumed and k not in out}
    if extra:
        out["extra"] = extra
    return out


# ---------------------------------------------------------------------------
# 2. Local browser discovery
# ---------------------------------------------------------------------------

_BROWSER_CATALOG: List[Dict[str, Any]] = [
    {
        "name": "Google Chrome",
        "id": "chrome",
        "family": "chromium",
        "binaries": ["/opt/google/chrome/chrome", "google-chrome", "google-chrome-stable"],
        "profile": "~/.config/google-chrome",
        "proc_markers": ["/opt/google/chrome/chrome", "google-chrome"],
    },
    {
        "name": "Chromium",
        "id": "chromium",
        "family": "chromium",
        "binaries": ["/usr/bin/chromium", "chromium", "chromium-browser", "/usr/lib/chromium/chromium"],
        "profile": "~/.config/chromium",
        "proc_markers": ["/usr/lib/chromium/chromium", "/usr/bin/chromium", "chromium-browser", "/snap/chromium"],
    },
    {
        "name": "Brave",
        "id": "brave",
        "family": "chromium",
        "binaries": ["brave-browser", "brave", "/opt/brave.com/brave/brave"],
        "profile": "~/.config/BraveSoftware/Brave-Browser",
        "proc_markers": ["/opt/brave.com/brave", "brave-browser"],
    },
    {
        "name": "Microsoft Edge",
        "id": "edge",
        "family": "chromium",
        "binaries": ["microsoft-edge", "microsoft-edge-stable", "/opt/microsoft/msedge/msedge"],
        "profile": "~/.config/microsoft-edge",
        "proc_markers": ["/opt/microsoft/msedge", "microsoft-edge"],
    },
    {
        "name": "Firefox",
        "id": "firefox",
        "family": "firefox",
        "binaries": ["firefox", "firefox-esr", "/usr/lib/firefox/firefox", "/usr/lib/firefox-esr/firefox-esr"],
        "profile": "~/.mozilla/firefox",
        "proc_markers": ["/usr/lib/firefox", "/usr/lib/firefox-esr", "/snap/firefox", "firefox"],
    },
]

_DEBUG_PORT_RE = re.compile(r"--remote-debugging-port[=\s](\d+)")


def _list_processes() -> List[Tuple[int, str]]:
    procs: List[Tuple[int, str]] = []
    try:
        res = subprocess.run(
            ["ps", "-eo", "pid,args"], capture_output=True, text=True, timeout=5, check=False
        )
        for line in (res.stdout or "").splitlines()[1:]:
            line = line.strip()
            if not line:
                continue
            parts = line.split(None, 1)
            if len(parts) == 2 and parts[0].isdigit():
                procs.append((int(parts[0]), parts[1]))
    except Exception:
        pass
    return procs


def _profile_mtime(profile: Path) -> Optional[float]:
    if not profile.exists():
        return None
    best = 0.0
    try:
        best = profile.stat().st_mtime
        for sub in ("Default", "Default/Sessions", "Local State"):
            p = profile / sub
            if p.exists():
                best = max(best, p.stat().st_mtime)
        if profile.name == "firefox" or ".mozilla" in str(profile):
            for child in profile.iterdir():
                if child.is_dir():
                    best = max(best, child.stat().st_mtime)
    except Exception:
        pass
    return best or None


def discover_all_operator_browsers() -> List[Dict[str, Any]]:
    """Scan installed and running local browsers (Chrome, Chromium, Brave, Edge, Firefox)."""
    procs = _list_processes()
    results: List[Dict[str, Any]] = []
    for entry in _BROWSER_CATALOG:
        binary_path = ""
        for b in entry["binaries"]:
            if os.path.isabs(b):
                if os.path.isfile(b) and os.access(b, os.X_OK):
                    binary_path = b
                    break
            else:
                found = shutil.which(b)
                if found:
                    binary_path = found
                    break

        profile = Path(os.path.expanduser(entry["profile"]))
        prof_exists = profile.exists()

        running: List[Dict[str, Any]] = []
        for pid, args in procs:
            head = args.split(" --", 1)[0]
            if not any(m in head for m in entry["proc_markers"]):
                continue
            if entry["id"] == "chrome" and "chromium" in head:
                continue
            # Skip helper subprocesses (renderer, gpu, utility ...)
            if "--type=" in args:
                continue
            m = _DEBUG_PORT_RE.search(args)
            ud = re.search(r"--user-data-dir[=\s](\S+)", args)
            running.append({
                "pid": pid,
                "remote_debugging": bool(m) or "--remote-debugging-pipe" in args,
                "remote_debugging_port": int(m.group(1)) if m else None,
                "user_data_dir": ud.group(1) if ud else "",
                "headless": "--headless" in args,
            })

        if not (binary_path or prof_exists or running):
            continue

        mtime = _profile_mtime(profile) if prof_exists else None
        results.append({
            "name": entry["name"],
            "id": entry["id"],
            "family": entry["family"],
            "installed": bool(binary_path),
            "binary": binary_path,
            "profile_dir": str(profile),
            "profile_exists": prof_exists,
            "profile_mtime": mtime,
            "profile_age_s": round(time.time() - mtime, 1) if mtime else None,
            "running": bool(running),
            "pids": [r["pid"] for r in running],
            "processes": running,
            "remote_debugging": any(r["remote_debugging"] for r in running),
            "remote_debugging_ports": sorted({r["remote_debugging_port"] for r in running if r["remote_debugging_port"]}),
        })

    # Most relevant first: running with debugging, running, most recently used profile.
    results.sort(key=lambda r: (
        not r["remote_debugging"],
        not r["running"],
        -(r["profile_mtime"] or 0.0),
    ))
    return results


# ---------------------------------------------------------------------------
# 3. SNSS session URL extraction (pure Python)
# ---------------------------------------------------------------------------

_SNSS_URL_RE = re.compile(rb"https?://[^\x00-\x20\"'<>\\]{4,400}")

_SNSS_NOISE_PREFIXES = (
    "chrome-extension://", "devtools://", "chrome://", "edge://", "brave://", "about:",
)
_SNSS_NOISE_HOSTS = (
    "fonts.googleapis.com", "fonts.gstatic.com", "www.gstatic.com", "ssl.gstatic.com",
    "gstatic.com", "www.google-analytics.com", "google-analytics.com", "www.googletagmanager.com",
    "googletagmanager.com", "clients1.google.com", "clients2.google.com", "clients4.google.com",
    "update.googleapis.com", "safebrowsing.googleapis.com", "content-autofill.googleapis.com",
    "optimizationguide-pa.googleapis.com", "accounts.google.com/ListAccounts",
    "play.google.com/log", "ogs.google.com", "apis.google.com", "lh3.googleusercontent.com",
    "stats.g.doubleclick.net", "metrics.", "beacons.", "csp.withgoogle.com",
)
_SNSS_NOISE_SUFFIXES = (".woff", ".woff2", ".ttf", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg", ".css", ".js", ".webp")


def _clean_snss_url(url: str) -> str:
    # SNSS stores length-prefixed strings; trailing bytes may bleed in.
    url = url.rstrip(".,;)]}")
    # Cut at the first non-printable / non-ascii artefact that slipped through decoding.
    url = re.split(r"[^\x21-\x7e]", url, maxsplit=1)[0]
    return url


def _is_noise_url(url: str) -> bool:
    low = url.lower()
    if low.startswith(_SNSS_NOISE_PREFIXES):
        return True
    host_path = low.split("://", 1)[-1]
    if any(host_path.startswith(h) for h in _SNSS_NOISE_HOSTS):
        return True
    path_only = host_path.split("?", 1)[0].split("#", 1)[0]
    if path_only.endswith(_SNSS_NOISE_SUFFIXES):
        return True
    host = host_path.split("/", 1)[0]
    if not host or "." not in host and not host.startswith(("localhost", "127.")):
        return True
    return False


def extract_snss_session_urls(profile_dir: Path, max_urls: int = 25) -> List[str]:
    """Return recently active tab URLs from a Chromium profile's SNSS session files (newest first)."""
    base = Path(os.path.expanduser(str(profile_dir)))
    candidates: List[Path] = []
    for sess_dir in (base / "Default" / "Sessions", base / "Sessions"):
        if not sess_dir.is_dir():
            continue
        for pattern in ("Tabs_*", "Session_*"):
            candidates.extend(p for p in sess_dir.glob(pattern) if p.is_file())
    # Legacy layout (older Chromium builds)
    for legacy in ("Current Tabs", "Current Session", "Last Tabs", "Last Session"):
        lp = base / "Default" / legacy
        if lp.is_file():
            candidates.append(lp)

    def _mtime(p: Path) -> float:
        try:
            return p.stat().st_mtime
        except Exception:
            return 0.0

    candidates = sorted(set(candidates), key=_mtime, reverse=True)

    seen: set = set()
    urls: List[str] = []
    limit = max(1, int(max_urls or 25))
    for fpath in candidates:
        try:
            blob = fpath.read_bytes()
        except Exception:
            continue
        # Later records in a file are more recent -> walk matches from the end.
        matches = [m.group(0) for m in _SNSS_URL_RE.finditer(blob)]
        for raw_url in reversed(matches):
            try:
                url = _clean_snss_url(raw_url.decode("utf-8", "ignore"))
            except Exception:
                continue
            if len(url) < 10 or _is_noise_url(url) or url in seen:
                continue
            seen.add(url)
            urls.append(url)
            if len(urls) >= limit:
                return urls
    return urls


# ---------------------------------------------------------------------------
# 4. Smart element resolution + interaction
# ---------------------------------------------------------------------------

_HTML_TAGS = frozenset(
    "a abbr address area article aside audio b body br button canvas caption code col dd details "
    "dialog div dl dt em fieldset figure footer form h1 h2 h3 h4 h5 h6 header hr html i iframe img "
    "input label legend li main nav ol optgroup option output p picture pre section select small "
    "span strong summary table tbody td textarea tfoot th thead tr u ul video".split()
)

_ENGINE_PREFIXES = ("css=", "xpath=", "text=", "role=", "id=", "data-testid=", "internal:", "//", "(//")

_FAST_TIMEOUT = 10000
_FALLBACK_TIMEOUT = 2500


def _looks_like_css(sel: str) -> bool:
    s = sel.strip()
    if not s:
        return False
    if s.startswith(_ENGINE_PREFIXES):
        return True
    if s[0] in "#.[*:>" or any(ch in s for ch in "[]#>=:()"):
        return True
    if re.match(r"^[a-z][a-z0-9-]*(\.[\w-]+)+$", s, re.IGNORECASE):
        return True
    words = s.split()
    return all(re.match(r"^[a-z][a-z0-9]*$", w) and w.lower() in _HTML_TAGS for w in words)


def _js_str(val: Any) -> str:
    return json.dumps("" if val is None else str(val), ensure_ascii=False)


def _ok(act: str, selector: str, strategy: str, attempts: List[str], **extra: Any) -> Dict[str, Any]:
    res: Dict[str, Any] = {"success": True, "action": act, "selector": selector, "strategy": strategy}
    if attempts:
        res["attempts"] = attempts
    res.update(extra)
    return res


def _fail(act: str, selector: str, error: str, attempts: List[str]) -> Dict[str, Any]:
    return {"success": False, "action": act, "selector": selector, "error": error, "attempts": attempts}


def _short_err(exc: BaseException) -> str:
    msg = str(exc).strip().splitlines()[0] if str(exc).strip() else type(exc).__name__
    return msg[:160]


def _wait(page: Any, ms: int) -> None:
    if ms <= 0:
        return
    if hasattr(page, "wait_for_timeout"):
        try:
            page.wait_for_timeout(ms)
            return
        except Exception:
            pass
    time.sleep(min(ms, 15000) / 1000.0)


def _js_eval(page: Any, code: str) -> Any:
    if not hasattr(page, "evaluate"):
        raise RuntimeError("page has no evaluate()")
    return page.evaluate(code)


def _js_result_ok(res: Any) -> bool:
    if isinstance(res, dict):
        return bool(res.get("ok"))
    return bool(res)


# JS helpers ---------------------------------------------------------------

_JS_VISIBLE = (
    "function __vis(el){if(!el)return false;var r=el.getBoundingClientRect();"
    "var st=window.getComputedStyle(el);return r.width>0&&r.height>0&&st.visibility!=='hidden'"
    "&&st.display!=='none'&&!el.disabled;}"
)

_JS_SET_VALUE = (
    "function __setv(el,val){el.focus();"
    "if(el.isContentEditable){el.innerText=val;el.textContent=val;"
    "try{el.dispatchEvent(new InputEvent('input',{bubbles:true,data:val,inputType:'insertText'}));}"
    "catch(e){el.dispatchEvent(new Event('input',{bubbles:true}));}}"
    "else{var proto=el.tagName==='TEXTAREA'?HTMLTextAreaElement.prototype:HTMLInputElement.prototype;"
    "var d=Object.getOwnPropertyDescriptor(proto,'value');if(d&&d.set){d.set.call(el,val);}else{el.value=val;}"
    "el.dispatchEvent(new Event('input',{bubbles:true}));}"
    "el.dispatchEvent(new Event('change',{bubbles:true}));}"
    "function __enter(el){['keydown','keypress','keyup'].forEach(function(t){"
    "el.dispatchEvent(new KeyboardEvent(t,{key:'Enter',code:'Enter',keyCode:13,which:13,bubbles:true}));});"
    "if(el.form){try{if(el.form.requestSubmit){el.form.requestSubmit();}else{el.form.submit();}}catch(e){}}}"
)


def _js_auto_fill(text: str, submit: bool) -> str:
    return (
        "(function(){" + _JS_VISIBLE + _JS_SET_VALUE +
        "var val=" + _js_str(text) + ";var el=document.activeElement;"
        "var okTag=function(e){return e&&(e.isContentEditable||e.tagName==='TEXTAREA'||"
        "(e.tagName==='INPUT'&&['search','text','email','url','tel','password',''].indexOf((e.getAttribute('type')||'').toLowerCase())>=0));};"
        "if(!okTag(el)||!__vis(el)){el=null;var list=document.querySelectorAll(" + _js_str(PRIMARY_INPUT_CSS) + ");"
        "for(var i=0;i<list.length;i++){if(__vis(list[i])){el=list[i];break;}}}"
        "if(!el)return {ok:false,reason:'no visible input'};__setv(el,val);"
        "if(" + ("true" if submit else "false") + ")__enter(el);"
        "return {ok:true,tag:el.tagName.toLowerCase(),id:el.id||'',name:el.getAttribute('name')||''};})()"
    )


def _js_fuzzy(op: str, needle: str, text: str = "", submit: bool = False) -> str:
    """Fuzzy text/attribute match over interactive elements, then click / fill / hover."""
    return (
        "(function(){" + _JS_VISIBLE + _JS_SET_VALUE +
        "var n=" + _js_str(needle) + ".trim().toLowerCase();var op=" + _js_str(op) + ";var val=" + _js_str(text) + ";"
        "if(!n)return {ok:false,reason:'empty needle'};"
        "var sel=op==='fill'?" + _js_str(PRIMARY_INPUT_CSS + ", select") + ":" + _js_str(INTERACTIVE_CSS + ", label, summary, [onclick], [tabindex]") + ";"
        "var els=Array.prototype.slice.call(document.querySelectorAll(sel));"
        "var attrs=['aria-label','placeholder','title','name','id','value','alt','data-testid','href'];"
        "var best=null,score=0;"
        "els.forEach(function(el){if(!__vis(el))return;var cands=[(el.innerText||el.textContent||'')];"
        "attrs.forEach(function(a){var v=el.getAttribute(a);if(v)cands.push(v);});"
        "if(el.labels){for(var j=0;j<el.labels.length;j++){cands.push(el.labels[j].innerText||'');}}"
        "cands.forEach(function(c){c=String(c).trim().toLowerCase();if(!c)return;var s=0;"
        "if(c===n)s=100;else if(c.indexOf(n)===0)s=70;else if(c.indexOf(n)>=0)s=50;"
        "else if(n.indexOf(c)>=0&&c.length>2)s=30;if(s>score){score=s;best=el;}});});"
        "if(!best)return {ok:false,reason:'no fuzzy match'};"
        "if(best.tagName==='LABEL'&&best.control&&op==='fill')best=best.control;"
        "best.scrollIntoView({block:'center'});"
        "if(op==='fill'){__setv(best,val);if(" + ("true" if submit else "false") + ")__enter(best);}"
        "else if(op==='hover'){best.dispatchEvent(new MouseEvent('mouseover',{bubbles:true}));"
        "best.dispatchEvent(new MouseEvent('mouseenter',{bubbles:true}));}"
        "else if(op==='double_click'){best.click();best.click();best.dispatchEvent(new MouseEvent('dblclick',{bubbles:true}));}"
        "else if(op==='right_click'){best.dispatchEvent(new MouseEvent('contextmenu',{bubbles:true,button:2}));}"
        "else{best.click();}"
        "return {ok:true,score:score,tag:best.tagName.toLowerCase(),text:(best.innerText||best.value||'').slice(0,80)};})()"
    )


def _js_index(op: str, idx: int, text: str = "", submit: bool = False) -> str:
    return (
        "(function(){" + _JS_SET_VALUE +
        "var els=document.querySelectorAll(" + _js_str(INTERACTIVE_CSS) + ");var el=els[" + str(int(idx)) + "];"
        "if(!el)return {ok:false,reason:'index out of range',count:els.length};"
        "el.scrollIntoView({block:'center'});var op=" + _js_str(op) + ";"
        "if(op==='fill'){__setv(el," + _js_str(text) + ");if(" + ("true" if submit else "false") + ")__enter(el);}"
        "else if(op==='hover'){el.dispatchEvent(new MouseEvent('mouseover',{bubbles:true}));}"
        "else if(op==='right_click'){el.dispatchEvent(new MouseEvent('contextmenu',{bubbles:true,button:2}));}"
        "else if(op==='focus'){el.focus();}"
        "else{el.click();if(op==='double_click'){el.click();el.dispatchEvent(new MouseEvent('dblclick',{bubbles:true}));}}"
        "return {ok:true,tag:el.tagName.toLowerCase(),count:els.length};})()"
    )


# Locator strategies -------------------------------------------------------

LocatorFactory = Callable[[], Any]


def _parse_ref(selector: str) -> Optional[int]:
    s = selector.strip()
    if s.isdigit():
        return int(s)
    m = _REF_PATTERN.match(s)
    if m and (s.startswith("@") or s.lower().startswith(("ref", "[ref"))):
        return int(m.group(1))
    return None


def _first_visible(loc: Any, max_scan: int = 12, require_match: bool = True) -> Any:
    """Return the first visible match of a locator (falls back to ``.first``)."""
    try:
        count = loc.count()
        if require_match and isinstance(count, int) and count == 0:
            raise LookupError("0 matching DOM elements")
        for i in range(min(count, max_scan)):
            cand = loc.nth(i)
            try:
                if cand.is_visible():
                    return cand
            except Exception:
                continue
    except LookupError:
        raise
    except Exception:
        pass
    return loc.first


def _semantic_factories(page: Any, selector: str, for_input: bool) -> List[Tuple[str, LocatorFactory]]:
    s = selector.strip()
    out: List[Tuple[str, LocatorFactory]] = []
    if for_input:
        if hasattr(page, "get_by_placeholder"):
            out.append(("placeholder", lambda: _first_visible(page.get_by_placeholder(s))))
        if hasattr(page, "get_by_label"):
            out.append(("label", lambda: _first_visible(page.get_by_label(s))))
        if hasattr(page, "get_by_role"):
            for role in ("textbox", "searchbox", "combobox"):
                out.append(("role:" + role, (lambda r=role: _first_visible(page.get_by_role(r, name=s)))))
    else:
        if hasattr(page, "get_by_role"):
            for role in ("button", "link", "menuitem", "tab", "checkbox", "option"):
                out.append(("role:" + role, (lambda r=role: _first_visible(page.get_by_role(r, name=s)))))
        if hasattr(page, "get_by_label"):
            out.append(("label", lambda: _first_visible(page.get_by_label(s))))
        if hasattr(page, "get_by_text"):
            out.append(("text:exact", lambda: _first_visible(page.get_by_text(s, exact=True))))
            out.append(("text", lambda: _first_visible(page.get_by_text(s))))
        if hasattr(page, "get_by_title"):
            out.append(("title", lambda: _first_visible(page.get_by_title(s))))
        if hasattr(page, "get_by_placeholder"):
            out.append(("placeholder", lambda: _first_visible(page.get_by_placeholder(s))))
    return out


def _fill_locator(page: Any, loc: Any, text: str, timeout: int) -> str:
    """Fill a locator; for contenteditable / custom widgets fall back to keyboard insertion."""
    try:
        loc.fill(text, timeout=timeout)
        return "fill"
    except Exception as exc_fill:
        try:
            loc.click(timeout=timeout)
        except Exception:
            raise exc_fill
        kb = getattr(page, "keyboard", None)
        if kb is not None:
            try:
                kb.press("Control+A")
                kb.press("Delete")
            except Exception:
                pass
            if hasattr(kb, "insert_text"):
                kb.insert_text(text)
                return "keyboard.insert_text"
            if hasattr(kb, "type"):
                kb.type(text)
                return "keyboard.type"
        if hasattr(loc, "evaluate"):
            loc.evaluate(
                "(el, v) => { el.focus(); if (el.isContentEditable) { el.innerText = v; el.textContent = v; } "
                "else { el.value = v; } "
                "try { el.dispatchEvent(new InputEvent('input', {bubbles: true, data: v, inputType: 'insertText'})); } "
                "catch (e) { el.dispatchEvent(new Event('input', {bubbles: true})); } "
                "el.dispatchEvent(new Event('change', {bubbles: true})); }",
                text,
            )
            return "js.value"
        raise exc_fill


def _press_enter(page: Any, loc: Any = None) -> None:
    if loc is not None:
        try:
            loc.press("Enter", timeout=5000)
            return
        except Exception:
            pass
    kb = getattr(page, "keyboard", None)
    if kb is not None:
        kb.press("Enter")


def _apply_pointer(loc: Any, act: str, timeout: int) -> None:
    if act == "double_click":
        loc.dblclick(timeout=timeout)
    elif act == "right_click":
        loc.click(button="right", timeout=timeout)
    elif act == "hover":
        loc.hover(timeout=timeout)
    else:
        loc.click(timeout=timeout)


def _apply_select(loc: Any, option: str, timeout: int) -> Any:
    try:
        return loc.select_option(option, timeout=timeout)
    except Exception:
        return loc.select_option(label=option, timeout=timeout)


def smart_resolve_and_interact(
    page: Any,
    action: str,
    selector: str = "",
    text: str = "",
    key: str = "",
    submit: bool = False,
    x: Optional[float] = None,
    y: Optional[float] = None,
    option: str = "",
    direction: str = "down",
    amount: int = 600,
    wait_ms: int = 1000,
) -> Dict[str, Any]:
    """Resolve an element with layered strategies and perform ``action`` on it."""
    act = _canon_action(action) or "click"
    sel = str(selector or "").strip()
    val = "" if text is None else str(text)
    submit = _to_bool(submit)
    attempts: List[str] = []
    has_locator = hasattr(page, "locator")

    # ---- navigation / timing actions ---------------------------------------
    if act in ("back", "forward", "reload"):
        meth = {"back": "go_back", "forward": "go_forward", "reload": "reload"}[act]
        try:
            if hasattr(page, meth):
                getattr(page, meth)(timeout=15000)
                return _ok(act, sel, meth, attempts)
            attempts.append(meth + ": unavailable")
        except Exception as exc:
            attempts.append("%s: %s" % (meth, _short_err(exc)))
        js = {"back": "history.back()", "forward": "history.forward()", "reload": "location.reload()"}[act]
        try:
            _js_eval(page, "(function(){" + js + ";return true;})()")
            return _ok(act, sel, "js:" + js, attempts)
        except Exception as exc:
            attempts.append("js: " + _short_err(exc))
            return _fail(act, sel, "Could not perform '%s'." % act, attempts)

    if act == "wait":
        ms = max(0, min(_to_int(wait_ms, 1000), 60000))
        if sel and sel != AUTO_PRIMARY_INPUT and hasattr(page, "wait_for_selector"):
            try:
                page.wait_for_selector(sel, timeout=max(ms, 1000))
                return _ok(act, sel, "wait_for_selector", attempts, waited_ms=ms)
            except Exception as exc:
                attempts.append("wait_for_selector: " + _short_err(exc))
                return _fail(act, sel, "Timed out waiting for selector %r." % sel, attempts)
        _wait(page, ms)
        return _ok(act, sel, "wait_for_timeout", attempts, waited_ms=ms)

    if act == "scroll":
        d = str(direction or "down").strip().lower()
        amt = abs(_to_int(amount, 600)) or 600
        if sel and sel != AUTO_PRIMARY_INPUT and has_locator and d not in ("top", "bottom"):
            try:
                page.locator(sel).first.scroll_into_view_if_needed(timeout=_FALLBACK_TIMEOUT * 2)
                return _ok(act, sel, "scroll_into_view", attempts)
            except Exception as exc:
                attempts.append("scroll_into_view: " + _short_err(exc))
        if d in ("top", "bottom"):
            js = "window.scrollTo(0, %s)" % ("0" if d == "top" else "document.body.scrollHeight")
            try:
                _js_eval(page, "(function(){" + js + ";return true;})()")
                return _ok(act, sel, "js:scrollTo", attempts, direction=d)
            except Exception as exc:
                attempts.append("js:scrollTo: " + _short_err(exc))
                return _fail(act, sel, "Scroll failed.", attempts)
        dx, dy = 0, 0
        if d in ("up", "north"):
            dy = -amt
        elif d in ("left", "west"):
            dx = -amt
        elif d in ("right", "east"):
            dx = amt
        else:
            dy = amt
        mouse = getattr(page, "mouse", None)
        if mouse is not None and hasattr(mouse, "wheel"):
            try:
                mouse.wheel(dx, dy)
                return _ok(act, sel, "mouse.wheel", attempts, dx=dx, dy=dy)
            except Exception as exc:
                attempts.append("mouse.wheel: " + _short_err(exc))
        try:
            _js_eval(page, "(function(){window.scrollBy(%d, %d);return true;})()" % (dx, dy))
            return _ok(act, sel, "js:scrollBy", attempts, dx=dx, dy=dy)
        except Exception as exc:
            attempts.append("js:scrollBy: " + _short_err(exc))
            return _fail(act, sel, "Scroll failed.", attempts)

    # ---- coordinate pointer actions ------------------------------------------
    if act in _POINTER_ACTIONS and x is not None and y is not None:
        fx, fy = float(x), float(y)
        mouse = getattr(page, "mouse", None)
        if mouse is not None:
            try:
                if act == "double_click":
                    mouse.dblclick(fx, fy)
                elif act == "right_click":
                    mouse.click(fx, fy, button="right")
                elif act == "hover":
                    mouse.move(fx, fy)
                else:
                    mouse.click(fx, fy)
                return _ok(act, sel, "mouse@%g,%g" % (fx, fy), attempts, x=fx, y=fy)
            except Exception as exc:
                attempts.append("mouse: " + _short_err(exc))
        try:
            res = _js_eval(
                page,
                "(function(){var el=document.elementFromPoint(%f,%f);if(!el)return {ok:false};"
                "el.click();return {ok:true,tag:el.tagName.toLowerCase()};})()" % (fx, fy),
            )
            if _js_result_ok(res):
                return _ok(act, sel, "js:elementFromPoint", attempts, x=fx, y=fy)
        except Exception as exc:
            attempts.append("js:elementFromPoint: " + _short_err(exc))
        return _fail(act, sel, "Coordinate %s failed at (%g, %g)." % (act, fx, fy), attempts)

    # ---- keyboard press ------------------------------------------------------
    if act == "press":
        k = str(key or val or "Enter").strip()
        if sel and sel != AUTO_PRIMARY_INPUT and has_locator:
            ref_idx = _parse_ref(sel)
            try:
                loc = page.locator(INTERACTIVE_CSS).nth(ref_idx) if ref_idx is not None else page.locator(sel).first
                loc.press(k, timeout=8000)
                return _ok(act, sel, "locator.press", attempts, key=k)
            except Exception as exc:
                attempts.append("locator.press: " + _short_err(exc))
        kb = getattr(page, "keyboard", None)
        if kb is not None:
            try:
                kb.press(k)
                return _ok(act, sel, "keyboard.press", attempts, key=k)
            except Exception as exc:
                attempts.append("keyboard.press: " + _short_err(exc))
        return _fail(act, sel, "Could not press key %r." % k, attempts)

    if act not in _POINTER_ACTIONS + ("fill", "type", "clear", "select"):
        return _fail(act, sel, "Unsupported action %r for smart_resolve_and_interact." % act, attempts)

    is_input_op = act in ("fill", "type", "clear")
    if act == "clear":
        val = ""
    if act == "select":
        option = str(option or val or "").strip()
        if not option:
            return _fail(act, sel, "Missing 'option' for select.", attempts)

    if not sel:
        if is_input_op:
            sel = AUTO_PRIMARY_INPUT
        else:
            return _fail(act, sel, "Missing 'selector' (or x/y coordinates) for '%s'." % act, attempts)

    def _perform(loc: Any, timeout: int) -> str:
        if is_input_op:
            how = _fill_locator(page, loc, val, timeout)
            if submit:
                _press_enter(page, loc)
            return how
        if act == "select":
            _apply_select(loc, option, timeout)
            return "select_option"
        _apply_pointer(loc, act, timeout)
        return act

    def _run_factories(factories: List[Tuple[str, LocatorFactory]], timeout: int) -> Optional[Dict[str, Any]]:
        for name, factory in factories:
            try:
                loc = factory()
                how = _perform(loc, timeout)
                return _ok(act, sel, "%s/%s" % (name, how), attempts, submitted=submit if is_input_op else None)
            except Exception as exc:
                attempts.append("%s: %s" % (name, _short_err(exc)))
        return None

    # ---- auto primary input --------------------------------------------------
    if sel == AUTO_PRIMARY_INPUT:
        if has_locator:
            res = _run_factories([
                ("focused_input", lambda: _first_visible(page.locator(FOCUSED_INPUT_CSS))),
                ("primary_input", lambda: _first_visible(page.locator(PRIMARY_INPUT_CSS))),
            ], _FALLBACK_TIMEOUT)
            if res:
                return res
        if act == "select":
            return _fail(act, sel, "No selector for select.", attempts)
        try:
            jres = _js_eval(page, _js_auto_fill(val, submit))
            if _js_result_ok(jres):
                return _ok(act, sel, "js:auto_primary_input", attempts, submitted=submit,
                           target=jres if isinstance(jres, dict) else None)
            attempts.append("js:auto_primary_input: %s" % (jres.get("reason") if isinstance(jres, dict) else jres))
        except Exception as exc:
            attempts.append("js:auto_primary_input: " + _short_err(exc))
        return _fail(act, sel, "No focused or visible text input found on the page.", attempts)

    # ---- @ref / numeric index --------------------------------------------------
    ref_idx = _parse_ref(sel)
    if ref_idx is not None:
        if has_locator:
            res = _run_factories([("ref@%d" % ref_idx, lambda: page.locator(INTERACTIVE_CSS).nth(ref_idx))], _FAST_TIMEOUT)
            if res:
                return res
        op = "fill" if is_input_op else ("focus" if act == "select" else act)
        try:
            jres = _js_eval(page, _js_index(op, ref_idx, val, submit))
            if _js_result_ok(jres) and act != "select":
                return _ok(act, sel, "js:ref@%d" % ref_idx, attempts)
            attempts.append("js:ref@%d: %s" % (ref_idx, jres.get("reason") if isinstance(jres, dict) else jres))
        except Exception as exc:
            attempts.append("js:ref: " + _short_err(exc))
        return _fail(act, sel, "Element ref @%d could not be resolved." % ref_idx, attempts)

    # ---- direct CSS / engine selector (fast path, test-compatible) -----------
    css_like = _looks_like_css(sel)
    if has_locator and css_like:
        try:
            loc = page.locator(sel).first
            how = _perform(loc, _FAST_TIMEOUT)
            return _ok(act, sel, "css/" + how, attempts, submitted=submit if is_input_op else None)
        except Exception as exc:
            attempts.append("css: " + _short_err(exc))

    # ---- semantic Playwright fallbacks ------------------------------------------
    if has_locator:
        factories = _semantic_factories(page, sel, for_input=is_input_op or act == "select")
        if not css_like:
            # plain text could still be a tag-less CSS token (custom elements, etc.)
            factories.append(("css:loose", lambda: page.locator(sel).first))
        res = _run_factories(factories, _FALLBACK_TIMEOUT)
        if res:
            return res

    # ---- JS fuzzy text / attribute match -------------------------------------
    if act != "select":
        op = "fill" if is_input_op else act
        try:
            jres = _js_eval(page, _js_fuzzy(op, sel, val, submit))
            if _js_result_ok(jres):
                return _ok(act, sel, "js:fuzzy", attempts, submitted=submit if is_input_op else None,
                           match=jres if isinstance(jres, dict) else None)
            attempts.append("js:fuzzy: %s" % (jres.get("reason") if isinstance(jres, dict) else jres))
        except Exception as exc:
            attempts.append("js:fuzzy: " + _short_err(exc))
    else:
        try:
            jres = _js_eval(
                page,
                "(function(){var n=" + _js_str(option) + ".toLowerCase();var s=" + _js_str(sel) + ";"
                "var els=[];try{els=document.querySelectorAll(s);}catch(e){}"
                "if(!els.length)els=document.querySelectorAll('select');"
                "for(var i=0;i<els.length;i++){var el=els[i];if(el.tagName!=='SELECT')continue;"
                "for(var j=0;j<el.options.length;j++){var o=el.options[j];"
                "if(o.value.toLowerCase()===n||o.text.trim().toLowerCase()===n||o.text.toLowerCase().indexOf(n)>=0){"
                "el.selectedIndex=j;el.dispatchEvent(new Event('input',{bubbles:true}));"
                "el.dispatchEvent(new Event('change',{bubbles:true}));return {ok:true,value:o.value};}}}"
                "return {ok:false,reason:'option not found'};})()",
            )
            if _js_result_ok(jres):
                return _ok(act, sel, "js:select", attempts, option=option)
            attempts.append("js:select: %s" % (jres.get("reason") if isinstance(jres, dict) else jres))
        except Exception as exc:
            attempts.append("js:select: " + _short_err(exc))

    return _fail(act, sel, "Could not resolve element %r for '%s' after %d strategies." % (sel, act, len(attempts)), attempts)
