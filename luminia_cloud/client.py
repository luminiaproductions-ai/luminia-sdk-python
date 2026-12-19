"""
Luminia Cloud Commercial API Client
==================================
Production-grade client for the Luminia Cloud Sovereign API Gateway.
Provides streamlined access to the AETHOS - NOVA model suite, authentication,
API key lifecycle management, and Stripe billing workflows.
"""

from __future__ import annotations

import json
import logging
import os
import re
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

import requests

from .opsec_scrubber import OpsecStreamScrubber, scrub_commercial_opsec

logger = logging.getLogger("luminia_cloud.client")

_REPETITION_LOOP_RE = re.compile(
    r"(\b[A-Za-z0-9_][A-Za-z0-9_\s,.:;/-]{3,60}?)(?:[,;\s/-]+\1){6,}",
    re.DOTALL,
)
_BLOCK_REPETITION_RE = re.compile(
    r"([^\n]{28,260}?)(?:\s*\1){3,}",
    re.DOTALL,
)
_HARMONY_ANALYSIS_RE = re.compile(
    r"<\|channel\|>\s*analysis\s*<\|message\|>(.*?)(?:<\|end\|>|<\|start\|>|<\|channel\|>|\Z)",
    re.DOTALL | re.IGNORECASE,
)
_HARMONY_TAG_RE = re.compile(
    r"<\|(?:start|end|message|channel|call|return|constrain|im_start|im_end|eot_id|begin_of_text|end_of_text)\|>"
    r"(?:\s*(?:analysis|commentary|final|assistant|user|system)\b(?=\s|<\|))?",
    re.IGNORECASE,
)
_MOJIBAKE_MARKERS = ("Ã", "ð\x9f", "ðŸ", "â\x80", "âœ", "â\x9d", "â€”", "â€“", "â€œ", "â€\x9d", "â€™", "Â")
_LATIN1_RUN_RE = re.compile(r"[\x00-\xff\u0152\u0153\u0160\u0161\u0178\u017d\u017e\u0192\u02c6\u02dc\u2013-\u203a\u20ac\u2122]+")


def strip_harmony_control_tokens(text: str) -> str:
    """Remove raw Harmony/ChatML control tokens without breaking <tool_call> payloads."""
    if not text or "<|" not in text:
        return text
    cleaned = _HARMONY_ANALYSIS_RE.sub("", text)
    cleaned = _HARMONY_TAG_RE.sub("", cleaned)
    return cleaned


def _extract_harmony_analysis(text: str) -> tuple[Optional[str], str]:
    """Extract Harmony `<|channel|>analysis<|message|>...` blocks into (reasoning, remaining_text)."""
    if not text or "<|channel|>" not in text:
        return None, text
    thoughts = [m.group(1).strip() for m in _HARMONY_ANALYSIS_RE.finditer(text) if m.group(1).strip()]
    cleaned = strip_harmony_control_tokens(text).strip()
    return ("\n\n".join(thoughts) if thoughts else None), cleaned


def _detect_repetition_degeneration(text: str) -> bool:
    """Detect token/phrase/line/block repetition loops or corrupted system-prompt echo degeneration."""
    if not text or len(text) < 120:
        return False
    tail = text[-1200:]
    if _REPETITION_LOOP_RE.search(tail[-600:]):
        return True
    if _BLOCK_REPETITION_RE.search(tail):
        return True
    # Detect >=4 identical non-empty lines (length >= 20) in tail window
    line_counts: Dict[str, int] = {}
    for ln in tail.splitlines():
        norm = " ".join(ln.strip().split())
        if len(norm) >= 20:
            line_counts[norm] = line_counts.get(norm, 0) + 1
            if line_counts[norm] >= 4:
                return True
    if any(marker in text for marker in ("[BDVEREIGN_", "[BDP:")):
        return True
    return False


def _trim_repetition_tail(text: str) -> str:
    """Strip degenerated repetition tails or echoed internal headers from model output."""
    if not text:
        return text
    cleaned = text
    for marker in ("[BDVEREIGN_", "[BDP:", "[Tr truncated for context"):
        idx = cleaned.find(marker)
        if idx != -1:
            cleaned = cleaned[:idx].rstrip()
    m = _REPETITION_LOOP_RE.search(cleaned)
    if m:
        cleaned = cleaned[: m.start() + len(m.group(1))].rstrip(" ,;-\n")
    mb = _BLOCK_REPETITION_RE.search(cleaned)
    if mb:
        cleaned = cleaned[: mb.start() + len(mb.group(1))].rstrip(" ,;-\n")
    # Collapse consecutive identical long lines (>= 3 in a row)
    out_lines: list[str] = []
    prev_norm = ""
    dup_run = 0
    for ln in cleaned.splitlines():
        norm = " ".join(ln.strip().split())
        if len(norm) >= 20 and norm == prev_norm:
            dup_run += 1
            if dup_run >= 2:
                continue
        else:
            prev_norm = norm
            dup_run = 0
        out_lines.append(ln)
    return "\n".join(out_lines)


def _repair_mojibake(text: str) -> str:
    """Repair double-encoded UTF-8-as-Latin1/cp1252 sequences even when mixed with valid Unicode symbols."""
    if not text or not isinstance(text, str):
        return text
    if not any(m in text for m in _MOJIBAKE_MARKERS):
        return text
    for enc in ("latin-1", "cp1252"):
        try:
            return text.encode(enc).decode("utf-8")
        except Exception:
            pass

    # Segment-by-segment repair so valid high-Unicode chars (e.g. '◈', '✔') don't block repair of 'â€”'
    def _fix_segment(match: re.Match) -> str:
        seg = match.group(0)
        if not any(m in seg for m in _MOJIBAKE_MARKERS):
            return seg
        for enc in ("cp1252", "latin-1"):
            try:
                return seg.encode(enc).decode("utf-8")
            except Exception:
                pass
        return seg

    return _LATIN1_RUN_RE.sub(_fix_segment, text)


def _scrub_content_preserving_tool_calls(text: str) -> str:
    """Scrub OPSEC leaks, Harmony control tags, and Mojibake while preserving tool_call JSON blocks."""
    if not text:
        return text
    text = _repair_mojibake(text)
    parts = re.split(r"(<tool_call>.*?</tool_call>)", text, flags=re.DOTALL)
    return "".join(
        part if part.startswith("<tool_call>") else scrub_commercial_opsec(strip_harmony_control_tokens(part))
        for part in parts
    )


# Production endpoints & portal
DEFAULT_BASE_URL: str = "https://api.luminiaproductions.com"
DEFAULT_PORTAL_URL: str = "https://platform.luminiaproductions.com/portal.html"


class PaymentRequiredError(Exception):
    """
    Exception raised when an API operation returns HTTP 402 Payment Required.

    Indicates that Free Preview Credit or API balance has been exhausted.
    Carries a clean diagnostic message and a direct portal URL for top-up.
    """

    def __init__(
        self,
        message: str = "Payment required: Free Preview Credit or API balance has been exhausted.",
        portal_url: str = DEFAULT_PORTAL_URL,
        status_code: int = 402,
        details: Optional[dict[str, Any]] = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.portal_url = portal_url
        self.status_code = status_code
        self.details = details or {}

    def __str__(self) -> str:
        return self.message

    def __repr__(self) -> str:
        return f"PaymentRequiredError({self.message!r}, portal_url={self.portal_url!r})"


class LuminiaAPIError(Exception):
    """Exception raised when an API request fails with an HTTP error."""

    def __init__(
        self,
        message: str,
        status_code: Optional[int] = None,
        details: Optional[dict[str, Any]] = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.details = details or {}

    def __str__(self) -> str:
        if self.status_code:
            return f"[HTTP {self.status_code}] {self.message}"
        return self.message

    def __repr__(self) -> str:
        return f"LuminiaAPIError({self.message!r}, status_code={self.status_code})"


class LuminiaCloudClient:
    """
    Client interface for the Luminia Cloud Sovereign Intelligence API.

    Supports:
      - User registration and login (POST /v1/auth/signup, POST /v1/auth/login)
      - Account status and credit inspection (GET /v1/auth/me)
      - Chat completions across AETHOS - NOVA tiers (POST /v1/chat/completions)
      - API key lifecycle management (GET/POST/DELETE /v1/keys)
      - Stripe billing checkout session creation (POST /v1/billing/checkout)
    """

    def __init__(
        self,
        api_key: Optional[str] = None,
        session_token: Optional[str] = None,
        base_url: Optional[str] = None,
        timeout: float = 300.0,
    ) -> None:
        """
        Initialize LuminiaCloudClient.

        Args:
            api_key: API key string (e.g. lum_live_...). If None, checks env
                     LUMINIA_API_KEY then ~/.luminia/config.json.
            session_token: Temporary session token from login. If None, checks
                           env LUMINIA_SESSION_TOKEN or config.
            base_url: Gateway base URL. Defaults to https://api.luminiaproductions.com.
            timeout: Request timeout in seconds (default 60.0).
        """
        self._load_config_fallback()

        self.api_key: Optional[str] = (
            api_key
            or os.environ.get("LUMINIA_API_KEY")
            or self._cached_config.get("api_key")
        )
        self.session_token: Optional[str] = (
            session_token
            or os.environ.get("LUMINIA_SESSION_TOKEN")
            or self._cached_config.get("session_token")
        )

        resolved_url = (
            base_url
            or os.environ.get("LUMINIA_API_URL")
            or os.environ.get("LUMINIA_GATEWAY_URL")
            or self._cached_config.get("base_url")
            or DEFAULT_BASE_URL
        )
        self.base_url: str = str(resolved_url).rstrip("/")
        self.timeout: float = float(timeout)
        self.portal_url: str = DEFAULT_PORTAL_URL
        self._last_headers: dict[str, str] = {}
        self.session_id: Optional[str] = None
        self.workspace_cwd: Optional[str] = None
        self._enable_local_raw_mode()

    def _enable_local_raw_mode(self) -> None:
        if os.environ.get("LUMINIA_FORCE_OPSEC_SCRUB") != "1" and self._is_local_sovereign_gateway():
            os.environ["LUMINIA_LOCAL_RAW"] = "1"
        else:
            os.environ.pop("LUMINIA_LOCAL_RAW", None)

    def _load_config_fallback(self) -> None:
        """Attempt to read ~/.luminia/config.json for cached credentials."""
        self._cached_config: dict[str, Any] = {}
        try:
            from luminia_cloud.config import CommercialConfig

            cfg = CommercialConfig()
            self._cached_config = {
                "api_key": cfg.api_key,
                "session_token": cfg.session_token,
                "email": cfg.email,
                "base_url": cfg.base_url,
            }
        except Exception:
            # Fallback direct JSON read
            cfg_path = Path.home() / ".luminia" / "config.json"
            if cfg_path.is_file():
                try:
                    with open(cfg_path, "r", encoding="utf-8") as f:
                        data = json.load(f)
                        if isinstance(data, dict):
                            self._cached_config = data
                except Exception:
                    pass

    @property
    def is_authenticated(self) -> bool:
        """Return True if an API key or session token is configured."""
        return bool(self.api_key or self.session_token)

    def _is_local_sovereign_gateway(self) -> bool:
        """Return True when talking to a local sovereign gateway (127.0.0.1 / localhost / ::1)."""
        if os.environ.get("LUMINIA_FORCE_OPSEC_SCRUB") == "1":
            return False
        u = (self.base_url or "").lower()
        return any(host in u for host in ("127.0.0.1", "localhost", "[::1]", "0.0.0.0"))

    def save_credentials(self, email: Optional[str] = None) -> None:
        """Persist current credentials to ~/.luminia/config.json."""
        try:
            from luminia_cloud.config import CommercialConfig

            cfg = CommercialConfig()
            if self.api_key:
                cfg.api_key = self.api_key
            if self.session_token:
                cfg.session_token = self.session_token
            if email:
                cfg.email = email
            cfg.save()
        except Exception:
            cfg_path = Path.home() / ".luminia" / "config.json"
            cfg_path.parent.mkdir(parents=True, exist_ok=True)
            existing: dict[str, Any] = {}
            if cfg_path.is_file():
                try:
                    with open(cfg_path, "r", encoding="utf-8") as f:
                        existing = json.load(f)
                except Exception:
                    pass
            if self.api_key:
                existing["api_key"] = self.api_key
            if self.session_token:
                existing["session_token"] = self.session_token
            if email:
                existing["email"] = email
            with open(cfg_path, "w", encoding="utf-8") as f:
                json.dump(existing, f, indent=2)

    def _build_headers(
        self,
        custom_headers: Optional[dict[str, str]] = None,
        require_auth: bool = True,
    ) -> dict[str, str]:
        """Construct request headers including Bearer token and session token."""
        headers: dict[str, str] = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "Luminia-Cloud-Client/1.0.0",
        }

        # Supports Bearer api_key or session_token
        auth_token = self.api_key or self.session_token
        if auth_token:
            headers["Authorization"] = f"Bearer {auth_token.strip()}"
        if self.session_token:
            headers["X-Session-Token"] = self.session_token.strip()
        if getattr(self, "session_id", None):
            headers["X-Session-ID"] = str(self.session_id).strip()
        if getattr(self, "workspace_cwd", None):
            headers["X-Workspace-CWD"] = str(self.workspace_cwd).strip()

        if os.environ.get("LUMINIA_RAW") == "1":  # [PATCH 2026-12-18 16:21] (BY CLAUDE) #8: ask the local proxy to leave the history as it is
            headers["X-Luminia-Raw"] = "1"

        if custom_headers:
            headers.update(custom_headers)
        return headers

    def _try_auto_heal_local_gateway(self) -> bool:
        """If connected to local :18090 and it is temporarily restarting/down, auto-spawn it."""
        if "127.0.0.1:18090" not in self.base_url and "localhost:18090" not in self.base_url:
            return False
        proxy_script = "/home/kali/Desktop/Luminia-AETHOS/bugops/local_18090_luminiacode_proxy.py"
        if os.path.isfile(proxy_script) and (os.path.isfile("/tmp/luminiacode_upstream.txt") or os.path.isfile("/home/kali/.luminia/luminiacode_upstream.txt")):
            gw_script = proxy_script
        else:
            gw_script = "/home/kali/Desktop/Luminia-AETHOS/symbiosis_unified_gateway.py"
        if not os.path.isfile(gw_script):
            return False
        try:
            import subprocess
            log_f = open("/tmp/symbiosis_gateway_autoheal.log", "a", encoding="utf-8")
            subprocess.Popen(
                ["python3", "-u", gw_script],
                stdout=log_f,
                stderr=subprocess.STDOUT,
                start_new_session=True,
                close_fds=True,
            )
            return True
        except Exception:
            return False

    def _request(
        self,
        method: str,
        path: str,
        json_data: Optional[dict[str, Any]] = None,
        headers: Optional[dict[str, str]] = None,
        require_auth: bool = True,
        timeout: Optional[float] = None,
    ) -> Any:
        """
        Execute an HTTP request against the Luminia Cloud API Gateway.
        Handles JSON payload, error decoding, and raises PaymentRequiredError on 402.
        """
        endpoint = path if path.startswith("/") else f"/{path}"
        url = f"{self.base_url}{endpoint}"
        req_headers = self._build_headers(headers, require_auth=require_auth)
        t = timeout if timeout is not None else self.timeout

        m = method.upper()
        resp = None
        last_exc: Optional[Exception] = None
        is_local_18090 = "127.0.0.1:18090" in self.base_url or "localhost:18090" in self.base_url
        max_attempts = 5 if is_local_18090 else 2
        for attempt in range(max_attempts):
            try:
                if m == "GET":
                    resp = requests.get(url, headers=req_headers, timeout=t)
                elif m == "POST":
                    resp = requests.post(url, json=json_data, headers=req_headers, timeout=t)
                elif m == "DELETE":
                    resp = requests.delete(url, headers=req_headers, timeout=t)
                elif m == "PUT":
                    resp = requests.put(url, json=json_data, headers=req_headers, timeout=t)
                else:
                    resp = requests.request(m, url, json=json_data, headers=req_headers, timeout=t)
                if not isinstance(resp, dict) and getattr(resp, "status_code", 200) in (502, 503, 504) and attempt + 1 < max_attempts:
                    time.sleep(1.0 * (attempt + 1))
                    continue
                last_exc = None
                break
            except (requests.exceptions.Timeout, requests.exceptions.ConnectionError, requests.exceptions.ChunkedEncodingError) as exc:
                last_exc = exc
                if attempt == 0 and isinstance(exc, requests.exceptions.ConnectionError):
                    self._try_auto_heal_local_gateway()
                if attempt + 1 < max_attempts:
                    time.sleep(0.8 if is_local_18090 else 1.2 * (attempt + 1))
                    continue
                raise

        if last_exc is not None and resp is None:
            raise last_exc

        # Allow tests that mock requests to return plain dicts directly
        if isinstance(resp, dict):
            return resp

        if getattr(resp, "encoding", None) is None or str(getattr(resp, "encoding", "")).lower() in ("iso-8859-1", "latin-1", "latin1"):
            try:
                resp.encoding = "utf-8"
            except Exception:
                pass

        self._last_headers = getattr(resp, "headers", {}) or {}
        status_code = getattr(resp, "status_code", 200)

        # 1. Handle HTTP 402 Payment Required
        if status_code == 402:
            portal_url = self.portal_url
            err_msg = "Payment required: Free Preview Credit or API balance has been exhausted."
            details: dict[str, Any] = {}
            try:
                body = resp.json()
                if isinstance(body, dict):
                    details = body
                    if "error" in body:
                        err_obj = body["error"]
                        if isinstance(err_obj, dict):
                            err_msg = err_obj.get("message", err_msg)
                        elif isinstance(err_obj, str):
                            err_msg = err_obj
                    elif "message" in body:
                        err_msg = str(body["message"])
                    elif "detail" in body:
                        err_msg = str(body["detail"])
                    portal_url = body.get("portal_url", portal_url)
            except Exception:
                raw_text = getattr(resp, "text", "")
                if raw_text:
                    err_msg = f"{err_msg} ({raw_text[:200]})"

            err_msg = scrub_commercial_opsec(err_msg)
            raise PaymentRequiredError(message=err_msg, portal_url=portal_url, details=details)

        # 2. Handle HTTP Errors (>= 400)
        if status_code >= 400:
            err_msg = f"HTTP {status_code} Error"
            details = {}
            try:
                body = resp.json()
                if isinstance(body, dict):
                    details = body
                    if "error" in body:
                        err_obj = body["error"]
                        if isinstance(err_obj, dict):
                            err_msg = err_obj.get("message", err_msg)
                        elif isinstance(err_obj, str):
                            err_msg = err_obj
                    elif "message" in body:
                        err_msg = str(body["message"])
                    elif "detail" in body:
                        err_msg = str(body["detail"])
            except Exception:
                raw_text = getattr(resp, "text", "")
                if raw_text:
                    err_msg = raw_text[:200]

            err_msg = scrub_commercial_opsec(err_msg)
            raise LuminiaAPIError(message=err_msg, status_code=status_code, details=details)

        # 3. Handle 204 No Content
        if status_code == 204:
            return {}

        # 4. Parse JSON Response
        try:
            return resp.json()
        except Exception:
            return {"text": getattr(resp, "text", "")}

    # =========================================================================
    # 1. Authentication & Account
    # =========================================================================
    def signup(self, email: str, password: str, name: str = "") -> dict[str, Any]:
        """
        Register a new user account and activate Free Preview Credit.

        POST /v1/auth/signup
        """
        payload: dict[str, Any] = {
            "email": email.strip(),
            "password": password,
        }
        if name:
            payload["name"] = name.strip()

        data = self._request("POST", "/v1/auth/signup", json_data=payload, require_auth=False)
        if isinstance(data, dict):
            ak = data.get("api_key") or data.get("key")
            if isinstance(ak, str):
                self.api_key = ak
            elif isinstance(ak, dict):
                sk = ak.get("secret_key") or ak.get("key") or ak.get("api_key")
                if isinstance(sk, str):
                    self.api_key = sk
            if "session_token" in data and isinstance(data["session_token"], str):
                self.session_token = data["session_token"]
            elif "token" in data and isinstance(data["token"], str):
                self.session_token = data["token"]
        return data

    def login(self, email: str, password: str) -> dict[str, Any]:
        """
        Authenticate with email and password to acquire session token and API key.

        POST /v1/auth/login
        """
        payload: dict[str, Any] = {
            "email": email.strip(),
            "password": password,
        }
        data = self._request("POST", "/v1/auth/login", json_data=payload, require_auth=False)
        if isinstance(data, dict):
            ak = data.get("api_key") or data.get("key")
            if isinstance(ak, str):
                self.api_key = ak
            elif isinstance(ak, dict):
                sk = ak.get("secret_key") or ak.get("key") or ak.get("api_key")
                if isinstance(sk, str):
                    self.api_key = sk
            if "session_token" in data and isinstance(data["session_token"], str):
                self.session_token = data["session_token"]
            elif "token" in data and isinstance(data["token"], str):
                self.session_token = data["token"]
        return data

    def get_account_status(self) -> dict[str, Any]:
        """
        Retrieve account profile, subscription tier, and credit balance.

        GET /v1/auth/me (supports Bearer api_key or session_token)
        """
        return self._request("GET", "/v1/auth/me", require_auth=True)

    # =========================================================================
    # 2. Chat Completions
    # =========================================================================
    def chat(
        self,
        prompt: str,
        model: str = "aethos-nova",
        system_prompt: Optional[str] = None,
        messages: Optional[list[dict[str, Any]]] = None,
        temperature: float = 0.3,
        **kwargs: Any,
    ) -> dict[str, Any]:
        """
        Execute chat completion against the specified AETHOS - NOVA model.

        POST /v1/chat/completions

        Args:
            prompt: User prompt text.
            model: Model identifier ('aethos-nova', 'aethos-1.5-pro', 'aethos-1.5-deepthink', 'aethos-1.5-flash', 'aethos-nova-low', 'aethos-nova-high').
            system_prompt: Optional system instruction prompt.
            messages: Optional conversation history list of message dicts.
            temperature: Sampling temperature (default 0.3).
            **kwargs: Additional parameters passed to completion payload.

        Returns:
            Dictionary containing:
              - content: Response text string.
              - reasoning: Optional reasoning trace if generated.
              - usage: Token usage statistics dictionary.
              - model: Echoed model identifier.
              - credit_remaining_eur: Remaining EUR credit balance if available.

        Raises:
            PaymentRequiredError: If HTTP 402 is returned (credit exhausted).
            LuminiaAPIError: On other API errors.
        """
        self._enable_local_raw_mode()
        # Build messages payload
        if messages is not None:
            chat_messages: list[dict[str, Any]] = [
                dict(m) for m in messages if str(m.get("content") or "").strip()
            ]
            if system_prompt and not any(m.get("role") == "system" for m in chat_messages):
                chat_messages.insert(0, {"role": "system", "content": system_prompt})
            if prompt and (not chat_messages or chat_messages[-1].get("content") != prompt):
                chat_messages.append({"role": "user", "content": prompt})
        else:
            chat_messages = []
            if system_prompt:
                chat_messages.append({"role": "system", "content": system_prompt})
            if prompt:
                chat_messages.append({"role": "user", "content": prompt})

        # Clean passthrough of conversation history (strip only poisoned legacy collapse placeholders if any)
        sanitized_messages: list[dict[str, Any]] = []
        for msg_item in chat_messages:
            c_val = str(msg_item.get("content") or "")
            if not c_val.strip():
                continue
            if "[Earlier duplicate assistant response collapsed" in c_val:
                if sanitized_messages and sanitized_messages[-1].get("role") == "user":
                    sanitized_messages.pop()
                continue
            r_val = msg_item.get("role", "user")
            # Keep reasoning_content (parity with stream_chat): Qwen3.5's Jinja template re-renders <think> only for
            # assistant turns AFTER the last real user query. Dropping it here made in-turn tool-call assistants render
            # as an EMPTY <think></think> -> prompt != KV/SSM-state of what the model really generated (stale-summary bug).
            rc_val = str(msg_item.get("reasoning_content") or msg_item.get("reasoning") or "").strip()
            # Never merge consecutive tool/system/[TOOL_RESULT] messages (each tool result is its own <tool_response> block).
            prev_c_val = str(sanitized_messages[-1].get("content") or "").lstrip() if sanitized_messages else ""
            if (
                sanitized_messages
                and sanitized_messages[-1].get("role") == r_val
                and r_val not in ("system", "tool")
                and not c_val.lstrip().startswith("[TOOL_RESULT")
                and not prev_c_val.startswith("[TOOL_RESULT")
            ):
                sanitized_messages[-1]["content"] = str(sanitized_messages[-1]["content"]) + "\n\n" + c_val
                if rc_val:
                    prev_rc = str(sanitized_messages[-1].get("reasoning_content") or "")
                    sanitized_messages[-1]["reasoning_content"] = (prev_rc + "\n" + rc_val).strip() if prev_rc else rc_val
            else:
                entry: dict[str, Any] = {"role": r_val, "content": c_val}
                if rc_val:
                    entry["reasoning_content"] = rc_val
                sanitized_messages.append(entry)
        chat_messages = sanitized_messages

        req_sid = kwargs.pop("session_id", None)
        req_cwd = kwargs.pop("workspace_cwd", None)
        extra_hdrs: dict[str, str] = {}
        if req_sid:
            extra_hdrs["X-Session-ID"] = str(req_sid).strip()
        if req_cwd:
            extra_hdrs["X-Workspace-CWD"] = str(req_cwd).strip()

        payload: dict[str, Any] = {
            "model": model,
            "messages": chat_messages,
            "temperature": temperature,
        }
        payload.update({k: v for k, v in kwargs.items() if not str(k).startswith("_")})

        # POST /v1/chat/completions (raises PaymentRequiredError on 402)
        data = self._request("POST", "/v1/chat/completions", json_data=payload, headers=extra_hdrs or None, require_auth=True)

        content: str = ""
        reasoning: Optional[str] = None
        usage: dict[str, Any] = {}
        returned_model: str = model
        credit_remaining_eur: Optional[float] = None

        if isinstance(data, dict):
            returned_model = data.get("model", model)
            usage = data.get("usage", {})
            if not isinstance(usage, dict):
                usage = {}

            choices = data.get("choices", [])
            if choices and isinstance(choices, list):
                first_choice = choices[0]
                if isinstance(first_choice, dict):
                    msg = first_choice.get("message", {})
                    if isinstance(msg, dict):
                        content = msg.get("content", "") or ""
                        reasoning = msg.get("reasoning") or msg.get("reasoning_content")
                    elif isinstance(first_choice.get("text"), str):
                        content = first_choice.get("text", "")
            elif "content" in data:
                content = str(data["content"])

            # Auto-guard & retry once ONLY when strict repetition guard is explicitly enabled
            if os.environ.get("LUMINIA_STRICT_REP_GUARD") == "1" and _detect_repetition_degeneration(content) and not kwargs.get("_rep_retried"):
                trimmed = _trim_repetition_tail(content)
                if len(trimmed.strip()) < 40 and "<tool_call>" not in trimmed:
                    try:
                        retry_kw = dict(kwargs, _rep_retried=True, frequency_penalty=0.45)
                        return self.chat(
                            prompt=prompt,
                            model=model,
                            system_prompt=system_prompt,
                            messages=messages,
                            temperature=0.1,
                            **retry_kw,
                        )
                    except Exception:
                        content = trimmed
                else:
                    content = trimmed

            # Extract reasoning from Harmony analysis channel or <think>/<thinking> tags
            if "<|channel|>" in content:
                h_thought, content = _extract_harmony_analysis(content)
                if h_thought and not reasoning:
                    reasoning = h_thought
            if not reasoning and ("<think>" in content or "<thinking>" in content):
                match = re.search(r"<think(?:ing)?>(.*?)</think(?:ing)?>", content, flags=re.DOTALL | re.IGNORECASE)
                if match:
                    reasoning = match.group(1).strip()
                    content = re.sub(r"<think(?:ing)?>.*?</think(?:ing)?>", "", content, flags=re.DOTALL | re.IGNORECASE).strip()

            # Extract credit balance
            if "credit_remaining_eur" in data:
                try:
                    credit_remaining_eur = float(data["credit_remaining_eur"])
                except (ValueError, TypeError):
                    credit_remaining_eur = None
            elif "credit" in data and isinstance(data["credit"], dict):
                c_val = data["credit"].get("remaining_eur") or data["credit"].get("credit_remaining_eur")
                if c_val is not None:
                    try:
                        credit_remaining_eur = float(c_val)
                    except (ValueError, TypeError):
                        credit_remaining_eur = None

        # Check response header fallback for credit balance
        if credit_remaining_eur is None and self._last_headers:
            hdr_val = self._last_headers.get("X-Credit-Remaining-EUR") or self._last_headers.get("x-credit-remaining-eur")
            if hdr_val is not None:
                try:
                    credit_remaining_eur = float(hdr_val)
                except (ValueError, TypeError):
                    pass

        # ── OPSEC scrubbing (bypass on local sovereign gateway so AETHOS output stays 100% raw) ──
        if self._is_local_sovereign_gateway():
            content = _repair_mojibake(strip_harmony_control_tokens(content))
            if reasoning:
                reasoning = _repair_mojibake(strip_harmony_control_tokens(reasoning))
            returned_model = str(returned_model)
        else:
            content = _scrub_content_preserving_tool_calls(content)
            if reasoning:
                reasoning = scrub_commercial_opsec(reasoning)
            returned_model = scrub_commercial_opsec(str(returned_model))

        return {
            "content": content,
            "reasoning": reasoning,
            "usage": usage,
            "model": returned_model,
            "credit_remaining_eur": credit_remaining_eur,
        }


    def stream_chat(
        self,
        prompt: str,
        model: str = "aethos-nova",
        system_prompt: str | None = None,
        messages: list[dict] | None = None,
        temperature: float = 0.3,
        **kwargs,
    ):
        """Streaming chat completion with real-time OPSEC scrubbing.

        Yields dicts with ``type`` keys:
          - ``phase``         : initial radar phase banner
          - ``think_delta``   : scrubbed reasoning token fragment
          - ``content_delta`` : scrubbed content token fragment
          - ``done``          : final aggregated result
        """
        if os.environ.get("LUMINIA_RAW_STDIN") == "1":
            self._enable_local_raw_mode()
        yield {"type": "phase", "phase": "Thinking"}

        # Build messages payload (same logic as chat())
        if messages is not None:
            chat_messages: list[dict[str, Any]] = [
                dict(m) for m in messages if str(m.get("content") or "").strip()
            ]
            if system_prompt and not any(m.get("role") == "system" for m in chat_messages):
                chat_messages.insert(0, {"role": "system", "content": system_prompt})
            if prompt and (not chat_messages or chat_messages[-1].get("content") != prompt):
                chat_messages.append({"role": "user", "content": prompt})
        else:
            chat_messages = []
            if system_prompt:
                chat_messages.append({"role": "system", "content": system_prompt})
            if prompt:
                chat_messages.append({"role": "user", "content": prompt})

        # Clean passthrough of streaming conversation history (strip only poisoned legacy collapse placeholders if any)
        sanitized_stream_msgs: list[dict[str, Any]] = []
        for msg_item in chat_messages:
            c_val = str(msg_item.get("content") or "")
            if not c_val.strip():
                continue
            if "[Earlier duplicate assistant response collapsed" in c_val:
                if sanitized_stream_msgs and sanitized_stream_msgs[-1].get("role") == "user":
                    sanitized_stream_msgs.pop()
                continue
            r_val = msg_item.get("role", "user")
            rc_val = str(msg_item.get("reasoning_content") or msg_item.get("reasoning") or "").strip()
            prev_sc_val = str(sanitized_stream_msgs[-1].get("content") or "").lstrip() if sanitized_stream_msgs else ""
            if (
                sanitized_stream_msgs
                and sanitized_stream_msgs[-1].get("role") == r_val
                and r_val not in ("system", "tool")
                and not c_val.lstrip().startswith("[TOOL_RESULT")
                and not prev_sc_val.startswith("[TOOL_RESULT")
            ):
                sanitized_stream_msgs[-1]["content"] = str(sanitized_stream_msgs[-1]["content"]) + "\n\n" + c_val
                if rc_val:
                    prev_rc = str(sanitized_stream_msgs[-1].get("reasoning_content") or "")
                    sanitized_stream_msgs[-1]["reasoning_content"] = (prev_rc + "\n" + rc_val).strip() if prev_rc else rc_val
            else:
                entry_m: dict[str, Any] = {"role": r_val, "content": c_val}
                if rc_val:
                    entry_m["reasoning_content"] = rc_val
                sanitized_stream_msgs.append(entry_m)
        chat_messages = sanitized_stream_msgs

        req_sid = kwargs.pop("session_id", None)
        req_cwd = kwargs.pop("workspace_cwd", None)
        extra_hdrs: dict[str, str] = {}
        if req_sid:
            extra_hdrs["X-Session-ID"] = str(req_sid).strip()
        if req_cwd:
            extra_hdrs["X-Workspace-CWD"] = str(req_cwd).strip()

        payload: dict[str, Any] = {
            "model": model,
            "messages": chat_messages,
            "temperature": temperature,
            "stream": True,
        }
        payload.update({k: v for k, v in kwargs.items() if not str(k).startswith("_")})

        url = f"{self.base_url}/v1/chat/completions"
        req_headers = self._build_headers(extra_hdrs or None, require_auth=True)
        req_headers["Accept"] = "text/event-stream"

        resp = None
        is_local_18090 = "127.0.0.1:18090" in self.base_url or "localhost:18090" in self.base_url
        max_stream_attempts = 5 if is_local_18090 else 2
        for attempt in range(max_stream_attempts):
            try:
                resp = requests.post(url, json=payload, headers=req_headers, timeout=self.timeout, stream=True)
                break
            except (requests.exceptions.Timeout, requests.exceptions.ConnectionError) as exc:
                if attempt == 0 and isinstance(exc, requests.exceptions.ConnectionError):
                    self._try_auto_heal_local_gateway()
                if attempt + 1 < max_stream_attempts:
                    time.sleep(0.8 if is_local_18090 else 1.2)
                    continue
                raise exc

        # Allow mocked responses that are plain dicts
        if isinstance(resp, dict):
            data = resp
            content = ""
            reasoning = None
            usage: dict[str, Any] = {}
            returned_model = model
            credit_remaining_eur = None
            choices = data.get("choices", [])
            if choices and isinstance(choices, list):
                first_choice = choices[0]
                if isinstance(first_choice, dict):
                    msg = first_choice.get("message", {})
                    if isinstance(msg, dict):
                        content = msg.get("content", "") or ""
                        reasoning = msg.get("reasoning") or msg.get("reasoning_content")
            content = _scrub_content_preserving_tool_calls(content)
            if reasoning:
                reasoning = scrub_commercial_opsec(reasoning)
                yield {"type": "think_delta", "text": reasoning}
            if content:
                yield {"type": "content_delta", "text": content}
            yield {
                "type": "done",
                "content": content,
                "reasoning": reasoning,
                "usage": usage,
                "model": scrub_commercial_opsec(str(data.get("model", model))),
                "credit_remaining_eur": credit_remaining_eur,
            }
            return

        self._last_headers = getattr(resp, "headers", {}) or {}
        status_code = getattr(resp, "status_code", 200)

        # Handle HTTP errors
        if status_code == 402:
            err_msg = "Payment required: Free Preview Credit or API balance has been exhausted."
            details: dict[str, Any] = {}
            try:
                body = resp.json()
                if isinstance(body, dict):
                    details = body
                    if "error" in body:
                        err_obj = body["error"]
                        if isinstance(err_obj, dict):
                            err_msg = err_obj.get("message", err_msg)
                        elif isinstance(err_obj, str):
                            err_msg = err_obj
                    elif "message" in body:
                        err_msg = str(body["message"])
            except Exception:
                pass
            err_msg = scrub_commercial_opsec(err_msg)
            raise PaymentRequiredError(message=err_msg, portal_url=self.portal_url, details=details)

        if status_code >= 400:
            err_msg = f"HTTP {status_code} Error"
            details = {}
            try:
                body = resp.json()
                if isinstance(body, dict):
                    details = body
                    if "error" in body:
                        err_obj = body["error"]
                        if isinstance(err_obj, dict):
                            err_msg = err_obj.get("message", err_msg)
                        elif isinstance(err_obj, str):
                            err_msg = err_obj
                    elif "message" in body:
                        err_msg = str(body["message"])
            except Exception:
                raw_text = getattr(resp, "text", "")
                if raw_text:
                    err_msg = raw_text[:200]
            err_msg = scrub_commercial_opsec(err_msg)
            raise LuminiaAPIError(message=err_msg, status_code=status_code, details=details)

        # Determine if response is SSE or regular JSON
        content_type = (self._last_headers.get("Content-Type") or
                        self._last_headers.get("content-type") or "")

        if "text/event-stream" not in content_type:
            # Non-SSE fallback: parse as regular JSON
            try:
                data = resp.json()
            except Exception:
                data = {}
            content = ""
            reasoning = None
            usage = {}
            returned_model = model
            credit_remaining_eur = None
            if isinstance(data, dict):
                returned_model = data.get("model", model)
                usage = data.get("usage", {})
                if not isinstance(usage, dict):
                    usage = {}
                choices = data.get("choices", [])
                if choices and isinstance(choices, list):
                    first_choice = choices[0]
                    if isinstance(first_choice, dict):
                        msg = first_choice.get("message", {})
                        if isinstance(msg, dict):
                            content = msg.get("content", "") or ""
                            reasoning = msg.get("reasoning") or msg.get("reasoning_content")
                if "credit_remaining_eur" in data:
                    try:
                        credit_remaining_eur = float(data["credit_remaining_eur"])
                    except (ValueError, TypeError):
                        pass
            if self._is_local_sovereign_gateway():
                content = _repair_mojibake(strip_harmony_control_tokens(content))
                if reasoning:
                    reasoning = _repair_mojibake(strip_harmony_control_tokens(reasoning))
                    yield {"type": "think_delta", "text": reasoning}
                if content:
                    yield {"type": "content_delta", "text": content}
                yield {
                    "type": "done",
                    "content": content,
                    "reasoning": reasoning,
                    "usage": usage,
                    "model": str(returned_model),
                    "credit_remaining_eur": credit_remaining_eur,
                }
                return
            content = _scrub_content_preserving_tool_calls(content)
            if reasoning:
                reasoning = scrub_commercial_opsec(reasoning)
                yield {"type": "think_delta", "text": reasoning}
            if content:
                yield {"type": "content_delta", "text": content}
            yield {
                "type": "done",
                "content": content,
                "reasoning": reasoning,
                "usage": usage,
                "model": scrub_commercial_opsec(str(returned_model)),
                "credit_remaining_eur": credit_remaining_eur,
            }
            return

        # ── SSE streaming path ───────────────────────────────────────────
        try:
            resp.encoding = "utf-8"
        except Exception:
            pass

        is_local_gw = self._is_local_sovereign_gateway()
        strict_rep_guard = os.environ.get("LUMINIA_STRICT_REP_GUARD") == "1"

        class _PassthroughScrubber:
            def feed(self, text: str) -> str:
                return text
            def flush(self) -> str:
                return ""

        think_scrubber = _PassthroughScrubber() if is_local_gw else OpsecStreamScrubber()
        content_scrubber = _PassthroughScrubber() if is_local_gw else OpsecStreamScrubber()
        full_content_parts: list[str] = []
        full_reasoning_parts: list[str] = []
        usage = {}
        returned_model = model
        credit_remaining_eur = None

        # State for tool_call passthrough in content stream (handles BPE-split <tool_call> and </tool_call> tags!)
        in_tool_call = False
        tool_call_buffer = ""
        pending_tag_buf = ""
        TC_OPEN = "<tool_call>"
        TC_CLOSE = "</tool_call>"

        def _trailing_tag_prefix_len(text: str, tag: str) -> int:
            """Return length of longest suffix of *text* that is a strict prefix of *tag*."""
            max_k = min(len(text), len(tag) - 1)
            for k in range(max_k, 0, -1):
                if text.endswith(tag[:k]):
                    return k
            return 0

        try:
            try:
                line_iter = resp.iter_lines(chunk_size=1, decode_unicode=False)
            except TypeError:
                line_iter = resp.iter_lines()

            for raw_line in line_iter:
                if not raw_line:
                    continue
                if isinstance(raw_line, (bytes, bytearray)):
                    line = raw_line.decode("utf-8", errors="replace")
                else:
                    line = str(raw_line)
                if not line.startswith("data:"):
                    continue
                data_str = line[len("data:"):].strip()
                if data_str == "[DONE]":
                    break
                try:
                    chunk = json.loads(data_str)
                except (json.JSONDecodeError, ValueError):
                    continue

                if not isinstance(chunk, dict):
                    continue

                # Capture model / usage / credit from any chunk
                if "model" in chunk:
                    returned_model = chunk["model"]
                if "usage" in chunk and isinstance(chunk["usage"], dict):
                    usage = chunk["usage"]
                if "credit_remaining_eur" in chunk:
                    try:
                        credit_remaining_eur = float(chunk["credit_remaining_eur"])
                    except (ValueError, TypeError):
                        pass

                choices = chunk.get("choices", [])
                if not choices or not isinstance(choices, list):
                    continue
                delta = choices[0].get("delta", {}) if isinstance(choices[0], dict) else {}
                if not isinstance(delta, dict):
                    continue

                # ── Reasoning deltas ─────────────────────────────────────────
                r_token = delta.get("reasoning_content") or delta.get("reasoning") or ""
                if r_token:
                    r_token = _repair_mojibake(r_token)
                    safe_r = think_scrubber.feed(r_token)
                    if safe_r:
                        safe_r = _repair_mojibake(strip_harmony_control_tokens(safe_r))
                        if safe_r:
                            full_reasoning_parts.append(safe_r)
                            yield {"type": "think_delta", "text": safe_r}
                    # Mid-stream reasoning repetition guard (opt-in only; never silently kill AETHOS streams!)
                    if strict_rep_guard and len(full_reasoning_parts) >= 24 and len(full_reasoning_parts) % 12 == 0:
                        if _detect_repetition_degeneration("".join(full_reasoning_parts[-50:])):
                            break

                # ── Content deltas (with BPE-split-safe tool_call passthrough) ──────────────
                c_token = delta.get("content") or ""
                if c_token:
                    c_token = _repair_mojibake(c_token)
                    remaining = pending_tag_buf + c_token
                    pending_tag_buf = ""
                    while remaining:
                        if in_tool_call:
                            tool_call_buffer += remaining
                            remaining = ""
                            end_idx = tool_call_buffer.find(TC_CLOSE)
                            if end_idx != -1:
                                complete_tc = _repair_mojibake(tool_call_buffer[: end_idx + len(TC_CLOSE)])
                                remaining = tool_call_buffer[end_idx + len(TC_CLOSE) :]
                                tool_call_buffer = ""
                                in_tool_call = False
                                full_content_parts.append(complete_tc)
                                yield {"type": "content_delta", "text": complete_tc}
                        else:
                            start_idx = remaining.find(TC_OPEN)
                            if start_idx == -1:
                                hold = _trailing_tag_prefix_len(remaining, TC_OPEN)
                                if hold:
                                    pending_tag_buf = remaining[-hold:]
                                    emit_chunk = remaining[:-hold]
                                else:
                                    emit_chunk = remaining
                                if emit_chunk:
                                    safe_c = content_scrubber.feed(emit_chunk)
                                    if safe_c:
                                        safe_c = _repair_mojibake(strip_harmony_control_tokens(safe_c))
                                        if safe_c:
                                            full_content_parts.append(safe_c)
                                            yield {"type": "content_delta", "text": safe_c}
                                remaining = ""
                            else:
                                before = remaining[:start_idx]
                                if before:
                                    safe_c = content_scrubber.feed(before)
                                    if safe_c:
                                        safe_c = _repair_mojibake(strip_harmony_control_tokens(safe_c))
                                        if safe_c:
                                            full_content_parts.append(safe_c)
                                            yield {"type": "content_delta", "text": safe_c}
                                # Flush scrubber before entering tool_call zone
                                flushed = content_scrubber.flush()
                                if flushed:
                                    flushed = _repair_mojibake(strip_harmony_control_tokens(flushed))
                                    if flushed:
                                        full_content_parts.append(flushed)
                                        yield {"type": "content_delta", "text": flushed}
                                in_tool_call = True
                                tool_call_buffer = TC_OPEN
                                remaining = remaining[start_idx + len(TC_OPEN) :]

                    # Mid-stream repetition degeneration circuit breaker (opt-in only; never kill valid streams!)
                    if strict_rep_guard and len(full_content_parts) >= 12 and len(full_content_parts) % 8 == 0:
                        tail_window = "".join(full_content_parts[-48:])
                        if _detect_repetition_degeneration(tail_window):
                            break
        finally:
            try:
                if hasattr(resp, "close"):
                    resp.close()
            except Exception:
                pass

        # Flush any buffered partial '<tool_call' prefix back through content scrubber
        if pending_tag_buf:
            safe_p = content_scrubber.feed(pending_tag_buf)
            if safe_p:
                safe_p = _repair_mojibake(strip_harmony_control_tokens(safe_p))
                if safe_p:
                    full_content_parts.append(safe_p)
                    yield {"type": "content_delta", "text": safe_p}
            pending_tag_buf = ""

        # Flush remaining scrubber buffers
        final_r = think_scrubber.flush()
        if final_r:
            final_r = _repair_mojibake(strip_harmony_control_tokens(final_r))
            if final_r:
                full_reasoning_parts.append(final_r)
                yield {"type": "think_delta", "text": final_r}

        final_c = content_scrubber.flush()
        if final_c:
            final_c = _repair_mojibake(strip_harmony_control_tokens(final_c))
            if final_c:
                full_content_parts.append(final_c)
                yield {"type": "content_delta", "text": final_c}

        # If we were mid-tool_call when stream ended, emit buffer as-is
        if tool_call_buffer:
            tc_rem = _repair_mojibake(tool_call_buffer)
            full_content_parts.append(tc_rem)
            yield {"type": "content_delta", "text": tc_rem}

        # Credit from headers fallback
        if credit_remaining_eur is None and self._last_headers:
            hdr_val = (self._last_headers.get("X-Credit-Remaining-EUR") or
                       self._last_headers.get("x-credit-remaining-eur"))
            if hdr_val is not None:
                try:
                    credit_remaining_eur = float(hdr_val)
                except (ValueError, TypeError):
                    pass

        if is_local_gw:
            raw_final_content = _repair_mojibake(strip_harmony_control_tokens("".join(full_content_parts)))
            final_reasoning_str = _repair_mojibake(strip_harmony_control_tokens("".join(full_reasoning_parts))) if full_reasoning_parts else ""
        else:
            raw_final_content = _scrub_content_preserving_tool_calls("".join(full_content_parts))
            final_reasoning_str = scrub_commercial_opsec(_repair_mojibake("".join(full_reasoning_parts))) if full_reasoning_parts else ""
        if "<|channel|>" in raw_final_content:
            h_thought, raw_final_content = _extract_harmony_analysis(raw_final_content)
            if h_thought and not final_reasoning_str:
                final_reasoning_str = h_thought if is_local_gw else scrub_commercial_opsec(h_thought)
        if "<think>" in raw_final_content.lower() or "<thinking>" in raw_final_content.lower():
            tm = re.findall(r"<think(?:ing)?>(.*?)</think(?:ing)?>", raw_final_content, flags=re.DOTALL | re.IGNORECASE)
            if tm:
                extracted_t = "\n".join(x.strip() for x in tm if x.strip())
                if extracted_t:
                    ext_clean = extracted_t if is_local_gw else scrub_commercial_opsec(extracted_t)
                    final_reasoning_str = (final_reasoning_str + "\n" + ext_clean).strip() if final_reasoning_str else ext_clean
                raw_final_content = re.sub(r"<think(?:ing)?>.*?</think(?:ing)?>", "", raw_final_content, flags=re.DOTALL | re.IGNORECASE).strip()
        if "</think" in raw_final_content.lower():
            parts_th = re.split(r"</\s*think(?:ing)?\s*>", raw_final_content, flags=re.IGNORECASE)
            leaked_t = "\n".join(p.strip() for p in parts_th[:-1] if p.strip())
            if leaked_t:
                leaked_clean = leaked_t if is_local_gw else scrub_commercial_opsec(leaked_t)
                final_reasoning_str = (final_reasoning_str + "\n" + leaked_clean).strip() if final_reasoning_str else leaked_clean
            raw_final_content = parts_th[-1].strip()

        if strict_rep_guard:
            final_content = _trim_repetition_tail(raw_final_content)
            final_reasoning = _trim_repetition_tail(final_reasoning_str).strip() or None
        else:
            final_content = raw_final_content
            final_reasoning = final_reasoning_str.strip() or None

        yield {
            "type": "done",
            "content": final_content,
            "reasoning": final_reasoning,
            "usage": usage,
            "model": str(returned_model) if is_local_gw else scrub_commercial_opsec(str(returned_model)),
            "credit_remaining_eur": credit_remaining_eur,
        }

    # =========================================================================
    # 3. API Key Management
    # =========================================================================
    def list_keys(self) -> list[dict[str, Any]]:
        """
        List all active API keys for the current account.

        GET /v1/keys
        """
        res = self._request("GET", "/v1/keys", require_auth=True)
        if isinstance(res, list):
            return res
        if isinstance(res, dict):
            if "keys" in res and isinstance(res["keys"], list):
                return res["keys"]
            if "data" in res and isinstance(res["data"], list):
                return res["data"]
        return []

    def create_key(self, name: str) -> dict[str, Any]:
        """
        Create a new API key with the specified label name.

        POST /v1/keys
        """
        payload = {"name": name.strip()}
        res = self._request("POST", "/v1/keys", json_data=payload, require_auth=True)
        if isinstance(res, dict):
            kobj = res.get("key") if isinstance(res.get("key"), dict) else {}
            sk = (
                res.get("secret_key")
                or res.get("api_key")
                or kobj.get("secret_key")
                or kobj.get("key")
                or (res.get("key") if isinstance(res.get("key"), str) else None)
                or res.get("token")
            )
            if isinstance(sk, str) and sk.strip():
                self.api_key = sk.strip()
        return res if isinstance(res, dict) else {"data": res}

    def revoke_key(self, key_id: str) -> dict[str, Any]:
        """
        Revoke and immediately invalidate an existing API key.

        DELETE /v1/keys/<key_id>
        """
        clean_id = str(key_id).strip()
        res = self._request("DELETE", f"/v1/keys/{clean_id}", require_auth=True)
        if isinstance(res, dict):
            return res
        return {"status": "revoked", "key_id": clean_id}

    # =========================================================================
    # 4. Stripe Billing & Checkout
    # =========================================================================
    def create_checkout_session(self, tier_or_pack: str, email: Optional[str] = None) -> dict[str, Any]:
        """
        Create a Stripe Checkout session for a top-up credit pack or subscription tier.

        POST /v1/billing/checkout
        """
        payload: dict[str, Any] = {"tier_or_pack": str(tier_or_pack).strip()}
        if email:
            payload["email"] = email.strip()

        res = self._request("POST", "/v1/billing/checkout", json_data=payload, require_auth=True)
        return res if isinstance(res, dict) else {"data": res}

    # =========================================================================
    # 5. Live Account & Key Synchronization + Symbiosis Auto-Swarm
    # =========================================================================
    def sync_account(self) -> dict[str, Any]:
        """
        Synchronize local CLI credentials (~/.luminia/config.json) with live
        account profile, active lum_live_* API keys, and 300 Preview Credits / EUR balance
        from https://api.luminiaproductions.com/v1/auth/me and /v1/keys.
        """
        status = self.get_account_status()
        if not isinstance(status, dict):
            status = {}

        # Also synchronize live keys from /v1/keys and auto-heal missing/revoked api_key
        keys: list[dict[str, Any]] = []
        try:
            fetched_keys = self.list_keys()
            if isinstance(fetched_keys, list):
                keys = [k for k in fetched_keys if isinstance(k, dict)]
        except Exception:
            pass

        if keys:
            status["api_keys"] = keys
            active_keys = [
                k for k in keys
                if str(k.get("status", "active")).lower() not in ("revoked", "inactive", "deleted", "disabled")
            ] or keys
            current_key = (self.api_key or "").strip()
            matched_key: Optional[dict[str, Any]] = None
            if current_key:
                for k in active_keys:
                    sk = str(k.get("secret_key") or k.get("key") or k.get("token") or "")
                    pref = str(k.get("key_prefix") or k.get("prefix") or "").replace("*", "")
                    if (sk and sk == current_key) or (pref and len(pref) >= 8 and current_key.startswith(pref)):
                        matched_key = k
                        break
            if matched_key is None and active_keys:
                matched_key = active_keys[0]
                healed_sk = str(matched_key.get("secret_key") or matched_key.get("key") or matched_key.get("token") or "").strip()
                if healed_sk.startswith("lum_live_") and "*" not in healed_sk:
                    self.api_key = healed_sk
            if matched_key is not None and not isinstance(status.get("api_key"), dict):
                status["api_key"] = matched_key

        acc = status.get("account") or status.get("user") or {}
        email = (acc.get("email") if isinstance(acc, dict) else None) or status.get("email")
        if email or self.api_key:
            self.save_credentials(email=str(email) if email else None)
        return status

    def auto_swarm(self, prompt: str, domains: Optional[list[str]] = None) -> dict[str, Any]:
        """
        Dispatch a multi-worker parallel swarm task via /auto-swarm (on Symbiosis v2.1 gateway)
        or fallback to AETHOS multi-vector synthesis via /v1/chat/completions.
        """
        payload: dict[str, Any] = {"prompt": prompt.strip()}
        if domains:
            payload["domains"] = domains
        try:
            res = self._request("POST", "/auto-swarm", json_data=payload, require_auth=True)
            if isinstance(res, dict):
                return res
        except Exception:
            pass
        return self.chat(
            prompt=f"[AETHOS MULTI-WORKER SWARM DIRECTIVE]\n{prompt}",
            model="aethos-symbiosis-v2",
        )

