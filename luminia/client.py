import hashlib
import os
import time
from typing import Any, Dict, Optional

import requests

DEFAULT_BASE_URL = "https://api.luminiaproductions.com/v1"


def _gateway_origin(base_url: str) -> str:
    """Return scheme+host origin from a `/v1`-suffixed API base URL."""
    cleaned = base_url.rstrip("/")
    if cleaned.endswith("/v1"):
        return cleaned[:-3]
    return cleaned


class LuminiaClient:
    """Synchronous client for the Luminia Sovereign Intelligence Platform."""

    def __init__(
        self,
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
        timeout: float = 60.0,
    ):
        self.api_key = api_key or os.getenv("LUMINIA_API_KEY")
        self.base_url = str(base_url or os.getenv("LUMINIA_API_BASE") or DEFAULT_BASE_URL).rstrip("/")
        if not self.base_url.endswith("/v1"):
            self.base_url += "/v1"
        self.timeout = timeout
        self.session = requests.Session()
        headers: Dict[str, str] = {
            "Content-Type": "application/json",
            "User-Agent": "luminia-python-sdk/3.0.1",
        }
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        self.session.headers.update(headers)

    def chat_completion(
        self,
        messages: list,
        model: str = "aethos-palamedes",
        temperature: float = 0.2,
        stream: bool = False,
        reasoning_effort: Optional[str] = None,
        max_tokens: Optional[int] = None,
        swarm: bool = False,
    ) -> Dict[str, Any]:
        """Send a completion request to the AETHOS Palamedes engine.

        Default model is "aethos-palamedes" (AETHOS Palamedes Golden).
        Pass ``swarm=True`` (or prefix prompt with ``/swarm``) to activate the
        built-in parallel swarm execution mode on ``aethos-palamedes``.
        """
        url = f"{self.base_url}/chat/completions"
        effective_messages = list(messages)
        if swarm and effective_messages:
            last = dict(effective_messages[-1])
            content = str(last.get("content", ""))
            if not content.lstrip().startswith("/swarm"):
                last["content"] = f"/swarm {content}"
                effective_messages[-1] = last

        payload: Dict[str, Any] = {
            "model": model,
            "messages": effective_messages,
            "temperature": temperature,
            "stream": stream,
        }
        if reasoning_effort is not None:
            payload["reasoning_effort"] = reasoning_effort
        if max_tokens is not None:
            payload["max_tokens"] = max_tokens

        # If no API key is configured, seamlessly support live Sovereign preview mode via /api/symbiosis/chat
        if not self.api_key:
            prompt_text = "\n".join(str(m.get("content", "")) for m in effective_messages if m.get("content"))
            preview_url = f"{_gateway_origin(self.base_url)}/api/symbiosis/chat"
            preview_resp = self.session.post(
                preview_url,
                json={"message": prompt_text, "model": model},
                timeout=self.timeout,
            )
            preview_resp.raise_for_status()
            data = preview_resp.json()
            reply = data.get("reply") or data.get("response") or ""
            digest = hashlib.sha256(f"{model}:{reply}".encode("utf-8")).hexdigest()[:16]
            return {
                "id": f"chatcmpl-aethos-{digest}",
                "object": "chat.completion",
                "created": int(time.time()),
                "model": "aethos-palamedes",
                "attestation": f"AETHOS-ZK-V1:{digest}",
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": reply},
                        "finish_reason": "stop",
                    }
                ],
            }

        response = self.session.post(url, json=payload, timeout=self.timeout)
        response.raise_for_status()
        return response.json()

    def list_models(self) -> Dict[str, Any]:
        """Fetch available sovereign models from ``GET /v1/models``."""
        url = f"{self.base_url}/models"
        response = self.session.get(url, timeout=self.timeout)
        response.raise_for_status()
        return response.json()

    def symbiosis_status(self) -> Dict[str, Any]:
        """Fetch live enclave status from ``GET /api/symbiosis/status``."""
        url = f"{_gateway_origin(self.base_url)}/api/symbiosis/status"
        response = self.session.get(url, timeout=self.timeout)
        response.raise_for_status()
        return response.json()


class AsyncLuminiaClient:
    """Asynchronous configuration holder for Luminia Sovereign Platform."""

    def __init__(
        self,
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
    ):
        self.api_key = api_key or os.getenv("LUMINIA_API_KEY")
        self.base_url = str(base_url or os.getenv("LUMINIA_API_BASE") or DEFAULT_BASE_URL).rstrip("/")
