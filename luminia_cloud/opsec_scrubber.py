"""Sanitize credentials and local identifiers from public CLI output."""
from __future__ import annotations

import re
from typing import List, Tuple

_RULES: List[Tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?im)^\s*(?:authorization|proxy-authorization|set-cookie|cookie)\s*[:=].*$"), "[sensitive header removed]"),
    (re.compile(r"(?i)\b(?:api[_-]?key|access[_-]?token|refresh[_-]?token|session[_-]?token|client[_-]?secret|password|passwd|secret)\b\s*[:=]\s*[\"']?[^\s,;\"']+"), "[credential removed]"),
    (re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/-]+=*"), "Bearer [credential removed]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), "[token removed]"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"), "[private key removed]"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "[address removed]"),
    (re.compile(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b"), "[email removed]"),
    (re.compile(r"(?<!\w)/(?:home|mnt)/[^\s\"'<>]+"), "[local path removed]"),
    (re.compile(r"(?i)(?<=:)18\d{3}\b"), "[local port removed]"),
]


def scrub_commercial_opsec(text: str) -> str:
    """Remove credential values, local addresses, email addresses, and paths."""
    if not text:
        return text
    result = text
    for pattern, replacement in _RULES:
        result = pattern.sub(replacement, result)
    return result


class OpsecStreamScrubber:
    """Scrub streaming text while retaining enough tail to catch split values."""

    def __init__(self, tail_size: int = 512) -> None:
        self._tail_size = max(128, int(tail_size))
        self._buffer = ""

    def feed(self, chunk: str) -> str:
        if not chunk:
            return ""
        self._buffer += chunk
        if len(self._buffer) <= self._tail_size:
            return ""
        cut = len(self._buffer) - self._tail_size
        boundary = self._buffer.rfind(" ", 0, cut + 1)
        if boundary <= 0:
            return ""
        emitted, self._buffer = self._buffer[:boundary + 1], self._buffer[boundary + 1:]
        return scrub_commercial_opsec(emitted)

    def flush(self) -> str:
        remaining, self._buffer = self._buffer, ""
        return scrub_commercial_opsec(remaining)

    def reset(self) -> None:
        self._buffer = ""


def audit_opsec_compliance(text: str) -> dict:
    """Report whether credential and private-identifier patterns occur in text."""
    categories = [name for name, (pattern, _) in zip(
        ("header", "credential", "bearer", "token", "key material", "address", "email", "local path", "local port"),
        _RULES,
    ) if pattern.search(text or "")]
    return {
        "compliant": not categories,
        "leaks_detected": categories,
        "scrubbed": scrub_commercial_opsec(text or ""),
    }
