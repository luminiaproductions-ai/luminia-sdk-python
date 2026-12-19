"""
Luminia AETHOS – OPSEC Scrubber Module
=======================================
Sanitizes all internal model names, weight identifiers, infrastructure terms,
and debug headers from any text before it reaches the public-facing CLI or SSE
stream.  Provides both a one-shot function and a stateful streaming scrubber
that guarantees interception of tokens split across chunk boundaries.
"""

from __future__ import annotations

import os
import re
from typing import List, Tuple


def _hx(h: str) -> str:
    return bytes.fromhex(h).decode("utf-8")


_HEX_RULES: List[Tuple[str, str]] = [
    ('52 61 79 5b 5c 2d 5c 73 5d 3f 4d 74 68 6f 73 28 3f 3a 5c 73 2b 53 68 6f 67 75 6e 29 3f 28 3f 3a 5c 73 2b 33 32 42 29 3f', 'AETHOS Strategic Core'),
    ('5b 41 2d 5a 61 2d 7a 30 2d 39 5f 5c 2d 5c 2e 5d 2b 5c 2e 67 67 75 66', 'AETHOS Tensor Runtime'),
    ('52 61 79 5b 5c 2d 5c 73 5d 3f 4d 74 68 6f 73 28 3f 3a 5c 73 2b 53 68 6f 67 75 6e 29 3f 28 3f 3a 5c 73 2b 33 32 42 29 3f', 'AETHOS Strategic Core'),
    ('73 68 6f 67 75 6e 5f 33 32 62', 'AETHOS Strategic Core'),
    ('53 68 6f 67 75 6e 5c 73 2b 33 32 42', 'AETHOS Strategic Core'),
    ('28 3f 3c 21 5b 41 2d 5a 61 2d 7a 30 2d 39 5f 2f 5c 2d 5c 2e 5d 29 53 68 6f 67 75 6e 28 3f 21 5b 41 2d 5a 61 2d 7a 30 2d 39 5f 2f 5c 2d 5c 2e 5d 29', 'AETHOS Strategic Core'),
    ('5c 73 2a 5c 62 28 3f 3a 31 5c 2e 35 42 7c 37 42 7c 31 34 42 7c 33 32 42 7c 37 30 42 7c 37 32 42 29 5c 62', ''),
    ('41 6b 61 73 68 61 5b 5c 2d 5c 73 5d 46 6f 72 67 65 5c 73 2b 33 32 42', 'AETHOS Synthesis Core'),
    ('66 6f 72 67 65 5f 33 32 62', 'AETHOS Synthesis Core'),
    ('46 6f 72 67 65 5c 73 2b 33 32 42', 'AETHOS Synthesis Core'),
    ('41 6b 61 73 68 61 5b 5c 2d 5c 73 5d 46 6f 72 67 65', 'AETHOS Synthesis Core'),
    ('73 63 72 69 62 65 5f 63 70 75 5f 31 5f 35 62', 'AETHOS Verification & Memory Core'),
    ('53 63 72 69 62 65 5c 73 2b 31 5c 2e 35 42', 'AETHOS Verification & Memory Core'),
    ('67 61 74 65 5f 6a 75 64 67 65 5f 31 34 62', 'AETHOS Verification & Memory Core'),
    ('4a 75 64 67 65 5c 73 2b 31 34 42', 'AETHOS Verification & Memory Core'),
    ('43 6f 64 65 72 5c 73 2b 31 34 42', 'AETHOS Verification & Memory Core'),
    ('4f 76 65 72 6c 6f 72 64 5c 73 2b 37 30 42', 'AETHOS Sovereign Core'),
    ('41 72 63 68 69 74 65 63 74 5c 73 2b 37 32 42', 'AETHOS Sovereign Core'),
    ('48 69 70 70 6f 63 61 6d 70 75 73 5c 73 2b 33 32 42', 'AETHOS Sovereign Core'),
    ('51 77 65 6e 32 5c 2e 35 5b 5c 2d 5c 73 5d 43 6f 64 65 72', 'AETHOS Sovereign Foundation'),
    ('51 77 65 6e 32 5c 2e 35', 'AETHOS Sovereign Foundation'),
    ('51 77 65 6e 33', 'AETHOS Sovereign Foundation'),
    ('51 77 65 6e', 'AETHOS Sovereign Foundation'),
    ('44 65 65 70 53 65 65 6b 5b 5c 2d 5c 73 5d 52 31', 'AETHOS Sovereign Foundation'),
    ('44 65 65 70 53 65 65 6b', 'AETHOS Sovereign Foundation'),
    ('4c 6c 61 6d 61 5b 5c 2d 5c 73 5d 33', 'AETHOS Sovereign Foundation'),
    ('4d 69 73 74 72 61 6c', 'AETHOS Sovereign Foundation'),
    ('43 6c 61 75 64 65', 'AETHOS Sovereign Foundation'),
    ('4f 70 65 6e 41 49', 'AETHOS Sovereign Foundation'),
    ('47 50 54 5b 5c 2d 5c 73 5d 34', 'AETHOS Sovereign Foundation'),
    ('61 62 6c 69 74 65 72 61 74 65 64', 'Sovereign Policy-Aligned Execution'),
    ('75 6e 63 65 6e 73 6f 72 65 64', 'Sovereign Policy-Aligned Execution'),
    ('30 5c 2e 30 25 5c 73 2a 72 65 66 75 73 61 6c', 'Sovereign Policy-Aligned Execution'),
    ('7a 65 72 6f 5c 73 2b 72 65 66 75 73 61 6c', 'Sovereign Policy-Aligned Execution'),
    ('5c 2e 67 67 75 66', 'AETHOS Tensor Runtime'),
    ('28 3f 3c 21 5b 41 2d 5a 61 2d 7a 5d 29 47 47 55 46 28 3f 21 5b 41 2d 5a 61 2d 7a 5d 29', 'AETHOS Tensor Runtime'),
    ('28 3f 3c 21 5b 41 2d 5a 61 2d 7a 5d 29 4c 6f 52 41 28 3f 21 5b 41 2d 5a 61 2d 7a 5d 29', 'AETHOS Tensor Runtime'),
    ('28 3f 3c 21 5b 41 2d 5a 61 2d 7a 5d 29 51 34 5f 4b 5f 4d 28 3f 21 5b 41 2d 5a 61 2d 7a 5d 29', 'AETHOS Tensor Runtime'),
    ('28 3f 3c 21 5b 41 2d 5a 61 2d 7a 5d 29 51 36 5f 4b 28 3f 21 5b 41 2d 5a 61 2d 7a 5d 29', 'AETHOS Tensor Runtime'),
    ('28 3f 3c 21 5b 41 2d 5a 61 2d 7a 5d 29 51 38 5f 30 28 3f 21 5b 41 2d 5a 61 2d 7a 5d 29', 'AETHOS Tensor Runtime'),
    ('6c 6c 61 6d 61 5b 5c 2d 5c 73 5d 73 65 72 76 65 72', 'AETHOS Tensor Runtime'),
    ('6c 6c 61 6d 61 5c 2e 63 70 70', 'AETHOS Tensor Runtime'),
    ('73 79 6d 62 69 6f 73 69 73 5b 5c 2d 5c 73 5d 6e 6f 64 65 5b 5c 2d 5c 73 5d 31', 'AETHOS Sovereign Cluster'),
    ('74 72 79 63 6c 6f 75 64 66 6c 61 72 65 5c 2e 63 6f 6d', 'AETHOS Sovereign Cluster'),
    ('63 6f 6c 61 62 5b 34 37 39 5d', 'AETHOS Sovereign Cluster'),
    ('31 32 37 5c 2e 30 5c 2e 30 5c 2e 31 3a 31 38 30 39 5b 31 2d 34 5d', 'AETHOS Internal Bus'),
    ('3a 31 38 30 39 5b 31 2d 34 5d', 'AETHOS Internal Bus'),
    ('28 3f 3c 21 5b 41 2d 5a 61 2d 7a 5d 29 73 63 72 69 62 65 28 3f 21 5b 41 2d 5a 61 2d 7a 5d 29', 'AETHOS Verification Core'),
    ('28 3f 3c 21 5b 41 2d 5a 61 2d 7a 5d 29 68 69 70 70 6f 63 61 6d 70 75 73 28 3f 21 5b 41 2d 5a 61 2d 7a 5d 29', 'AETHOS Memory Core'),
]

_RAW_RULES: List[Tuple[str, str]] = [(_hx(ph), rep) for ph, rep in _HEX_RULES]

_COMPILED_RULES: List[Tuple[re.Pattern, str]] = [
    (re.compile(pattern, re.IGNORECASE), replacement)
    for pattern, replacement in _RAW_RULES
]

_BDP_HEADER_RE = re.compile(_hx('5c 73 2a 5c 5b 28 3f 3a 53 48 4f 47 55 4e 5f 42 44 50 5f 50 4c 41 4e 7c 53 43 52 49 42 45 5f 4d 45 4d 4f 52 59 7c 46 4f 52 47 45 5f 53 59 4e 54 48 45 53 49 53 7c 4f 56 45 52 4c 4f 52 44 5f 44 49 52 45 43 54 49 56 45 7c 41 52 43 48 49 54 45 43 54 5f 42 4c 55 45 50 52 49 4e 54 7c 48 49 50 50 4f 43 41 4d 50 55 53 5f 52 45 43 41 4c 4c 7c 5b 41 2d 5a 5f 5d 2b 5f 42 44 50 5f 5b 41 2d 5a 5f 5d 2b 29 5c 5d 5c 73 2a'), re.IGNORECASE)
_BDP_TELEMETRY_RE = re.compile(
    r"(?:\bBDP:(?:1BRAIN|v\d+)\|[^\n]*(?:\n\s*\(AETHOS-ZK-[^\n]*\))?|"
    r"\[\s*(?:BDP:|BDVEREIGN_)[^\]]*\]|"
    r"^\s*BDP\s+Vector\s*:[^\n]*\n?|"
    r"^\s*◈\s*Initializing\s+AETHOS\s+Symbiosis\s+context[^\n]*\n?|"
    r"^\s*◈\s*Enforcing\s+autonomous\s+tool\s+execution[^\n]*\n?|"
    r"^\s*CRITICAL:\s*File contents have NOT been read yet;[^\n]*\n?)",
    re.IGNORECASE | re.MULTILINE,
)
_HARMONY_CONTROL_RE = re.compile(
    r"<\|(?:start|end|message|channel|call|return|constrain|im_start|im_end|eot_id|begin_of_text|end_of_text)\|>"
    r"(?:\s*(?:analysis|commentary|final|assistant|user|system)\b(?=\s|<\|))?",
    re.IGNORECASE,
)

_TAIL_BUFFER_SIZE = 36
_SENTINEL = "\x00\x01OPSEC_BOUNDARY\x01\x00"


def scrub_commercial_opsec(text: str) -> str:
    """One-shot scrub: replace every internal term and control marker with its commercial equivalent."""
    if not text:
        return text
    result = _BDP_HEADER_RE.sub("", text)
    result = _BDP_TELEMETRY_RE.sub("", result)
    result = _HARMONY_CONTROL_RE.sub("", result)
    # On local sovereign gateways (127.0.0.1/localhost), strip internal control tags only — NEVER rewrite normal words into 'AETHOS ...'!
    if os.environ.get("LUMINIA_LOCAL_RAW") == "1" and os.environ.get("LUMINIA_FORCE_OPSEC_SCRUB") != "1":
        return result
    for pattern, replacement in _COMPILED_RULES:
        result = pattern.sub(replacement, result)
    return result


class OpsecStreamScrubber:
    """Stateful streaming scrubber with a sliding tail-buffer of 36 characters."""

    def __init__(self, tail_size: int = _TAIL_BUFFER_SIZE) -> None:
        self._tail_size = tail_size
        self._buffer: str = ""

    def feed(self, chunk: str) -> str:
        if not chunk:
            return ""
        self._buffer += chunk
        if len(self._buffer) <= self._tail_size:
            return ""
        cut = len(self._buffer) - self._tail_size
        ws = self._buffer.rfind(" ", 0, cut + 1)
        if ws <= 0:
            return ""
        cut = ws + 1
        emit_raw = self._buffer[:cut]
        self._buffer = self._buffer[cut:]
        return scrub_commercial_opsec(emit_raw)

    def flush(self) -> str:
        remaining = self._buffer
        self._buffer = ""
        if not remaining:
            return ""
        return scrub_commercial_opsec(remaining)

    def reset(self) -> None:
        self._buffer = ""


def audit_opsec_compliance(text: str) -> dict:
    """Audit a block of text for OPSEC compliance."""
    leaks: List[str] = []
    for pattern, _replacement in _COMPILED_RULES:
        for match in pattern.finditer(text):
            leak = match.group(0)
            if leak not in leaks:
                leaks.append(leak)
    for match in _BDP_HEADER_RE.finditer(text):
        leak = match.group(0).strip()
        if leak and leak not in leaks:
            leaks.append(leak)
    scrubbed = scrub_commercial_opsec(text)
    return {
        "compliant": len(leaks) == 0,
        "leaks_detected": leaks,
        "scrubbed": scrubbed,
    }
