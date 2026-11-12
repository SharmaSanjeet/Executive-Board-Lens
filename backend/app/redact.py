"""Regex-based redaction of secret-looking content in finding evidence.

Reports are untrusted third-party documents; the evidence field is the part
most likely to contain captured secrets (session tokens, API keys, dumped
credentials). Redaction is conservative: it only replaces the secret value,
keeps everything around it, and flags the finding so the reviewer knows.
"""
from __future__ import annotations

import re

REDACTED = "[REDACTED]"

_PATTERNS: list[re.Pattern[str]] = [
    # JWTs (eyJ... payload prefix)
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    # <key|token|secret|password|...> := value
    re.compile(
        r"(?i)\b((?:api|secret|access|private|auth|session|client)?[_-]?"
        r"(?:key|token|secret|password|passwd|pwd|credential[s]?))\b"
        r"(\s*[:=]\s*)([\"']?)(?P<value>[^\s\"',;]{6,})\3"
    ),
    # Bearer tokens
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9\-._~+/]{16,}"),
    # Provider-style keys: sk-ant-..., sk-or-v1-..., sk-proj-...
    re.compile(r"\bsk-[A-Za-z0-9-]{16,}\b"),
    # AWS access key ids
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    # Connection strings with inline credentials (scheme kept, creds replaced)
    re.compile(r"(?<=://)[^\s:/@]+:[^\s/@]+(?=@)"),
    # Long hex blobs (hashes, session hex)
    re.compile(r"\b[0-9a-fA-F]{32,}\b"),
    # Long base64 blobs
    re.compile(r"\b[A-Za-z0-9+/]{40,}={0,2}\b"),
]


def redact(text: str) -> tuple[str, bool]:
    """Returns (redacted_text, whether anything was redacted)."""
    if not text:
        return text, False
    result = text
    changed = False
    for pattern in _PATTERNS:
        def replace(match: re.Match[str]) -> str:
            if "value" in match.groupdict() and match.group("value") is not None:
                prefix = match.group(0)[: match.start("value") - match.start()]
                return f"{prefix}{REDACTED}"
            return REDACTED

        new_result = pattern.sub(replace, result)
        if new_result != result:
            changed = True
            result = new_result
    return result, changed
