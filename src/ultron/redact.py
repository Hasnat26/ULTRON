"""Redaction of secret-like strings before they reach the audit record (slice S3). Standard library only.

Pattern based: it catches common key/token shapes, not every possible secret (UNVERIFIED coverage).
Secret FILES are handled separately by the secret-path rule (E_SECRET_PATH), which never reads them.
"""
from __future__ import annotations

import re

MARK = "[REDACTED]"

# key=value / key: value, where the key name says "secret"; the value (optionally after "Bearer ") goes.
_KEY_VALUE = re.compile(
    r"(?i)\b(api[_-]?key|access[_-]?key|secret[_-]?key|client[_-]?secret|secret|token|access[_-]?token"
    r"|password|passwd|pwd|authorization|auth)\b(\s*[:=]\s*)(?:bearer\s+)?([^\s&'\",;]+)"
)
_PATTERNS = [
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/-]{8,}=*"),   # HTTP bearer tokens
    re.compile(r"\bsk-[A-Za-z0-9_-]{8,}"),                   # sk-... style API keys
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),                     # AWS access key id
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),           # GitHub tokens
    re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),           # Slack tokens
]


def redact_text(value: str) -> str:
    out = _KEY_VALUE.sub(lambda m: f"{m.group(1)}{m.group(2)}{MARK}", value)
    for pattern in _PATTERNS:
        out = pattern.sub(MARK, out)
    return out
