"""Audit writer: JSON Lines, one record per handled request, fail closed (standard library only).

Contract details 2 and rule 3 in docs/architecture/broker-interface-v1.md: the record is written BEFORE any
execution; if the write fails the caller must deny E_AUDIT_UNAVAILABLE and execute nothing.
"""
from __future__ import annotations

import hashlib
import json
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ultron.redact import redact_text


def new_audit_id() -> str:
    return uuid.uuid4().hex


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


# Plan v1.2 (S1.1 a): no string longer than this goes into an audit record verbatim.
STRING_CAP = 512
HEAD_CHARS = 64
# Defensive bounds on the shape of recorded args (a 64 KB args object can still hold many keys).
MAX_KEYS = 32
KEY_CAP = 64
# Plan v1.3 (S3.1 c): redaction never scans more than this many characters of one string (64 KB of text,
# counted in characters). Only the first STRING_CAP characters or the 64-character head are ever recorded.
REDACT_MAX_CHARS = 64 * 1024


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="surrogatepass")).hexdigest()


def cap_string(value: Any) -> Any:
    """Secret-like parts are redacted (S3); then strings up to STRING_CAP characters are kept and longer
    ones become {len, sha256, head}. len and sha256 describe the original; head is taken after redaction.
    Redaction only sees the first REDACT_MAX_CHARS characters (S3.1 c)."""
    if not isinstance(value, str):
        return value
    clean = redact_text(value[:REDACT_MAX_CHARS])
    if len(value) > STRING_CAP:
        return {"len": len(value), "sha256": _sha256(value), "head": clean[:HEAD_CHARS]}
    return clean


def _cap_key(key: Any) -> str:
    key = str(key)
    return key if len(key) <= KEY_CAP else f"key-sha256:{_sha256(key)}"


def canonical_args(args: Any) -> Any:
    """Args as recorded. File content is never logged (only its length in UTF-8 bytes and SHA-256),
    other strings are capped (cap_string), nested values are recorded by type only.

    Secret-like strings are redacted by cap_string (S3).
    """
    if not isinstance(args, dict):
        return None
    out: dict[str, Any] = {}
    for index, (key, value) in enumerate(args.items()):
        if index >= MAX_KEYS:
            out["_truncated_keys"] = len(args) - MAX_KEYS
            break
        name = _cap_key(key)
        if key == "content" and isinstance(value, str):
            data = value.encode("utf-8", errors="surrogatepass")
            out[name] = {"len": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        elif isinstance(value, str):
            out[name] = cap_string(value)
        elif isinstance(value, (int, float, bool)) or value is None:
            out[name] = value
        else:
            out[name] = {"type": type(value).__name__}
    return out


def append_record(audit_path: Path, record: dict[str, Any]) -> bool:
    """Append one JSON line and flush it to disk. Returns False on any failure (caller fails closed).

    Never creates folders: a missing audit folder is a failure, not something to repair.
    """
    try:
        line = json.dumps(record, ensure_ascii=False, allow_nan=False) + "\n"
        with open(audit_path, "a", encoding="utf-8", newline="\n") as fh:
            fh.write(line)
            fh.flush()
            os.fsync(fh.fileno())
    except (OSError, TypeError, ValueError):
        return False
    return True
