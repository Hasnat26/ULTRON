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


def new_audit_id() -> str:
    return uuid.uuid4().hex


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def canonical_args(args: Any) -> Any:
    """Args as recorded: file content is never logged, only its length and SHA-256.

    Secret redaction of other fields is slice S3 (plan v1.1).
    """
    if not isinstance(args, dict):
        return None
    out: dict[str, Any] = {}
    for key, value in args.items():
        if key == "content" and isinstance(value, str):
            data = value.encode("utf-8", errors="surrogatepass")
            out[key] = {"len": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        elif isinstance(value, (str, int, float, bool)) or value is None:
            out[key] = value
        else:
            out[key] = {"type": type(value).__name__}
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
