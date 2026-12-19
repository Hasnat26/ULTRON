# Adapted from NousResearch/hermes-agent approval/write_approval.py @ 4f5e2f7f63027659e85e989772d64e81fc244610 (MIT, see vendor/hermes/LICENSE).
# MODIFIED for ULTRON (2026-12-19): only the file-per-pending-record idea is kept (no skills, no config gate, no inline prompt). Unlike upstream,
# a failed disk write RAISES (fail closed) instead of returning a record. Approval is NOT here: it is an owner-written file the broker checks.
"""Pending memory items: <dir>/pending/<id>.json, id = first 12 hex of sha256(text). Written by the broker only."""
from __future__ import annotations

import hashlib
import json
import os
import re
import time
from pathlib import Path

from ultron.memory import threat

_ID = re.compile(r"[0-9a-f]{12}\Z")


class PendingError(Exception):
    def __init__(self, code: str = "E_MEMORY_WRITE", detail: str = "") -> None:
        super().__init__(code)
        self.code, self.detail = code, detail


def item_id(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]


def _path(base, pid: str) -> Path | None:
    return Path(base) / "pending" / (pid + ".json") if isinstance(pid, str) and _ID.match(pid) else None


def stage(base, text: str) -> dict:
    """Persist a pending item and return its record; raises PendingError if it could not be written (nothing is staged)."""
    if (v := threat.check(text)) is not None:   # the check runs here, so no caller can stage unchecked text
        raise PendingError(v.code, v.detail)
    rec = {"id": item_id(text), "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(), "text": text, "created_at": time.time()}
    p = _path(base, rec["id"])
    tmp = p.with_suffix(".tmp")
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp.write_text(json.dumps(rec, ensure_ascii=True), encoding="utf-8")
        os.replace(tmp, p)
    except OSError as e:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise PendingError("E_MEMORY_WRITE", type(e).__name__) from None
    return rec


def get(base, pid: str) -> dict | None:
    """The record, or None if absent, unreadable, malformed, or its id/sha256 do not match its text (edited after staging)."""
    p = _path(base, pid)
    if p is None:
        return None
    try:
        r = json.loads(p.read_text(encoding="utf-8"))
        t = r["text"]
        if not isinstance(t, str) or r["id"] != pid or r["sha256"] != hashlib.sha256(t.encode("utf-8")).hexdigest() or item_id(t) != pid or threat.check(t) is not None or isinstance(r["created_at"], bool) or not isinstance(r["created_at"], (int, float)):
            return None
        return r
    except (OSError, ValueError, KeyError, TypeError):
        return None


def list_pending(base) -> list[dict]:
    d = Path(base) / "pending"
    out = [r for f in (d.glob("*.json") if d.is_dir() else []) if (r := get(base, f.stem)) is not None]
    return sorted(out, key=lambda r: r.get("created_at", 0))


def discard(base, pid: str) -> bool:
    p = _path(base, pid)
    try:
        if p is not None and p.exists():
            p.unlink()
            return True
    except OSError:
        pass
    return False
