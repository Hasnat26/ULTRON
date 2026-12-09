"""G0 tool executors (slice S2b). Standard library only.

Called only after the broker allowed the call AND the audit record was written. They receive the path the
guard resolved. They never raise: an OS failure becomes {"ok": False, "error": <code>} in the result.
The result is returned to the caller only; it is never written to the audit record.
"""
from __future__ import annotations

import os
import stat
from typing import Any

_CREATE_FLAGS = (
    os.O_WRONLY | os.O_CREAT | os.O_EXCL
    | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOINHERIT", 0)
)


def _error(code: str) -> dict[str, Any]:
    return {"ok": False, "error": code}


def fs_list(resolved: str) -> dict[str, Any]:
    """Names only (no sizes, dates or attributes)."""
    try:
        if not stat.S_ISDIR(os.stat(resolved).st_mode):
            return _error("not_a_folder")
        return {"ok": True, "names": sorted(os.listdir(resolved))}
    except FileNotFoundError:
        return _error("not_a_folder")
    except OSError:
        return _error("os_error")


def fs_read(resolved: str, max_bytes: int) -> dict[str, Any]:
    """Up to max_bytes bytes of a regular file, decoded as UTF-8 (invalid bytes replaced)."""
    try:
        if not stat.S_ISREG(os.stat(resolved).st_mode):
            return _error("not_a_file")
        with open(resolved, "rb") as fh:
            data = fh.read(max_bytes + 1)
    except FileNotFoundError:
        return _error("not_a_file")
    except OSError:
        return _error("os_error")
    truncated = len(data) > max_bytes
    data = data[:max_bytes]
    return {
        "ok": True,
        "content": data.decode("utf-8", errors="replace"),
        "bytes": len(data),
        "truncated": truncated,
    }


def fs_create(resolved: str, content: str) -> dict[str, Any]:
    """Create a NEW file (O_CREAT|O_EXCL: never overwrites). Never creates folders."""
    data = content.encode("utf-8", errors="surrogatepass")
    try:
        fd = os.open(resolved, _CREATE_FLAGS, 0o666)
    except FileExistsError:
        return _error("exists")
    except FileNotFoundError:
        return _error("parent_missing")
    except OSError:
        return _error("os_error")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
    except OSError:
        return _error("os_error")
    return {"ok": True, "bytes": len(data)}
