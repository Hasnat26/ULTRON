"""Path guard for the Tool Broker: pure functions, standard library only (slice S2a).

Order (plan v1.2, section 2, steps 6-7):
  6. string-level checks on the raw path, BEFORE any resolution -> E_PATH_VARIANT_BLOCKED
  7. resolve (realpath: follows junctions and symlinks) and check containment against the workspace root,
     which is resolved on every call (never cached) -> E_PATH_OUTSIDE_WORKSPACE
A path that fails step 6 is never resolved or touched.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Optional, Union

VARIANT = "E_PATH_VARIANT_BLOCKED"
OUTSIDE = "E_PATH_OUTSIDE_WORKSPACE"

PathLike = Union[str, Path]

# Only absolute paths with a drive letter: "X:\..." or "X:/...".
_DRIVE_ABSOLUTE = re.compile(r"^[A-Za-z]:[\\/]")
_SEPARATORS = re.compile(r"[\\/]")
# Characters Windows does not allow in names; ':' is handled separately (drive colon vs ADS).
_INVALID_CHARS = set('<>"|?*')
# DOS device names, matched on the part before the first dot, case-insensitive, trailing spaces ignored.
_DEVICE_NAMES = (
    {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"}
    | {f"COM{i}" for i in range(1, 10)}
    | {f"LPT{i}" for i in range(1, 10)}
    | {"COM\u00b9", "COM\u00b2", "COM\u00b3", "LPT\u00b9", "LPT\u00b2", "LPT\u00b3"}
)


@dataclass(frozen=True)
class PathVerdict:
    reason: Optional[str]      # None = inside the workspace; else VARIANT or OUTSIDE
    resolved: Optional[str]    # resolved absolute path when reason is None
    detail: str                # short explanation (for debugging; not a contract field)


def variant_problem(raw: str) -> Optional[str]:
    """Step 6. Returns a short description of the first problem found, or None if the string is a plain
    absolute drive path. Raises TypeError for non-strings (the schema step guarantees a string)."""
    if not isinstance(raw, str):
        raise TypeError("path must be a string")
    if not raw:
        return "empty path"
    if any(ord(ch) < 0x20 for ch in raw):
        return "control character or NUL"
    if raw[:2] in ("\\\\", "//", "\\/", "/\\"):
        return "UNC or namespace prefix"
    if raw[0] in "\\/":
        return "rooted path without drive (incl. /mnt style)"
    if not _DRIVE_ABSOLUTE.match(raw):
        return "not an absolute drive path (relative or drive-relative)"
    if ":" in raw[2:]:
        return "colon after the drive (alternate data stream)"
    if any(ch in _INVALID_CHARS for ch in raw):
        return "wildcard or invalid character"
    segments = _SEPARATORS.split(raw[3:])
    for index, seg in enumerate(segments):
        if seg == "":
            if index == len(segments) - 1:
                continue  # one trailing separator is allowed
            return "empty segment"
        if seg in (".", ".."):
            return "dot segment"
        if seg.endswith(".") or seg.endswith(" "):
            return "trailing dot or space"
        if seg.split(".", 1)[0].rstrip(" ").upper() in _DEVICE_NAMES:
            return "DOS device name"
    return None


def _norm(path: str) -> str:
    return os.path.normcase(os.path.normpath(path))


def is_within(resolved: str, root_resolved: str) -> bool:
    """Containment by path components (not string prefix): 'workspace2' is not inside 'workspace'."""
    try:
        return os.path.commonpath([_norm(resolved), _norm(root_resolved)]) == _norm(root_resolved)
    except ValueError:  # different drives, or mixed absolute/relative
        return False


def is_secret(resolved: str, secret_paths) -> bool:
    """Step 8 (S3): the resolved path is a secret path, or lies inside a secret folder. Secret paths are
    resolved on every call (never cached). If one cannot be resolved, fail closed (treat as secret)."""
    for secret in secret_paths:
        try:
            secret_resolved = os.path.realpath(os.fspath(secret))
        except (OSError, ValueError):
            return True
        if is_within(resolved, secret_resolved):
            return True
    return False


def check_path(raw: str, workspace_root: PathLike) -> PathVerdict:
    """Steps 6 and 7 for one call. The workspace root is resolved here, on every call."""
    problem = variant_problem(raw)
    if problem is not None:
        return PathVerdict(VARIANT, None, problem)
    try:
        root_resolved = os.path.realpath(os.fspath(workspace_root))
        resolved = os.path.realpath(raw)
    except (OSError, ValueError) as exc:
        return PathVerdict(OUTSIDE, None, f"cannot resolve: {type(exc).__name__}")
    if not is_within(resolved, root_resolved):
        return PathVerdict(OUTSIDE, None, "resolves outside the workspace")
    return PathVerdict(None, resolved, "inside")
