"""G0 tool registry and request validation (standard library only).

Contract: docs/architecture/broker-interface-v1.md. Plan: docs/architecture/broker-implementation-plan-v1.md (S1).
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

# PROPOSED limits from broker-interface-v1.md rule 7 (placeholders, not measured).
ARGS_MAX_BYTES = 64 * 1024
READ_MAX_BYTES = 1024 * 1024
PATH_MAX_CHARS = 260

ORIGINS = frozenset({"user", "model", "document"})

# Design v1.2 section 3 (S5.4): task_id grammar, ASCII only.
TASK_ID_MAX = 128
_TASK_ID_RE = re.compile(r"[A-Za-z0-9._-]+", re.ASCII)

# Envelope fields and their types. Unknown or missing fields are a schema error.
ENVELOPE_FIELDS: dict[str, type] = {
    "call_id": str,
    "task_id": str,
    "tool": str,
    "args": dict,
    "origin": str,
    "ts": str,
}


@dataclass(frozen=True)
class ToolSpec:
    name: str
    level: int
    fields: dict[str, type]


REGISTRY: dict[str, ToolSpec] = {
    "fs.list": ToolSpec("fs.list", 1, {"path": str}),
    "fs.read": ToolSpec("fs.read", 1, {"path": str, "max_bytes": int}),
    "fs.create": ToolSpec("fs.create", 2, {"path": str, "content": str}),
    "task.open": ToolSpec("task.open", 0, {}),                    # S1: broker mints the task id (contract detail 13)
    "llm.ask": ToolSpec("llm.ask", 1, {"messages": list, "chat": bool}),        # S1: the only model-call path
    "app.open": ToolSpec("app.open", 1, {"app": str}),            # M4: a NAME from policy/computer.json, never a path or an argument
    "folder.open": ToolSpec("folder.open", 1, {"path": str}),
    "doc.read": ToolSpec("doc.read", 1, {"path": str}),            # S6: workspace\inbox only, user origin only, parsed in a job-object child
    "site.open": ToolSpec("site.open", 1, {"site": str}),         # S5: a NAME from policy/computer.json "sites", never a URL
    "system.status": ToolSpec("system.status", 0, {}),
    "file.search": ToolSpec("file.search", 0, {"root": str, "query": str}),
    # M-E memory (charter v1.4). origin must be "user"; the field is named "content" so the audit logs only its length and sha256.
    # No memory.delete / approve / propose: a hard delete, restore and purge are owner-written files (broker_memory.py), never a pipe call.
    # memory.extract takes NO arguments: the broker uses the typed message it recorded from this task's chat turn, nothing the caller sends.
    "memory.save": ToolSpec("memory.save", 1, {"content": str}),
    "memory.extract": ToolSpec("memory.extract", 1, {}),
    "memory.forget": ToolSpec("memory.forget", 1, {"id": str}),
    "memory.replace": ToolSpec("memory.replace", 1, {"id": str, "content": str}),
    "memory.list": ToolSpec("memory.list", 1, {}),
    "memory.context": ToolSpec("memory.context", 1, {}),
    # Stage 1 S2 (charter v1.5): tasks and reminders. origin must be "user"; never sent to a model. "content" so the audit logs only length + sha256.
    "todo.add": ToolSpec("todo.add", 1, {"content": str, "due": str}),
    "todo.list": ToolSpec("todo.list", 1, {}),
    "todo.done": ToolSpec("todo.done", 1, {"id": str}),
    "remind.add": ToolSpec("remind.add", 1, {"content": str, "at": str}),
    "remind.cancel": ToolSpec("remind.cancel", 1, {"id": str}),
    "remind.due": ToolSpec("remind.due", 1, {}),   # S3: returns due reminders and marks them fired (state change, so level 1)
}


class Rejected(Exception):
    """A validation step denied the request with a contract reason code."""

    def __init__(self, reason_code: str) -> None:
        super().__init__(reason_code)
        self.reason_code = reason_code


def _is_type(value: Any, expected: type) -> bool:
    # bool is a subclass of int; a boolean is never a valid integer argument.
    if expected is int:
        return isinstance(value, int) and not isinstance(value, bool)
    return isinstance(value, expected)


def check_envelope(request: Any) -> dict[str, Any]:
    """Step 1: the request must be a dict with exactly the envelope fields, correctly typed."""
    if not isinstance(request, dict):
        raise Rejected("E_SCHEMA_INVALID")
    if set(request) != set(ENVELOPE_FIELDS):
        raise Rejected("E_SCHEMA_INVALID")
    for name, expected in ENVELOPE_FIELDS.items():
        if not _is_type(request[name], expected):
            raise Rejected("E_SCHEMA_INVALID")
    if not request["call_id"] or not request["task_id"]:
        raise Rejected("E_SCHEMA_INVALID")
    if len(request["task_id"]) > TASK_ID_MAX or not _TASK_ID_RE.fullmatch(request["task_id"]):
        raise Rejected("E_SCHEMA_INVALID")
    if request["origin"] not in ORIGINS:
        raise Rejected("E_SCHEMA_INVALID")
    return request


def check_size(args: dict[str, Any]) -> None:
    """Step 3: serialized args must not exceed ARGS_MAX_BYTES."""
    try:
        encoded = json.dumps(args, ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError):
        raise Rejected("E_SCHEMA_INVALID") from None
    if len(encoded) > ARGS_MAX_BYTES:
        raise Rejected("E_ARGS_OVERSIZE")


def check_registry(tool: str) -> ToolSpec:
    """Step 4: only registered tools."""
    spec = REGISTRY.get(tool)
    if spec is None:
        raise Rejected("E_UNREGISTERED_TOOL")
    return spec


def check_schema(spec: ToolSpec, args: dict[str, Any]) -> None:
    """Step 5: exactly the tool's fields, correctly typed; then the per-field limits."""
    if set(args) != set(spec.fields):
        raise Rejected("E_SCHEMA_INVALID")
    for name, expected in spec.fields.items():
        if not _is_type(args[name], expected):
            raise Rejected("E_SCHEMA_INVALID")
    if "max_bytes" in args:
        if args["max_bytes"] < 1:
            raise Rejected("E_SCHEMA_INVALID")
        if args["max_bytes"] > READ_MAX_BYTES:
            raise Rejected("E_ARGS_OVERSIZE")
    if "path" in args:
        if not args["path"]:
            raise Rejected("E_SCHEMA_INVALID")
        if len(args["path"]) > PATH_MAX_CHARS:
            raise Rejected("E_ARGS_OVERSIZE")
    if "query" in args:
        if not args["query"] or any(c in args["query"] for c in '\\/:*?"<>|') or ".." in args["query"] or not args["query"].isprintable():
            raise Rejected("E_SCHEMA_INVALID")
        if len(args["query"]) > 64:
            raise Rejected("E_ARGS_OVERSIZE")
    if "app" in args and (not args["app"] or len(args["app"]) > 32):
        raise Rejected("E_SCHEMA_INVALID")
    for key in ("due", "at"):   # S2: timestamps are short ASCII
        if key in args and (len(args[key]) > 32 or not args[key].isascii()):
            raise Rejected("E_SCHEMA_INVALID")
