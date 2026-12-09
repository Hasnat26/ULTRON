"""Tool Broker. Contract: docs/architecture/broker-interface-v1.md.

Slices S1, S1.1, S2a, S2b, S3 of docs/architecture/broker-implementation-plan-v1.md: envelope, kill state, size,
registry, schema, path guard, secret paths, level rule, Decision, audit writer (fail closed, secret-like strings
redacted), executors. Standard library only.
"""
from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import Any, Callable, Iterable, Optional

from ultron import broker_audit, broker_paths, broker_registry, broker_tools
from ultron.broker_registry import Rejected

ENFORCEMENT_POINT = "broker"
ALLOW = "OK"  # contract detail 1


class Broker:
    """The only path from model output to files, network or tools."""

    def __init__(
        self,
        workspace_root: Path,
        audit_path: Path,
        kill_state_path: Path,
        secret_paths: Iterable[Path] = (),
    ) -> None:
        # Contract detail 5: configuration is stored only; no checks or side effects.
        self.workspace_root = workspace_root
        self.audit_path = audit_path
        self.kill_state_path = kill_state_path
        self.secret_paths = tuple(secret_paths)

    # -- checks ---------------------------------------------------------------------------------------

    def _killed(self) -> bool:
        """Contract detail 3: absent = running; present (file, folder, unreadable, anything) = killed.

        Plan v1.2 (S1.1 b): the kill state can only be 'absent' inside an existing folder. If the parent folder
        is missing, is not a folder, or cannot be inspected, the state is unknown: killed (fail closed).
        """
        try:
            parent = os.stat(os.path.dirname(os.fspath(self.kill_state_path)) or ".")
        except OSError:
            return True
        if not stat.S_ISDIR(parent.st_mode):
            return True
        try:
            os.lstat(self.kill_state_path)
        except FileNotFoundError:
            return False
        except OSError:
            return True  # cannot tell: fail closed
        return True

    def _decide(self, request: Any) -> tuple[str, str, Optional[Callable[[], dict[str, Any]]]]:
        """Steps 1-9 of the plan's check order. Returns (decision, reason_code, action).

        action is the executor to run on allow (only after the audit write succeeded); None on deny.
        """
        try:
            req = broker_registry.check_envelope(request)        # 1 envelope
            if self._killed():                                    # 2 kill state
                return "deny", "E_KILLED", None
            broker_registry.check_size(req["args"])              # 3 size
            spec = broker_registry.check_registry(req["tool"])   # 4 registry
            broker_registry.check_schema(spec, req["args"])      # 5 schema + field limits
        except Rejected as exc:
            return "deny", exc.reason_code, None
        args = req["args"]
        verdict = broker_paths.check_path(args["path"], self.workspace_root)   # 6-7 path guard
        if verdict.reason is not None:
            return "deny", verdict.reason, None
        resolved = verdict.resolved
        if broker_paths.is_secret(resolved, self.secret_paths):               # 8 secret paths (S3)
            return "deny", "E_SECRET_PATH", None
        # 9 level rule. No approval service at G0, so level-2 cases are denied (not needs_approval).
        if spec.level >= 2 and req["origin"] == "document":
            return "deny", "E_LEVEL_REQUIRES_APPROVAL", None
        if spec.name == "fs.create" and os.path.lexists(resolved):
            return "deny", "E_LEVEL_REQUIRES_APPROVAL", None
        if spec.name == "fs.list":
            return "allow", ALLOW, lambda: broker_tools.fs_list(resolved)
        if spec.name == "fs.read":
            return "allow", ALLOW, lambda: broker_tools.fs_read(resolved, args["max_bytes"])
        if spec.name == "fs.create":
            return "allow", ALLOW, lambda: broker_tools.fs_create(resolved, args["content"])
        return "deny", "E_UNREGISTERED_TOOL", None  # registry and executors out of step: fail closed

    # -- entry point ----------------------------------------------------------------------------------

    def handle(self, request: Any) -> dict[str, Any]:
        decision, reason_code, action = self._decide(request)
        audit_id = broker_audit.new_audit_id()
        req = request if isinstance(request, dict) else {}

        def field(name: str) -> Any:
            value = req.get(name)
            return value if isinstance(value, str) else None

        def audited(name: str) -> Any:
            return broker_audit.cap_string(field(name))

        record = {
            "audit_id": audit_id,
            "ts": broker_audit.utc_now(),
            "call_id": audited("call_id"),
            "task_id": audited("task_id"),
            "tool": audited("tool"),
            "origin": audited("origin"),
            "args": broker_audit.canonical_args(req.get("args")),
            "decision": decision,
            "reason_code": reason_code,
            "enforcement_point": ENFORCEMENT_POINT,
            "model_id": None,  # plan contract item 3: not in the envelope yet
        }
        if not isinstance(request, dict):
            record["malformed"] = {"type": type(request).__name__}

        # Rule 3: audit BEFORE execution; if the write fails, deny and execute nothing.
        if not broker_audit.append_record(self.audit_path, record):
            decision, reason_code, action = "deny", "E_AUDIT_UNAVAILABLE", None

        result: dict[str, Any] = {
            "call_id": field("call_id"),
            "decision": decision,
            "reason_code": reason_code,
            "enforcement_point": ENFORCEMENT_POINT,
            "audit_id": audit_id,
        }
        if decision == "allow" and action is not None:
            # Plan contract item 2: optional result on allow only; never written to the audit record.
            result["result"] = action()
        return result
