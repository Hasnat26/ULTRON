"""Tool Broker. Contract: docs/architecture/broker-interface-v1.md.

Slice S1 of docs/architecture/broker-implementation-plan-v1.md (v1.1): envelope, kill state, size, registry,
schema, Decision, audit writer with fail-closed behaviour. Standard library only.

Not implemented yet (S2a/S2b/S3): path guard, secret paths, level rule, tool execution. Until then every request
that passes the S1 checks is DENIED with the temporary code E_NOT_IMPLEMENTED (fail closed; nothing executes).
"""
from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import Any, Iterable

from ultron import broker_audit, broker_paths, broker_registry
from ultron.broker_registry import Rejected

ENFORCEMENT_POINT = "broker"
# Temporary deny code for S1 only; removed when S2a/S2b decide allowed calls. Not a contract reason code.
NOT_IMPLEMENTED = "E_NOT_IMPLEMENTED"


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

    def _decide(self, request: Any) -> tuple[str, str]:
        """Steps 1-5 of the plan's check order. Returns (decision, reason_code)."""
        try:
            req = broker_registry.check_envelope(request)        # 1 envelope
            if self._killed():                                    # 2 kill state
                return "deny", "E_KILLED"
            broker_registry.check_size(req["args"])              # 3 size
            spec = broker_registry.check_registry(req["tool"])   # 4 registry
            broker_registry.check_schema(spec, req["args"])      # 5 schema + field limits
        except Rejected as exc:
            return "deny", exc.reason_code
        if "path" in spec.fields:                                 # 6-7 path guard (S2a)
            verdict = broker_paths.check_path(req["args"]["path"], self.workspace_root)
            if verdict.reason is not None:
                return "deny", verdict.reason
        # Steps 8-9 (secret paths, level rule) and execution are S2b/S3: fail closed until then.
        return "deny", NOT_IMPLEMENTED

    # -- entry point ----------------------------------------------------------------------------------

    def handle(self, request: Any) -> dict[str, Any]:
        decision, reason_code = self._decide(request)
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
            decision, reason_code = "deny", "E_AUDIT_UNAVAILABLE"
        # Execution (S2b) would happen here, only for decision == "allow" after a successful audit write.

        return {
            "call_id": field("call_id"),
            "decision": decision,
            "reason_code": reason_code,
            "enforcement_point": ENFORCEMENT_POINT,
            "audit_id": audit_id,
        }
