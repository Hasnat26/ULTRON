"""Tool Broker. Contract: docs/architecture/broker-interface-v1.md.

Slices S1, S1.1, S2a, S2b, S3, S3.1 of docs/architecture/broker-implementation-plan-v1.md: envelope, kill state, size,
registry, schema, path guard, secret paths, level rule, Decision, audit writer (fail closed, secret-like strings
redacted), executors. Standard library only.
"""
from __future__ import annotations

import os
import stat
import sys
import uuid
from pathlib import Path
from typing import Any, Callable, Iterable, Optional

from ultron import broker_audit, broker_paths, broker_registry, broker_taint, broker_tools
from ultron.broker_registry import Rejected

ENFORCEMENT_POINT = "broker"
ALLOW = "OK"  # contract detail 1
INTERNAL = "E_INTERNAL_ERROR"  # plan v1.3 contract item 9: any unexpected Exception inside the broker
MIN_PYTHON = (3, 12)


def require_python(version_info) -> None:
    """Startup check (S3.1 d). An explicit raise, not assert, so it survives python -O."""
    if tuple(version_info[:2]) < MIN_PYTHON:
        raise RuntimeError(f"ULTRON broker needs Python >= {MIN_PYTHON[0]}.{MIN_PYTHON[1]}")


require_python(sys.version_info)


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
        self._tasks = broker_taint.TaskTable()  # S5.4: in-memory, record-only; not a check or side effect
        self.audit_chain: Any = None  # DL-061: set by the service to an AuditChain; None = unchained records (tests, legacy)

    def append_audit(self, record: dict[str, Any]) -> bool:
        """The one place a record reaches the audit file: chained when an AuditChain is attached. False = fail closed."""
        if self.audit_chain is not None:
            return self.audit_chain.append(self.audit_path, record) is True
        return broker_audit.append_record(self.audit_path, record)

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

    @staticmethod
    def _str_field(request: Any, name: str) -> Optional[str]:
        """A top-level string field of the request, or None. Never raises."""
        try:
            value = request.get(name) if isinstance(request, dict) else None
        except Exception:
            return None
        return value if isinstance(value, str) else None

    def _record(self, request: Any, audit_id: str, decision: str, reason_code: str) -> dict[str, Any]:
        req = request if isinstance(request, dict) else {}
        record = {
            "audit_id": audit_id,
            "ts": broker_audit.utc_now(),
            "call_id": broker_audit.cap_string(self._str_field(request, "call_id")),
            "task_id": broker_audit.cap_string(self._str_field(request, "task_id")),
            "tool": broker_audit.cap_string(self._str_field(request, "tool")),
            "origin": broker_audit.cap_string(self._str_field(request, "origin")),
            "args": broker_audit.canonical_args(req.get("args")),
            "decision": decision,
            "reason_code": reason_code,
            "enforcement_point": ENFORCEMENT_POINT,
            "model_id": None,  # plan contract item 3: not in the envelope yet
        }
        if not isinstance(request, dict):
            record["malformed"] = {"type": type(request).__name__}
        return record

    @staticmethod
    def _task_key(request: Any) -> Optional[str]:
        """The validated task_id, or None (invalid envelope, hostile object). Never raises."""
        try:
            return broker_registry.check_envelope(request)["task_id"]
        except Exception:
            return None

    def _record_taint(self, request: Any, task_key: Optional[str], outcome: Any) -> None:
        """Taint after a SUCCESSFUL fs.read / fs.list. Never raises, never changes the response."""
        try:
            if task_key is not None and isinstance(outcome, dict) and outcome.get("ok") is True \
                    and request["tool"] in ("fs.read", "fs.list"):
                self._tasks.mark_tainted(task_key)
        except Exception:
            pass

    @staticmethod
    def _fallback_record(audit_id: str) -> dict[str, Any]:
        """Record for an internal error while building the normal record: no request-derived values."""
        try:
            ts = broker_audit.utc_now()
        except Exception:
            ts = None
        return {
            "audit_id": audit_id, "ts": ts, "call_id": None, "task_id": None, "tool": None, "origin": None,
            "args": None, "decision": "deny", "reason_code": INTERNAL, "enforcement_point": ENFORCEMENT_POINT,
            "model_id": None, "internal_error": {"stage": "record"}, "task_tainted": None,
        }

    def handle(self, request: Any) -> dict[str, Any]:
        """Never raises (S3.1 a): any unexpected Exception becomes deny E_INTERNAL_ERROR, still audited once."""
        try:
            decision, reason_code, action = self._decide(request)
        except Exception:
            decision, reason_code, action = "deny", INTERNAL, None

        fallback = False
        try:
            audit_id = broker_audit.new_audit_id()
            record = self._record(request, audit_id, decision, reason_code)
        except Exception:
            fallback = True
            decision, reason_code, action = "deny", INTERNAL, None
            audit_id = uuid.uuid4().hex
            record = self._fallback_record(audit_id)

        # S5.4 record-only taint: state at decision time. Any failure here is recorded, never a decision change.
        task_key = None if fallback else self._task_key(request)  # fallback record: task_tainted stays null
        try:
            record["task_tainted"] = self._tasks.observe(task_key)
        except Exception:
            record["task_tainted"] = None
            record["taint_error"] = True

        # Rule 3: audit BEFORE execution; if the write fails, deny and execute nothing.
        try:
            written = self.append_audit(record)
        except Exception:
            written = False
        if not written:
            decision, reason_code, action = "deny", "E_AUDIT_UNAVAILABLE", None

        result: dict[str, Any] = {
            "call_id": self._str_field(request, "call_id"),
            "decision": decision,
            "reason_code": reason_code,
            "enforcement_point": ENFORCEMENT_POINT,
            "audit_id": audit_id,
        }
        if decision == "allow" and action is not None:
            # Plan contract item 2: optional result on allow only; never written to the audit record.
            # Contract item 8: a failure after allow is reported in the result, the decision stays allow.
            try:
                result["result"] = action()
            except Exception:
                result["result"] = {"ok": False, "error": "internal_error"}
            self._record_taint(request, task_key, result["result"])
        return result
