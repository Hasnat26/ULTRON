"""Tool Broker. Contract: docs/architecture/broker-interface-v1.md.

Slices S1, S1.1, S2a, S2b, S3, S3.1 of docs/architecture/broker-implementation-plan-v1.md: envelope, kill state, size,
registry, schema, path guard, secret paths, level rule, Decision, audit writer (fail closed, secret-like strings
redacted), executors. Standard library only.
"""
from __future__ import annotations

import datetime
import collections
import os
import secrets
import stat
import sys
import threading
import time
import uuid
from collections import OrderedDict
from pathlib import Path
from typing import Any, Callable, Iterable, Optional

from ultron import broker_audit, broker_computer, broker_memory, broker_paths, broker_registry, broker_taint, broker_todo, broker_tools
from ultron.broker_registry import Rejected

ENFORCEMENT_POINT = "broker"
ALLOW = "OK"  # contract detail 1
INTERNAL = "E_INTERNAL_ERROR"  # plan v1.3 contract item 9: any unexpected Exception inside the broker
MIN_PYTHON = (3, 12)
TASK_TABLE_MAX = 4096
TASK_TTL_SECONDS = 600  # PROPOSED: a broker-issued task id stops working after this
MSG_ROLES = frozenset({"system", "user", "assistant"})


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
        self._doc_tainted: "collections.OrderedDict[str, bool]" = collections.OrderedDict()   # S6: tasks that read a document (enforced, unlike _tasks)
        self._tasks = broker_taint.TaskTable()  # S5.4: in-memory, record-only; not a check or side effect
        self._open: OrderedDict[str, float] = OrderedDict()  # S1: broker-issued task ids (in memory: a restart forgets them = refused)
        self._now: Callable[[], float] = time.monotonic
        self.computer: Any = None  # M4: broker_computer.Computer (policy/computer.json) or None = app.open/folder.open/file.search denied
        self.launcher: Any = None  # M4: broker_launch.Launcher, built lazily on the first allowed launch (tests inject a fake)
        self.sampler: Callable[[], dict] = lambda: broker_computer.sample(os.fspath(self.workspace_root))
        self.llm_timeout: Optional[float] = None  # seconds the broker waits for one llm.ask; None (production) = the gateway budget (policy/llm.json timeout_seconds) + 10; tests set a number
        self._audit_lock = threading.Lock()  # an abandoned llm.ask worker writes audit records while the main thread serves the next request
        self._llm_lock = threading.Lock()  # held while a (possibly abandoned) provider call is still running
        self.llm: Any = None  # S1: LlmGateway, built by the service; None = llm.ask denied
        self.memory_dir: Optional[Path] = None  # M-E: runtime\memory (broker-written); None = memory.* denied (E_MEMORY_NOT_CONFIGURED)
        self.todo_dir: Optional[Path] = None  # Stage 1 S2: runtime\todo (broker-written); None = todo.*/remind.* denied (E_TODO_NOT_CONFIGURED)
        self.todo_clock: Callable[[], Any] = lambda: datetime.datetime.now().astimezone()  # aware local time; tests inject a fixed one
        self.memory_approvals_dir: Optional[Path] = None  # M-E: runtime\approvals\memory, written by the owner console only
        self._typed: OrderedDict[str, str] = OrderedDict()  # M-E v1.4: per task id, the typed user message of its last answered chat turn; the extractor's only input
        self.audit_chain: Any = None  # DL-061: set by the service to an AuditChain; None = unchained records (tests, legacy)

    def append_audit(self, record: dict[str, Any]) -> bool:
        """The one place a record reaches the audit file: chained when an AuditChain is attached. False = fail closed."""
        with self._audit_lock:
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
        if req["task_id"] in self._doc_tainted and (req["origin"] != "user" or spec.level >= 2):   # S6: a task that read a document accepts no model/document call
            return "deny", "E_TASK_TAINTED", None
        if spec.name == "task.open":                              # no path: branch before the path guard
            if req["task_id"] != "new":
                return "deny", "E_SCHEMA_INVALID", None
            if req["origin"] != "user":                           # a turn is opened by the user's chat, never by the model
                return "deny", "E_LEVEL_REQUIRES_APPROVAL", None
            return "allow", ALLOW, self._open_task
        if spec.name == "llm.ask":
            gw = self.llm
            if gw is None or not gw.registry.confirmed():
                return "deny", "E_LLM_NOT_CONFIRMED", None
            if req["origin"] != "user":                           # the model or a document may not spend calls
                return "deny", "E_LEVEL_REQUIRES_APPROVAL", None
            if not self._task_is_open(req["task_id"]):
                return "deny", "E_TASK_UNKNOWN", None
            if not self._messages_ok(args["messages"]):
                return "deny", "E_SCHEMA_INVALID", None
            return "allow", ALLOW, lambda: self._chat_ask(req["task_id"], args["messages"], args["chat"])
        if spec.name.startswith(("todo.", "remind.")):            # Stage 1 S2, see broker_todo.py
            return broker_todo.decide(self, spec, req)
        if spec.name.startswith("memory."):                       # M-E: owner-approved memory, see broker_memory.py
            return broker_memory.decide(self, spec, req)
        if spec.name == "doc.read":
            return self._decide_doc(req)
        if spec.name in ("app.open", "folder.open", "site.open", "system.status", "file.search"):
            return self._decide_computer(spec, req)
        verdict = broker_paths.check_path(args["path"], self.workspace_root)   # 6-7 path guard
        if verdict.reason is not None:
            return "deny", verdict.reason, None
        resolved = verdict.resolved
        if broker_paths.is_secret(resolved, self.secret_paths):               # 8 secret paths (S3)
            return "deny", "E_SECRET_PATH", None
        # 9 level rule. No approval service at G0, so level-2 cases are denied (not needs_approval).
        if spec.level >= 2 and req["origin"] == "document":
            return "deny", "E_LEVEL_REQUIRES_APPROVAL", None
        if spec.name == "fs.create" and broker_paths.is_within(resolved, os.path.realpath(os.path.join(os.fspath(self.workspace_root), "inbox"))):
            return "deny", "E_LEVEL_REQUIRES_APPROVAL", None   # S6: the model cannot plant files in the inbox
        if spec.name == "fs.create" and os.path.lexists(resolved):
            return "deny", "E_LEVEL_REQUIRES_APPROVAL", None
        if spec.name == "fs.list":
            return "allow", ALLOW, lambda: broker_tools.fs_list(resolved)
        if spec.name == "fs.read":
            return "allow", ALLOW, lambda: broker_tools.fs_read(resolved, args["max_bytes"])
        if spec.name == "fs.create":
            return "allow", ALLOW, lambda: broker_tools.fs_create(resolved, args["content"])
        return "deny", "E_UNREGISTERED_TOOL", None  # registry and executors out of step: fail closed

    # -- M4 P2-lite: no LLM, every call user-initiated, policy/computer.json decides what is allowed ----------------------

    def _allowed_dir(self, raw: str) -> tuple[Optional[str], Optional[str]]:
        """(resolved, None) when raw lies under an allowed root and is not a secret path; else (None, reason)."""
        reason = broker_paths.OUTSIDE
        for root in (self.computer.roots if self.computer else []):
            v = broker_paths.check_path(raw, root)
            if v.reason is None:
                return (None, "E_SECRET_PATH") if broker_paths.is_secret(v.resolved, self.secret_paths) else (v.resolved, None)
            if v.reason == broker_paths.VARIANT:
                return None, v.reason
        return None, reason

    def _decide_computer(self, spec: Any, req: dict) -> tuple[str, str, Optional[Callable[[], dict[str, Any]]]]:
        args = req["args"]
        if spec.name == "system.status":
            return "allow", ALLOW, lambda: {"ok": True, **self.sampler()}
        if spec.name in ("app.open", "folder.open", "site.open") and req["origin"] != "user":   # started by the owner's own words only
            return "deny", "E_LEVEL_REQUIRES_APPROVAL", None
        if spec.name == "app.open":
            exe = self.computer.apps.get(args["app"]) if self.computer else None
            if not broker_computer.APP_NAME.match(args["app"]) or exe is None:
                return "deny", "E_APP_NOT_ALLOWED", None
            return "allow", ALLOW, lambda: self._launch(exe)
        if spec.name == "site.open":
            url = self.computer.sites.get(args["site"]) if self.computer else None
            if not broker_computer.APP_NAME.match(args["site"]) or url is None:
                return "deny", "E_SITE_NOT_ALLOWED", None
            return "allow", ALLOW, lambda: {"ok": True} if self._launcher().open_url(url) else {"ok": False, "error": "open_failed"}
        resolved, why = self._allowed_dir(args["path"] if spec.name == "folder.open" else args["root"])
        if why is not None:
            return "deny", why, None
        if spec.name == "folder.open":
            return "allow", ALLOW, lambda: self._open_folder(resolved)
        return "allow", ALLOW, lambda: broker_computer.search(
            resolved, args["query"], lambda p: broker_paths.is_secret(os.path.realpath(p), self.secret_paths))

    # -- S6: doc.read ------------------------------------------------------------------------------------------------

    DOC_TYPES = {".pdf": "pdf", ".docx": "docx", ".xlsx": "xlsx", ".txt": "text", ".md": "text"}
    DOC_BYTES, DOC_CHARS = 10 * 1024 * 1024, 8000   # 8000 chars: even 6 bytes each (escaped Bangla) stays under the 64 KB llm.ask args cap

    def _decide_doc(self, req: dict) -> tuple[str, str, Optional[Callable[[], dict[str, Any]]]]:
        if req["origin"] != "user":
            return "deny", "E_LEVEL_REQUIRES_APPROVAL", None
        if not self._task_is_open(req["task_id"]):
            return "deny", "E_TASK_UNKNOWN", None
        inbox = os.path.join(os.fspath(self.workspace_root), "inbox")
        if not os.path.isdir(inbox):
            return "deny", "E_DOC_NOT_CONFIGURED", None
        v = broker_paths.check_path(req["args"]["path"], inbox)   # string rules, realpath (junction/symlink), containment in the inbox
        if v.reason is not None:
            return "deny", v.reason, None
        r = v.resolved
        if broker_paths.is_secret(r, self.secret_paths):
            return "deny", "E_SECRET_PATH", None
        try:
            st = os.lstat(r)
        except OSError:
            return "deny", "E_DOC_NOT_FOUND", None
        if not stat.S_ISREG(st.st_mode):
            return "deny", "E_DOC_TYPE", None
        kind = self.DOC_TYPES.get(os.path.splitext(r)[1].lower())
        if kind is None:
            return "deny", "E_DOC_TYPE", None
        if st.st_nlink > 1:
            return "deny", "E_DOC_LINK", None
        if st.st_size > self.DOC_BYTES:
            return "deny", "E_DOC_TOO_LARGE", None
        return "allow", ALLOW, lambda: self._doc_read(r, kind, req["task_id"])

    def _doc_read(self, path: str, kind: str, tid: str) -> dict[str, Any]:
        try:
            with open(path, "rb") as f:
                data = f.read(self.DOC_BYTES + 1)
        except OSError:
            return {"ok": False, "error": "E_DOC_READ"}
        if len(data) > self.DOC_BYTES:
            return {"ok": False, "error": "E_DOC_TOO_LARGE"}
        if kind == "text":
            text, cut = data.decode("utf-8-sig", errors="replace"), False
        else:
            res = self._launcher().parse(kind, data)
            if res is None:
                return {"ok": False, "error": "E_DOC_PARSE"}
            if res.get("ok") is not True or not isinstance(res.get("text"), str):
                return {"ok": False, "error": str(res.get("error", "E_DOC_PARSE"))[:24]}
            text, cut = res["text"], res.get("truncated") is True
        text = text.encode("utf-8", "replace").decode("utf-8")   # a lone surrogate from a PDF would break the pipe encoding later
        self._doc_tainted[tid] = True
        while len(self._doc_tainted) > 4096:
            self._doc_tainted.popitem(last=False)
        return {"ok": True, "kind": kind, "content": text[:self.DOC_CHARS], "truncated": cut or len(text) > self.DOC_CHARS}

    def _launcher(self) -> Any:
        if self.launcher is None:
            from ultron.broker_launch import Launcher
            self.launcher = Launcher()
        return self.launcher

    def _launch(self, exe: str) -> dict[str, Any]:
        return {"ok": True} if self._launcher().start([exe]) else {"ok": False, "error": "launch_failed"}

    def _open_folder(self, resolved: str) -> dict[str, Any]:
        if not os.path.isdir(resolved):
            return {"ok": False, "error": "not_a_folder"}
        return {"ok": True} if self._launcher().open_folder(resolved) else {"ok": False, "error": "open_failed"}

    # -- S1 executors ---------------------------------------------------------------------------------

    def _task_is_open(self, tid: str) -> bool:
        t = self._open.get(tid)
        if t is None:
            return False
        if self._now() - t > TASK_TTL_SECONDS:
            self._open.pop(tid, None)
            return False
        return True

    def _open_task(self) -> dict[str, Any]:
        tid = secrets.token_hex(16)
        self._open[tid] = self._now()
        while len(self._open) > TASK_TABLE_MAX:
            self._open.popitem(last=False)
        return {"ok": True, "task_id": tid}

    @staticmethod
    def _messages_ok(messages: list) -> bool:
        return bool(messages) and all(isinstance(m, dict) and set(m) == {"role", "content"} and m["role"] in MSG_ROLES
                                      and isinstance(m["content"], str) for m in messages)

    def _llm_wait(self) -> float:
        if self.llm_timeout is not None:
            return self.llm_timeout
        try:
            from ultron.llm_gateway import BROKER_MARGIN_SECONDS
            return float(self.llm.guard.limits.provider_timeout) + BROKER_MARGIN_SECONDS
        except Exception:   # noqa: BLE001  a gateway without a guard: the old fixed wait
            return 40.0

    def _chat_ask(self, tid: str, messages: list, chat: bool) -> dict[str, Any]:
        """llm.ask, and after an ANSWERED plain chat turn (no tools) remember the typed message for memory.extract. A tool turn never replaces it."""
        out = self._llm_ask(tid, messages, chat)
        if chat and out.get("ok") is True:
            last = next((m["content"] for m in reversed(messages) if m["role"] == "user"), None)
            if last is not None:
                self._typed[tid] = last
                self._typed.move_to_end(tid)
                while len(self._typed) > TASK_TABLE_MAX:
                    self._typed.popitem(last=False)
        return out

    def memory_turn_text(self, tid: str) -> Optional[str]:
        return self._typed.get(tid)

    def memory_take_turn(self, tid: str) -> Optional[str]:
        """The typed message, once: a second extract on the same turn finds nothing."""
        return self._typed.pop(tid, None)

    def _llm_ask(self, tid: str, messages: list, chat: bool = False) -> dict[str, Any]:
        """Run the gateway call in a worker and wait at most llm_timeout. A call that overruns is abandoned (its own provider timeout ends it
        soon after) and keeps _llm_lock until it ends, so a second llm.ask answers E_LLM_BUSY instead of running beside it."""
        if not self._llm_lock.acquire(blocking=False):
            return {"ok": False, "error": "E_LLM_BUSY"}
        box: dict[str, Any] = {}
        discard = threading.Event()   # set when we stop waiting: a late reply is then audited 'discarded'

        def work() -> None:
            try:
                box["out"] = self._llm_ask_now(tid, messages, discard, chat)
            finally:
                self._llm_lock.release()
        t = threading.Thread(target=work, daemon=True)
        try:
            t.start()
        except Exception:   # noqa: BLE001  never leak the lock
            self._llm_lock.release()
            return {"ok": False, "error": "E_LLM_UNAVAILABLE"}
        t.join(self._llm_wait())
        if t.is_alive():
            discard.set()   # shortcut: a reply that passes the gateway's discard check just before this set (milliseconds: SQLite + audit write) is still audited ok
        return box.get("out") or {"ok": False, "error": "E_LLM_TIMEOUT"}

    def _llm_ask_now(self, tid: str, messages: list, discard: Any = None, chat: bool = False) -> dict[str, Any]:
        from ultron.llm_gateway import GatewayRefused
        from ultron.llm_guard import GuardRefused
        from ultron.llm_provider import ProviderError
        try:
            rep = self.llm.ask(tid, messages, discard=discard, chat=chat)
        except (GuardRefused, GatewayRefused) as e:
            return {"ok": False, "error": e.code}
        except ProviderError as e:
            return {"ok": False, "error": str(e).split(":")[0].split(" ")[0][:40] or "E_PROVIDER"}
        except Exception:   # noqa: BLE001  e.g. the gateway's audit write failed: fail closed, no detail
            return {"ok": False, "error": "E_LLM_UNAVAILABLE"}
        return {"ok": True, "text": rep.text, "model": rep.model, "tin": rep.tokens_in, "tout": rep.tokens_out, "ttfb_ms": rep.ttfb_ms, "retries": rep.retries}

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
                    and request["tool"] in ("fs.read", "fs.list", "file.search"):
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
