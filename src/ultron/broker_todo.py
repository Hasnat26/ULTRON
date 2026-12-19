"""Stage 1 S2 (charter v1.5): tasks and reminders. Tools todo.add / todo.list / todo.done / remind.add / remind.cancel, all user-origin only (the model or a
document gets none), audited BEFORE the change (audit failure = no change), never sent to a model. Storage: one SQLite file runtime\\todo\\todo.db written
only by the broker. Design: docs/stage1-s2-design.md. The audit holds the text's sha256 only (field is named "content": broker_audit hashes it)."""
from __future__ import annotations

import hashlib
import re
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Optional

from ultron import broker_audit
from ultron.memory import threat

OPEN_MAX = 200
DAILY_MAX = 50           # items created per UTC day (any state)
TEXT_MAX = 200
HORIZON = timedelta(days=366)
LIST_MAX = 200
DUE_MAX = 50
MISSED_AFTER = timedelta(minutes=2)   # 30 s page poll plus slack; older than this = "missed" (page was closed)
TOOLS = ("todo.add", "todo.list", "todo.done", "remind.add", "remind.cancel", "remind.due")
_ID = re.compile(r"[0-9a-f]{12}\Z")
_AT = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}[+-][0-9]{2}:[0-9]{2}\Z")
_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}\Z")
_SCHEMA = ("create table items(id text primary key check(length(id)=12), kind text not null check(kind in ('task','remind')), "
           "text text not null check(length(text) between 1 and 200), when_local text not null default '', when_utc text not null default '', "
           "created_utc text not null, state text not null check(state in ('open','done','cancelled','fired')), closed_utc text not null default '')")


class _Err(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _today() -> str:
    return broker_audit.utc_now()[:10]


def _sha(t: str) -> str:
    return hashlib.sha256(t.encode("utf-8")).hexdigest()


def _when(value: str, now: datetime) -> Optional[datetime]:
    """Validate an ISO minute-precision timestamp with offset; the caller maps None to a code. Must be after `now` and within a year."""
    if not _AT.match(value):
        raise _Err("E_TODO_TIME_INVALID")
    try:
        dt = datetime.fromisoformat(value)
    except ValueError:
        raise _Err("E_TODO_TIME_INVALID") from None
    if dt <= now:
        raise _Err("E_TODO_PAST")
    if dt - now > HORIZON:
        raise _Err("E_TODO_TIME_INVALID")
    return dt


def _check_due(due: str, now: datetime) -> None:
    if due == "":
        return
    if _DATE.match(due):
        try:
            d = datetime.strptime(due, "%Y-%m-%d").date()
        except ValueError:
            raise _Err("E_TODO_TIME_INVALID") from None
        if d < now.date():
            raise _Err("E_TODO_PAST")
        if d - now.date() > HORIZON:
            raise _Err("E_TODO_TIME_INVALID")
        return
    _when(due, now)


def _check_text(text: str) -> None:
    if not 1 <= len(text) <= TEXT_MAX:
        raise _Err("E_TODO_FORMAT")
    v = threat.check(text)
    if v is not None:
        raise _Err("E_TODO_FORMAT" if v.code == "E_MEMORY_FORMAT" else "E_TODO_THREAT")


def decide(b, spec, req) -> tuple[str, str, Optional[Callable[[], dict[str, Any]]]]:
    args = req["args"]
    if req["origin"] != "user":
        return "deny", "E_LEVEL_REQUIRES_APPROVAL", None
    if getattr(b, "todo_dir", None) is None:
        return "deny", "E_TODO_NOT_CONFIGURED", None
    name = spec.name
    if name == "remind.due":
        now = b.todo_clock()
        return "allow", "OK", lambda: _run(b, lambda c: _due(b, c, now))
    try:
        if name in ("todo.done", "remind.cancel"):
            if not _ID.match(args["id"]):
                return "deny", "E_SCHEMA_INVALID", None
            return "allow", "OK", lambda: _run(b, lambda c: _close(b, c, name, args["id"]))
        if name == "todo.list":
            return "allow", "OK", lambda: _run(b, _list)
        _check_text(args["content"])
        now = b.todo_clock()
        if name == "todo.add":
            _check_due(args["due"], now)
            return "allow", "OK", lambda: _run(b, lambda c: _add(b, c, "task", args["content"], args["due"], args["due"]))
        _when(args["at"], now)
        return "allow", "OK", lambda: _run(b, lambda c: _add(b, c, "remind", args["content"], args["at"], args["at"]))
    except _Err as e:
        return "deny", e.code, None


def _connect(d: Path) -> sqlite3.Connection:
    f = Path(d) / "todo.db"
    new = not f.exists()
    c = sqlite3.connect(f, timeout=5, isolation_level=None)
    try:
        if new:
            c.execute(_SCHEMA)
            c.execute("pragma user_version=1")
        elif c.execute("pragma user_version").fetchone()[0] != 1:
            raise _Err("E_TODO_UNREADABLE")
    except BaseException:
        c.close()
        raise
    return c


def _run(b, fn) -> dict[str, Any]:
    try:
        c = _connect(b.todo_dir)
    except _Err as e:
        return {"ok": False, "error": e.code}
    except (sqlite3.Error, OSError):
        return {"ok": False, "error": "E_TODO_UNREADABLE"}
    try:
        return fn(c)
    except _Err as e:
        _rollback(c)
        return {"ok": False, "error": e.code}
    except sqlite3.Error:
        _rollback(c)
        return {"ok": False, "error": "E_TODO_UNREADABLE"}
    except Exception:   # noqa: BLE001
        _rollback(c)
        return {"ok": False, "error": "E_TODO_INTERNAL"}
    finally:
        c.close()


def _rollback(c: sqlite3.Connection) -> None:
    try:
        c.execute("rollback")
    except sqlite3.Error:
        pass


def _stamp() -> str:
    return _today() + broker_audit.utc_now()[10:]


def _add(b, c: sqlite3.Connection, kind: str, text: str, when_local: str, due_or_at: str) -> dict[str, Any]:
    when_utc = ""
    if "T" in when_local:
        when_utc = datetime.fromisoformat(when_local).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%MZ")
    c.execute("begin immediate")
    if c.execute("select count(*) from items where state='open'").fetchone()[0] >= OPEN_MAX:
        raise _Err("E_TODO_FULL")
    if c.execute("select count(*) from items where substr(created_utc,1,10)=?", (_today(),)).fetchone()[0] >= DAILY_MAX:
        raise _Err("E_TODO_DAILY_CAP")
    if c.execute("select 1 from items where kind=? and text=? and when_local=? and state='open'", (kind, text, when_local)).fetchone():
        raise _Err("E_TODO_DUPLICATE")
    eid = secrets.token_hex(6)
    if not _audit(b, "add", eid, _sha(text), kind):   # the audit record comes first: no record, no row
        raise _Err("E_AUDIT_UNAVAILABLE")
    c.execute("insert into items(id,kind,text,when_local,when_utc,created_utc,state) values(?,?,?,?,?,?, 'open')",
              (eid, kind, text, when_local, when_utc, _stamp()))
    c.execute("commit")
    return {"ok": True, "id": eid, "text": text, ("at" if kind == "remind" else "due"): when_local}


def _close(b, c: sqlite3.Connection, tool: str, eid: str) -> dict[str, Any]:
    kind, state = ("task", "done") if tool == "todo.done" else ("remind", "cancelled")
    c.execute("begin immediate")
    row = c.execute("select text from items where id=? and kind=? and state='open'", (eid, kind)).fetchone()
    if row is None:
        raise _Err("E_TODO_NOT_FOUND")
    if not _audit(b, state, eid, _sha(row[0]), kind):
        raise _Err("E_AUDIT_UNAVAILABLE")
    c.execute("update items set state=?, closed_utc=? where id=?", (state, _stamp(), eid))
    c.execute("commit")
    return {"ok": True, "id": eid, "text": row[0]}


def _list(c: sqlite3.Connection) -> dict[str, Any]:
    rows = c.execute("select id,kind,text,when_local from items where state='open' order by created_utc, id limit ?", (LIST_MAX,)).fetchall()
    return {"ok": True, "items": [{"id": r[0], "kind": r[1], "text": r[2], "when": r[3]} for r in rows]}


def _due(b, c: sqlite3.Connection, now: datetime) -> dict[str, Any]:
    """Return due reminders and mark them fired in ONE transaction: the write lock is taken first, so a second tab waits and then finds them fired.
    Delivery is at-most-once: a reply lost after the commit is not shown again (accepted, threat model 6b). Audit first per item; any failure rolls back all."""
    nu = now.astimezone(timezone.utc)
    fmt = "%Y-%m-%dT%H:%MZ"
    cut, late = nu.strftime(fmt), (nu - MISSED_AFTER).strftime(fmt)
    c.execute("begin immediate")
    rows = c.execute("select id,text,when_local,when_utc from items where kind='remind' and state='open' and when_utc<>'' and when_utc<=? "
                     "order by when_utc,id limit ?", (cut, DUE_MAX)).fetchall()
    for r in rows:
        if not _audit(b, "fired", r[0], _sha(r[1]), "remind"):
            raise _Err("E_AUDIT_UNAVAILABLE")
        if c.execute("update items set state='fired', closed_utc=? where id=? and state='open'", (_stamp(), r[0])).rowcount != 1:
            raise _Err("E_TODO_INTERNAL")
    c.execute("commit")
    return {"ok": True, "items": [{"id": r[0], "text": r[1], "at": r[2], "missed": r[3] < late} for r in rows]}


def _audit(b, kind: str, eid: str, digest: str, what: str) -> bool:
    try:
        rec = {"audit_id": broker_audit.new_audit_id(), "ts": broker_audit.utc_now(), "call_id": None, "task_id": None,
               "tool": "todo.apply", "origin": "user", "args": {"kind": kind, "id": eid, "sha256": digest, "item": what},
               "decision": "allow", "reason_code": "OK", "enforcement_point": "broker", "model_id": None, "task_tainted": None}
        return bool(b.append_audit(rec))
    except Exception:   # noqa: BLE001  fail closed
        return False
