"""M-E memory tools of the broker (charter v1.4). Notes are saved directly by exactly three paths, all audited, all user-origin only:
  memory.save    the owner typed "remember <text>";
  memory.extract one model call per chat turn on the owner's typed message ONLY (the broker recorded it from that turn's llm.ask, the engine cannot
                 pass text in); the model may only pick word-for-word pieces of it;
  memory.replace / memory.forget  chat correction: replace may only narrow, forget moves the note to trash.txt.
Pass rule: every refusal below is the broker's. The model or a document gets no memory tool (origin must be "user"). memory.delete does NOT exist as a
tool: a hard delete, a restore from trash and a purge are owner files <id>.delete / .restore / .purge in the approvals folder, written by the owner's console
in the owner's own account (OS ACLs: the broker can only read that folder, the agent has no grant). Content "<sha256 of the text> <nonce>"; each nonce
works once (consumed.txt, written by the broker), so an old file can never replay."""
from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path
from typing import Any, Callable, Optional

from ultron import broker_audit
from ultron.memory import extract, pending, store, threat

AUTO_DAILY_MAX = 5       # auto-saved notes per day
FORGET_DAILY_MAX = 20    # chat forgets per day
LOG_KEEP = 500           # lines kept in auto.log
SWEEP_MAX_FILES = 50
APPROVAL_MAX_BYTES = 200
CONSUMED_MAX = 1000
_FILE = re.compile(r"([0-9a-f]{12})\.(delete|restore|purge)\Z")
_BODY = re.compile(r"([0-9a-f]{64}) ([0-9a-f]{16,64})\Z")
TOOLS = ("memory.save", "memory.extract", "memory.forget", "memory.replace", "memory.list", "memory.context")


def decide(b, spec, req) -> tuple[str, str, Optional[Callable[[], dict[str, Any]]]]:
    args = req["args"]
    if req["origin"] != "user":                       # the model or a document gets no memory tool
        return "deny", "E_LEVEL_REQUIRES_APPROVAL", None
    if getattr(b, "memory_dir", None) is None:
        return "deny", "E_MEMORY_NOT_CONFIGURED", None
    name, d = spec.name, b.memory_dir
    if name in ("memory.save", "memory.replace"):
        if name == "memory.replace" and not pending._ID.match(args["id"]):
            return "deny", "E_SCHEMA_INVALID", None
        if name == "memory.replace" and _count(d, "swap") >= FORGET_DAILY_MAX:   # replaces share the forget budget: a flood cannot push the other caps out of the log
            return "deny", "E_MEMORY_FORGET_CAP", None
        v = threat.check(args["content"])             # the check runs before anything is written; the audit holds only len + sha256
        if v is not None:
            return "deny", v.code, None
        if name == "memory.save":
            return "allow", "OK", lambda: _run(b, lambda: _save(b, args["content"]))
        return "allow", "OK", lambda: _run(b, lambda: _replace(b, args["id"], args["content"]))
    if name == "memory.forget":
        if args["id"] != "last" and not pending._ID.match(args["id"]):
            return "deny", "E_SCHEMA_INVALID", None
        if _count(d, "forget") >= FORGET_DAILY_MAX:
            return "deny", "E_MEMORY_FORGET_CAP", None
        return "allow", "OK", lambda: _run(b, lambda: _forget(b, args["id"]))
    if name == "memory.extract":
        if b.memory_turn_text(req["task_id"]) is None:   # no finished chat turn on this task (or it was already used)
            return "deny", "E_MEMORY_NO_TURN", None
        if _count(d, "auto") >= AUTO_DAILY_MAX:
            return "deny", "E_MEMORY_DAILY_CAP", None
        return "allow", "OK", lambda: _run(b, lambda: _extract(b, req["task_id"]))
    if name == "memory.list":
        return "allow", "OK", lambda: _run(b, lambda: {"ok": True, "items": store.entries(d)})
    if name == "memory.context":
        return "allow", "OK", lambda: _run(b, lambda: {"ok": True, "text": store.context(d)})
    return "deny", "E_UNREGISTERED_TOOL", None


def _run(b, fn) -> dict[str, Any]:
    """Apply any owner files first, then run the tool. A store error becomes a closed error code, never text."""
    try:
        sweep(b)
        return fn()
    except store.StoreError as e:
        return {"ok": False, "error": e.code}
    except Exception:   # noqa: BLE001
        return {"ok": False, "error": "E_MEMORY_INTERNAL"}


def _sha(t: str) -> str:
    return hashlib.sha256(t.encode("utf-8")).hexdigest()


# -- the log: auto.log, "<utc date> <auto|forget> <id>", broker-written; "last" and the daily caps come from it -------------------------------

def _today() -> str:
    return broker_audit.utc_now()[:10]


def _log_lines(d: Path) -> Optional[list[str]]:
    """The log lines, or None if the file cannot be read (then the caps read as reached and nothing is logged: fail closed)."""
    f = Path(d) / "auto.log"
    try:
        return [ln for ln in f.read_text(encoding="ascii").split("\n") if ln.strip()] if f.exists() else []
    except (OSError, UnicodeDecodeError):
        return None


def _count(d: Path, kind: str) -> int:
    lines = _log_lines(d)
    if lines is None:
        return 10**6
    return sum(1 for ln in lines if ln.startswith(f"{_today()} {kind} "))


def _log_append(d: Path, kind: str, eid: str) -> bool:
    lines = _log_lines(d)
    if lines is None:
        return False
    today = _today()
    old = [ln for ln in lines if not ln.startswith(today)][-LOG_KEEP:]   # today's lines are never trimmed (they are the caps); older ones only feed "forget last"
    lines = old + [ln for ln in lines if ln.startswith(today)] + [f"{today} {kind} {eid}"]
    f = Path(d) / "auto.log"
    tmp = f.with_suffix(".tmp")
    try:
        f.parent.mkdir(parents=True, exist_ok=True)
        tmp.write_text("\n".join(lines) + "\n", encoding="ascii")
        os.replace(tmp, f)
        return True
    except OSError:
        return False


def _last_auto(d: Path) -> Optional[str]:
    """The newest auto-saved note that is still saved. A replace logs "swap <old>.<new>", so the note keeps its place under its new id."""
    have = {e["id"] for e in store.entries(d)}
    ids: list[str] = []
    for ln in _log_lines(d) or []:
        parts = ln.split(" ")
        if len(parts) != 3:
            continue
        if parts[1] == "auto":
            ids.append(parts[2])
        elif parts[1] == "swap" and parts[2].count(".") == 1:
            old, new = parts[2].split(".")
            ids = [new if i == old else i for i in ids]
    return next((i for i in reversed(ids) if i in have), None)


# -- tools -----------------------------------------------------------------------------------------------------------------------------------

def _save(b, text: str) -> dict[str, Any]:
    eid = pending.item_id(text)
    e = store.add(b.memory_dir, text, gate=lambda: _audit(b, "save", eid, _sha(text), "-"))
    return {"ok": True, "id": e["id"], "text": e["text"]}


def _forget(b, eid: str) -> dict[str, Any]:
    d = b.memory_dir
    if eid == "last":
        eid = _last_auto(d)
    hit = next((e["text"] for e in store.entries(d) if e["id"] == eid), None) if eid else None
    if hit is None:
        return {"ok": False, "error": "E_MEMORY_NOT_FOUND"}

    def gate() -> bool:
        return _audit(b, "forget", eid, _sha(hit), "-") and _log_append(d, "forget", eid)
    store.forget(d, eid, gate=gate)
    return {"ok": True, "id": eid, "text": hit}


def _replace(b, eid: str, text: str) -> dict[str, Any]:
    nid = pending.item_id(text)
    e = store.replace(b.memory_dir, eid, text, gate=lambda: _audit(b, "replace", nid, _sha(text), "-") and _log_append(b.memory_dir, "swap", f"{eid}.{nid}"))
    return {"ok": True, "id": e["id"], "text": e["text"]}


def _extract(b, tid: str) -> dict[str, Any]:
    """One model call on the typed message of this chat turn. Nothing else is in the prompt (extract.build_extract_prompt takes only that string)."""
    d = b.memory_dir
    typed = b.memory_take_turn(tid)
    if typed is None:
        return {"ok": False, "error": "E_MEMORY_NO_TURN"}
    why = extract.skip_reason(typed)
    if why is not None:
        return {"ok": True, "saved": [], "skipped": why}
    out = b._llm_ask(b._open_task()["task_id"], extract.build_extract_prompt(typed), False)   # its own task id: the chat turn's budget is not touched
    if out.get("ok") is not True or not isinstance(out.get("text"), str):
        return {"ok": False, "error": str(out.get("error", "E_LLM_UNAVAILABLE"))[:40]}
    raw = out["text"]
    try:
        facts = extract.parse_facts(raw)
        for f in facts:
            code = extract.check_fact(f, typed)
            v = threat.check(f)
            if code is not None or v is not None:
                raise extract.ExtractError(v.code if v is not None else code)
    except extract.ExtractError as e:
        _audit(b, "auto", "-", _sha(raw), "-", "deny", e.code)   # the model's reply is logged as a hash only
        return {"ok": False, "error": e.code}
    saved: list[dict] = []
    for f in facts:
        eid = pending.item_id(f)

        def gate(f=f, eid=eid) -> bool:
            return _count(d, "auto") < AUTO_DAILY_MAX and _audit(b, "auto", eid, _sha(f), "-") and _log_append(d, "auto", eid)   # re-checked per fact: two facts cannot pass the 5/day cap
        try:
            saved.append(store.add(d, f, gate=gate))
        except store.StoreError as e:
            if e.code == "E_MEMORY_DUPLICATE":
                continue                                   # already remembered
            return {"ok": False, "error": e.code} if not saved else {"ok": True, "saved": saved}
    return {"ok": True, "saved": saved}


# -- owner files -----------------------------------------------------------------------------------------------------------------------------

def _consumed(d: Path) -> Optional[set]:
    f = d / "consumed.txt"
    try:
        s = set(f.read_text(encoding="ascii").split()) if f.exists() else set()
    except (OSError, UnicodeDecodeError):
        return None
    return s if len(s) < CONSUMED_MAX else None       # full or unreadable: no file is applied (fail closed)


def _consume(d: Path, nonce: str) -> bool:
    try:
        d.mkdir(parents=True, exist_ok=True)
        with open(d / "consumed.txt", "a", encoding="ascii") as fh:
            fh.write(nonce + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        return True
    except OSError:
        return False


def _read_approval(f: Path) -> Optional[tuple[str, str]]:
    try:
        with open(f, "rb") as fh:
            raw = fh.read(APPROVAL_MAX_BYTES + 1)
        if len(raw) > APPROVAL_MAX_BYTES:
            return None
        m = _BODY.match(raw.decode("ascii").strip())
        return (m.group(1), m.group(2)) if m else None
    except (OSError, UnicodeDecodeError):
        return None


def sweep(b) -> int:
    """Apply every valid owner file (delete / restore / purge). Order for each: audit record, consume the nonce, change the store.
    Any failure (audit, nonce write, store) leaves the store as it was. Returns how many were applied."""
    ad = getattr(b, "memory_approvals_dir", None)
    d: Path = b.memory_dir
    if ad is None or not Path(ad).is_dir():
        return 0
    used = _consumed(d)
    if used is None:
        return 0
    n = 0
    try:
        cands = [p for p in Path(ad).iterdir() if _FILE.match(p.name) and not p.is_symlink()]
        cands.sort(key=lambda p: p.stat().st_mtime, reverse=True)   # newest first: old files that never apply cannot crowd out a new one
        names = [p.name for p in cands[:SWEEP_MAX_FILES]]
    except OSError:
        return 0
    for fname in names:
        m = _FILE.match(fname)
        body = _read_approval(Path(ad) / fname) if m else None
        if m is None or body is None:
            continue
        eid, kind = m.group(1), m.group(2)
        digest, nonce = body
        if nonce in used or digest[:12] != eid:
            continue
        pool = _safe(lambda: store.entries(d)) if kind == "delete" else _safe(lambda: store.trash_entries(d))
        hit = [e for e in pool if pending.item_id(e["text"]) == eid]
        if not hit or _sha(hit[0]["text"]) != digest:
            continue
        if not _audit(b, kind, eid, digest, nonce):
            continue
        if not _consume(d, nonce):
            continue
        used.add(nonce)
        try:
            if kind == "delete":
                store.remove(d, eid)
            elif kind == "restore":
                store.restore(d, eid)
            else:
                store.purge(d, eid)
            n += 1
        except store.StoreError as e:   # caps or a failed write: nothing changed; the nonce stays consumed, so the owner must write a new file
            _audit(b, kind, eid, digest, nonce, "deny", e.code)
    return n


def _safe(fn) -> list:
    try:
        return fn()
    except store.StoreError:
        return []


def _audit(b, kind: str, eid: str, digest: str, nonce: str, decision: str = "allow", reason: str = "OK") -> bool:
    try:
        rec = {"audit_id": broker_audit.new_audit_id(), "ts": broker_audit.utc_now(), "call_id": None, "task_id": None,
               "tool": "memory.apply", "origin": "user", "args": {"kind": kind, "id": eid, "sha256": digest, "nonce": nonce},
               "decision": decision, "reason_code": reason, "enforcement_point": "broker", "model_id": None, "task_tainted": None}
        return bool(b.append_audit(rec))
    except Exception:   # noqa: BLE001  fail closed
        return False
