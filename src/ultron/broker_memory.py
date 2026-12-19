"""M-E memory tools of the broker (charter v1.3). Nothing here is saved without an owner-written approval file.

Pass rule: every refusal below is the broker's. The model path gets no memory tool at all (origin must be "user"); memory.approve and
memory.delete are NOT registered. Approval is a file <id>.approve / <id>.delete in the approvals folder, written by the owner's console in
the owner's own account (OS ACLs: the broker can only read that folder, the agent has no grant). Its content is "<sha256 of the text> <nonce>";
each nonce works once (consumed.txt, written by the broker), so an old file can never replay."""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Callable, Optional

from ultron import broker_audit
from ultron.memory import pending, store, threat

PENDING_MAX = 10
SWEEP_MAX_FILES = 50
APPROVAL_MAX_BYTES = 200
CONSUMED_MAX = 1000
_FILE = re.compile(r"([0-9a-f]{12})\.(approve|delete)\Z")
_BODY = re.compile(r"([0-9a-f]{64}) ([0-9a-f]{16,64})\Z")
TOOLS = ("memory.propose", "memory.list", "memory.list_pending", "memory.reject", "memory.context")


def decide(b, spec, req) -> tuple[str, str, Optional[Callable[[], dict[str, Any]]]]:
    args = req["args"]
    if req["origin"] != "user":                       # the model or a document gets no memory tool
        return "deny", "E_LEVEL_REQUIRES_APPROVAL", None
    if getattr(b, "memory_dir", None) is None:
        return "deny", "E_MEMORY_NOT_CONFIGURED", None
    name = spec.name
    if name == "memory.propose":
        v = threat.check(args["content"])             # the check runs before anything is staged; the audit holds only len + sha256
        if v is not None:
            return "deny", v.code, None
        return "allow", "OK", lambda: _run(b, lambda: _propose(b, args["content"]))
    if name == "memory.reject":
        if not pending._ID.match(args["id"]):
            return "deny", "E_SCHEMA_INVALID", None
        return "allow", "OK", lambda: _run(b, lambda: _reject(b, args["id"]))
    if name == "memory.list":
        return "allow", "OK", lambda: _run(b, lambda: {"ok": True, "items": store.entries(b.memory_dir)})
    if name == "memory.list_pending":
        return "allow", "OK", lambda: _run(b, lambda: {"ok": True, "items": [
            {"id": r["id"], "text": r["text"], "sha256": r["sha256"]} for r in pending.list_pending(b.memory_dir)]})
    if name == "memory.context":
        return "allow", "OK", lambda: _run(b, lambda: {"ok": True, "text": store.context(b.memory_dir)})
    return "deny", "E_UNREGISTERED_TOOL", None


def _run(b, fn) -> dict[str, Any]:
    """Apply any owner approvals first, then run the tool. A store error becomes a closed error code, never text."""
    try:
        sweep(b)
        return fn()
    except (store.StoreError, pending.PendingError) as e:
        return {"ok": False, "error": e.code}
    except Exception:   # noqa: BLE001
        return {"ok": False, "error": "E_MEMORY_INTERNAL"}


def _propose(b, text: str) -> dict[str, Any]:
    d = b.memory_dir
    if text in [e["text"] for e in store.entries(d)]:
        return {"ok": False, "error": "E_MEMORY_DUPLICATE"}
    pid = pending.item_id(text)
    if pending.get(d, pid) is None:
        if len(pending.list_pending(d)) >= PENDING_MAX:
            return {"ok": False, "error": "E_MEMORY_PENDING_FULL"}
        pending.stage(d, text)
    return {"ok": True, "id": pid, "sha256": pending.get(d, pid)["sha256"]}


def _reject(b, pid: str) -> dict[str, Any]:
    return {"ok": True} if pending.discard(b.memory_dir, pid) else {"ok": False, "error": "E_MEMORY_NOT_FOUND"}


# -- owner approvals ------------------------------------------------------------------------------------------------------

def _consumed(d: Path) -> Optional[set]:
    f = d / "consumed.txt"
    try:
        s = set(f.read_text(encoding="ascii").split()) if f.exists() else set()
    except (OSError, UnicodeDecodeError):
        return None
    return s if len(s) < CONSUMED_MAX else None       # full or unreadable: no approval is applied (fail closed)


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
    """Apply every valid owner approval file. Order for each: audit record, consume the nonce, change the store, discard the pending item.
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
        cands.sort(key=lambda p: p.stat().st_mtime, reverse=True)   # newest first: old files that never apply (rejected note, unknown id) cannot crowd out a new approval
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
        rec = pending.get(d, eid) if kind == "approve" else None
        if kind == "approve":
            if rec is None or rec["sha256"] != digest:
                continue
        else:
            hit = [e for e in _safe_entries(d) if pending.item_id(e["text"]) == eid]
            if not hit or _sha(hit[0]["text"]) != digest:
                continue
        if not _audit(b, kind, eid, digest, nonce):
            continue
        if not _consume(d, nonce):
            continue
        used.add(nonce)
        try:
            if kind == "approve":
                store.add(d, rec["text"])
                pending.discard(d, eid)
            else:
                store.remove(d, eid)
            n += 1
        except (store.StoreError, pending.PendingError) as e:   # caps or a failed write: nothing changed; the nonce stays consumed, so the owner must approve again
            _audit(b, kind, eid, digest, nonce, "deny", e.code)
    return n


def _safe_entries(d: Path) -> list:
    try:
        return store.entries(d)
    except store.StoreError:
        return []


def _sha(t: str) -> str:
    import hashlib
    return hashlib.sha256(t.encode("utf-8")).hexdigest()


def _audit(b, kind: str, eid: str, digest: str, nonce: str, decision: str = "allow", reason: str = "OK") -> bool:
    try:
        rec = {"audit_id": broker_audit.new_audit_id(), "ts": broker_audit.utc_now(), "call_id": None, "task_id": None,
               "tool": "memory.apply", "origin": "user", "args": {"kind": kind, "id": eid, "sha256": digest, "nonce": nonce},
               "decision": decision, "reason_code": reason, "enforcement_point": "broker", "model_id": None, "task_tainted": None}
        return bool(b.append_audit(rec))
    except Exception:   # noqa: BLE001  fail closed
        return False
