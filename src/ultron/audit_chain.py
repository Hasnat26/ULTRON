"""Audit hash chain and its verifier (SEC-06, TH-07; DL-048 verdicts C/D 'detected, not blocked'; DL-061).

Each chained record carries "chain": {"v": 1, "seq": N, "prev": <hex64>} (the first record of a chain also "genesis": true) and ends with
,"hash":"<hex64>"} where hash = SHA-256(prev_ascii + b"\\n" + body_utf8) and body is the line without that suffix (closed with "}"). The verifier hashes the
raw bytes it reads, so it never re-canonicalises anything. Standard library only. The broker keeps only the chain head (seq, hash) in memory and in a
state file; it never reads its audit file back. A keyless chain detects edits, deletions, reordering and truncation below an anchor the owner kept
elsewhere; it can NOT detect a writer that holds the head and appends valid records, or an owner/admin who rewrites audit, state and anchor together.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any, Optional

from ultron import broker_audit

try:  # Windows only; ULTRON runs on Windows. Elsewhere the writer lock cannot be taken, so AuditChain refuses to start with a lock path.
    import msvcrt
except ImportError:  # pragma: no cover
    msvcrt = None  # type: ignore[assignment]

GENESIS_PREV = "0" * 64
_HEX = re.compile(r"^[0-9a-f]{64}$")


class ChainStateError(Exception):
    """The chain state is unusable (corrupt, or another writer holds the lock): the broker must refuse to start."""


def line_hash(prev: str, body: bytes) -> str:
    return hashlib.sha256(prev.encode("ascii") + b"\n" + body).hexdigest()


def encode_record(record: dict[str, Any], seq: int, prev: str, genesis: bool = False) -> tuple[bytes, str]:
    if "chain" in record or "hash" in record:
        raise ValueError("record already carries chain fields")
    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0 or not _HEX.match(prev):
        raise ValueError("bad seq or prev")
    r = dict(record)
    c: dict[str, Any] = {"v": 1, "seq": seq, "prev": prev}
    if genesis:
        c["genesis"] = True
    r["chain"] = c
    body = json.dumps(r, ensure_ascii=False, allow_nan=False)
    h = line_hash(prev, body.encode("utf-8"))
    return (body[:-1] + ',"hash":"' + h + '"}\n').encode("utf-8"), h


class AuditChain:
    """The broker's writer side: one instance per process, holding the head and an exclusive lock for its whole life."""

    def __init__(self, state_path: Any, lock_path: Any = None) -> None:
        self._state = Path(state_path)
        self._lock_fh = None
        self._head: Optional[tuple[int, str]] = None
        self._closed = False
        if lock_path is not None:
            if msvcrt is None:
                raise ChainStateError("no lock support on this platform")
            try:
                fh = open(lock_path, "a+b")
            except OSError as exc:
                raise ChainStateError(f"cannot open the chain lock: {type(exc).__name__}") from None
            try:
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
            except OSError:
                fh.close()
                raise ChainStateError("another writer holds the chain lock") from None
            self._lock_fh = fh
        try:
            self._load()
        except ChainStateError:
            self.close()
            raise

    def _load(self) -> None:
        try:
            raw = self._state.read_bytes()
        except FileNotFoundError:
            return
        except OSError as exc:
            raise ChainStateError(f"cannot read the chain state: {type(exc).__name__}") from None
        try:
            s = json.loads(raw.decode("utf-8"))
            seq, h = s["seq"], s["hash"]
        except (ValueError, KeyError, TypeError, UnicodeDecodeError):
            raise ChainStateError("chain state is malformed") from None
        if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0 or not isinstance(h, str) or not _HEX.match(h):
            raise ChainStateError("chain state has bad values")
        self._head = (seq, h)

    @property
    def head(self) -> Optional[tuple[int, str]]:
        return self._head

    def append(self, audit_path: Any, record: dict[str, Any]) -> bool:
        """True only if the line is on disk AND the state file holds the new head. False = the caller denies E_AUDIT_UNAVAILABLE."""
        if self._closed:
            return False
        try:
            if self._head is None:
                seq, prev, genesis = 0, GENESIS_PREV, True
            else:
                seq, prev, genesis = self._head[0] + 1, self._head[1], False
            line, h = encode_record(record, seq, prev, genesis)
        except (ValueError, TypeError):
            return False
        if broker_audit.append_bytes(audit_path, line) is not True:
            return False
        self._head = (seq, h)   # the line is on disk: the head moves even if the state write below fails
        try:
            tmp = self._state.with_name(self._state.name + ".tmp")
            tmp.write_text(json.dumps({"seq": seq, "hash": h, "audit_id": str(record.get("audit_id", ""))}), encoding="utf-8")
            os.replace(tmp, self._state)
        except OSError:
            self._closed = True   # latch: no more lines until the broker restarts, so the state can lag by one record at most
            return False
        return True

    def close(self) -> None:
        self._closed = True
        fh, self._lock_fh = self._lock_fh, None
        if fh is not None:
            try:
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
            except OSError:
                pass
            fh.close()


# ---- verifier -----------------------------------------------------------------------------------------------------------------------------
class Report:
    def __init__(self) -> None:
        self.findings: list[dict[str, Any]] = []
        self.last: Optional[tuple[int, str, str]] = None   # seq, hash, audit_id of the last chained record

    def add(self, level: str, code: str, file: Any = "", line: int = 0, seq: Any = None, detail: str = "") -> None:
        self.findings.append({"level": level, "code": code, "file": str(file), "line": line, "seq": seq, "detail": detail})

    @property
    def result(self) -> str:
        levels = {f["level"] for f in self.findings}
        if "FAIL" in levels:
            return "FAIL"
        if "UNKNOWN" in levels:
            return "UNKNOWN"
        if "INCOMPLETE" in levels:
            return "INCOMPLETE"
        return "PASS"

    @property
    def exit_code(self) -> int:
        return {"PASS": 0, "FAIL": 1, "INCOMPLETE": 2, "UNKNOWN": 3}[self.result]


class _DupKey(ValueError):
    pass


def _nodup(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    d: dict[str, Any] = {}
    for k, v in pairs:
        if k in d:
            raise _DupKey(k)
        d[k] = v
    return d


def _ts(value: Any) -> Optional[dt.datetime]:
    try:
        t = dt.datetime.fromisoformat(str(value))
        return t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)
    except ValueError:
        return None


def verify(files: Any, state_path: Any = None, anchor_path: Any = None) -> Report:
    rep = Report()
    hashes: dict[int, str] = {}
    started = False
    last_seq: Optional[int] = None
    last_hash = ""
    last_ts: Optional[dt.datetime] = None
    legacy = 0
    for f in [Path(x) for x in files]:
        try:
            data = f.read_bytes()
        except OSError as exc:
            rep.add("UNKNOWN", "UNREADABLE", f, 0, None, type(exc).__name__)
            continue
        if not data:
            continue
        parts = data.split(b"\n")
        torn = not data.endswith(b"\n")
        raws = parts if torn else parts[:-1]
        for n, raw in enumerate(raws, 1):
            is_torn = torn and n == len(raws)
            try:
                obj = json.loads(raw.decode("utf-8"), object_pairs_hook=_nodup)
            except (ValueError, UnicodeDecodeError):
                if is_torn:
                    rep.add("INCOMPLETE", "TORN_TAIL", f, n, None, "last line has no newline (a write in progress or a crash)")
                else:
                    rep.add("FAIL", "MALFORMED", f, n, None, "line is not valid JSON or has duplicate keys")
                continue
            if not isinstance(obj, dict):
                rep.add("FAIL", "MALFORMED", f, n, None, "line is not a JSON object")
                continue
            if "chain" not in obj:
                if started:
                    rep.add("FAIL", "UNCHAINED", f, n, None, "record without chain fields after the chain started")
                else:
                    legacy += 1
                continue
            c, h = obj["chain"], obj.get("hash")
            seq = c.get("seq") if isinstance(c, dict) else None
            prev = c.get("prev") if isinstance(c, dict) else None
            if (not isinstance(c, dict) or c.get("v") != 1 or isinstance(seq, bool) or not isinstance(seq, int) or seq < 0
                    or not isinstance(prev, str) or not _HEX.match(prev) or not isinstance(h, str) or not _HEX.match(h)):
                rep.add("FAIL", "MALFORMED", f, n, None, "chain or hash fields are missing or invalid")
                continue
            suffix = (',"hash":"' + h + '"}').encode("ascii")
            if not raw.endswith(suffix):
                rep.add("FAIL", "MALFORMED", f, n, seq, "line does not end with the hash suffix")
                continue
            if line_hash(prev, raw[: -len(suffix)] + b"}") != h:
                rep.add("FAIL", "HASH_MISMATCH", f, n, seq, "the record was changed after it was written")
            t = _ts(obj.get("ts"))
            if t is not None and last_ts is not None and t < last_ts:
                rep.add("WARN", "CLOCK_SKEW", f, n, seq, "timestamp is earlier than the previous record")
            if t is not None:
                last_ts = t
            if c.get("genesis") is True:
                if started:
                    rep.add("FAIL", "CHAIN_RESET", f, n, seq, "a second genesis record: the chain was restarted")
                elif seq != 0 or prev != GENESIS_PREV:
                    rep.add("FAIL", "BAD_GENESIS", f, n, seq, "genesis must be seq 0 with an all-zero prev")
                started = True
            elif not started:
                rep.add("FAIL", "NO_GENESIS", f, n, seq, "the chain starts without a genesis record")
                started = True
            elif seq == last_seq + 1:   # type: ignore[operator]
                if prev != last_hash:
                    rep.add("FAIL", "PREV_MISMATCH", f, n, seq, "prev does not match the previous record")
            elif seq > last_seq + 1:    # type: ignore[operator]
                rep.add("FAIL", "SEQ_GAP", f, n, seq, f"expected seq {last_seq + 1}")   # type: ignore[operator]
            elif (seq == last_seq and h != hashes.get(seq) and obj.get("type") == "broker_start" and seq > 0
                  and prev == hashes.get(seq - 1)):
                rep.add("INCOMPLETE", "RESTART_FORK", f, n, seq, "broker restarted from a state one record behind; the earlier record with this seq is an orphan")
            elif seq == last_seq:
                rep.add("FAIL", "DUPLICATE_SEQ", f, n, seq, "same seq twice")
            else:
                rep.add("FAIL", "REORDERED", f, n, seq, "seq goes backwards")
            hashes[seq] = h
            last_seq, last_hash = seq, h
            rep.last = (seq, h, str(obj.get("audit_id", "")))
    if legacy:
        rep.add("INFO", "LEGACY", "", 0, None, f"{legacy} unchained record(s) before the chain started")
    if state_path is not None:
        sp = Path(state_path)
        if not sp.exists():
            rep.add("INCOMPLETE", "NO_STATE", sp, 0, None, "no chain state file: truncation of the tail cannot be ruled out")
        else:
            try:
                st = json.loads(sp.read_bytes().decode("utf-8"))
                ss, sh = int(st["seq"]), str(st["hash"])
            except (OSError, ValueError, KeyError, TypeError):
                rep.add("UNKNOWN", "BAD_STATE", sp, 0, None, "chain state is unreadable or malformed")
            else:
                if last_seq is None:
                    rep.add("FAIL", "STATE_AHEAD", sp, 0, ss, "state exists but the audit files hold no chained record")
                elif ss > last_seq:
                    rep.add("FAIL", "STATE_AHEAD", sp, 0, ss, f"state seq {ss} is beyond the last record {last_seq}: records were removed")
                elif hashes.get(ss) != sh:
                    rep.add("FAIL", "STATE_MISMATCH", sp, 0, ss, "state hash is not the hash recorded at that seq")
                elif last_seq - ss > 1:
                    rep.add("FAIL", "STATE_LAG", sp, 0, ss, f"state is {last_seq - ss} records behind; the writer can lag by one at most: records were appended outside the broker")
                elif ss < last_seq:
                    rep.add("INFO", "STATE_BEHIND", sp, 0, ss, "state is one record behind (a crash between append and state write)")
    if anchor_path is not None:
        ap = Path(anchor_path)
        if not ap.exists():
            rep.add("INCOMPLETE", "NO_ANCHOR", ap, 0, None, "no anchor yet: run with --update-anchor after a clean check")
        else:
            try:
                an = json.loads(ap.read_bytes().decode("utf-8"))
                aseq, ahash = int(an["seq"]), str(an["hash"])
            except (OSError, ValueError, KeyError, TypeError):
                rep.add("UNKNOWN", "BAD_ANCHOR", ap, 0, None, "anchor is unreadable or malformed")
            else:
                if aseq not in hashes:
                    rep.add("FAIL", "ANCHOR_MISSING", ap, 0, aseq, "the anchored record is gone: the audit was truncated or files were deleted")
                elif hashes[aseq] != ahash:
                    rep.add("FAIL", "ANCHOR_MISMATCH", ap, 0, aseq, "the record at the anchored seq is different from the anchored one")
    return rep
