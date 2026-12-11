"""S5.2 part 1 (architect decision 2026-12-11): the transport reports an unknown caller by raising bf.CallerUnknown from
read_exact (after the 4 header bytes, before they are returned). The frame loop must then write exactly ONE audit record
(stage "caller", error "caller_unknown", E_CALLER_UNKNOWN, no request-derived text), send NOTHING, never read the body and
never call Broker.handle. Written BEFORE the code: fails against broker_frames.py at 6a66cab+ (no CallerUnknown yet).
Fake transport; the Broker and its audit file are the real ones (conftest sandbox).
"""
from __future__ import annotations

import json
import struct

import pytest

from ultron import broker_audit, broker_frames as bf

from conftest import request


class CallerTransport:
    """Raises CallerUnknown on the first (or the Nth) read_exact, like the pipe transport would."""

    def __init__(self, data: bytes = b"", raise_on: int = 1):
        self.data, self.pos, self.reads, self.raise_on = data, 0, 0, raise_on
        self.writes: list = []
        self.closed = 0

    def read_exact(self, n: int, timeout: float) -> bytes:
        self.reads += 1
        if self.reads >= self.raise_on:
            raise bf.CallerUnknown()
        chunk = self.data[self.pos:self.pos + n]
        self.pos += len(chunk)
        return chunk

    def write_all(self, data: bytes, timeout: float) -> None:
        self.writes.append(data)

    def close(self) -> None:
        self.closed += 1


class SpyBroker:
    def __init__(self, inner):
        self.inner, self.audit_path, self.calls = inner, inner.audit_path, 0

    def handle(self, req):
        self.calls += 1
        return self.inner.handle(req)


def good_frame(sandbox) -> bytes:
    body = json.dumps(request("fs.list", {"path": str(sandbox.workspace)})).encode("utf-8")
    return struct.pack(">I", len(body)) + body


def test_caller_unknown_is_an_exception_but_not_a_transport_incomplete():
    assert issubclass(bf.CallerUnknown, Exception)
    assert not issubclass(bf.CallerUnknown, bf.TransportIncomplete)
    assert bf.CALLER_UNKNOWN == "E_CALLER_UNKNOWN"


def test_unknown_caller_one_record_no_response_no_handle(sandbox):
    b = SpyBroker(sandbox.broker)
    t = CallerTransport(good_frame(sandbox))
    out = bf.handle_connection(t, b)
    assert out == {"stage": "caller", "responded": False, "reason_code": "E_CALLER_UNKNOWN"}
    assert t.writes == [] and b.calls == 0
    recs = sandbox.audit_records()
    assert len(recs) == 1, recs
    rec = recs[0]
    assert rec["decision"] == "deny" and rec["reason_code"] == "E_CALLER_UNKNOWN" and rec["enforcement_point"] == "broker"
    assert rec["frame"]["stage"] == "caller" and rec["frame"]["error"] == "caller_unknown"
    for k in ("call_id", "task_id", "tool", "origin", "args", "model_id"):
        assert rec[k] is None, (k, rec)
    assert rec["frame"]["sha256"] is None and rec["frame"]["length"] is None


def test_unknown_caller_body_is_never_read(sandbox):
    t = CallerTransport(good_frame(sandbox))
    bf.handle_connection(t, SpyBroker(sandbox.broker))
    assert t.reads == 1, "the transport refused on the first read; the frame loop must not read again"
    assert t.pos == 0


def test_caller_unknown_raised_later_is_mapped_the_same_way(sandbox):
    t = CallerTransport(good_frame(sandbox), raise_on=2)   # header ok, body read raises
    b = SpyBroker(sandbox.broker)
    out = bf.handle_connection(t, b)
    assert out["reason_code"] == "E_CALLER_UNKNOWN" and out["responded"] is False and out["stage"] == "caller"
    assert b.calls == 0 and t.writes == []
    assert len(sandbox.audit_records()) == 1


def test_unknown_caller_audit_failure_fails_closed(sandbox, monkeypatch):
    monkeypatch.setattr(broker_audit, "append_record", lambda path, rec: False)
    t = CallerTransport(good_frame(sandbox))
    out = bf.handle_connection(t, SpyBroker(sandbox.broker))
    assert out == {"stage": "caller", "responded": False, "reason_code": "E_AUDIT_UNAVAILABLE"}
    assert t.writes == []


def test_serve_closes_the_transport_after_an_unknown_caller(sandbox):
    ts = [CallerTransport(good_frame(sandbox))]
    it = iter(ts)

    def accept():
        return next(it, None)

    n = bf.serve(accept, SpyBroker(sandbox.broker))
    assert n == 1 and ts[0].closed == 1 and ts[0].writes == []
