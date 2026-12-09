"""S5.1b (DL-050, interface v1.3 detail 11): a response that cannot be encoded within RESPONSE_MAX_BYTES, or cannot be
encoded at all, is replaced by deny E_INTERNAL_ERROR AND a second linked audit record of type `response_replaced` is
appended BEFORE the replacement is sent. If that append fails or raises: no frame, connection closed, E_AUDIT_UNAVAILABLE.

Written BEFORE the code (CLAUDE.md working rule): these tests fail against the S5.1 code (edd5d0e), which writes no second
record. Fake transport; the Broker and its audit file are the real ones (conftest sandbox). Owner amendments to the
architect's design: record 2 has NO `head` field; frame = {stage, error, length, sha256}.
"""
from __future__ import annotations

import hashlib
import json
import struct

import pytest

from ultron import broker_audit, broker_frames as bf

from conftest import request

SECRET = "sk-ant-api03-" + "Z" * 40
MARKER = "ULTRON-S51B-RESULT-MARKER-4c2e"

REQUIRED_KEYS = {"type", "audit_id", "ref_audit_id", "decision", "reason_code", "frame"}
ALLOWED_EXTRA_KEYS = {"ts", "enforcement_point"}   # anything else must be None (no request-derived text)
FRAME_KEYS = {"stage", "error", "length", "sha256"}


# -- fakes (self-contained) -----------------------------------------------------------------------------------------------

class FakeTransport:
    def __init__(self, data: bytes, events: list | None = None):
        self.data, self.pos = data, 0
        self.writes: list[tuple[bytes, float]] = []
        self.closed = 0
        self.events = events

    def read_exact(self, n: int, timeout: float) -> bytes:
        chunk = self.data[self.pos:self.pos + n]
        self.pos += len(chunk)
        if len(chunk) < n:
            raise bf.TransportClosed(len(chunk))
        return chunk

    def write_all(self, data: bytes, timeout: float) -> None:
        if self.events is not None:
            self.events.append(("write", None))
        self.writes.append((data, timeout))

    def close(self) -> None:
        self.closed += 1


class MutatingBroker:
    """Real Broker (writes its own record), then the response is replaced by mutate(response)."""

    def __init__(self, inner, mutate):
        self.inner, self.mutate = inner, mutate
        self.audit_path = inner.audit_path
        self.original = None

    def handle(self, req):
        self.original = self.mutate(dict(self.inner.handle(req)))
        return self.original


def frame_of(req: dict) -> bytes:
    body = json.dumps(req).encode("utf-8")
    return struct.pack(">I", len(body)) + body


def list_request(sandbox) -> dict:
    return request("fs.list", {"path": str(sandbox.workspace)})


def written_response(t: FakeTransport) -> dict:
    assert len(t.writes) == 1, t.writes
    data = t.writes[0][0]
    (n,) = struct.unpack(">I", data[:4])
    assert n == len(data) - 4 <= bf.RESPONSE_MAX_BYTES
    return bf.decode_body(data[4:])


def original_body(resp: dict) -> bytes:
    """The encoding encode_frame uses: ASCII JSON, compact, no NaN."""
    return json.dumps(resp, ensure_ascii=True, allow_nan=False, separators=(",", ":")).encode("ascii")


def oversize(resp: dict) -> dict:
    resp["result"] = {"ok": True, "content": MARKER + SECRET + "x" * bf.RESPONSE_MAX_BYTES, "truncated": False}
    return resp


def with_object(resp: dict) -> dict:
    resp["result"] = {"ok": True, "content": object()}
    return resp


def with_nan(resp: dict) -> dict:
    resp["result"] = {"ok": True, "content": float("nan")}
    return resp


def all_strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield from all_strings(k)
            yield from all_strings(v)
    elif isinstance(value, list):
        for v in value:
            yield from all_strings(v)


def assert_replaced_record(rec: dict, ref_audit_id: str, error: str, length, sha256) -> None:
    assert REQUIRED_KEYS <= set(rec), rec
    assert "head" not in rec and "result" not in rec and "content" not in rec, rec   # owner amendment: NO head
    for k in set(rec) - REQUIRED_KEYS - ALLOWED_EXTRA_KEYS:
        assert rec[k] is None, (k, rec)
    assert rec["type"] == "response_replaced"
    assert rec["decision"] == "deny" and rec["reason_code"] == "E_INTERNAL_ERROR"
    assert rec["ref_audit_id"] == ref_audit_id
    assert isinstance(rec["audit_id"], str) and rec["audit_id"] and rec["audit_id"] != ref_audit_id
    assert set(rec["frame"]) == FRAME_KEYS, rec
    assert rec["frame"] == {"stage": "response", "error": error, "length": length, "sha256": sha256}
    assert all(len(s) <= 512 for s in all_strings(rec)), "every string in the record is capped at 512"


# -- 1. oversize: second linked record, original length and hash, no payload ----------------------------------------------------

def test_oversize_response_writes_second_linked_record(sandbox):
    b = MutatingBroker(sandbox.broker, oversize)
    t = FakeTransport(frame_of(list_request(sandbox)))
    out = bf.handle_connection(t, b)
    body = original_body(b.original)
    assert len(body) > bf.RESPONSE_MAX_BYTES
    recs = sandbox.audit_records()
    assert len(recs) == 2, recs
    first, second = recs
    assert first["decision"] == "allow" and first["audit_id"] == b.original["audit_id"] and "type" not in first
    assert_replaced_record(second, first["audit_id"], "response_oversize", len(body), hashlib.sha256(body).hexdigest())
    resp = written_response(t)
    assert resp == {"call_id": b.original["call_id"], "decision": "deny", "reason_code": "E_INTERNAL_ERROR",
                    "enforcement_point": "broker", "audit_id": first["audit_id"]}
    assert out == {"stage": "handled", "responded": True, "reason_code": "E_INTERNAL_ERROR"}


def test_oversize_payload_never_reaches_the_audit_file(sandbox):
    b = MutatingBroker(sandbox.broker, oversize)
    bf.handle_connection(FakeTransport(frame_of(list_request(sandbox))), b)
    raw = sandbox.audit.read_bytes()
    assert MARKER.encode() not in raw and SECRET.encode() not in raw
    assert len(raw) < 64 * 1024, "the audit file holds two small records, not the 8 MiB body"


# -- 2. ordering: append BEFORE write ----------------------------------------------------------------------------------------

def test_second_record_is_appended_before_the_replacement_is_written(sandbox, monkeypatch):
    events: list = []
    real = broker_audit.append_record

    def spy(path, rec):
        ok = real(path, rec)
        events.append(("append", rec.get("type")))
        return ok

    monkeypatch.setattr(broker_audit, "append_record", spy)
    t = FakeTransport(frame_of(list_request(sandbox)), events)
    bf.handle_connection(t, MutatingBroker(sandbox.broker, oversize))
    assert events == [("append", None), ("append", "response_replaced"), ("write", None)], events


# -- 3. audit failure on record 2: fail closed -------------------------------------------------------------------------------

def _failing_second_append(monkeypatch, mode: str) -> None:
    real = broker_audit.append_record

    def fake(path, rec):
        if rec.get("type") == "response_replaced":
            if mode == "raise":
                raise RuntimeError("disk gone " + SECRET)
            return False
        return real(path, rec)

    monkeypatch.setattr(broker_audit, "append_record", fake)


@pytest.mark.parametrize("mode", ["false", "raise"])
@pytest.mark.parametrize("mutate", [oversize, with_object], ids=["oversize", "unencodable"])
def test_second_append_failure_sends_no_frame(sandbox, monkeypatch, mode, mutate):
    _failing_second_append(monkeypatch, mode)
    t = FakeTransport(frame_of(list_request(sandbox)))
    out = bf.handle_connection(t, MutatingBroker(sandbox.broker, mutate))
    assert t.writes == [], "no E_INTERNAL_ERROR frame without its audit record"
    assert out == {"stage": "handled", "responded": False, "reason_code": "E_AUDIT_UNAVAILABLE"}
    recs = sandbox.audit_records()
    assert len(recs) == 1 and recs[0]["decision"] == "allow", "only the handle record exists"


def test_serve_closes_the_connection_when_the_second_append_fails(sandbox, monkeypatch):
    _failing_second_append(monkeypatch, "false")
    t = FakeTransport(frame_of(list_request(sandbox)))
    queue = [t, None]
    n = bf.serve(lambda: queue.pop(0), MutatingBroker(sandbox.broker, oversize))
    assert n == 1 and t.closed == 1 and t.writes == []


# -- 4. unencodable responses -------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("mutate", [with_object, with_nan], ids=["object", "nan"])
def test_unencodable_response_record_has_null_length_and_hash(sandbox, mutate):
    b = MutatingBroker(sandbox.broker, mutate)
    t = FakeTransport(frame_of(list_request(sandbox)))
    out = bf.handle_connection(t, b)
    recs = sandbox.audit_records()
    assert len(recs) == 2
    assert_replaced_record(recs[1], recs[0]["audit_id"], "response_unencodable", None, None)
    resp = written_response(t)
    assert resp["reason_code"] == "E_INTERNAL_ERROR" and resp["audit_id"] == recs[0]["audit_id"]
    assert out == {"stage": "handled", "responded": True, "reason_code": "E_INTERNAL_ERROR"}


class WeirdBroker:
    """No handle record at all: the response is whatever `value` is (S5.1 test 'unencodable gets replacement')."""

    def __init__(self, audit_path, value):
        self.audit_path, self.value = audit_path, value

    def handle(self, req):
        return self.value


@pytest.mark.parametrize("value, ref", [
    (None, ""),
    ({"call_id": "c", "audit_id": "a", "decision": "allow", "x": object()}, "a"),
])
def test_unencodable_without_a_handle_record_still_audited(sandbox, value, ref):
    """ASSUMPTION (mirrors the replacement frame's rule): ref_audit_id is the response's audit_id string, else ''."""
    t = FakeTransport(frame_of(list_request(sandbox)))
    out = bf.handle_connection(t, WeirdBroker(sandbox.audit, value))
    (rec,) = sandbox.audit_records()
    assert_replaced_record(rec, ref, "response_unencodable", None, None)
    assert written_response(t)["reason_code"] == "E_INTERNAL_ERROR" and out["responded"] is True


# -- 5. normal responses are untouched ----------------------------------------------------------------------------------------

def test_normal_response_still_one_record_and_byte_identical(sandbox):
    b = MutatingBroker(sandbox.broker, lambda r: r)
    t = FakeTransport(frame_of(list_request(sandbox)))
    out = bf.handle_connection(t, b)
    recs = sandbox.audit_records()
    assert len(recs) == 1 and "type" not in recs[0]
    assert t.writes[0][0] == bf.encode_response(b.original)
    assert out == {"stage": "handled", "responded": True, "reason_code": "OK"}


def test_exact_limit_response_is_not_replaced(sandbox):
    probe = MutatingBroker(sandbox.broker, lambda r: r)
    bf.handle_connection(FakeTransport(frame_of(list_request(sandbox))), probe)
    base = len(original_body(probe.original))

    def at_limit(resp):
        resp["pad"] = ""
        fill = bf.RESPONSE_MAX_BYTES - len(original_body(resp))
        resp["pad"] = "x" * fill
        assert len(original_body(resp)) == bf.RESPONSE_MAX_BYTES
        return resp

    t = FakeTransport(frame_of(list_request(sandbox)))
    bf.handle_connection(t, MutatingBroker(sandbox.broker, at_limit))
    assert base < bf.RESPONSE_MAX_BYTES
    assert written_response(t)["decision"] == "allow"
    assert not any(r.get("type") == "response_replaced" for r in sandbox.audit_records())


# -- 6. verifier gaps (59dfef5 review): ref_audit_id cap, write failure after a successful append ------------------------------

def test_long_ref_audit_id_is_capped_at_512_in_the_record(sandbox):
    """Documented limit: a non-Broker response with a >512-char audit_id is truncated in the record (every string <= 512),
    while the replacement frame still echoes the response's own audit_id. A real Broker's ids are 32 hex characters."""
    long_id = "a" * 600
    value = {"call_id": "c", "audit_id": long_id, "decision": "allow", "x": object()}
    t = FakeTransport(frame_of(list_request(sandbox)))
    bf.handle_connection(t, WeirdBroker(sandbox.audit, value))
    (rec,) = sandbox.audit_records()
    assert rec["ref_audit_id"] == long_id[:512] and len(rec["ref_audit_id"]) == 512
    assert all(len(s) <= 512 for s in all_strings(rec))
    assert written_response(t)["audit_id"] == long_id


class FailingWriteTransport(FakeTransport):
    def write_all(self, data: bytes, timeout: float) -> None:
        raise OSError("pipe broken")


def test_write_failure_after_successful_append_keeps_both_records(sandbox):
    t = FailingWriteTransport(frame_of(list_request(sandbox)))
    out = bf.handle_connection(t, MutatingBroker(sandbox.broker, oversize))
    assert out == {"stage": "handled", "responded": False, "reason_code": "E_INTERNAL_ERROR"}
    recs = sandbox.audit_records()
    assert len(recs) == 2 and recs[1]["type"] == "response_replaced" and recs[1]["ref_audit_id"] == recs[0]["audit_id"]
