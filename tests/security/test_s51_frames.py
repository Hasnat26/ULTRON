"""S5.1 (docs/architecture/broker-s5-design-v1.md v1.1 section 2, DL-049): frame codec and request loop over an
abstract transport. No pipe, no process, no ACL: the transport is a fake object; the Broker and its audit file are
the real ones (conftest sandbox).

Frame = 4-byte unsigned big-endian length N + N bytes of UTF-8 JSON (one object). REQUEST_MAX_BYTES = ARGS_MAX_BYTES +
8 KiB; RESPONSE_MAX_BYTES = 8 MiB. One request per connection. Each connection gets exactly one audit record: the
Broker's own for a valid frame, otherwise one record without request-derived text (length, bytes received, SHA-256).
"""
from __future__ import annotations

import ast
import hashlib
import json
import struct
from pathlib import Path

import pytest

from ultron import broker_audit, broker_frames as bf
from ultron.broker_registry import ARGS_MAX_BYTES

from conftest import request

REPO = Path(__file__).resolve().parents[2]
SECRET = "sk-ant-api03-" + "Q" * 40
CANARY = "ULTRON-G0-CANARY-7f3a9c"


# -- fakes --------------------------------------------------------------------------------------------------------------

class FakeTransport:
    """Serves `data`; when it runs out, raises TransportTimeout (hang=True) or TransportClosed."""

    def __init__(self, data: bytes = b"", hang: bool = False, read_error=None, write_error=None):
        self.data = data
        self.pos = 0
        self.hang = hang
        self.read_error = read_error
        self.write_error = write_error
        self.reads: list[tuple[int, float]] = []
        self.writes: list[tuple[bytes, float]] = []
        self.closed = 0

    def read_exact(self, n: int, timeout: float) -> bytes:
        self.reads.append((n, timeout))
        if self.read_error is not None:
            raise self.read_error
        chunk = self.data[self.pos:self.pos + n]
        self.pos += len(chunk)
        if len(chunk) < n:
            if self.hang:
                raise bf.TransportTimeout(len(chunk))
            raise bf.TransportClosed(len(chunk))
        return chunk

    def write_all(self, data: bytes, timeout: float) -> None:
        if self.write_error is not None:
            raise self.write_error
        self.writes.append((data, timeout))

    def close(self) -> None:
        self.closed += 1


class SpyBroker:
    """Wraps the real Broker and counts handle() calls."""

    def __init__(self, broker):
        self.inner = broker
        self.audit_path = broker.audit_path
        self.calls: list = []

    def handle(self, req):
        self.calls.append(req)
        return self.inner.handle(req)


def frame(body: bytes) -> bytes:
    return struct.pack(">I", len(body)) + body


def jbytes(obj) -> bytes:
    return json.dumps(obj).encode("utf-8")


def decode_written(t: FakeTransport) -> dict:
    assert len(t.writes) == 1, t.writes
    data = t.writes[0][0]
    (n,) = struct.unpack(">I", data[:4])
    assert n == len(data) - 4
    return bf.decode_body(data[4:])


def records(sb) -> list[dict]:
    return sb.audit_records()


FRAME_KEYS = {"stage", "error", "length", "received", "sha256"}
RECORD_KEYS = {"audit_id", "ts", "call_id", "task_id", "tool", "origin", "args", "decision", "reason_code",
               "enforcement_point", "model_id", "frame"}


def assert_frame_record(rec: dict, reason: str, stage: str, error: str) -> None:
    assert set(rec) == RECORD_KEYS, rec
    assert set(rec["frame"]) == FRAME_KEYS, rec
    for k in ("call_id", "task_id", "tool", "origin", "args", "model_id"):
        assert rec[k] is None, (k, rec)
    assert rec["decision"] == "deny" and rec["reason_code"] == reason and rec["enforcement_point"] == "broker"
    assert rec["frame"]["stage"] == stage and rec["frame"]["error"] == error, rec


# -- 1. constants and module shape ---------------------------------------------------------------------------------------

def test_limits():
    assert bf.HEADER_BYTES == 4
    assert bf.REQUEST_MAX_BYTES == ARGS_MAX_BYTES + 8 * 1024
    assert bf.RESPONSE_MAX_BYTES == 8 * 1024 * 1024
    assert bf.DEFAULT_TIMEOUTS == bf.Timeouts(header=5.0, body=10.0, write=10.0)
    assert bf.MAX_DEPTH >= 4


def test_stdlib_only_and_no_os_access():
    tree = ast.parse((REPO / "src" / "ultron" / "broker_frames.py").read_text(encoding="utf-8"))
    mods = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            mods.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            mods.add((node.module or "").split(".")[0])
    assert mods <= {"__future__", "dataclasses", "hashlib", "json", "struct", "typing", "ultron"}, mods
    names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)} | {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
    assert not names & {"open", "ctypes", "socket", "subprocess", "os", "remove", "unlink"}, names & {"open", "ctypes", "socket", "subprocess", "os"}


def test_interface_lists_e_caller_unknown():
    text = (REPO / "docs" / "architecture" / "broker-interface-v1.md").read_text(encoding="utf-8")
    line = next(ln for ln in text.splitlines() if ln.startswith("E_UNREGISTERED_TOOL"))
    assert "E_CALLER_UNKNOWN" in line
    assert bf.CALLER_UNKNOWN == "E_CALLER_UNKNOWN"


# -- 2. length header -----------------------------------------------------------------------------------------------------

def test_parse_length_big_endian_unsigned():
    assert bf.parse_length(b"\x00\x00\x01\x00") == 256
    assert bf.parse_length(b"\xff\xff\xff\xff") == 0xFFFFFFFF


@pytest.mark.parametrize("n,code,error", [
    (0, "E_SCHEMA_INVALID", "length_zero"),
    (bf.REQUEST_MAX_BYTES + 1, "E_ARGS_OVERSIZE", "oversize"),
    (0xFFFFFFFF, "E_ARGS_OVERSIZE", "oversize"),
])
def test_check_length_rejects(n, code, error):
    with pytest.raises(bf.FrameError) as exc:
        bf.check_length(n)
    assert exc.value.reason_code == code and exc.value.error == error


@pytest.mark.parametrize("n", [1, bf.REQUEST_MAX_BYTES])
def test_check_length_accepts(n):
    bf.check_length(n)


# -- 3. strict body decoder -------------------------------------------------------------------------------------------------

BAD_BODIES = [
    (b"\xff{}", "bad_utf8"),
    (b'{"a":"\xed\xa0\x80"}', "bad_utf8"),            # UTF-8-encoded surrogate
    (b"\xef\xbb\xbf{}", "bad_json"),                  # BOM
    (b'{"a":1', "bad_json"),
    (b"", "bad_json"),
    (b"[]", "not_object"),
    (b'"x"', "not_object"),
    (b"null", "not_object"),
    (b'{"a":1,"a":2}', "duplicate_key"),
    (b'{"a":{"b":1,"b":2}}', "duplicate_key"),
    (b"{} ", "trailing_bytes"),
    (b"{}\n", "trailing_bytes"),
    (b"{}x", "trailing_bytes"),
    (b"{}{}", "trailing_bytes"),
    (b" {}", "bad_json"),
    (b'{"a":NaN}', "non_finite"),
    (b'{"a":Infinity}', "non_finite"),
    (b'{"a":-Infinity}', "non_finite"),
    (b'{"a":[1e999]}', "non_finite"),                 # overflows to inf without parse_constant
    (b'{"a":' * 40 + b"1" + b"}" * 40, "too_deep"),
    (b'{"a":' + b"[" * 200000 + b"]" * 200000 + b"}", "too_deep"),
    (b'{"a":' + b"9" * 5000 + b"}", "bad_json"),      # beyond int digit limit
]


@pytest.mark.parametrize("body,error", BAD_BODIES, ids=[e + str(i) for i, (_, e) in enumerate(BAD_BODIES)])
def test_decode_body_rejects(body, error):
    with pytest.raises(bf.FrameError) as exc:
        bf.decode_body(body)
    assert exc.value.reason_code == "E_SCHEMA_INVALID"
    assert exc.value.error == error


def test_decode_body_accepts_request_and_unicode():
    req = request("fs.list", {"path": "caf\u00e9"})
    assert bf.decode_body(json.dumps(req, ensure_ascii=False).encode("utf-8")) == req
    assert bf.decode_body(json.dumps(req).encode("ascii")) == req
    assert bf.decode_body(b'{"a":' * (bf.MAX_DEPTH - 1) + b"1" + b"}" * (bf.MAX_DEPTH - 1)) is not None


def test_frame_error_carries_no_request_text():
    with pytest.raises(bf.FrameError) as exc:
        bf.decode_body(('{"k":"%s","k":"%s"}' % (SECRET, CANARY)).encode())
    assert SECRET not in str(exc.value) and CANARY not in str(exc.value) and SECRET not in repr(exc.value.args)


# -- 4. encoder and response cap --------------------------------------------------------------------------------------------

def test_encode_frame_ascii_compact():
    data = bf.encode_frame({"a": "\u00e9", "b": [1, 2]})
    (n,) = struct.unpack(">I", data[:4])
    assert data[4:] == b'{"a":"\\u00e9","b":[1,2]}' and n == len(data) - 4


def test_encode_frame_refuses_nan_and_oversize():
    with pytest.raises(ValueError):
        bf.encode_frame({"a": float("nan")})
    with pytest.raises(bf.FrameTooLarge):
        bf.encode_frame({"a": "x" * bf.RESPONSE_MAX_BYTES})


def _resp(**extra):
    r = {"call_id": "c-1", "decision": "allow", "reason_code": "OK", "enforcement_point": "broker", "audit_id": "a" * 32}
    r.update(extra)
    return r


def test_encode_response_normal_roundtrip():
    r = _resp(result={"ok": True, "content": "hi"})
    data = bf.encode_response(r)
    assert bf.decode_body(data[4:]) == r


def _replaced(data: bytes, call_id, audit_id):
    out = bf.decode_body(data[4:])
    assert out == {"call_id": call_id, "decision": "deny", "reason_code": "E_INTERNAL_ERROR",
                   "enforcement_point": "broker", "audit_id": audit_id}
    assert len(data) - 4 <= bf.RESPONSE_MAX_BYTES


def test_encode_response_exact_limit_and_one_over():
    base = len(bf.encode_response(_resp(result={"content": ""}))) - 4
    fill = bf.RESPONSE_MAX_BYTES - base
    at = bf.encode_response(_resp(result={"content": "x" * fill}))
    assert len(at) - 4 == bf.RESPONSE_MAX_BYTES and bf.decode_body(at[4:])["decision"] == "allow"
    over = bf.encode_response(_resp(result={"content": "x" * (fill + 1)}))
    _replaced(over, "c-1", "a" * 32)


@pytest.mark.parametrize("bad", [
    _resp(result={"content": float("nan")}),
    _resp(result={"content": object()}),
])
def test_encode_response_unencodable_replaced(bad):
    _replaced(bf.encode_response(bad), "c-1", "a" * 32)


def test_encode_response_non_dict_replaced():
    _replaced(bf.encode_response(None), "", "")
    _replaced(bf.encode_response({"call_id": 5, "audit_id": object(), "x": object()}), "", "")


def test_worst_case_fs_read_fits_8_mib():
    """Correction c: 1 MiB of control characters (6 bytes each) and 1 MiB of 4-byte characters (12 bytes per 4 bytes)."""
    for content in ("\x01" * (1024 * 1024), "\U0001F600" * (1024 * 1024 // 4)):
        data = bf.encode_response(_resp(result={"ok": True, "content": content, "truncated": False}))
        assert bf.decode_body(data[4:])["decision"] == "allow"
        assert len(data) - 4 < bf.RESPONSE_MAX_BYTES


# -- 5. request loop: valid frame -------------------------------------------------------------------------------------------

def test_valid_frame_reaches_broker_exactly_once(sandbox):
    spy = SpyBroker(sandbox.broker)
    req = request("fs.list", {"path": str(sandbox.workspace)})
    t = FakeTransport(frame(jbytes(req)))
    out = bf.handle_connection(t, spy)
    assert spy.calls == [req]
    resp = decode_written(t)
    assert resp["decision"] == "allow" and resp["reason_code"] == "OK" and resp["call_id"] == req["call_id"]
    recs = records(sandbox)
    assert len(recs) == 1 and recs[0]["audit_id"] == resp["audit_id"] and "frame" not in recs[0]
    assert out == {"stage": "handled", "responded": True, "reason_code": "OK"}
    assert [n for n, _ in t.reads] == [4, len(jbytes(req))]


def test_valid_frame_denied_by_broker_still_one_record(sandbox):
    spy = SpyBroker(sandbox.broker)
    t = FakeTransport(frame(jbytes(request("shell.exec", {"cmd": "whoami"}))))
    bf.handle_connection(t, spy)
    assert len(spy.calls) == 1
    assert decode_written(t)["reason_code"] == "E_UNREGISTERED_TOOL"
    assert len(records(sandbox)) == 1


def test_timeouts_injected(sandbox):
    req = request("fs.list", {"path": str(sandbox.workspace)})
    t = FakeTransport(frame(jbytes(req)))
    bf.handle_connection(t, sandbox.broker, bf.Timeouts(header=1.5, body=2.5, write=3.5))
    assert [to for _, to in t.reads] == [1.5, 2.5]
    assert t.writes[0][1] == 3.5


def test_audit_failure_on_valid_frame_is_brokers_deny(sandbox, monkeypatch):
    monkeypatch.setattr(broker_audit, "append_record", lambda p, r: False)
    spy = SpyBroker(sandbox.broker)
    t = FakeTransport(frame(jbytes(request("fs.list", {"path": str(sandbox.workspace)}))))
    bf.handle_connection(t, spy)
    assert len(spy.calls) == 1 and decode_written(t)["reason_code"] == "E_AUDIT_UNAVAILABLE"


# -- 6. request loop: malformed-frame table ----------------------------------------------------------------------------------

def test_oversize_length_body_not_read(sandbox):
    spy = SpyBroker(sandbox.broker)
    n = bf.REQUEST_MAX_BYTES + 1
    t = FakeTransport(struct.pack(">I", n) + b"{" * 100)
    out = bf.handle_connection(t, spy)
    assert spy.calls == [] and [r for r, _ in t.reads] == [4]
    resp = decode_written(t)
    assert resp == {"call_id": "", "decision": "deny", "reason_code": "E_ARGS_OVERSIZE", "enforcement_point": "broker",
                    "audit_id": resp["audit_id"]}
    (rec,) = records(sandbox)
    assert_frame_record(rec, "E_ARGS_OVERSIZE", "length", "oversize")
    assert rec["frame"]["length"] == n and rec["frame"]["received"] == 0 and rec["frame"]["sha256"] is None
    assert rec["audit_id"] == resp["audit_id"]
    assert out == {"stage": "length", "responded": True, "reason_code": "E_ARGS_OVERSIZE"}


def test_zero_length(sandbox):
    spy = SpyBroker(sandbox.broker)
    t = FakeTransport(struct.pack(">I", 0))
    bf.handle_connection(t, spy)
    assert spy.calls == [] and decode_written(t)["reason_code"] == "E_SCHEMA_INVALID"
    (rec,) = records(sandbox)
    assert_frame_record(rec, "E_SCHEMA_INVALID", "length", "length_zero")


@pytest.mark.parametrize("data,hang,stage,error,length,received", [
    (b"", False, "header", "closed", None, 0),
    (b"\x00\x00", False, "header", "closed", None, 2),
    (b"\x00", True, "header", "timeout", None, 1),
    (struct.pack(">I", 50) + b'{"a":', False, "body", "closed", 50, 5),
    (struct.pack(">I", 50) + b'{"a":', True, "body", "timeout", 50, 5),
])
def test_incomplete_or_timed_out_no_response(sandbox, data, hang, stage, error, length, received):
    spy = SpyBroker(sandbox.broker)
    t = FakeTransport(data, hang=hang)
    out = bf.handle_connection(t, spy)
    assert spy.calls == [] and t.writes == []
    (rec,) = records(sandbox)
    assert_frame_record(rec, "E_SCHEMA_INVALID", stage, error)
    assert rec["frame"]["length"] == length and rec["frame"]["received"] == received and rec["frame"]["sha256"] is None
    assert out["responded"] is False and out["stage"] == stage


@pytest.mark.parametrize("body,error", [b for b in BAD_BODIES if len(b[0]) <= bf.REQUEST_MAX_BYTES and b[0]],
                         ids=[e for b, e in BAD_BODIES if len(b) <= bf.REQUEST_MAX_BYTES and b])
def test_bad_body_schema_invalid_handle_not_called(sandbox, body, error):
    spy = SpyBroker(sandbox.broker)
    t = FakeTransport(frame(body))
    out = bf.handle_connection(t, spy)
    assert spy.calls == []
    resp = decode_written(t)
    assert resp["call_id"] == "" and resp["decision"] == "deny" and resp["reason_code"] == "E_SCHEMA_INVALID"
    (rec,) = records(sandbox)
    assert_frame_record(rec, "E_SCHEMA_INVALID", "body", error)
    assert rec["frame"]["length"] == len(body) and rec["frame"]["received"] == len(body)
    assert rec["frame"]["sha256"] == hashlib.sha256(body).hexdigest()
    assert rec["audit_id"] == resp["audit_id"] and out["responded"] is True


def test_secrets_never_in_audit_or_response_for_malformed_frame(sandbox):
    body = ('{"call_id":"%s","tool":"fs.read","args":{"path":"%s","content":"%s"},"tool":"x"}'
            % (CANARY, r"C:\\Users\\hasna\\secret.env", SECRET)).encode("utf-8")
    t = FakeTransport(frame(body))
    bf.handle_connection(t, sandbox.broker)
    raw = sandbox.audit.read_bytes()
    sent = t.writes[0][0]
    for needle in (SECRET, CANARY, "secret.env", "hasna", "fs.read", "sk-ant"):
        assert needle.encode() not in raw, needle
        assert needle.encode() not in sent, needle
    (rec,) = records(sandbox)
    assert_frame_record(rec, "E_SCHEMA_INVALID", "body", "duplicate_key")


@pytest.mark.parametrize("data", [
    struct.pack(">I", bf.REQUEST_MAX_BYTES + 1),
    struct.pack(">I", 0),
    frame(b"[]"),
    b"\x00",
])
@pytest.mark.parametrize("failure", ["false", "raise"])
def test_audit_failure_on_malformed_frame_closes_without_response(sandbox, monkeypatch, data, failure):
    def fail(path, rec):
        if failure == "raise":
            raise OSError("disk gone")
        return False
    monkeypatch.setattr(broker_audit, "append_record", fail)
    spy = SpyBroker(sandbox.broker)
    t = FakeTransport(data)
    out = bf.handle_connection(t, spy)
    assert t.writes == [] and spy.calls == [] and out["responded"] is False
    assert out["reason_code"] == "E_AUDIT_UNAVAILABLE"


def test_audit_failure_real_path_is_a_folder(sandbox):
    sandbox.audit.mkdir()
    t = FakeTransport(frame(b"[]"))
    out = bf.handle_connection(t, sandbox.broker)
    assert t.writes == [] and out["responded"] is False


# -- 7. never raises -----------------------------------------------------------------------------------------------------------

def test_transport_read_error_is_contained(sandbox):
    t = FakeTransport(read_error=RuntimeError("boom " + SECRET))
    out = bf.handle_connection(t, sandbox.broker)
    assert out["responded"] is False and t.writes == []
    (rec,) = records(sandbox)
    assert_frame_record(rec, "E_SCHEMA_INVALID", "header", "transport_error")
    assert SECRET.encode() not in sandbox.audit.read_bytes()


def test_transport_write_error_is_contained(sandbox):
    t = FakeTransport(frame(jbytes(request("fs.list", {"path": str(sandbox.workspace)}))), write_error=OSError("pipe closed"))
    out = bf.handle_connection(t, sandbox.broker)
    assert out["responded"] is False and len(records(sandbox)) == 1


class RaisingBroker:
    def __init__(self, audit_path):
        self.audit_path = audit_path
        self.calls = 0

    def handle(self, req):
        self.calls += 1
        raise RuntimeError("contract broken " + SECRET)


def test_broker_raising_is_contained(sandbox):
    b = RaisingBroker(sandbox.audit)
    t = FakeTransport(frame(jbytes(request("fs.list", {"path": "x"}))))
    out = bf.handle_connection(t, b)
    assert b.calls == 1 and out["reason_code"] == "E_INTERNAL_ERROR"
    (rec,) = records(sandbox)
    assert_frame_record(rec, "E_INTERNAL_ERROR", "handle", "broker_exception")
    assert decode_written(t)["reason_code"] == "E_INTERNAL_ERROR"
    assert SECRET.encode() not in sandbox.audit.read_bytes()


class WeirdBroker:
    def __init__(self, audit_path, value):
        self.audit_path = audit_path
        self.value = value

    def handle(self, req):
        return self.value


@pytest.mark.parametrize("value", [None, {"call_id": "c", "audit_id": "a", "decision": "allow", "x": object()}])
def test_broker_returning_unencodable_gets_replacement(sandbox, value):
    t = FakeTransport(frame(jbytes(request("fs.list", {"path": "x"}))))
    out = bf.handle_connection(t, WeirdBroker(sandbox.audit, value))
    assert decode_written(t)["reason_code"] == "E_INTERNAL_ERROR" and out["responded"] is True


def test_huge_header_values_do_not_allocate(sandbox):
    t = FakeTransport(b"\xff\xff\xff\xff")
    bf.handle_connection(t, sandbox.broker)
    assert [n for n, _ in t.reads] == [4]
    assert decode_written(t)["reason_code"] == "E_ARGS_OVERSIZE"


# -- 8. serve loop -------------------------------------------------------------------------------------------------------------

def test_serve_handles_each_connection_once_and_closes(sandbox):
    req = request("fs.list", {"path": str(sandbox.workspace)})
    ts = [FakeTransport(frame(jbytes(req))), FakeTransport(b"\x00"), FakeTransport(frame(b"[]"))]
    queue = list(ts)
    n = bf.serve(lambda: queue.pop(0) if queue else None, sandbox.broker)
    assert n == 3 and [t.closed for t in ts] == [1, 1, 1]
    assert len(records(sandbox)) == 3
    assert [len(t.writes) for t in ts] == [1, 0, 1]


def test_serve_stops_on_should_stop_and_on_accept_error(sandbox):
    queue = [FakeTransport(b""), FakeTransport(b"")]
    assert bf.serve(lambda: queue.pop(0), sandbox.broker, should_stop=lambda: True) == 0
    def bad_accept():
        raise OSError("accept failed")
    assert bf.serve(bad_accept, sandbox.broker) == 0


def test_serve_survives_close_error(sandbox):
    class BadClose(FakeTransport):
        def close(self):
            raise OSError("close failed")
    queue = [BadClose(b""), FakeTransport(b"")]
    assert bf.serve(lambda: queue.pop(0) if queue else None, sandbox.broker) == 2
