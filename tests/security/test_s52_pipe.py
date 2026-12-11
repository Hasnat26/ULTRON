"""S5.2 part 2: the named-pipe transport (src/ultron/broker_pipe.py), real pipes as the current user (hasna, unelevated).
Written BEFORE the code (fails: module missing). The test instance names hasna as client AND expected caller; production
names ultron-agent (S5.3 hard-wires it). What a hasna instance cannot prove (the agent ACE is minimal; overlapped mode on
the real accounts) stays with S5.0 (FACT) and S5.5 (owner-run). Design: architect decision 2026-12-11, DL-049/DL-051.
"""
from __future__ import annotations

import ctypes
import json
import secrets
import struct
import sys
import threading
import time

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows named pipes")

from ultron import broker_frames as bf  # noqa: E402
from ultron import broker_pipe as bp  # noqa: E402
import pipe_client as pc  # noqa: E402
from conftest import request  # noqa: E402

OTHER_SID = "S-1-5-21-1-2-3-4"


def new_name() -> str:
    return r"\\.\pipe\ultron-test-" + secrets.token_hex(8)


def frame_of(req: dict) -> bytes:
    body = json.dumps(req).encode("utf-8")
    return struct.pack(">I", len(body)) + body


def parse(data: bytes) -> dict:
    (n,) = struct.unpack(">I", data[:4])
    assert n == len(data) - 4, (n, len(data))
    return json.loads(data[4:])


class Running:
    def __init__(self, server, broker, timeouts=bf.DEFAULT_TIMEOUTS):
        self.server, self.served = server, None
        self.thread = threading.Thread(target=self._run, args=(broker, timeouts), daemon=True)
        self.thread.start()

    def _run(self, broker, timeouts):
        self.served = bf.serve(self.server.accept, broker, timeouts)

    def stop(self):
        self.server.stop()
        self.thread.join(10)
        assert not self.thread.is_alive()
        self.server.close()


@pytest.fixture
def me():
    return bp.current_user_sid()


@pytest.fixture
def running(sandbox, me):
    made: list[Running] = []

    def make(expected=None, timeouts=bf.DEFAULT_TIMEOUTS, broker=None, name=None):
        name = name or new_name()
        server = bp.PipeServer(name, me, me, expected or me)
        r = Running(server, broker or sandbox.broker, timeouts)
        r.name = name
        made.append(r)
        return r

    yield make
    for r in made:
        try:
            r.stop()
        except Exception:
            pass


def call(name: str, req: dict) -> dict:
    h = pc.connect(name)
    try:
        pc.send(h, frame_of(req))
        return parse(pc.recv_frame(h))
    finally:
        pc.close(h)


def list_req(sandbox) -> dict:
    return request("fs.list", {"path": str(sandbox.workspace)})


# -- offline: names, SDDL, SIDs -----------------------------------------------------------------------------------------------

def test_build_sddl_exact_and_strict():
    a, b = "S-1-5-21-111-222-333-1002", "S-1-5-21-111-222-333-1003"
    assert bp.build_sddl(a, b) == f"D:P(A;;0x00100083;;;{a})(A;;GA;;;{b})(A;;GA;;;SY)"
    for bad in ("S-1-1-0", "", f"{a})(A;;GA;;;WD", "BA", "S-1-5-21-1-2-3"):
        with pytest.raises(ValueError):
            bp.build_sddl(bad, b)
        with pytest.raises(ValueError):
            bp.build_sddl(a, bad)


@pytest.mark.parametrize("bad", [r"\\.\pipe\other", r"\\.\pipe\ultron-test-xyz", r"\\.\pipe\ultron-test-0123456789abcdef0",
                                 r"\\server\pipe\ultron-broker", r"\\.\pipe\Ultron-Broker", "", r"\\.\pipe\ultron-broker" + "\n"])
def test_pipe_name_guard(bad, me):
    with pytest.raises(ValueError):
        bp.PipeServer(bad, me, me, me)


def test_production_name_is_accepted_by_the_guard_only():
    assert bp.valid_pipe_name(r"\\.\pipe\ultron-broker")
    assert bp.valid_pipe_name(r"\\.\pipe\ultron-test-0123456789abcdef")
    assert not bp.valid_pipe_name(r"\\.\pipe\ultron-spike-20261211-120000")


def test_current_user_sid_is_a_local_account_sid(me):
    import re
    assert re.fullmatch(r"S-1-5-21-\d+-\d+-\d+-\d+", me)


# -- round trip ---------------------------------------------------------------------------------------------------------------

def test_round_trip_matches_in_process_broker(running, sandbox):
    r = running()
    resp = call(r.name, list_req(sandbox))
    assert resp["decision"] == "allow" and resp["enforcement_point"] == "broker"
    recs = sandbox.audit_records()
    assert len(recs) == 1 and recs[0]["audit_id"] == resp["audit_id"] and recs[0]["decision"] == "allow"


def test_sequential_connections_one_handle_and_name_gone_after_close(running, sandbox):
    r = running()
    for _ in range(3):
        assert call(r.name, list_req(sandbox))["decision"] == "allow"
    assert r.server.handle_closes == 0, "the pipe handle is never closed between requests"
    r.stop()
    assert r.server.handle_closes == 1, "exactly one CloseHandle of the pipe, at shutdown"
    h, e = pc.try_open(r.name)
    assert h is None and e == 2, f"name must be gone after close(), got {e}"


def test_no_handle_leak_over_20_connections(running, sandbox):
    k = ctypes.WinDLL("kernel32")
    k.GetCurrentProcess.restype = ctypes.c_void_p
    k.GetProcessHandleCount.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]

    def count() -> int:
        n = ctypes.c_uint32(0)
        assert k.GetProcessHandleCount(k.GetCurrentProcess(), ctypes.byref(n))
        return n.value

    r = running()
    call(r.name, list_req(sandbox))
    before = count()
    for _ in range(20):
        call(r.name, list_req(sandbox))
    assert count() <= before + 1


# -- caller check (security first) ---------------------------------------------------------------------------------------------

def test_wrong_expected_sid_is_refused_before_the_body_is_read(running, sandbox):
    class Spy:
        def __init__(self, inner):
            self.inner, self.audit_path, self.calls = inner, inner.audit_path, 0

        def handle(self, req):
            self.calls += 1
            return self.inner.handle(req)

    spy = Spy(sandbox.broker)
    r = running(expected=OTHER_SID, broker=spy)
    h = pc.connect(r.name)
    try:
        pc.send(h, frame_of(list_req(sandbox)))
        data = pc.recv_all(h)
    finally:
        pc.close(h)
    assert data == b"", "an unknown caller receives no bytes"
    assert spy.calls == 0
    recs = sandbox.audit_records()
    assert len(recs) == 1 and recs[0]["reason_code"] == "E_CALLER_UNKNOWN" and recs[0]["frame"]["stage"] == "caller"
    assert recs[0]["args"] is None and recs[0]["call_id"] is None


def test_anonymous_client_is_refused(running, sandbox):
    r = running()
    h = pc.connect(r.name, flags=pc.SQOS_ANONYMOUS)
    try:
        pc.send(h, frame_of(list_req(sandbox)))
        data = pc.recv_all(h)
    finally:
        pc.close(h)
    assert data == b""
    recs = sandbox.audit_records()
    assert len(recs) == 1 and recs[0]["reason_code"] == "E_CALLER_UNKNOWN"


def test_write_before_the_caller_check_raises(me):
    name = new_name()
    server = bp.PipeServer(name, me, me, me)
    got = {}

    def acc():
        got["t"] = server.accept()

    th = threading.Thread(target=acc, daemon=True)
    th.start()
    h = pc.connect(name)
    try:
        th.join(5)
        t = got["t"]
        with pytest.raises(Exception):
            t.write_all(b"x", 1.0)
        t.close()
    finally:
        pc.close(h)
        server.stop()
        server.close()


def test_impersonation_failure_is_caller_unknown(running, sandbox, monkeypatch):
    monkeypatch.setattr(bp, "_impersonate_and_read_sid", lambda handle: (_ for _ in ()).throw(OSError("injected")))
    r = running()
    h = pc.connect(r.name)
    try:
        pc.send(h, frame_of(list_req(sandbox)))
        assert pc.recv_all(h) == b""
    finally:
        pc.close(h)
    recs = sandbox.audit_records()
    assert len(recs) == 1 and recs[0]["reason_code"] == "E_CALLER_UNKNOWN"


def test_revert_failure_exits_the_process(running, sandbox, monkeypatch):
    exits: list[int] = []
    monkeypatch.setattr(bp, "_revert_to_self", lambda: False)
    monkeypatch.setattr(bp, "_exit", lambda code: exits.append(code))
    r = running()
    h = pc.connect(r.name)
    try:
        pc.send(h, frame_of(list_req(sandbox)))
        pc.recv_all(h)
    finally:
        pc.close(h)
    assert exits and exits[0] != 0


# -- squatting ----------------------------------------------------------------------------------------------------------------

def test_second_server_on_the_same_name_raises(running, me):
    r = running()
    with pytest.raises(OSError):
        bp.PipeServer(r.name, me, me, me)


# -- timeouts and hostile clients ----------------------------------------------------------------------------------------------

def test_header_timeout_is_recorded_and_the_next_client_is_served(running, sandbox):
    r = running(timeouts=bf.Timeouts(header=0.3, body=1.0, write=1.0))
    h = pc.connect(r.name)          # connects, sends nothing
    time.sleep(0.8)
    pc.close(h)
    assert call(r.name, list_req(sandbox))["decision"] == "allow"
    recs = sandbox.audit_records()
    assert recs[0]["frame"]["stage"] == "header" and recs[0]["frame"]["error"] in ("timeout", "closed")
    assert recs[-1]["decision"] == "allow"


def test_trickling_client_hits_the_body_deadline(running, sandbox):
    r = running(timeouts=bf.Timeouts(header=1.0, body=0.6, write=1.0))
    data = frame_of(list_req(sandbox))
    h = pc.connect(r.name)
    t0 = time.monotonic()
    try:
        for i in range(len(data)):
            try:
                pc.send(h, data[i:i + 1])
            except OSError:
                break
            time.sleep(0.1)
            if time.monotonic() - t0 > 3:
                break
    finally:
        pc.close(h)
    assert time.monotonic() - t0 < 2.5, "the server cut the trickle at the body deadline, not after the whole frame"
    recs = sandbox.audit_records()
    assert recs and recs[0]["frame"]["stage"] == "body" and recs[0]["frame"]["error"] in ("timeout", "closed")


def test_client_closing_mid_body_is_recorded_as_closed(running, sandbox):
    r = running(timeouts=bf.Timeouts(header=1.0, body=2.0, write=1.0))
    data = frame_of(list_req(sandbox))
    h = pc.connect(r.name)
    pc.send(h, data[: len(data) // 2])
    time.sleep(0.4)   # let the server accept and start waiting for the rest; closing earlier can race the accept
    pc.close(h)
    time.sleep(0.5)
    assert call(r.name, list_req(sandbox))["decision"] == "allow"
    first = sandbox.audit_records()[0]
    assert first["frame"]["stage"] == "body" and first["frame"]["error"] == "closed"


def test_client_that_never_reads_a_large_response_times_out_and_the_next_is_served(running, sandbox):
    big = sandbox.workspace / "big.txt"
    big.write_bytes(b"a" * 400_000)
    r = running(timeouts=bf.Timeouts(header=1.0, body=1.0, write=0.5))
    h = pc.connect(r.name)
    t0 = time.monotonic()
    try:
        pc.send(h, frame_of(request("fs.read", {"path": str(big)})))
        time.sleep(1.5)                       # never reads
    finally:
        pc.close(h)
    assert call(r.name, list_req(sandbox))["decision"] == "allow"
    assert time.monotonic() - t0 < 8


def test_stop_ends_a_pending_accept_quickly(me):
    server = bp.PipeServer(new_name(), me, me, me)
    out = {}
    th = threading.Thread(target=lambda: out.setdefault("t", server.accept()), daemon=True)
    th.start()
    time.sleep(0.3)
    t0 = time.monotonic()
    server.stop()
    th.join(3)
    assert not th.is_alive() and out["t"] is None and time.monotonic() - t0 < 1.5
    server.close()


# -- verifier gaps (2026-12-11): WAIT_FAILED, close while in use, failed connect result -----------------------------------------

def test_wait_failed_in_io_is_fatal(running, sandbox, monkeypatch):
    exits: list[int] = []
    monkeypatch.setattr(bp, "_exit", lambda code: exits.append(code))
    real = bp._wait_event
    # WAIT_FAILED on the I/O waits only (accept slices use ACCEPT_SLICE_MS and keep working)
    monkeypatch.setattr(bp, "_wait_event", lambda event, ms: real(event, ms) if ms == bp.ACCEPT_SLICE_MS else 0xFFFFFFFF)
    r = running()
    h = pc.connect(r.name)
    try:
        pc.send(h, frame_of(list_req(sandbox)))
        pc.recv_all(h)
    finally:
        pc.close(h)
    assert exits and exits[0] != 0


def test_wait_failed_in_accept_is_fatal_not_a_spin(me, monkeypatch):
    exits: list[int] = []
    monkeypatch.setattr(bp, "_exit", lambda code: exits.append(code))
    monkeypatch.setattr(bp, "_wait_event", lambda event, ms: 0xFFFFFFFF)
    server = bp.PipeServer(new_name(), me, me, me)
    out = {}

    def acc():
        try:
            server.accept()
        except OSError as e:
            out["err"] = e

    th = threading.Thread(target=acc, daemon=True)
    th.start()
    th.join(3)
    server.stop()
    th.join(3)
    assert exits and "err" in out and not th.is_alive()
    server.close()


def test_close_refuses_while_an_accept_is_pending(me):
    server = bp.PipeServer(new_name(), me, me, me)
    th = threading.Thread(target=server.accept, daemon=True)
    th.start()
    time.sleep(0.3)
    with pytest.raises(RuntimeError):
        server.close()
    server.stop()
    th.join(3)
    assert not th.is_alive()
    server.close()


def test_close_refuses_while_a_transport_is_open(me):
    name = new_name()
    server = bp.PipeServer(name, me, me, me)
    got = {}
    th = threading.Thread(target=lambda: got.setdefault("t", server.accept()), daemon=True)
    th.start()
    h = pc.connect(name)
    try:
        th.join(5)
        with pytest.raises(RuntimeError):
            server.close()
        got["t"].close()
    finally:
        pc.close(h)
    server.stop()
    server.close()


def test_failed_connect_result_stops_serve_without_a_record(running, sandbox, monkeypatch):
    monkeypatch.setattr(bp, "_overlapped_ok", lambda handle, ov: False)
    r = running()
    time.sleep(0.4)   # the accept must be pending first: a client that connects earlier takes the PIPE_CONNECTED path
    h = pc.connect(r.name)
    try:
        r.thread.join(5)
    finally:
        pc.close(h)
    assert not r.thread.is_alive() and r.served == 0
    assert sandbox.audit_records() == []


def test_pipe_owner_mismatch_fails_construction_and_frees_the_name(me, monkeypatch):
    monkeypatch.setattr(bp, "_pipe_owner_sid", lambda handle: "S-1-5-21-1-2-3-4")
    name = new_name()
    with pytest.raises(OSError):
        bp.PipeServer(name, me, me, me)
    h, e = pc.try_open(name)
    assert h is None and e == 2, "the half-built pipe must not stay behind"


def test_pipe_dacl_mismatch_fails_construction(me, monkeypatch):
    monkeypatch.setattr(bp, "_pipe_dacl_sddl", lambda handle: "D:P(A;;GA;;;WD)")
    with pytest.raises(OSError):
        bp.PipeServer(new_name(), me, me, me)
