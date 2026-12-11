"""S5.3 part A (DL-051): src/ultron/broker_harden.py. Written BEFORE the code (fails: module missing). The broker replaces the
DACL of its threads, token object, token default DACL and process at startup. Real harden() runs in a child python (as hasna,
unelevated) with made-up broker/agent SIDs; this parent checks from outside what it may open. Evidence on the real accounts:
S5.0b `on` run 24 passed (spike code); the production code gets the same proof in S5.5 (owner-run).
"""
from __future__ import annotations

import ast
import ctypes
import pathlib
import subprocess
import sys
import time

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows only")

from ultron import broker_harden as bh  # noqa: E402

SRC = str(pathlib.Path(bh.__file__).resolve().parent.parent)
B = "S-1-5-21-9-9-9-1003"
A = "S-1-5-21-9-9-9-1002"
O = "S-1-5-21-9-9-9-1001"

_k = ctypes.WinDLL("kernel32", use_last_error=True)
_k.OpenProcess.restype = ctypes.c_void_p
_k.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
_k.OpenThread.restype = ctypes.c_void_p
_k.OpenThread.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
_k.CloseHandle.argtypes = [ctypes.c_void_p]


def _open_proc(pid: int, mask: int) -> int:
    h = _k.OpenProcess(mask, False, pid)
    if h:
        _k.CloseHandle(h)
        return 0
    return ctypes.get_last_error()


def _open_thread(tid: int, mask: int) -> int:
    h = _k.OpenThread(mask, False, tid)
    if h:
        _k.CloseHandle(h)
        return 0
    return ctypes.get_last_error()


class Child:
    def __init__(self, owner_sid: str):
        code = (f"import sys, os, time\nsys.path.insert(0, r'{SRC}')\nfrom ultron import broker_harden as h\n"
                f"r = h.harden('{B}', '{owner_sid}', '{A}')\n"
                "print('RESULT', os.getpid(), r.threads, ','.join(str(t) for t in h.thread_ids(os.getpid())), flush=True)\n"
                "time.sleep(25)\n")
        self.p = subprocess.Popen([sys.executable, "-I", "-c", code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        line = self.p.stdout.readline()
        if not line.startswith("RESULT"):
            raise AssertionError(f"child failed: {line!r} {self.p.stderr.read()!r}")
        _, pid, threads, tids = line.split()
        self.pid, self.threads, self.tids = int(pid), int(threads), [int(t) for t in tids.split(",") if t]

    def stop(self):
        self.p.kill()
        self.p.wait(5)


@pytest.fixture
def child_no_owner():
    c = Child("S-1-5-21-9-9-9-1001")
    yield c
    c.stop()


@pytest.fixture
def child_owner():
    c = Child(bh.own_sid())
    yield c
    c.stop()


# rights masks
TERMINATE, CREATE_THREAD, VM_OPERATION, VM_READ, VM_WRITE, DUP_HANDLE, SET_INFO, SUSPEND, WRITE_DAC = (
    0x1, 0x2, 0x8, 0x10, 0x20, 0x40, 0x200, 0x800, 0x40000)
QUERY_LIMITED, SYNC = 0x1000, 0x100000


def test_real_harden_denies_the_attack_rights_from_outside(child_no_owner):
    c = child_no_owner
    assert c.threads >= 1 and c.tids
    for name, mask in (("terminate", TERMINATE), ("create_thread", CREATE_THREAD), ("vm_operation", VM_OPERATION), ("vm_read", VM_READ),
                       ("vm_write", VM_WRITE), ("dup_handle", DUP_HANDLE), ("set_info", SET_INFO), ("suspend", SUSPEND),
                       ("write_dac", WRITE_DAC), ("query_limited", QUERY_LIMITED)):
        assert _open_proc(c.pid, mask) == 5, name
    for mask in (0x1, 0x2, 0x8, 0x10, 0x800, 0x40000):   # terminate, suspend, get_context, set_context, query_limited, write_dac
        assert all(_open_thread(t, mask) == 5 for t in c.tids), hex(mask)


def test_real_harden_keeps_the_kill_switch_for_the_owner(child_owner):
    c = child_owner
    assert _open_proc(c.pid, TERMINATE) == 0, "the owner SID may open TERMINATE (hasna kill switch)"
    assert _open_proc(c.pid, QUERY_LIMITED) == 0 and _open_proc(c.pid, SYNC) == 0
    for name, mask in (("vm_read", VM_READ), ("vm_write", VM_WRITE), ("create_thread", CREATE_THREAD), ("write_dac", WRITE_DAC),
                       ("dup_handle", DUP_HANDLE)):
        assert _open_proc(c.pid, mask) == 5, name


# -- readback parsing ---------------------------------------------------------------------------------------------------------

GOOD = f"D:P(A;;0x1fffff;;;{B})(A;;0x1fffff;;;SY)(A;;0x101001;;;{O})(A;;0x101000;;;{A})(A;;RC;;;OW)"


def test_readback_accepts_the_expected_dacl_in_any_order_and_spelling():
    assert bh.readback_ok(GOOD, B, O, A)
    assert bh.readback_ok(f"D:P(A;;RC;;;OW)(A;;0x101000;;;{A})(A;;GA;;;SY)(A;;GA;;;{B})(A;;0x101001;;;{O})", B, O, A)


@pytest.mark.parametrize("bad", [
    GOOD.replace("D:P", "D:"),                                            # not protected
    GOOD.replace("0x101000", "0x101001"),                                 # agent may terminate
    GOOD.replace(f"(A;;0x101000;;;{A})", ""),                             # agent ACE missing
    GOOD.replace("(A;;RC;;;OW)", ""),                                     # owner rights ACE missing
    GOOD + "(A;;GA;;;WD)",                                                # extra Everyone ACE
    GOOD + f"(A;;0x1;;;{A})",                                             # extra agent ACE
    GOOD.replace("(A;;0x1fffff;;;SY)", ""),
    GOOD.replace("0x101001", "0x101000"),                                 # owner cannot terminate
    GOOD.replace("(A;;0x101001;;;" + O + ")", "(D;;0x1;;;" + A + ")(A;;0x101001;;;" + O + ")"),   # deny ACE
    "", "garbage",
])
def test_readback_rejects_anything_else(bad):
    assert not bh.readback_ok(bad, B, O, A)


# -- failure injection: any failing stage raises HardenError and later stages do not run ------------------------------------------

STAGES = ["_harden_threads", "_harden_token_default", "_harden_token_object", "_harden_process"]


@pytest.mark.parametrize("fail_at", range(4))
def test_each_stage_failure_raises_and_stops(monkeypatch, fail_at):
    calls: list[str] = []

    def mk(name, boom):
        def f(*a, **k):
            calls.append(name)
            if boom:
                raise OSError("injected")
            return 1 if name == "_harden_threads" else None
        return f

    for i, name in enumerate(STAGES):
        monkeypatch.setattr(bh, name, mk(name, i == fail_at))
    monkeypatch.setattr(bh, "read_dacl", lambda h: GOOD)
    with pytest.raises(bh.HardenError):
        bh.harden(B, O, A)
    assert calls == STAGES[: fail_at + 1]


def test_harden_error_names_the_stage_and_winerror(monkeypatch):
    def boom(*a, **k):
        raise OSError(0, "x", None, 5)
    monkeypatch.setattr(bh, "_harden_token_object", boom)
    monkeypatch.setattr(bh, "_harden_threads", lambda *a: 1)
    monkeypatch.setattr(bh, "_harden_token_default", lambda *a: None)
    with pytest.raises(bh.HardenError) as ei:
        bh.harden(B, O, A)
    assert "token_object" in str(ei.value) and "winerror=5" in str(ei.value)


def test_zero_threads_is_a_failure(monkeypatch):
    monkeypatch.setattr(bh, "thread_ids", lambda pid: [])
    with pytest.raises(bh.HardenError):
        bh.harden(B, O, A)


def test_readback_mismatch_is_a_failure(monkeypatch):
    for name in STAGES:
        monkeypatch.setattr(bh, name, lambda *a, **k: 1)
    monkeypatch.setattr(bh, "read_dacl", lambda h: GOOD.replace("0x101000", "0x1fffff"))
    with pytest.raises(bh.HardenError):
        bh.harden(B, O, A)


def test_harden_order_and_result(monkeypatch):
    calls: list[str] = []
    for name in STAGES:
        monkeypatch.setattr(bh, name, (lambda n: (lambda *a, **k: (calls.append(n), 3 if n == "_harden_threads" else None)[1]))(name))
    monkeypatch.setattr(bh, "read_dacl", lambda h: GOOD)
    r = bh.harden(B, O, A)
    assert calls == STAGES and r.threads == 3 and r.process_dacl == GOOD


@pytest.mark.parametrize("args", [("S-1-1-0", O, A), (B, "", A), (B, O, f"{A})(A;;GA;;;WD"), (B, B, A), (B, O, O), (B, O, B)])
def test_harden_refuses_bad_or_overlapping_sids(args):
    with pytest.raises(ValueError):
        bh.harden(*args)


def test_broker_harden_imports_only_the_standard_library():
    tree = ast.parse(pathlib.Path(bh.__file__).read_text(encoding="utf-8"))
    mods = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            mods |= {a.name.split(".")[0] for a in n.names}
        elif isinstance(n, ast.ImportFrom) and n.module and n.level == 0:
            mods.add(n.module.split(".")[0])
    assert mods <= set(sys.stdlib_module_names) | {"ultron"}, mods
