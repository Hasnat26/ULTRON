"""S5.3 part B: src/ultron/broker_service.py (production wiring, DL-049/DL-051). Written BEFORE the code (fails: module missing).
Every startup failure -> exit 2, ONE stderr line `ULTRON-BROKER STARTUP FAIL <code>: ...`, and the pipe factory is never called
(no pipe exists). Production names/paths are hard-wired; test mode (--test-root, --test-pipe) is refused in production.
Real production start and the real accounts are owner-run in S5.5; here the SID file is absent, so a production start as hasna
must fail.
"""
from __future__ import annotations

import ast
import datetime as dt
import io
import json
import os
import pathlib
import secrets
import struct
import subprocess
import sys
import time

import pytest

from ultron import broker_pipe as bp
from ultron import broker_service as bs

SRC = str(pathlib.Path(bs.__file__).resolve().parent.parent)
P = "S-1-5-21-5-6-7"
B, A, O = f"{P}-1003", f"{P}-1002", f"{P}-1001"
GOODFILE = f"broker={B}\nagent={A}\nowner={O}\n"


# -- SID file parser --------------------------------------------------------------------------------------------------------

def test_parse_sid_file_good_and_crlf():
    assert bs.parse_sid_file(GOODFILE) == {"broker": B, "agent": A, "owner": O}
    assert bs.parse_sid_file(GOODFILE.replace("\n", "\r\n")) == {"broker": B, "agent": A, "owner": O}
    assert bs.parse_sid_file(f"owner={O}\nbroker={B}\nagent={A}") == {"broker": B, "agent": A, "owner": O}


@pytest.mark.parametrize("bad", [
    "\ufeff" + GOODFILE, GOODFILE + "x=1\n", GOODFILE + f"agent={A}\n", f"broker={B}\nagent={A}\n",
    f"broker={B}\nagent={B}\nowner={O}\n", f"broker={B}\nagent={A}\nowner=S-1-5-21-9-9-9-1001\n",
    f"broker={B}\nagent=S-1-1-0\nowner={O}\n", f"broker={B}\nagent={A}\nowner={O}\u00e9\n", "", f"broker={B} \nagent={A}\nowner={O}\n",
    f"broker={B}\n\nagent={A}\nowner={O}\n", f"BROKER={B}\nagent={A}\nowner={O}\n"])
def test_parse_sid_file_rejects(bad):
    with pytest.raises(bs.StartupError):
        bs.parse_sid_file(bad)


# -- daily audit path -------------------------------------------------------------------------------------------------------

def test_daily_audit_path_follows_the_utc_date(tmp_path):
    now = [dt.datetime(2026, 12, 11, 23, 59, 59, tzinfo=dt.timezone.utc)]
    p = bs.DailyAuditPath(tmp_path, clock=lambda: now[0])
    assert os.fspath(p) == str(tmp_path / "audit-2026-12-11.jsonl") == str(p)
    now[0] = dt.datetime(2026, 12, 12, 0, 0, 0, tzinfo=dt.timezone.utc)
    assert os.fspath(p) == str(tmp_path / "audit-2026-12-12.jsonl")


# -- startup with injected dependencies --------------------------------------------------------------------------------------

class Rec:
    def __init__(self, tmp_path, *, mode="production", own=B, files=None, state=True, real_chain=False):
        self.calls: list[str] = []
        self.real_chain = real_chain
        self.chain_exc = None
        self.chain_ret = "fake"
        self.err = io.StringIO()
        self.out = io.StringIO()
        self.pipes: list[tuple] = []
        self.root = tmp_path
        (tmp_path / "workspace").mkdir(exist_ok=True)
        (tmp_path / "runtime" / "kill").mkdir(parents=True, exist_ok=True)
        (tmp_path / "runtime" / "audit").mkdir(parents=True, exist_ok=True)
        self.records: list[dict] = []
        self.own = own
        self.append_ok = True
        self.harden_exc = None
        self.lookup = lambda sid: {B: ("ultron-broker", 1), A: ("ultron-agent", 1), O: ("hasna", 1)}[sid]
        self.sidtext = GOODFILE if files is None else files
        self.sid_missing = False
        self.version = (3, 14, 0)
        self.pipe_exc = None
        self.served = 0
        if state:
            (tmp_path / "runtime" / "state").mkdir(parents=True, exist_ok=True)

    def deps(self):
        r = self

        def own_sid():
            r.calls.append("own_sid")
            return r.own

        def read_sid_file(path):
            r.calls.append("sid_file")
            if r.sid_missing:
                raise bs.StartupError("sid_file_missing", "no SID file")
            return r.sidtext

        def lookup(sid):
            r.calls.append("lookup")
            return r.lookup(sid)

        def harden(b, o, a):
            r.calls.append("harden")
            if r.harden_exc:
                raise r.harden_exc
            return object()

        def append(path, rec):
            r.calls.append("append")
            r.records.append(rec)
            return r.append_ok

        class FakePipe:
            def accept(self_):
                return None

            def stop(self_):
                pass

            def close(self_):
                pass

        def make_pipe(name, client, server, expected):
            r.calls.append("pipe")
            r.pipes.append((name, client, server, expected))
            if r.pipe_exc:
                raise r.pipe_exc
            return FakePipe()

        class FakeChain:
            def append(self_, path, rec):
                r.calls.append("append")
                r.records.append(rec)
                return r.append_ok

            def close(self_):
                pass

        def make_chain(state_path, lock_path):
            r.calls.append("make_chain")
            if r.chain_exc:
                raise r.chain_exc
            return FakeChain() if r.chain_ret == "fake" else r.chain_ret

        def serve(accept, broker, timeouts, should_stop=None):
            r.calls.append("serve")
            return 0

        return bs.Deps(own_sid=own_sid, read_sid_file=read_sid_file, lookup_sid=lookup, harden=harden, append_record=append,
                       make_pipe=make_pipe, serve=serve,
                       **({} if r.real_chain else {"make_chain": make_chain}), version_info=self.version, stderr=self.err, stdout=self.out,
                       repo_root=str(self.root), stdin=io.StringIO(""), clock=lambda: dt.datetime(2026, 12, 11, 12, 0, 0, tzinfo=dt.timezone.utc))


def fail_line(r: Rec) -> str:
    lines = [l for l in r.err.getvalue().splitlines() if l]
    assert len(lines) == 1, lines
    assert lines[0].startswith("ULTRON-BROKER STARTUP FAIL "), lines[0]
    return lines[0]


def run(r: Rec, argv=()):
    return bs.main(list(argv), r.deps())


def test_production_start_order_and_hardwired_sids(tmp_path):
    r = Rec(tmp_path)
    assert run(r) == 0
    assert r.calls[0] == "own_sid"
    order = [c for c in r.calls if c in ("sid_file", "harden", "append", "pipe", "serve")]
    assert order == ["sid_file", "harden", "append", "pipe", "serve"], r.calls
    (name, client, server, expected), = r.pipes
    assert name == r"\\.\pipe\ultron-broker" and client == A and server == B and expected == A
    rec = r.records[0]
    assert rec["type"] == "broker_start" and rec["decision"] == "allow" or rec.get("type") == "broker_start"
    assert "READY" in r.out.getvalue()


@pytest.mark.parametrize("mut, code", [
    (lambda r: setattr(r, "version", (3, 11, 9)), "python"),
    (lambda r: setattr(r, "own", O), "identity"),
    (lambda r: setattr(r, "sidtext", GOODFILE + "x\n"), "sid_file"),
    (lambda r: setattr(r, "lookup", lambda s: ("someone-else", 1)), "sid_lookup"),
    (lambda r: setattr(r, "lookup", lambda s: ("ultron-broker" if s == B else "ultron-agent" if s == A else "hasna", 2)), "sid_lookup"),
    (lambda r: setattr(r, "harden_exc", RuntimeError("x")), "harden"),
    (lambda r: setattr(r, "append_ok", False), "audit"),
    (lambda r: setattr(r, "pipe_exc", OSError("squatted")), "pipe"),
])
def test_each_startup_failure_exits_2_with_one_line_and_no_pipe(tmp_path, mut, code):
    r = Rec(tmp_path)
    mut(r)
    assert run(r) == 2
    assert f"STARTUP FAIL {code}:" in fail_line(r)
    if code != "pipe":
        assert "pipe" not in r.calls and "serve" not in r.calls
    assert "serve" not in r.calls


def test_failed_harden_means_no_audit_record_and_no_pipe(tmp_path):
    r = Rec(tmp_path)
    r.harden_exc = RuntimeError("x")
    assert run(r) == 2
    assert "append" not in r.calls and "pipe" not in r.calls


@pytest.mark.parametrize("what", ["workspace_missing", "workspace_file", "kill_parent_missing"])
def test_path_checks(tmp_path, what):
    r = Rec(tmp_path)
    if what == "workspace_missing":
        (tmp_path / "workspace").rmdir()
    elif what == "workspace_file":
        (tmp_path / "workspace").rmdir()
        (tmp_path / "workspace").write_text("x")
    else:
        (tmp_path / "runtime" / "kill").rmdir()
    assert run(r) == 2
    fail_line(r)
    assert "pipe" not in r.calls


def test_a_kill_file_does_not_stop_startup(tmp_path):
    r = Rec(tmp_path)
    (tmp_path / "runtime" / "kill" / "KILL").write_text("")
    assert run(r) == 0


def test_hardening_failure_mode_is_not_skippable_in_production(tmp_path):
    r = Rec(tmp_path)
    r.harden_exc = bs.StartupError("harden", "boom")
    assert run(r) == 2


# -- test mode is refused in production --------------------------------------------------------------------------------------

def test_test_mode_arguments(tmp_path):
    r = Rec(tmp_path, own=B)
    assert run(r, ["--test-root", str(tmp_path), "--test-pipe", "ultron-test-0123456789abcdef"]) == 2   # own SID == pinned broker
    assert "STARTUP FAIL" in fail_line(r)
    for argv in (["--test-root", str(tmp_path)], ["--test-pipe", "ultron-test-0123456789abcdef"], ["--bogus"], ["x"],
                 ["--test-root", str(tmp_path), "--test-pipe", "ultron-broker"],
                 ["--test-root", r"D:\ULTRON", "--test-pipe", "ultron-test-0123456789abcdef"]):
        r2 = Rec(tmp_path / "a" if False else tmp_path)
        r2.own = O
        assert run(r2, argv) == 2, argv
        assert "pipe" not in r2.calls and "serve" not in r2.calls


TESTARGS = ["--test-pipe", "ultron-test-0123456789abcdef"]


def test_test_mode_needs_a_missing_sid_file_and_uses_own_sid_without_harden(tmp_path):
    r = Rec(tmp_path, own=O)
    r.sid_missing = True
    assert run(r, ["--test-root", str(tmp_path)] + TESTARGS) == 0
    assert "harden" not in r.calls
    (name, client, server, expected), = r.pipes
    assert name == "\\\\.\\pipe\\ultron-test-0123456789abcdef" and client == server == expected == O


def test_test_mode_fails_closed_on_an_unreadable_or_garbled_sid_file(tmp_path):
    r = Rec(tmp_path, own=O)
    r.sidtext = "garbage"                       # exists but does not parse: refuse (never fail open)
    assert run(r, ["--test-root", str(tmp_path)] + TESTARGS) == 2
    assert "pipe" not in r.calls


def test_test_mode_refused_when_the_own_account_resolves_to_a_pinned_name(tmp_path):
    for name in ("ultron-broker", "ultron-agent"):
        r = Rec(tmp_path, own=O)
        r.sid_missing = True
        r.lookup = lambda sid, name=name: (name, 1)
        assert run(r, ["--test-root", str(tmp_path)] + TESTARGS) == 2
        assert "pipe" not in r.calls


def test_test_mode_refused_when_the_own_account_cannot_be_resolved(tmp_path):
    r = Rec(tmp_path, own=O)
    r.sid_missing = True
    r.lookup = lambda sid: (_ for _ in ()).throw(OSError("no lookup"))
    assert run(r, ["--test-root", str(tmp_path)] + TESTARGS) == 2


@pytest.mark.parametrize("root", ["D:\\ULTRON", "D:\\ULTRON\\workspace", "D:\\ULTRON\\runtime", "D:\\ULTRON\\src"])
def test_test_root_under_the_repo_is_refused_except_pytest_tmp(tmp_path, root):
    r = Rec(tmp_path, own=O)
    r.sid_missing = True
    assert run(r, ["--test-root", root] + TESTARGS) == 2
    assert "pipe" not in r.calls


# -- real subprocess --------------------------------------------------------------------------------------------------------

def _py(code: str, **kw):
    return subprocess.run([sys.executable, "-I", "-c", f"import sys; sys.path.insert(0, r'{SRC}')\n{code}"],
                          capture_output=True, text=True, timeout=60, **kw)


def test_production_start_as_hasna_fails_at_the_missing_sid_file_and_creates_no_pipe():   # identity refusal itself: mocks above
    p = _py("from ultron import broker_service as s; sys.exit(s.main([]))")
    assert p.returncode == 2, (p.stdout, p.stderr)
    lines = [l for l in p.stderr.splitlines() if l]
    assert len(lines) == 1 and lines[0].startswith("ULTRON-BROKER STARTUP FAIL ")
    import pipe_client as pc
    h, e = pc.try_open(r"\\.\pipe\ultron-broker")
    assert h is None and e == 2


def test_test_mode_smoke_round_trip_and_stdin_stop(tmp_path):
    import pipe_client as pc
    (tmp_path / "workspace").mkdir()
    (tmp_path / "runtime" / "kill").mkdir(parents=True)
    (tmp_path / "runtime" / "audit").mkdir(parents=True)
    name = "ultron-test-" + secrets.token_hex(8)
    proc = subprocess.Popen([sys.executable, "-I", "-c", f"import sys; sys.path.insert(0, r'{SRC}')\nfrom ultron import broker_service as s; sys.exit(s.main(sys.argv[1:]))",
                             "--test-root", str(tmp_path), "--test-pipe", name],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        line = proc.stdout.readline()
        assert "ULTRON-BROKER READY" in line, (line, proc.stderr.read() if proc.poll() is not None else "")
        h = pc.connect(r"\\.\pipe" + "\\" + name)
        body = json.dumps({"call_id": "c1", "task_id": "t1", "tool": "fs.list", "origin": "user",
                           "args": {"path": str(tmp_path / "workspace")}}).encode()
        try:
            pc.send(h, struct.pack(">I", len(body)) + body)
            data = pc.recv_frame(h)
        finally:
            pc.close(h)
        resp = json.loads(data[4:])
        assert resp["decision"] in ("allow", "deny")
    finally:
        proc.stdin.close()
        try:
            proc.wait(15)
        except subprocess.TimeoutExpired:
            proc.kill()
            raise
    assert proc.returncode == 0
    files = list((tmp_path / "runtime" / "audit").glob("audit-*.jsonl"))
    assert len(files) == 1
    recs = [json.loads(l) for l in files[0].read_text(encoding="utf-8").splitlines()]
    assert recs[0].get("type") == "broker_start" and len(recs) >= 2


def test_service_imports_only_the_standard_library():
    tree = ast.parse(pathlib.Path(bs.__file__).read_text(encoding="utf-8"))
    mods = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            mods |= {a.name.split(".")[0] for a in n.names}
        elif isinstance(n, ast.ImportFrom) and n.module and n.level == 0:
            mods.add(n.module.split(".")[0])
    assert mods <= set(sys.stdlib_module_names) | {"ultron"}, mods


# -- DL-068: production refuses an unchained start (hard fail) -----------------------------------------------------------------

def _refused(r, needle="STARTUP FAIL audit_chain:"):
    assert run(r) == 2
    assert needle in fail_line(r)
    assert "append" not in r.calls and "pipe" not in r.calls and "serve" not in r.calls
    assert r.records == [] and "READY" not in r.out.getvalue()


def test_production_refuses_without_runtime_state(tmp_path):
    r = Rec(tmp_path, state=False)
    _refused(r)
    assert "harden" in r.calls and "make_chain" not in r.calls


def test_production_refuses_state_as_file(tmp_path):
    r = Rec(tmp_path, state=False)
    (tmp_path / "runtime" / "state").write_text("x")
    _refused(r)
    assert "make_chain" not in r.calls


def test_production_refuses_state_reparse_point(tmp_path):
    winapi = pytest.importorskip("_winapi")
    target = tmp_path / "elsewhere"
    target.mkdir()
    r = Rec(tmp_path, state=False)
    try:
        winapi.CreateJunction(str(target), str(tmp_path / "runtime" / "state"))
    except OSError:
        pytest.skip("cannot create a junction here")
    _refused(r)
    assert "make_chain" not in r.calls


@pytest.mark.parametrize("how", ["chain_state_error", "other_exception", "none"])
def test_production_refuses_when_the_chain_cannot_start(tmp_path, how):
    from ultron import audit_chain
    r = Rec(tmp_path)
    if how == "chain_state_error":
        r.chain_exc = audit_chain.ChainStateError("another writer holds the chain lock")
    elif how == "other_exception":
        r.chain_exc = RuntimeError("boom")
    else:
        r.chain_ret = None
    _refused(r)
    assert "make_chain" in r.calls


def test_production_refuses_when_a_real_writer_holds_the_lock(tmp_path):
    from ultron.audit_chain import AuditChain
    r = Rec(tmp_path, real_chain=True)
    st = tmp_path / "runtime" / "state"
    holder = AuditChain(st / "audit-chain.json", st / "audit-chain.lock")
    try:
        _refused(r)
    finally:
        holder.close()


def test_production_start_order_with_chain_on(tmp_path):
    r = Rec(tmp_path)
    assert run(r) == 0
    order = [c for c in r.calls if c in ("sid_file", "harden", "make_chain", "append", "pipe", "serve")]
    assert order == ["sid_file", "harden", "make_chain", "append", "pipe", "serve"], r.calls
    assert r.records[0]["audit_chain"] == "on" and "audit chain OFF" not in r.err.getvalue()


def test_failed_harden_means_no_chain_start(tmp_path):
    r = Rec(tmp_path)
    r.harden_exc = RuntimeError("x")
    assert run(r) == 2 and "make_chain" not in r.calls


def test_test_mode_without_state_stays_unchained_and_says_so(tmp_path):
    r = Rec(tmp_path, own=O, state=False)
    r.sid_missing = True
    assert run(r, ["--test-root", str(tmp_path)] + TESTARGS) == 0
    assert r.records[0]["audit_chain"] == "off" and "audit chain OFF" in r.err.getvalue()
