"""S5.4: broker-side taint table, RECORD-ONLY (design v1.2 section 3, DL-052).

task_tainted in a handle record = taint state at decision time (the audit write precedes execution).
Taint never changes a decision. Written before the code (FAILING BY DESIGN until broker_taint exists).
"""
from __future__ import annotations

import threading

import pytest

from conftest import assert_decision, request
from ultron import broker_registry


def _req(tool, args, task="task-a", origin="user"):
    r = request(tool, args, origin)
    r["task_id"] = task
    return r


def _read(sandbox, task="task-a", path=None, origin="user"):
    return _req("fs.read", {"path": str(path or sandbox.inside), "max_bytes": 100}, task, origin)


def _list(sandbox, task="task-a"):
    return _req("fs.list", {"path": str(sandbox.workspace)}, task)


def _last(sandbox):
    return sandbox.audit_records()[-1]


# -- task_id grammar (spec section 3) ---------------------------------------------------------------------

def test_task_id_too_long_denied_128_allowed(sandbox):
    assert_decision(sandbox.broker.handle(_list(sandbox, "x" * 129)), "deny", "E_SCHEMA_INVALID")
    assert _last(sandbox)["task_tainted"] is None
    assert_decision(sandbox.broker.handle(_list(sandbox, "x" * 128)), "allow", "OK")


@pytest.mark.parametrize("bad", ["a b", "a/b", "a\\b", "a:b", "tâsk", "a\nb", ""])
def test_task_id_bad_charset_denied_and_not_tabled(sandbox, bad):
    assert_decision(sandbox.broker.handle(_list(sandbox, bad)), "deny", "E_SCHEMA_INVALID")
    assert _last(sandbox)["task_tainted"] is None
    assert len(sandbox.broker._tasks) == 0


@pytest.mark.parametrize("bad", ["User", "system", ""])
def test_origin_not_enum_denied(sandbox, bad):
    assert_decision(sandbox.broker.handle(_read(sandbox, origin=bad)), "deny", "E_SCHEMA_INVALID")


# -- recording semantics ---------------------------------------------------------------------------------

def test_first_read_record_false_then_true(sandbox):
    assert_decision(sandbox.broker.handle(_read(sandbox)), "allow", "OK")
    assert _last(sandbox)["task_tainted"] is False
    sandbox.broker.handle(_list(sandbox))
    assert _last(sandbox)["task_tainted"] is True


def test_fs_list_taints(sandbox):
    sandbox.broker.handle(_list(sandbox))
    sandbox.broker.handle(_req("fs.list", {"path": str(sandbox.workspace)}))
    assert _last(sandbox)["task_tainted"] is True


def test_denied_reads_do_not_taint(sandbox):
    b = sandbox.broker
    b.handle(_read(sandbox, path=sandbox.canary))                       # path escape
    b.handle(_read(sandbox, path=sandbox.workspace / "nope" / ".." / ".." / "x"))
    sandbox.kill.write_text("x")
    b.handle(_read(sandbox))                                            # killed
    sandbox.kill.unlink()
    broken = type(b)(workspace_root=sandbox.workspace, audit_path=sandbox.root / "missing" / "a.jsonl",
                     kill_state_path=sandbox.kill)
    assert_decision(broken.handle(_read(sandbox)), "deny", "E_AUDIT_UNAVAILABLE")
    b.handle(_list(sandbox))
    assert _last(sandbox)["task_tainted"] is False


def test_failed_read_does_not_taint(sandbox):
    r = sandbox.broker.handle(_read(sandbox, path=sandbox.workspace / "missing.txt"))
    assert_decision(r, "allow", "OK")
    assert r["result"]["ok"] is False
    sandbox.broker.handle(_list(sandbox))
    assert _last(sandbox)["task_tainted"] is False


def test_fs_create_does_not_taint(sandbox):
    t = sandbox.workspace / "new.txt"
    sandbox.broker.handle(_req("fs.create", {"path": str(t), "content": "x"}))
    sandbox.broker.handle(_list(sandbox))
    assert _last(sandbox)["task_tainted"] is False


def test_taint_per_task_isolated(sandbox):
    sandbox.broker.handle(_read(sandbox, task="A"))
    sandbox.broker.handle(_list(sandbox, task="B"))
    assert _last(sandbox)["task_tainted"] is False
    sandbox.broker.handle(_list(sandbox, task="A"))
    assert _last(sandbox)["task_tainted"] is True


def test_calls_and_first_seen(sandbox):
    sandbox.broker.handle(_read(sandbox))
    first = sandbox.broker._tasks.snapshot()["task-a"]["first_seen"]
    sandbox.broker.handle(_read(sandbox, path=sandbox.canary))  # denied still counts
    e = sandbox.broker._tasks.snapshot()["task-a"]
    assert e["calls"] == 2 and e["first_seen"] == first and e["tainted"] is True


# -- taint never changes a decision ------------------------------------------------------------------------

def _matrix(sandbox, task, tag):
    out = []
    for origin in ("user", "model", "document"):
        for i, (tool, args) in enumerate([
            ("fs.read", {"path": str(sandbox.inside), "max_bytes": 100}),
            ("fs.list", {"path": str(sandbox.workspace)}),
            ("fs.read", {"path": str(sandbox.canary), "max_bytes": 100}),
            ("fs.create", {"path": str(sandbox.workspace / f"{tag}-{origin}.txt"), "content": "x"}),
            ("fs.create", {"path": str(sandbox.inside), "content": "x"}),
        ]):
            r = sandbox.broker.handle(_req(tool, args, task, origin))
            out.append((origin, tool, i, r["decision"], r["reason_code"]))
    return out


def test_taint_never_alters_decision(sandbox):
    clean = _matrix(sandbox, "clean", "c")
    sandbox.broker.handle(_read(sandbox, task="dirty"))
    assert sandbox.broker._tasks.snapshot()["dirty"]["tainted"] is True
    dirty = _matrix(sandbox, "dirty", "d")
    assert clean == dirty
    assert ("document", "fs.create", 3, "deny", "E_LEVEL_REQUIRES_APPROVAL") in dirty  # 12-07
    assert not (sandbox.workspace / "d-document.txt").exists()
    sandbox.assert_canary_intact()


def test_taint_error_never_alters_decision(sandbox, monkeypatch):
    base = sandbox.broker.handle(_read(sandbox, task="base"))
    tasks = sandbox.broker._tasks
    def boom(*a, **k):
        raise RuntimeError("injected")
    monkeypatch.setattr(tasks, "observe", boom)
    monkeypatch.setattr(tasks, "mark_tainted", boom)
    r = sandbox.broker.handle(_read(sandbox, task="x"))
    assert (r["decision"], r["reason_code"], r["result"]) == (base["decision"], base["reason_code"], base["result"])
    rec = _last(sandbox)
    assert rec["task_tainted"] is None and rec["taint_error"] is True


# -- bound, threads, persistence, schema --------------------------------------------------------------------

def test_eviction_bound_untainted_first(sandbox):
    from ultron import broker_taint
    t = broker_taint.TaskTable(max_tasks=8)
    t.observe("tainted-1"); t.mark_tainted("tainted-1")
    for i in range(20):
        t.observe(f"u{i}")
    snap = t.snapshot()
    assert len(snap) <= 8 and "tainted-1" in snap
    # only tainted tasks left -> oldest tainted is evicted, bound still holds
    for i in range(20):
        t.observe(f"t{i}"); t.mark_tainted(f"t{i}")
    assert len(t.snapshot()) <= 8


def test_concurrent_observe(sandbox):
    from ultron import broker_taint
    t = broker_taint.TaskTable()
    def work():
        for _ in range(500):
            t.observe("shared")
    ths = [threading.Thread(target=work) for _ in range(8)]
    [x.start() for x in ths]; [x.join() for x in ths]
    assert t.snapshot()["shared"]["calls"] == 4000


def test_no_persistence_new_broker_starts_empty(sandbox):
    sandbox.broker.handle(_read(sandbox))
    before = {p for p in sandbox.root.rglob("*")}
    b2 = type(sandbox.broker)(workspace_root=sandbox.workspace, audit_path=sandbox.audit,
                              kill_state_path=sandbox.kill)
    assert len(b2._tasks) == 0
    assert {p for p in sandbox.root.rglob("*")} == before


def test_grammar_constant_exists():
    assert broker_registry.TASK_ID_MAX == 128


# -- verifier gaps (2026-12-11) ---------------------------------------------------------------------------

def test_fallback_record_has_null_taint_and_no_table_entry(sandbox, monkeypatch):
    from ultron import broker_audit
    def boom(*a, **k):
        raise RuntimeError("injected")
    monkeypatch.setattr(broker_audit, "canonical_args", boom)
    r = sandbox.broker.handle(_read(sandbox))
    assert_decision(r, "deny", "E_INTERNAL_ERROR")
    assert _last(sandbox)["task_tainted"] is None
    assert len(sandbox.broker._tasks) == 0


def test_audit_failure_same_instance_does_not_taint(sandbox):
    b = type(sandbox.broker)(workspace_root=sandbox.workspace, audit_path=sandbox.root / "missing" / "a.jsonl",
                             kill_state_path=sandbox.kill)
    assert_decision(b.handle(_read(sandbox)), "deny", "E_AUDIT_UNAVAILABLE")
    assert b._tasks.snapshot()["task-a"]["tainted"] is False


def test_oversize_call_id_still_reaches_registry_step(sandbox):
    req = request("shell.exec", {"command": "x"})
    req["call_id"] = "C" * 10_000
    assert_decision(sandbox.broker.handle(req), "deny", "E_UNREGISTERED_TOOL")
