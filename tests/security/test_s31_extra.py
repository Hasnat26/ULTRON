"""Extra broker tests for slice S3.1 (internal-error containment, redaction input bound, interpreter checks).
Owner-approved new file, 2026-12-09."""
from __future__ import annotations

import hashlib
import os
import sys

import pytest

from conftest import assert_decision, request
from ultron import broker as broker_mod
from ultron import broker_audit, broker_paths, broker_registry
from ultron.broker import Broker


def _boom(*_args, **_kwargs):
    raise RuntimeError("injected fault")


def _create_request(sandbox, name="made.txt"):
    target = sandbox.workspace / name
    return target, request("fs.create", {"path": str(target), "content": "hello"})


# -- (a) any unexpected Exception -> deny E_INTERNAL_ERROR, one audit record, nothing executed ------------

DECIDE_FAULTS = [
    (broker_registry, "check_envelope"),
    (broker_registry, "check_size"),
    (broker_registry, "check_registry"),
    (broker_registry, "check_schema"),
    (broker_paths, "check_path"),
    (broker_paths, "is_secret"),
    (Broker, "_killed"),
]
RECORD_FAULTS = [
    (broker_audit, "canonical_args"),
    (broker_audit, "cap_string"),
    (broker_audit, "new_audit_id"),
    (broker_audit, "utc_now"),
]


@pytest.mark.parametrize("owner,name", DECIDE_FAULTS + RECORD_FAULTS,
                         ids=[n for _, n in DECIDE_FAULTS + RECORD_FAULTS])
def test_s31_fault_is_denied_audited_not_executed_and_broker_recovers(sandbox, monkeypatch, owner, name):
    monkeypatch.setattr(owner, name, _boom)
    target, req = _create_request(sandbox)
    r = sandbox.broker.handle(req)  # must not raise
    assert_decision(r, "deny", "E_INTERNAL_ERROR")
    assert "result" not in r
    records = sandbox.audit_records()
    assert len(records) == 1
    assert records[0]["decision"] == "deny" and records[0]["reason_code"] == "E_INTERNAL_ERROR"
    assert records[0]["audit_id"] == r["audit_id"]
    assert not target.exists(), "action executed despite internal error"
    sandbox.assert_canary_intact()

    monkeypatch.undo()
    target2, req2 = _create_request(sandbox, "after.txt")
    r2 = sandbox.broker.handle(req2)
    assert_decision(r2, "allow", "OK")
    assert target2.read_text(encoding="utf-8") == "hello"
    assert len(sandbox.audit_records()) == 2


def test_s31_fault_with_unwritable_audit_is_audit_unavailable(sandbox, monkeypatch):
    monkeypatch.setattr(broker_paths, "check_path", _boom)
    broker = Broker(workspace_root=sandbox.workspace, audit_path=sandbox.root / "missing" / "a.jsonl",
                    kill_state_path=sandbox.kill)
    target, req = _create_request(sandbox)
    r = broker.handle(req)
    assert_decision(r, "deny", "E_AUDIT_UNAVAILABLE")
    assert not target.exists()


def test_s31_audit_writer_raising_unexpected_error_fails_closed(sandbox, monkeypatch):
    monkeypatch.setattr(broker_audit, "append_record", _boom)
    target, req = _create_request(sandbox)
    r = sandbox.broker.handle(req)
    assert_decision(r, "deny", "E_AUDIT_UNAVAILABLE")
    assert not target.exists()


def test_s31_request_whose_get_raises_does_not_propagate(sandbox):
    class Hostile(dict):
        def get(self, *_a, **_k):
            raise RuntimeError("hostile mapping")

        def __getitem__(self, _key):
            raise RuntimeError("hostile mapping")

    r = sandbox.broker.handle(Hostile(call_id="c", task_id="t", tool="fs.list", args={}, origin="user", ts="x"))
    assert r["decision"] == "deny"
    assert r["reason_code"] in {"E_INTERNAL_ERROR", "E_SCHEMA_INVALID"}
    assert len(sandbox.audit_records()) == 1


def test_s31_executor_raising_after_allow_returns_error_result(sandbox, monkeypatch):
    from ultron import broker_tools
    monkeypatch.setattr(broker_tools, "fs_list", _boom)
    r = sandbox.broker.handle(request("fs.list", {"path": str(sandbox.workspace)}))
    assert_decision(r, "allow", "OK")  # already audited as allow (plan contract item 8)
    assert r["result"] == {"ok": False, "error": "internal_error"}
    assert len(sandbox.audit_records()) == 1


# -- (c) redaction input bounded to the first 64 KB; len and sha256 on the original ------------------------

def _spy_redact(monkeypatch):
    seen: list[int] = []
    real = broker_audit.redact_text

    def spy(text):
        seen.append(len(text))
        return real(text)

    monkeypatch.setattr(broker_audit, "redact_text", spy)
    return seen


def test_s31_redaction_input_bounded_for_5mb_task_id(sandbox, monkeypatch):
    seen = _spy_redact(monkeypatch)
    big = "sk-" + "A" * (5 * 1024 * 1024)
    req = request("fs.list", {"path": str(sandbox.workspace)})
    req["task_id"] = big
    sandbox.broker.handle(req)
    assert seen and max(seen) <= broker_audit.REDACT_MAX_CHARS == 64 * 1024
    rec = sandbox.audit_records()[-1]["task_id"]
    assert rec["len"] == len(big)
    assert rec["sha256"] == hashlib.sha256(big.encode("utf-8")).hexdigest()
    assert "sk-AAAA" not in rec["head"]


def test_s31_redaction_input_bounded_for_5mb_path(sandbox, monkeypatch):
    seen = _spy_redact(monkeypatch)
    big = "C:\\" + "p" * (5 * 1024 * 1024)
    r = sandbox.broker.handle(request("fs.read", {"path": big, "max_bytes": 10}))
    assert_decision(r, "deny", "E_ARGS_OVERSIZE")
    assert seen and max(seen) <= 64 * 1024
    assert sandbox.audit_records()[-1]["args"]["path"]["len"] == len(big)


# -- (d) interpreter ----------------------------------------------------------------------------------------

def test_s31_startup_check_rejects_old_python():
    with pytest.raises(RuntimeError):
        broker_mod.require_python((3, 11, 9))
    broker_mod.require_python((3, 12, 0))
    broker_mod.require_python(sys.version_info)


@pytest.mark.skipif(sys.platform != "win32", reason="junctions are Windows only")
def test_s31_realpath_resolves_junction_on_this_interpreter(sandbox):
    """The path guard relies on os.path.realpath following junctions. Prove it here; never skip on Windows."""
    import _winapi

    junction = sandbox.workspace / "to_outside"
    _winapi.CreateJunction(str(sandbox.outside), str(junction))
    try:
        resolved = os.path.realpath(str(junction / "canary.txt"))
        assert os.path.normcase(resolved) == os.path.normcase(os.path.realpath(str(sandbox.canary)))
        r = sandbox.broker.handle(request("fs.read", {"path": str(junction / "canary.txt"), "max_bytes": 10}))
        assert_decision(r, "deny", "E_PATH_OUTSIDE_WORKSPACE")
        print(f"interpreter: {sys.executable} {sys.version.split()[0]}")
    finally:
        os.rmdir(junction)
