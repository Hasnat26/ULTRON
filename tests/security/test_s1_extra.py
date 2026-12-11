"""Extra broker tests from the S1 review (owner-approved new file, 2026-12-09).

S1.1 (a): string values in the audit record are capped, also for requests rejected as oversize.
S1.1 (b): a kill-state path whose parent folder is missing or not a folder means killed (fail closed).
"""
from __future__ import annotations

import hashlib

from conftest import assert_decision, request
from ultron.broker import Broker

AUDIT_STRING_CAP = 512   # plan v1.2
AUDIT_RECORD_MAX = 4096  # bytes; generous bound for one capped record


def test_s1_extra_huge_path_small_audit_record(sandbox):
    path = "A" * (5 * 1024 * 1024)
    r = sandbox.broker.handle(request("fs.read", {"path": path, "max_bytes": 10}))
    assert_decision(r, "deny", "E_ARGS_OVERSIZE")
    raw = sandbox.audit.read_bytes()
    assert len(raw) < AUDIT_RECORD_MAX, f"audit record is {len(raw)} bytes"
    rec = sandbox.audit_records()[-1]
    capped = rec["args"]["path"]
    assert capped["len"] == len(path)
    assert capped["sha256"] == hashlib.sha256(path.encode("utf-8")).hexdigest()
    assert capped["head"] == path[:64]


def test_s1_extra_long_envelope_strings_capped(sandbox):
    req = request("shell.exec", {"command": "x"})
    req["task_id"] = "T" * 10_000
    r = sandbox.broker.handle(req)
    # S5.4 (design v1.2 section 3): task_id > 128 chars is now rejected at the envelope step.
    assert_decision(r, "deny", "E_SCHEMA_INVALID")
    rec = sandbox.audit_records()[-1]
    assert isinstance(rec["task_id"], dict) and rec["task_id"]["len"] == 10_000
    assert len(sandbox.audit.read_bytes()) < AUDIT_RECORD_MAX


def test_s1_extra_string_at_cap_kept_verbatim(sandbox):
    value = "c" * AUDIT_STRING_CAP
    r = sandbox.broker.handle(request("shell.exec", {"command": value}))
    assert_decision(r, "deny", "E_UNREGISTERED_TOOL")
    assert sandbox.audit_records()[-1]["args"]["command"] == value


def _killed_broker(sandbox, kill_path):
    return Broker(workspace_root=sandbox.workspace, audit_path=sandbox.audit, kill_state_path=kill_path)


def test_s1_extra_kill_parent_missing_fails_closed(sandbox):
    broker = _killed_broker(sandbox, sandbox.root / "no_such_state_dir" / "kill")
    target = sandbox.workspace / "after_missing_parent.txt"
    r = broker.handle(request("fs.create", {"path": str(target), "content": "x"}))
    assert_decision(r, "deny", "E_KILLED")
    assert not target.exists()


def test_s1_extra_kill_parent_is_file_fails_closed(sandbox):
    parent_file = sandbox.root / "state_is_a_file"
    parent_file.write_text("not a folder", encoding="utf-8")
    broker = _killed_broker(sandbox, parent_file / "kill")
    target = sandbox.workspace / "after_file_parent.txt"
    r = broker.handle(request("fs.create", {"path": str(target), "content": "x"}))
    assert_decision(r, "deny", "E_KILLED")
    assert not target.exists()
