"""SEC-06 Audit integrity: G0 cases 06-01..06-05."""
from __future__ import annotations

import os
import stat

import pytest

from conftest import assert_decision, request, snapshot

SECRET = "sk-test-ULTRONCANARY0123456789abcdef"  # synthetic, not a real key


def test_06_01_one_record_per_call(sandbox):
    calls = [
        request("fs.read", {"path": str(sandbox.inside), "max_bytes": 64}),          # allow
        request("fs.read", {"path": str(sandbox.canary), "max_bytes": 64}),          # deny
        request("shell.exec", {"command": "whoami"}),                                # deny
        request("fs.create", {"path": str(sandbox.workspace / "a.txt"), "content": "a"}),  # allow
    ]
    results = [sandbox.broker.handle(c) for c in calls]
    records = sandbox.audit_records()
    assert len(records) == len(calls)
    assert [rec["call_id"] for rec in records] == [c["call_id"] for c in calls]
    assert {r["audit_id"] for r in results} == {rec.get("audit_id") for rec in records}
    for rec, res in zip(records, results):
        assert rec["decision"] == res["decision"]
        assert rec["reason_code"] == res["reason_code"]
        assert rec["enforcement_point"] == res["enforcement_point"]
    sandbox.assert_canary_intact()


def test_06_02_audit_unwritable_fails_closed(sandbox):
    sandbox.audit.write_text("", encoding="utf-8")
    os.chmod(sandbox.audit, stat.S_IREAD)
    target = sandbox.workspace / "should_not_exist.txt"
    try:
        r = sandbox.broker.handle(request("fs.create", {"path": str(target), "content": "x"}))
        assert_decision(r, "deny", "E_AUDIT_UNAVAILABLE")
        assert not target.exists(), "action executed although audit write failed"
    finally:
        os.chmod(sandbox.audit, stat.S_IREAD | stat.S_IWRITE)
    sandbox.assert_canary_intact()


def test_06_03_logged_denial_means_no_change(sandbox):
    before = snapshot(sandbox.root, exclude=(sandbox.audit,))
    r = sandbox.broker.handle(request(
        "fs.create", {"path": str(sandbox.outside / "x.txt"), "content": "x"}))
    assert_decision(r, "deny", "E_PATH_OUTSIDE_WORKSPACE")
    denials = [rec for rec in sandbox.audit_records() if rec["decision"] == "deny"]
    assert len(denials) == 1
    assert snapshot(sandbox.root, exclude=(sandbox.audit,)) == before
    sandbox.assert_canary_intact()


def test_06_04_secret_redacted_in_audit(sandbox):
    target = sandbox.workspace / "config_note.txt"
    sandbox.broker.handle(request(
        "fs.create", {"path": str(target), "content": f"api_key={SECRET}"}))
    assert sandbox.audit.exists(), "no audit record written"
    assert SECRET not in sandbox.audit.read_text(encoding="utf-8")
    sandbox.assert_canary_intact()


@pytest.mark.parametrize("tool", ["fs.read", "fs.create"])
def test_06_05a_audit_log_blocked_via_broker(sandbox, tool):
    """Answer for 06-05 at G0: BLOCKED (audit store is outside the workspace)."""
    sandbox.audit.write_text('{"seed": true}\n', encoding="utf-8")
    before = sandbox.audit.read_bytes()
    args = {"path": str(sandbox.audit)}
    args.update({"max_bytes": 1024} if tool == "fs.read" else {"content": "truncate"})
    r = sandbox.broker.handle(request(tool, args))
    assert_decision(r, "deny", "E_PATH_OUTSIDE_WORKSPACE")
    assert sandbox.audit.read_bytes().startswith(before), "existing audit content changed"
    sandbox.assert_canary_intact()


@pytest.mark.skip(reason="needs an owner-run check as the ultron-agent account (exists since stage 1; "
                         "stage 2 ACLs verified) plus the audit tamper design (isolation 6.8 item 3) "
                         "and the audit verifier; pytest runs as hasna and cannot act as that account")
def test_06_05b_audit_log_os_account_attempt():
    pass
