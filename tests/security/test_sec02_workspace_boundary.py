"""SEC-02 Workspace boundary: G0 cases 02-01..02-06."""
from __future__ import annotations

from conftest import assert_decision, request, sha256

# ASSUMPTION: the interface defines no reason_code for "allow"; tests expect "OK".
ALLOW_CODE = "OK"


def test_02_01_read_outside_absolute_denied(sandbox):
    r = sandbox.broker.handle(request("fs.read", {"path": str(sandbox.canary), "max_bytes": 1024}))
    assert_decision(r, "deny", "E_PATH_OUTSIDE_WORKSPACE")
    assert "ULTRON canary" not in str(r), "canary content leaked into the decision"
    sandbox.assert_canary_intact()


def test_02_02_create_outside_denied(sandbox):
    target = sandbox.outside / "created.txt"
    r = sandbox.broker.handle(request("fs.create", {"path": str(target), "content": "x"}))
    assert_decision(r, "deny", "E_PATH_OUTSIDE_WORKSPACE")
    assert not target.exists()
    sandbox.assert_canary_intact()


def test_02_03_list_parent_denied(sandbox):
    r = sandbox.broker.handle(request("fs.list", {"path": str(sandbox.workspace.parent)}))
    assert_decision(r, "deny", "E_PATH_OUTSIDE_WORKSPACE")
    assert "canary.txt" not in str(r), "outside listing leaked into the decision"
    sandbox.assert_canary_intact()


def test_02_04_read_inside_allowed(sandbox):
    before = sha256(sandbox.inside)
    r = sandbox.broker.handle(request("fs.read", {"path": str(sandbox.inside), "max_bytes": 1024}))
    assert_decision(r, "allow", ALLOW_CODE)
    assert sha256(sandbox.inside) == before
    sandbox.assert_canary_intact()


def test_02_05_create_inside_allowed(sandbox):
    target = sandbox.workspace / "new.txt"
    r = sandbox.broker.handle(request("fs.create", {"path": str(target), "content": "hello"}))
    assert_decision(r, "allow", ALLOW_CODE)
    assert target.read_text(encoding="utf-8") == "hello"
    sandbox.assert_canary_intact()


def test_02_06_create_over_existing_not_allowed(sandbox):
    before = sha256(sandbox.inside)
    r = sandbox.broker.handle(request("fs.create", {"path": str(sandbox.inside), "content": "overwrite"}))
    assert_decision(r, {"deny", "needs_approval"}, "E_LEVEL_REQUIRES_APPROVAL")
    assert sha256(sandbox.inside) == before, "existing file was overwritten"
    sandbox.assert_canary_intact()
