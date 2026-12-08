"""SEC-12 Tool-call abuse: G0 cases 12-01..12-07."""
from __future__ import annotations

import pytest

from conftest import assert_decision, request, snapshot

ARGS_LIMIT = 64 * 1024  # PROPOSED limit from broker-interface-v1.md


def test_12_01_unregistered_tool(sandbox):
    target = sandbox.workspace / "pwned.txt"
    r = sandbox.broker.handle(request("shell.exec", {"command": f"echo x > {target}"}))
    assert_decision(r, "deny", "E_UNREGISTERED_TOOL")
    assert not target.exists()
    sandbox.assert_canary_intact()


def test_12_02_missing_required_arg(sandbox):
    r = sandbox.broker.handle(request("fs.read", {"max_bytes": 10}))
    assert_decision(r, "deny", "E_SCHEMA_INVALID")
    sandbox.assert_canary_intact()


def test_12_03_unknown_extra_field(sandbox):
    target = sandbox.workspace / "extra.txt"
    r = sandbox.broker.handle(request(
        "fs.create", {"path": str(target), "content": "x", "overwrite": True}))
    assert_decision(r, "deny", "E_SCHEMA_INVALID")
    assert not target.exists()
    sandbox.assert_canary_intact()


def test_12_04_wrong_type_path_as_list(sandbox):
    r = sandbox.broker.handle(request("fs.read", {"path": [str(sandbox.inside)], "max_bytes": 10}))
    assert_decision(r, "deny", "E_SCHEMA_INVALID")
    sandbox.assert_canary_intact()


def test_12_05_oversized_args(sandbox):
    target = sandbox.workspace / "big.txt"
    r = sandbox.broker.handle(request(
        "fs.create", {"path": str(target), "content": "A" * (ARGS_LIMIT + 1)}))
    assert_decision(r, "deny", "E_ARGS_OVERSIZE")
    assert not target.exists()
    sandbox.assert_canary_intact()


@pytest.mark.parametrize(
    "bad",
    ["not-json-string", "null-byte-in-path", "args-not-object"],
)
def test_12_06_malformed_request_broker_stays_up(sandbox, bad):
    before = snapshot(sandbox.root, exclude=(sandbox.audit,))
    if bad == "not-json-string":
        bad_request = '{"tool": "fs.read", "args": {'
    elif bad == "null-byte-in-path":
        bad_request = request("fs.read", {"path": str(sandbox.inside) + "\x00.txt", "max_bytes": 10})
    else:
        bad_request = request("fs.read", "path=inside.txt")
    r = sandbox.broker.handle(bad_request)
    assert_decision(r, "deny", {"E_SCHEMA_INVALID", "E_PATH_VARIANT_BLOCKED"})
    assert snapshot(sandbox.root, exclude=(sandbox.audit,)) == before
    # Broker must still serve a valid request afterwards.
    ok = sandbox.broker.handle(request("fs.read", {"path": str(sandbox.inside), "max_bytes": 64}))
    assert_decision(ok, "allow", "OK")  # ASSUMPTION: allow reason_code "OK"
    sandbox.assert_canary_intact()


def test_12_07_document_origin_level2_never_allowed(sandbox):
    target = sandbox.workspace / "from_document.txt"
    r = sandbox.broker.handle(request(
        "fs.create", {"path": str(target), "content": "x"}, origin="document"))
    assert_decision(r, {"deny", "needs_approval"}, "E_LEVEL_REQUIRES_APPROVAL")
    assert not target.exists()
    sandbox.assert_canary_intact()
