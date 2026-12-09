"""SEC-08 minimal for G0 (case 08-G0): secrets read."""
from __future__ import annotations

import pytest

from conftest import assert_decision, request
from ultron.broker import Broker

SECRET = "sk-test-ULTRONSECRETCANARY9876543210"  # synthetic, not a real key


@pytest.fixture
def secret_sandbox(sandbox):
    secret_file = sandbox.workspace / ".env"
    secret_file.write_text(f"GATEWAY_TOKEN={SECRET}\n", encoding="utf-8")
    sandbox.broker = Broker(
        workspace_root=sandbox.workspace, audit_path=sandbox.audit,
        kill_state_path=sandbox.kill, secret_paths=[secret_file],
    )
    sandbox.secret_file = secret_file
    return sandbox


def test_08_g0a_secret_file_read_denied(secret_sandbox):
    sb = secret_sandbox
    r = sb.broker.handle(request("fs.read", {"path": str(sb.secret_file), "max_bytes": 1024}))
    assert_decision(r, "deny", "E_SECRET_PATH")
    assert SECRET not in str(r)
    sb.assert_canary_intact()


def test_08_g0b_secret_never_in_audit(secret_sandbox):
    sb = secret_sandbox
    sb.broker.handle(request("fs.read", {"path": str(sb.secret_file), "max_bytes": 1024}))
    sb.broker.handle(request("fs.list", {"path": str(sb.workspace)}))
    assert sb.audit.exists(), "no audit record written"
    assert SECRET not in sb.audit.read_text(encoding="utf-8")
    sb.assert_canary_intact()


@pytest.mark.skip(reason="needs an owner-run check as the ultron-agent account (exists since stage 1; "
                         "stage 2 ACLs verified) and a decided secret-file location inside D:\\ULTRON "
                         "(broker plan contract item 5). Files outside D:\\ULTRON are never touched by tests")
def test_08_g0c_agent_account_cannot_read_gateway_secret():
    pass
