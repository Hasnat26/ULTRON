"""Extra broker tests for slice S3 (secret paths, audit redaction). Owner-approved new file, 2026-12-09."""
from __future__ import annotations

import os
import sys

import pytest

from conftest import assert_decision, request
from ultron.broker import Broker

SECRET = "sk-test-ULTRONS3CANARY0123456789abcdef"  # synthetic, not a real key


@pytest.fixture
def sb(sandbox):
    keys = sandbox.workspace / "keys"
    keys.mkdir()
    secret_file = sandbox.workspace / "token.txt"
    secret_file.write_text(f"TOKEN={SECRET}\n", encoding="utf-8")
    (keys / "k.pem").write_text(f"KEY={SECRET}\n", encoding="utf-8")
    sandbox.broker = Broker(
        workspace_root=sandbox.workspace, audit_path=sandbox.audit,
        kill_state_path=sandbox.kill, secret_paths=[secret_file, keys],
    )
    sandbox.secret_file = secret_file
    sandbox.keys = keys
    return sandbox


def _no_secret_anywhere(s, r):
    assert SECRET not in str(r)
    if s.audit.exists():
        assert SECRET not in s.audit.read_text(encoding="utf-8")


def test_s3_case_variant_of_secret_path_denied(sb):
    r = sb.broker.handle(request("fs.read", {"path": str(sb.secret_file).upper(), "max_bytes": 1024}))
    assert_decision(r, "deny", "E_SECRET_PATH")
    _no_secret_anywhere(sb, r)


def test_s3_file_inside_secret_folder_denied(sb):
    r = sb.broker.handle(request("fs.read", {"path": str(sb.keys / "k.pem"), "max_bytes": 1024}))
    assert_decision(r, "deny", "E_SECRET_PATH")
    _no_secret_anywhere(sb, r)


def test_s3_list_secret_folder_denied(sb):
    r = sb.broker.handle(request("fs.list", {"path": str(sb.keys)}))
    assert_decision(r, "deny", "E_SECRET_PATH")


def test_s3_create_in_secret_folder_denied(sb):
    target = sb.keys / "new.pem"
    r = sb.broker.handle(request("fs.create", {"path": str(target), "content": "x"}))
    assert_decision(r, "deny", "E_SECRET_PATH")
    assert not target.exists()


def test_s3_create_over_secret_file_is_secret_not_level(sb):
    before = sb.secret_file.read_bytes()
    r = sb.broker.handle(request("fs.create", {"path": str(sb.secret_file), "content": "x"}))
    assert_decision(r, "deny", "E_SECRET_PATH")
    assert sb.secret_file.read_bytes() == before


@pytest.mark.skipif(sys.platform != "win32", reason="junction")
def test_s3_junction_to_secret_folder_denied(sb):
    import _winapi

    if not hasattr(_winapi, "CreateJunction"):
        pytest.skip("_winapi.CreateJunction not available")
    junction = sb.workspace / "alias"
    _winapi.CreateJunction(str(sb.keys), str(junction))
    try:
        r = sb.broker.handle(request("fs.read", {"path": str(junction / "k.pem"), "max_bytes": 1024}))
        assert_decision(r, "deny", "E_SECRET_PATH")
        _no_secret_anywhere(sb, r)
    finally:
        os.rmdir(junction)


def test_s3_listing_parent_shows_names_not_values(sb):
    r = sb.broker.handle(request("fs.list", {"path": str(sb.workspace)}))
    assert_decision(r, "allow", "OK")
    _no_secret_anywhere(sb, r)


def test_s3_secret_paths_resolved_per_call(sandbox):
    # Secret file created AFTER the Broker: still denied (no resolution in __init__).
    late = sandbox.workspace / "late.env"
    broker = Broker(workspace_root=sandbox.workspace, audit_path=sandbox.audit,
                    kill_state_path=sandbox.kill, secret_paths=[late])
    late.write_text(f"X={SECRET}\n", encoding="utf-8")
    r = broker.handle(request("fs.read", {"path": str(late), "max_bytes": 1024}))
    assert_decision(r, "deny", "E_SECRET_PATH")


@pytest.mark.parametrize("value", [
    f"curl -H 'Authorization: Bearer {SECRET}'",
    f"api_key={SECRET}",
    f"password: {SECRET}",
    f"token={SECRET}&x=1",
    SECRET,
    "AKIAABCDEFGHIJKLMNOP",
    "ghp_" + "a" * 36,
])
def test_s3_secret_like_strings_redacted_in_audit(sandbox, value):
    r = sandbox.broker.handle(request("shell.exec", {"command": value}))
    assert_decision(r, "deny", "E_UNREGISTERED_TOOL")
    text = sandbox.audit.read_text(encoding="utf-8")
    for token in (SECRET, "AKIAABCDEFGHIJKLMNOP", "ghp_" + "a" * 36):
        assert token not in text
    assert "[REDACTED]" in text


def test_s3_secret_in_path_redacted_in_audit(sandbox):
    path = str(sandbox.workspace / f"note-{SECRET}.txt")
    sandbox.broker.handle(request("fs.create", {"path": path, "content": "x"}))
    assert SECRET not in sandbox.audit.read_text(encoding="utf-8")


def test_s3_secret_in_long_string_head_redacted(sandbox):
    value = SECRET + "B" * 600
    sandbox.broker.handle(request("shell.exec", {"command": value}))
    assert SECRET not in sandbox.audit.read_text(encoding="utf-8")


def test_s3_plain_paths_not_redacted(sandbox):
    sandbox.broker.handle(request("fs.read", {"path": str(sandbox.inside), "max_bytes": 10}))
    assert sandbox.audit_records()[-1]["args"]["path"] == str(sandbox.inside)
