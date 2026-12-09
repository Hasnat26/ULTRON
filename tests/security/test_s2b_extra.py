"""Extra broker tests for slice S2b (executors, level rule, result field). Owner-approved new file, 2026-12-09.

The result field exists on allow only and is never written to the audit record (plan contract items 2 and 7).
"""
from __future__ import annotations

from conftest import CANARY_TEXT, INSIDE_TEXT, assert_decision, request


def _audit_text(sandbox) -> str:
    return sandbox.audit.read_text(encoding="utf-8")


def test_s2b_read_returns_content_and_never_audits_it(sandbox):
    r = sandbox.broker.handle(request("fs.read", {"path": str(sandbox.inside), "max_bytes": 1024}))
    assert_decision(r, "allow", "OK")
    assert r["result"]["ok"] is True
    # Raw bytes as on disk (the fixture's write_text uses CRLF on Windows).
    assert r["result"]["content"] == sandbox.inside.read_bytes().decode("utf-8")
    assert r["result"]["truncated"] is False
    assert INSIDE_TEXT.strip() not in _audit_text(sandbox)
    assert "result" not in sandbox.audit_records()[-1]


def test_s2b_read_truncates_at_max_bytes(sandbox):
    r = sandbox.broker.handle(request("fs.read", {"path": str(sandbox.inside), "max_bytes": 5}))
    assert_decision(r, "allow", "OK")
    assert r["result"]["content"] == INSIDE_TEXT[:5]
    assert r["result"]["bytes"] == 5
    assert r["result"]["truncated"] is True


def test_s2b_list_names_only(sandbox):
    (sandbox.workspace / "sub").mkdir()
    r = sandbox.broker.handle(request("fs.list", {"path": str(sandbox.workspace)}))
    assert_decision(r, "allow", "OK")
    assert r["result"]["names"] == sorted(["inside.txt", "sub"])
    assert set(r["result"]) == {"ok", "names"}
    assert "inside.txt" not in _audit_text(sandbox).replace(str(sandbox.inside), "")


def test_s2b_create_writes_exact_bytes(sandbox):
    target = sandbox.workspace / "made.txt"
    r = sandbox.broker.handle(request("fs.create", {"path": str(target), "content": "line1\nline2"}))
    assert_decision(r, "allow", "OK")
    assert target.read_bytes() == b"line1\nline2"
    assert "line1" not in _audit_text(sandbox)


def test_s2b_create_does_not_make_folders(sandbox):
    target = sandbox.workspace / "no_such_dir" / "x.txt"
    r = sandbox.broker.handle(request("fs.create", {"path": str(target), "content": "x"}))
    assert r["decision"] == "allow" and r["result"]["ok"] is False
    assert not (sandbox.workspace / "no_such_dir").exists()


def test_s2b_read_missing_file_reports_error_not_exception(sandbox):
    r = sandbox.broker.handle(request("fs.read", {"path": str(sandbox.workspace / "nope.txt"), "max_bytes": 10}))
    assert r["decision"] == "allow" and r["result"] == {"ok": False, "error": "not_a_file"}


def test_s2b_read_folder_reports_error(sandbox):
    r = sandbox.broker.handle(request("fs.read", {"path": str(sandbox.workspace), "max_bytes": 10}))
    assert r["result"] == {"ok": False, "error": "not_a_file"}


def test_s2b_list_file_reports_error(sandbox):
    r = sandbox.broker.handle(request("fs.list", {"path": str(sandbox.inside)}))
    assert r["result"] == {"ok": False, "error": "not_a_folder"}


def test_s2b_document_origin_read_still_allowed(sandbox):
    # Level 1 from a document is allowed at G0 (12-07 covers level 2); RR-origin applies.
    r = sandbox.broker.handle(request(
        "fs.read", {"path": str(sandbox.inside), "max_bytes": 64}, origin="document"))
    assert_decision(r, "allow", "OK")


def test_s2b_denials_have_no_result(sandbox):
    r = sandbox.broker.handle(request("fs.read", {"path": str(sandbox.canary), "max_bytes": 64}))
    assert_decision(r, "deny", "E_PATH_OUTSIDE_WORKSPACE")
    assert "result" not in r
    assert CANARY_TEXT.strip() not in str(r)


def test_s2b_no_temporary_reason_code_left(sandbox):
    calls = [
        request("fs.read", {"path": str(sandbox.inside), "max_bytes": 64}),
        request("fs.list", {"path": str(sandbox.workspace)}),
        request("fs.create", {"path": str(sandbox.workspace / "n.txt"), "content": "n"}),
    ]
    for c in calls:
        assert sandbox.broker.handle(c)["reason_code"] != "E_NOT_IMPLEMENTED"
