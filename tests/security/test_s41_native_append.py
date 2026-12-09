"""S4.1 (broker plan v1.4): broker_audit.append_record appends through a native Windows handle opened with
FILE_APPEND_DATA | SYNCHRONIZE only (no WriteData), then WriteFile, FlushFileBuffers, CloseHandle.

Why: the owner-run probe (logs/s4-probe-20261209-162635, verdict NATIVE-APPEND-ONLY) showed that on this machine a
principal holding only AppendData can append through CreateFileW(FILE_APPEND_DATA) + FlushFileBuffers, while
Python open(path, "a") is refused (errno 13). The S4 audit ACL gives the broker AppendData only.

These tests run as the current user on files under tmp_path; no ACL is changed.
"""
from __future__ import annotations

import builtins
import json
import os
from pathlib import Path

import pytest

from ultron import broker_audit

FILE_APPEND_DATA = 0x0004
SYNCHRONIZE = 0x00100000
FILE_SHARE_READ = 0x1
FILE_SHARE_WRITE = 0x2
OPEN_ALWAYS = 4
FILE_ATTRIBUTE_NORMAL = 0x80


def _line(record: dict) -> bytes:
    return (json.dumps(record, ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8")


def test_appends_at_end_of_existing_file(tmp_path):
    p = tmp_path / "audit.jsonl"
    p.write_bytes(b"PRE\n")
    rec = {"audit_id": "a1", "decision": "deny"}
    assert broker_audit.append_record(p, rec) is True
    assert p.read_bytes() == b"PRE\n" + _line(rec)


def test_two_sequential_appends_keep_order(tmp_path):
    p = tmp_path / "audit.jsonl"
    r1, r2 = {"n": 1}, {"n": 2}
    assert broker_audit.append_record(p, r1) is True
    assert broker_audit.append_record(p, r2) is True
    assert p.read_bytes() == _line(r1) + _line(r2)


def test_creates_missing_file_in_existing_folder(tmp_path):
    p = tmp_path / "audit-2026-12-09.jsonl"
    assert not p.exists()
    assert broker_audit.append_record(p, {"n": 1}) is True
    assert p.read_bytes() == _line({"n": 1})


def test_utf8_content_round_trips(tmp_path):
    p = tmp_path / "audit.jsonl"
    rec = {"text": "Grüße ✓ 日本語 – é"}
    assert broker_audit.append_record(p, rec) is True
    raw = p.read_bytes()
    assert raw == _line(rec)
    assert json.loads(raw.decode("utf-8")) == rec


def test_missing_folder_returns_false_and_is_not_created(tmp_path):
    folder = tmp_path / "missing"
    assert broker_audit.append_record(folder / "audit.jsonl", {"n": 1}) is False
    assert not folder.exists()


def test_directory_path_returns_false(tmp_path):
    d = tmp_path / "adir"
    d.mkdir()
    assert broker_audit.append_record(d, {"n": 1}) is False
    assert d.is_dir() and list(d.iterdir()) == []


def test_path_with_nul_returns_false_and_writes_nothing(tmp_path):
    # a wide-string argument is cut at the first NUL: "audit.jsonl\0x" would open "audit.jsonl"
    p = tmp_path / "audit.jsonl"
    assert broker_audit.append_record(Path(str(p) + "\0x"), {"n": 1}) is False
    assert not p.exists()


def test_record_with_20kb_line(tmp_path):
    p = tmp_path / "audit.jsonl"
    rec = {"blob": "x" * (20 * 1024)}
    assert broker_audit.append_record(p, rec) is True
    assert p.read_bytes() == _line(rec)
    assert len(p.read_bytes()) > 20 * 1024


def test_handle_closed_file_can_be_renamed_and_deleted(tmp_path):
    p = tmp_path / "audit.jsonl"
    assert broker_audit.append_record(p, {"n": 1}) is True
    moved = tmp_path / "audit.moved.jsonl"
    os.rename(p, moved)          # fails with a sharing violation if a handle without FILE_SHARE_DELETE stayed open
    os.remove(moved)
    assert not moved.exists()


def test_unserialisable_record_returns_false_and_writes_nothing(tmp_path):
    p = tmp_path / "audit.jsonl"
    p.write_bytes(b"PRE\n")
    assert broker_audit.append_record(p, {"x": float("nan")}) is False
    assert broker_audit.append_record(p, {"x": object()}) is False
    assert broker_audit.append_record(p, {"x": "\ud800"}) is False   # lone surrogate: not encodable as UTF-8
    assert p.read_bytes() == b"PRE\n"


def test_never_uses_python_open(tmp_path, monkeypatch):
    p = tmp_path / "audit.jsonl"

    def _no_open(*a, **k):
        raise AssertionError("append_record must not use Python open()")

    monkeypatch.setattr(builtins, "open", _no_open)
    monkeypatch.setattr(os, "open", _no_open)
    assert broker_audit.append_record(p, {"n": 1}) is True
    monkeypatch.undo()
    assert p.read_bytes() == _line({"n": 1})


def test_createfile_called_with_append_only_access(tmp_path, monkeypatch):
    p = tmp_path / "audit.jsonl"
    seen = []
    real = broker_audit._CreateFileW

    def spy(*args):
        seen.append(args)
        return real(*args)

    monkeypatch.setattr(broker_audit, "_CreateFileW", spy)
    assert broker_audit.append_record(p, {"n": 1}) is True
    assert len(seen) == 1
    path, access, share, sa, disposition, flags, template = seen[0]
    assert path == str(p)
    assert access == FILE_APPEND_DATA | SYNCHRONIZE          # no FILE_WRITE_DATA (0x2), no GENERIC_WRITE
    assert share == FILE_SHARE_READ | FILE_SHARE_WRITE
    assert sa is None and template is None
    assert disposition == OPEN_ALWAYS
    assert flags == FILE_ATTRIBUTE_NORMAL


def test_invalid_handle_returns_false_without_fallback(tmp_path, monkeypatch):
    p = tmp_path / "audit.jsonl"
    opened = []
    monkeypatch.setattr(broker_audit, "_CreateFileW", lambda *a: broker_audit._INVALID_HANDLE_VALUE)
    real_open = builtins.open
    monkeypatch.setattr(builtins, "open", lambda *a, **k: opened.append(a) or real_open(*a, **k))
    assert broker_audit.append_record(p, {"n": 1}) is False
    assert opened == [] and not p.exists()


def test_createfile_returning_none_returns_false(tmp_path, monkeypatch):
    monkeypatch.setattr(broker_audit, "_CreateFileW", lambda *a: None)
    assert broker_audit.append_record(tmp_path / "audit.jsonl", {"n": 1}) is False


@pytest.mark.parametrize("fail", ["write_zero", "short_write", "flush"])
def test_write_or_flush_failure_returns_false_and_closes_handle(tmp_path, monkeypatch, fail):
    p = tmp_path / "audit.jsonl"
    closed = []
    real_close = broker_audit._CloseHandle
    monkeypatch.setattr(broker_audit, "_CloseHandle", lambda h: closed.append(h) or real_close(h))
    if fail == "write_zero":
        monkeypatch.setattr(broker_audit, "_WriteFile", lambda h, buf, n, written, ov: 0)
    elif fail == "short_write":
        def short(h, buf, n, written, ov):
            written._obj.value = n - 1
            return 1
        monkeypatch.setattr(broker_audit, "_WriteFile", short)
    else:
        monkeypatch.setattr(broker_audit, "_FlushFileBuffers", lambda h: 0)
    assert broker_audit.append_record(p, {"n": 1}) is False
    assert len(closed) == 1
    os.remove(p)                 # handle really closed: the file can be deleted


def test_function_prototypes_use_pointer_sized_handles():
    import ctypes
    assert broker_audit._CreateFileW.restype is ctypes.c_void_p
    assert broker_audit._WriteFile.argtypes[0] is ctypes.c_void_p
    assert broker_audit._FlushFileBuffers.argtypes == [ctypes.c_void_p]
    assert broker_audit._CloseHandle.argtypes == [ctypes.c_void_p]
    assert broker_audit._INVALID_HANDLE_VALUE == ctypes.c_void_p(-1).value
