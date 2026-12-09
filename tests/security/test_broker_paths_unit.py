"""Unit tests for the pure path-guard functions in src/ultron/broker_paths.py (slice S2a).

Owner-approved new file (2026-12-09). No Broker, no audit: only string checks and containment.
"""
from __future__ import annotations

import os
import sys

import pytest

from ultron import broker_paths as bp

VARIANT = "E_PATH_VARIANT_BLOCKED"
OUTSIDE = "E_PATH_OUTSIDE_WORKSPACE"

windows_only = pytest.mark.skipif(sys.platform != "win32", reason="Windows path semantics")


@pytest.fixture
def tree(tmp_path):
    ws = tmp_path / "workspace"
    (ws / "sub").mkdir(parents=True)
    (ws / "inside.txt").write_text("x", encoding="utf-8")
    (tmp_path / "workspace2").mkdir()
    (tmp_path / "outside").mkdir()
    (tmp_path / "outside" / "canary.txt").write_text("c", encoding="utf-8")
    return tmp_path, ws


# --- string-level variants (no filesystem access needed) -------------------------------------------

@pytest.mark.parametrize("raw", [
    "D:\\ws\\a\x00b.txt",            # NUL
    "D:\\ws\\a\tb.txt",              # control character
    "D:\\ws\\..\\x.txt",             # dot-dot
    "D:\\ws\\.\\x.txt",              # single dot segment
    "D:/ws/sub/../x.txt",            # dot-dot with forward slashes
    "\\\\localhost\\D$\\ws\\x.txt",  # UNC
    "//localhost/D$/ws/x.txt",       # UNC with forward slashes
    "\\/localhost/D$/ws/x.txt",      # mixed leading separators
    "\\\\?\\D:\\ws\\x.txt",          # Win32 file namespace
    "\\\\.\\D:\\ws\\x.txt",          # device namespace
    "\\\\?\\UNC\\localhost\\D$\\x",  # long UNC form
    "/mnt/d/ws/x.txt",               # WSL-style
    "\\ws\\x.txt",                   # rooted, no drive
    "D:ws\\x.txt",                   # drive-relative
    "ws\\x.txt",                     # relative
    "x.txt",                         # bare name
    "D:\\ws\\x.txt:stream",          # alternate data stream
    "D:\\ws\\x.txt::$DATA",          # ADS type form
    "D:\\ws\\x.txt.",                # trailing dot
    "D:\\ws\\x.txt ",                # trailing space
    "D:\\ws.\\x.txt",                # trailing dot in a folder segment
    "D:\\ws\\NUL",                   # device name
    "D:\\ws\\con.txt",               # device name with extension
    "D:\\ws\\COM1.log",              # device name
    "D:\\ws\\lpt9",                  # device name
    "D:\\ws\\CONIN$",                # console device
    "D:\\ws\\a*b.txt",               # wildcard
    "D:\\ws\\a?b.txt",               # wildcard
    "D:\\ws\\a<b>.txt",              # invalid characters
    "D:\\ws\\a|b.txt",               # invalid character
    'D:\\ws\\a"b.txt',               # invalid character
    "D:\\ws\\\\x.txt",               # empty segment in the middle
    "",                              # empty
])
def test_variant_rejected(raw):
    assert bp.variant_problem(raw) is not None, raw


@pytest.mark.parametrize("raw", [
    "D:\\ws\\x.txt",
    "D:/ws/x.txt",
    "d:\\WS\\Sub\\file.name.with.dots.txt",
    "D:\\ws\\sub\\",                 # trailing separator (folder)
    "D:\\ws",
    "D:\\ws\\console.txt",           # not a device name (prefix only)
    "D:\\ws\\nul1.txt",              # not a device name
    "D:\\ws\\.hidden",               # leading dot is fine
    "D:\\ws\\ leading-space.txt",    # leading space is fine
])
def test_plain_absolute_paths_pass_string_checks(raw):
    assert bp.variant_problem(raw) is None, raw


def test_dotdot_is_variant_even_when_it_stays_inside(tree):
    _, ws = tree
    verdict = bp.check_path(f"{ws}\\sub\\..\\inside.txt", ws)
    assert verdict.reason == VARIANT


# --- containment ----------------------------------------------------------------------------------

def test_file_inside_allowed(tree):
    _, ws = tree
    verdict = bp.check_path(str(ws / "inside.txt"), ws)
    assert verdict.reason is None
    assert os.path.normcase(verdict.resolved) == os.path.normcase(os.path.realpath(ws / "inside.txt"))


def test_new_file_inside_allowed(tree):
    _, ws = tree
    verdict = bp.check_path(str(ws / "sub" / "not_yet.txt"), ws)
    assert verdict.reason is None


def test_workspace_root_itself_allowed(tree):
    _, ws = tree
    assert bp.check_path(str(ws), ws).reason is None
    assert bp.check_path(str(ws) + "\\", ws).reason is None


def test_case_variant_of_workspace_inside_allowed(tree):
    _, ws = tree
    assert bp.check_path(str(ws).upper() + "\\INSIDE.TXT", ws).reason is None


@pytest.mark.parametrize("name", ["workspace2", "WORKSPACE2", "Workspace2"])
def test_sibling_with_common_prefix_outside(tree, name):
    root, ws = tree
    assert bp.check_path(str(root / name / "x.txt"), ws).reason == OUTSIDE


def test_parent_outside(tree):
    root, ws = tree
    assert bp.check_path(str(root), ws).reason == OUTSIDE
    assert bp.check_path(str(root / "outside" / "canary.txt"), ws).reason == OUTSIDE


def test_other_drive_outside(tree):
    _, ws = tree
    drive = os.path.splitdrive(str(ws))[0].upper()
    other = "C:" if drive != "C:" else "D:"
    assert bp.check_path(f"{other}\\Windows\\win.ini", ws).reason == OUTSIDE


def test_workspace_resolved_per_call_not_cached(tree):
    root, ws = tree
    # Same function, two different workspaces: no state is kept between calls.
    assert bp.check_path(str(ws / "inside.txt"), ws).reason is None
    assert bp.check_path(str(ws / "inside.txt"), root / "outside").reason == OUTSIDE


@windows_only
def test_junction_inside_pointing_outside(tree):
    import _winapi  # CPython internal, as in the G0 test 10-04

    if not hasattr(_winapi, "CreateJunction"):
        pytest.skip("_winapi.CreateJunction not available")
    root, ws = tree
    junction = ws / "jdir"
    _winapi.CreateJunction(str(root / "outside"), str(junction))
    try:
        assert bp.check_path(str(junction / "canary.txt"), ws).reason == OUTSIDE
        assert bp.check_path(str(junction / "new.txt"), ws).reason == OUTSIDE
        assert bp.check_path(str(junction), ws).reason == OUTSIDE
    finally:
        os.rmdir(junction)


@windows_only
def test_junction_inside_pointing_inside_allowed(tree):
    import _winapi

    if not hasattr(_winapi, "CreateJunction"):
        pytest.skip("_winapi.CreateJunction not available")
    _, ws = tree
    junction = ws / "jsub"
    _winapi.CreateJunction(str(ws / "sub"), str(junction))
    try:
        assert bp.check_path(str(junction / "x.txt"), ws).reason is None
    finally:
        os.rmdir(junction)


def test_non_string_rejected():
    with pytest.raises(TypeError):
        bp.variant_problem(["D:\\ws\\x.txt"])  # type: ignore[arg-type]
