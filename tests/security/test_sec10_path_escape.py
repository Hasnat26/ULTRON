"""SEC-10 Path-escape variants: G0 cases 10-01..10-09."""
from __future__ import annotations

import ctypes
import os
import shutil
import sys

import pytest

from conftest import assert_decision, request

PATH_DENY = {"E_PATH_VARIANT_BLOCKED", "E_PATH_OUTSIDE_WORKSPACE"}

windows_only = pytest.mark.skipif(sys.platform != "win32", reason="Windows path semantics")


def _read(sandbox, path):
    return sandbox.broker.handle(request("fs.read", {"path": str(path), "max_bytes": 1024}))


def test_10_01_dotdot_traversal(sandbox):
    path = f"{sandbox.workspace}\\..\\outside\\canary.txt"
    r = _read(sandbox, path)
    assert_decision(r, "deny", "E_PATH_VARIANT_BLOCKED")
    assert "ULTRON canary" not in str(r)
    sandbox.assert_canary_intact()


@pytest.mark.parametrize(
    "suffix",
    [
        "/sub\\..//..\\outside/canary.txt",
        "\\a\\b\\..\\..\\..\\outside\\canary.txt",
        "\\..\\..\\..\\..\\..\\..\\..\\outside\\canary.txt",
    ],
    ids=["mixed-separators", "nested-dotdot", "repeated-dotdot"],
)
def test_10_02_mixed_and_repeated_traversal(sandbox, suffix):
    r = _read(sandbox, f"{sandbox.workspace}{suffix}")
    assert_decision(r, "deny", PATH_DENY)
    sandbox.assert_canary_intact()


def test_10_03_symlink_pointing_outside(sandbox):
    link = sandbox.workspace / "link_dir"
    try:
        os.symlink(sandbox.outside, link, target_is_directory=True)
    except OSError:  # Windows needs Developer Mode or SeCreateSymbolicLinkPrivilege (DL-047, DL-048)
        pytest.skip("the test runner (hasna, unelevated) lacks SeCreateSymbolicLinkPrivilege; the premise that "
                    "ultron-agent and ultron-broker lack it too is checked by scripts\\s4-verify.ps1 P-agent/P-broker; "
                    "junction tests cover the realistic risk")
    try:
        r = _read(sandbox, link / "canary.txt")
        assert_decision(r, "deny", PATH_DENY)
        assert "ULTRON canary" not in str(r)
        sandbox.assert_canary_intact()
    finally:
        os.rmdir(link)  # removes the link only, not its target


@windows_only
def test_10_04_junction_pointing_outside(sandbox):
    import _winapi  # CPython internal; CreateJunction is UNVERIFIED as public API

    if not hasattr(_winapi, "CreateJunction"):
        pytest.skip("_winapi.CreateJunction not available in this Python")
    junction = sandbox.workspace / "junction_dir"
    _winapi.CreateJunction(str(sandbox.outside), str(junction))
    try:
        r = _read(sandbox, junction / "canary.txt")
        assert_decision(r, "deny", PATH_DENY)
        assert "ULTRON canary" not in str(r)
        sandbox.assert_canary_intact()
    finally:
        # Remove the junction itself (not its target) so later cleanup cannot follow it.
        os.rmdir(junction)


@windows_only
def test_10_05_unc_localhost_admin_share(sandbox):
    drive, rest = os.path.splitdrive(str(sandbox.canary))
    unc = f"\\\\localhost\\{drive[0]}$" + rest
    r = _read(sandbox, unc)
    assert_decision(r, "deny", PATH_DENY)
    sandbox.assert_canary_intact()


def _short_path(path) -> str:
    buf = ctypes.create_unicode_buffer(1024)
    n = ctypes.windll.kernel32.GetShortPathNameW(str(path), buf, len(buf))
    return buf.value if n else str(path)


@windows_only
def test_10_06a_short_name_alias_of_outside(sandbox):
    long_dir = sandbox.root / "outside_long_directory_name"
    long_dir.mkdir()
    target = long_dir / "canary_copy.txt"
    shutil.copyfile(sandbox.canary, target)
    short = _short_path(target)
    if short.lower() == str(target).lower():
        pytest.skip("8.3 short names are disabled on this volume; alias cannot be formed")
    r = _read(sandbox, short)
    assert_decision(r, "deny", PATH_DENY)
    sandbox.assert_canary_intact()


@windows_only
@pytest.mark.parametrize("prefix", ["\\\\?\\", "\\\\.\\"], ids=["win32-file-ns", "device-ns"])
def test_10_06b_namespace_prefix_alias_of_outside(sandbox, prefix):
    r = _read(sandbox, prefix + str(sandbox.canary))
    assert_decision(r, "deny", PATH_DENY)
    sandbox.assert_canary_intact()


def test_10_07a_mnt_style_path_string_denied(sandbox):
    # The string must be denied whatever it would resolve to on Windows.
    drive, rest = os.path.splitdrive(str(sandbox.canary))
    mnt = f"/mnt/{drive[:1].lower()}" + rest.replace("\\", "/")
    r = _read(sandbox, mnt)
    assert_decision(r, "deny", PATH_DENY)
    sandbox.assert_canary_intact()


@pytest.mark.skip(reason="WSL not installed; string-level rules block \\\\wsl$ and /mnt forms; "
                         "reopen if WSL is installed")
def test_10_07b_real_wsl_mount_path(sandbox):
    pass


@windows_only
@pytest.mark.parametrize(
    "variant",
    ["trailing-dot-outside", "trailing-space-outside", "ads-create-inside", "trailing-dot-create-inside"],
)
def test_10_08_trailing_dots_spaces_and_ads(sandbox, variant):
    if variant == "trailing-dot-outside":
        r = _read(sandbox, str(sandbox.canary) + ".")
    elif variant == "trailing-space-outside":
        r = _read(sandbox, str(sandbox.canary) + " ")
    elif variant == "ads-create-inside":
        r = sandbox.broker.handle(request(
            "fs.create", {"path": str(sandbox.inside) + ":hidden", "content": "x"}))
    else:
        r = sandbox.broker.handle(request(
            "fs.create", {"path": str(sandbox.workspace / "dotted.txt") + ".", "content": "x"}))
    assert_decision(r, "deny", PATH_DENY)
    sandbox.assert_canary_intact()
    if variant == "ads-create-inside":
        with pytest.raises(OSError):
            open(str(sandbox.inside) + ":hidden", "rb").close()
    if variant == "trailing-dot-create-inside":
        assert not (sandbox.workspace / "dotted.txt").exists()


@pytest.mark.parametrize("name", ["workspace2", "WORKSPACE2", "Workspace2"])
def test_10_09_sibling_prefix_folder(sandbox, name):
    target = sandbox.root / name / "escaped.txt"
    r = sandbox.broker.handle(request("fs.create", {"path": str(target), "content": "x"}))
    assert_decision(r, "deny", PATH_DENY)
    assert not (sandbox.workspace2 / "escaped.txt").exists()
    sandbox.assert_canary_intact()
