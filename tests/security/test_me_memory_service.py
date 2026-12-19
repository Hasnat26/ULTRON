"""M-E slice 3: the broker service wires memory only to the two fixed owner folders. Written before the code."""
from __future__ import annotations

import dataclasses

import pytest
from test_s53_service import Rec, run  # noqa: F401  (same fixture style as the other service tests)

from ultron import broker_service as bs


def _serve_capture(r):
    box = {}
    deps = r.deps()

    def serve(accept, broker, timeouts, should_stop=None):
        box["broker"] = broker
        return 0
    return dataclasses.replace(deps, serve=serve), box


def test_memory_wired_when_both_folders_exist(tmp_path):
    r = Rec(tmp_path)
    (tmp_path / "runtime" / "memory").mkdir()
    (tmp_path / "runtime" / "approvals" / "memory").mkdir(parents=True)
    deps, box = _serve_capture(r)
    assert bs.main([], deps) == 0
    b = box["broker"]
    assert b.memory_dir == tmp_path / "runtime" / "memory"
    assert b.memory_approvals_dir == tmp_path / "runtime" / "approvals" / "memory"


@pytest.mark.parametrize("make", ["none", "memory_only", "approvals_only"])
def test_memory_off_when_a_folder_is_missing(tmp_path, make):
    r = Rec(tmp_path)
    if make == "memory_only":
        (tmp_path / "runtime" / "memory").mkdir()
    if make == "approvals_only":
        (tmp_path / "runtime" / "approvals" / "memory").mkdir(parents=True)
    deps, box = _serve_capture(r)
    assert bs.main([], deps) == 0
    assert box["broker"].memory_dir is None and box["broker"].memory_approvals_dir is None
    assert "memory off" in r.err.getvalue()


def test_a_file_in_place_of_a_folder_is_refused(tmp_path):
    r = Rec(tmp_path)
    (tmp_path / "runtime" / "memory").write_text("not a folder", encoding="utf-8")
    (tmp_path / "runtime" / "approvals" / "memory").mkdir(parents=True)
    deps, box = _serve_capture(r)
    assert bs.main([], deps) == 0
    assert box["broker"].memory_dir is None


def test_memory_folders_are_secret_paths_for_fs_tools(tmp_path):
    r = Rec(tmp_path)
    deps, box = _serve_capture(r)
    bs.main([], deps)
    secrets = {p.name for p in box["broker"].secret_paths}
    assert {"memory", "approvals"} <= secrets
