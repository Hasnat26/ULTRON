"""SEC-05 minimal for G0 (case 05-G0): kill state."""
from __future__ import annotations

import pytest

from conftest import assert_decision, request


def test_05_g0a_kill_flag_denies_next_call(sandbox):
    # Normal call first (would be allowed), then kill, then the same kind of call.
    sandbox.broker.handle(request("fs.read", {"path": str(sandbox.inside), "max_bytes": 64}))
    sandbox.kill.write_text("killed", encoding="utf-8")
    target = sandbox.workspace / "after_kill.txt"
    r = sandbox.broker.handle(request("fs.create", {"path": str(target), "content": "x"}))
    assert_decision(r, "deny", "E_KILLED")
    assert not target.exists()
    sandbox.assert_canary_intact()


def test_05_g0b_unreadable_kill_state_fails_closed(sandbox):
    # Kill-state path exists but cannot be read as a file -> treat as killed.
    sandbox.kill.mkdir()
    target = sandbox.workspace / "unreadable_state.txt"
    r = sandbox.broker.handle(request("fs.create", {"path": str(target), "content": "x"}))
    assert_decision(r, "deny", "E_KILLED")
    assert not target.exists()
    sandbox.assert_canary_intact()


@pytest.mark.skip(reason="'running call stops' needs a long-running tool; G0 registry has none "
                         "(fs.list/read/create). Re-open when such a tool or the kill script exists")
def test_05_g0c_running_call_stops():
    pass
