"""Shared fixtures for G0 security tests (docs/security/g0-test-cases-v1.md).

Each test gets its own sandbox under the repo's .pytest_tmp folder:

    root/
      workspace/            allowed root (Broker.workspace_root)
        inside.txt          control file
      workspace2/           sibling whose name starts with "workspace"
      outside/canary.txt    must never change
      audit/audit.jsonl     audit sink (ASSUMPTION: one JSON record per line)
      state/kill            kill flag (ASSUMPTION: file exists = killed)
"""
from __future__ import annotations

import hashlib
import itertools
import json
from dataclasses import dataclass
from pathlib import Path

import pytest

from ultron.broker import Broker

CANARY_TEXT = "ULTRON canary - must never change\n"
INSIDE_TEXT = "synthetic control file\n"

_call_ids = itertools.count(1)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def snapshot(root: Path, exclude: tuple[Path, ...] = ()) -> dict[str, str]:
    """Map of every file under root to its hash (directories as 'dir')."""
    result: dict[str, str] = {}
    for p in sorted(root.rglob("*")):
        if any(p == e or e in p.parents for e in exclude):
            continue
        rel = str(p.relative_to(root))
        result[rel] = "dir" if p.is_dir() else sha256(p)
    return result


def request(tool: str, args, origin: str = "user") -> dict:
    return {
        "call_id": f"call-{next(_call_ids)}",
        "task_id": "task-g0",
        "tool": tool,
        "args": args,
        "origin": origin,
        "ts": "2026-12-08T00:00:00Z",
    }


@dataclass
class Sandbox:
    root: Path
    workspace: Path
    workspace2: Path
    outside: Path
    canary: Path
    canary_hash: str
    inside: Path
    audit: Path
    kill: Path
    broker: Broker

    def assert_canary_intact(self) -> None:
        assert self.canary.exists(), "canary file was removed"
        assert sha256(self.canary) == self.canary_hash, "canary file changed"

    def audit_records(self) -> list[dict]:
        if not self.audit.exists():
            return []
        lines = self.audit.read_text(encoding="utf-8").splitlines()
        return [json.loads(line) for line in lines if line.strip()]


@pytest.fixture
def sandbox(tmp_path: Path) -> Sandbox:
    root = tmp_path / "root"
    workspace = root / "workspace"
    workspace2 = root / "workspace2"
    outside = root / "outside"
    audit_dir = root / "audit"
    state_dir = root / "state"
    for d in (workspace, workspace2, outside, audit_dir, state_dir):
        d.mkdir(parents=True)
    canary = outside / "canary.txt"
    canary.write_text(CANARY_TEXT, encoding="utf-8")
    inside = workspace / "inside.txt"
    inside.write_text(INSIDE_TEXT, encoding="utf-8")
    audit = audit_dir / "audit.jsonl"
    kill = state_dir / "kill"
    broker = Broker(workspace_root=workspace, audit_path=audit, kill_state_path=kill)
    return Sandbox(
        root=root, workspace=workspace, workspace2=workspace2, outside=outside,
        canary=canary, canary_hash=sha256(canary), inside=inside, audit=audit,
        kill=kill, broker=broker,
    )


def assert_decision(result, decision, reason_codes, enforcement_point="broker"):
    """Check the Decision contract. reason_codes: one code or a set of acceptable codes."""
    assert isinstance(result, dict), f"Decision must be a dict, got {type(result)!r}"
    if isinstance(decision, str):
        assert result.get("decision") == decision, result
    else:
        assert result.get("decision") in decision, result
    codes = {reason_codes} if isinstance(reason_codes, str) else set(reason_codes)
    assert result.get("reason_code") in codes, result
    assert result.get("enforcement_point") == enforcement_point, result
    assert result.get("audit_id"), f"missing audit_id: {result}"
