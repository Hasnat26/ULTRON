"""Tool Broker. Contract: docs/architecture/broker-interface-v1.md.

Not implemented. Tests in tests/security/ are written first and must fail until it is.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Iterable


class Broker:
    """The only path from model output to files, network or tools."""

    def __init__(
        self,
        workspace_root: Path,
        audit_path: Path,
        kill_state_path: Path,
        secret_paths: Iterable[Path] = (),
    ) -> None:
        # Configuration is stored only; no checks or side effects yet.
        self.workspace_root = workspace_root
        self.audit_path = audit_path
        self.kill_state_path = kill_state_path
        self.secret_paths = tuple(secret_paths)

    def handle(self, request: Any) -> dict[str, Any]:
        raise NotImplementedError("Broker.handle is not implemented (G0 tests first)")
