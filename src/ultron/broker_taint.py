"""Per-task taint table, RECORD-ONLY (design v1.2 section 3, S5.4, DL-052). Standard library only.

In memory, lost on restart, never persisted, never consulted for a decision. `tainted` here means "the broker has
returned workspace content to this task". MAX_TASKS is PROPOSED (not measured).
"""
from __future__ import annotations

import threading
import time
from collections import OrderedDict
from typing import Any, Optional

MAX_TASKS = 4096


class TaskTable:
    def __init__(self, max_tasks: int = MAX_TASKS) -> None:
        self._max = max_tasks
        self._lock = threading.Lock()
        self._clean: "OrderedDict[str, dict[str, Any]]" = OrderedDict()   # least recently seen first
        self._dirty: "OrderedDict[str, dict[str, Any]]" = OrderedDict()

    def __len__(self) -> int:
        with self._lock:
            return len(self._clean) + len(self._dirty)

    def _find(self, task_id: str) -> Optional[dict[str, Any]]:
        entry = self._dirty.get(task_id)
        return entry if entry is not None else self._clean.get(task_id)

    def observe(self, task_id: Optional[str]) -> Optional[bool]:
        """Count a call; return the CURRENT taint state (before this call), or None for no task id."""
        if task_id is None:
            return None
        with self._lock:
            entry = self._find(task_id)
            if entry is None:
                while len(self._clean) + len(self._dirty) >= self._max:
                    (self._clean or self._dirty).popitem(last=False)
                entry = {"tainted": False, "first_seen": time.time(), "calls": 0}
                self._clean[task_id] = entry
            entry["calls"] += 1
            (self._dirty if entry["tainted"] else self._clean).move_to_end(task_id)
            return entry["tainted"]

    def mark_tainted(self, task_id: Optional[str]) -> None:
        if task_id is None:
            return
        with self._lock:
            entry = self._clean.pop(task_id, None)
            if entry is None:
                return
            entry["tainted"] = True
            self._dirty[task_id] = entry

    def snapshot(self) -> dict[str, dict[str, Any]]:
        with self._lock:
            return {k: dict(v) for d in (self._clean, self._dirty) for k, v in d.items()}
