"""M2 cost guard (blueprint B2): persistent counters in SQLite, limits, cooldown after 429. Lives with the broker, outside the LLM.
Every attempt (incl. retries and failures) is written as a row BEFORE the provider is called, so a crash cannot hide a call and counts
survive a restart. One call at a time (in-process lock). Refusals carry a code: E_COOLDOWN E_BUSY E_INPUT_SIZE E_DAY_LIMIT E_TASK_LIMIT
E_MINUTE_LIMIT E_TASK_TIME E_REPEAT. ASSUMPTION: a single broker process owns the file (cross-process locking is not built)."""
from __future__ import annotations

import sqlite3
import threading
import time
from dataclasses import dataclass


@dataclass
class Limits:
    per_day: int = 500
    per_task: int = 20
    per_minute: int = 10         # global, across all tasks
    day_offset_minutes: int = 360   # local day = UTC+6 (Asia/Dhaka, no DST); a fixed offset because no tz database is installed
    max_in_tokens: int = 6000
    max_out_tokens: int = 1024
    task_seconds: int = 120
    max_retries: int = 1
    repeat_max: int = 3          # identical request more than this many times in repeat_window seconds is refused
    repeat_window: int = 60
    attempt_timeout: int = 0     # per-attempt wait (policy/llm.json timeout_seconds); 0 = legacy: one attempt may use the whole provider_timeout
    provider_timeout: int = 60   # ONE budget for the first try and every retry; set from policy/llm.json timeout_seconds (broker waits +10, engine client 330)
    default_cooldown: int = 30   # also the CAP: a router Retry-After is never obeyed beyond it (policy/llm.json limits.default_cooldown, max 30)


class GuardRefused(Exception):
    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code} {detail}".strip())
        self.code = code


class CostGuard:
    def __init__(self, path, limits: Limits | None = None, clock=time.time) -> None:
        self.path, self.limits, self.clock = str(path), limits or Limits(), clock
        self._busy = threading.Lock()
        with self._db() as db:
            db.executescript("CREATE TABLE IF NOT EXISTS calls(id INTEGER PRIMARY KEY, ts REAL, day INTEGER, task TEXT, h TEXT, status TEXT, model TEXT, tin INTEGER, tout INTEGER);"
                             "CREATE TABLE IF NOT EXISTS tasks(task TEXT PRIMARY KEY, first_ts REAL);"
                             "CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY, v REAL);")

    def _db(self):
        c = sqlite3.connect(self.path, timeout=5)
        return _Ctx(c)

    def _day(self) -> int:
        return int((self.clock() + self.limits.day_offset_minutes * 60) // 86400)

    def count_today(self) -> int:
        with self._db() as db:
            return db.execute("SELECT COUNT(*) FROM calls WHERE day=?", (self._day(),)).fetchone()[0]

    def check_input(self, tokens_est: int) -> None:
        if tokens_est > self.limits.max_in_tokens:
            raise GuardRefused("E_INPUT_SIZE", f"~{tokens_est} > {self.limits.max_in_tokens} tokens")

    def reserve(self, task: str, h: str, retry: bool = False) -> int:   # retry=True skips ONLY the repeat check (the same request is being re-sent by the gateway)
        L, now = self.limits, self.clock()
        if not self._busy.acquire(blocking=False):
            raise GuardRefused("E_BUSY", "another model call is running")
        try:
            with self._db() as db:
                row = db.execute("SELECT v FROM kv WHERE k='cooldown_until'").fetchone()
                if row and row[0] > now:
                    raise GuardRefused("E_COOLDOWN", f"{int(row[0] - now)} s left after a 429")
                if db.execute("SELECT COUNT(*) FROM calls WHERE day=?", (self._day(),)).fetchone()[0] >= L.per_day:
                    raise GuardRefused("E_DAY_LIMIT", f"{L.per_day} calls today")
                if db.execute("SELECT COUNT(*) FROM calls WHERE ts>?", (now - 60,)).fetchone()[0] >= L.per_minute:
                    raise GuardRefused("E_MINUTE_LIMIT", f"{L.per_minute} calls per minute")
                if db.execute("SELECT COUNT(*) FROM calls WHERE task=?", (task,)).fetchone()[0] >= L.per_task:
                    raise GuardRefused("E_TASK_LIMIT", f"{L.per_task} calls for this task")
                t = db.execute("SELECT first_ts FROM tasks WHERE task=?", (task,)).fetchone()
                if t and now - t[0] > L.task_seconds:
                    raise GuardRefused("E_TASK_TIME", f"task older than {L.task_seconds} s")
                if not retry and db.execute("SELECT COUNT(*) FROM calls WHERE h=? AND ts>?", (h, now - L.repeat_window)).fetchone()[0] >= L.repeat_max:
                    raise GuardRefused("E_REPEAT", "same request repeated")
                db.execute("INSERT OR IGNORE INTO tasks(task, first_ts) VALUES(?,?)", (task, now))
                cur = db.execute("INSERT INTO calls(ts, day, task, h, status) VALUES(?,?,?,?,'started')", (now, self._day(), task, h))
                return cur.lastrowid
        except BaseException:
            self._busy.release()
            raise

    def finish(self, call_id: int, status: str, model: str = "", tin: int = 0, tout: int = 0) -> None:
        try:
            with self._db() as db:
                db.execute("UPDATE calls SET status=?, model=?, tin=?, tout=? WHERE id=?", (status, model, tin, tout, call_id))
        finally:
            if self._busy.locked():
                self._busy.release()

    def cooldown(self, seconds: int | None) -> None:
        cap = self.limits.default_cooldown
        until = self.clock() + (min(seconds, cap) if seconds and seconds > 0 else cap)
        with self._db() as db:
            db.execute("INSERT OR REPLACE INTO kv(k, v) VALUES('cooldown_until', ?)", (until,))


class _Ctx:
    """sqlite3 connection that commits on success, rolls back on error and always closes."""

    def __init__(self, c):
        self.c = c

    def __enter__(self):
        return self.c

    def __exit__(self, et, ev, tb):
        try:
            self.c.commit() if et is None else self.c.rollback()
        finally:
            self.c.close()
