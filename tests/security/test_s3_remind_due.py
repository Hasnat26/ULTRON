"""Stage 1 S3 (charter v1.5): reminder firing. broker tool remind.due, route /remind/due, chat.js poll. Written BEFORE the code (red).
Pass rule: the BROKER decides (reason code, row stays open / fired once). Reminder text never reaches a model."""
from __future__ import annotations

import json
import re
import sqlite3
import threading
from datetime import timedelta
from pathlib import Path

import pytest
from conftest import assert_decision, request
from test_s2_todo_broker import AT, ID, NOW, TZ, add, call, err, ok, rem, rows, tb  # noqa: F401
from test_s1_engine_llm import eng  # noqa: F401
from test_v01_chat_server import Box, FakeEngine

UI = Path(__file__).resolve().parents[2] / "src" / "ultron" / "ui"


def at(delta: timedelta) -> str:
    return (NOW + delta).astimezone(TZ).isoformat(timespec="minutes")


def seed(tb, text, delta):
    """A reminder created 'in the future' of a clock set earlier, then the clock moves to NOW."""
    tb.broker.todo_clock = lambda: NOW - timedelta(days=1)
    ok(rem(tb, text, at(delta) if delta > timedelta(0) else at(delta)))   # created a day ago, so any `delta` after that is valid
    tb.broker.todo_clock = lambda: NOW


def due(tb, origin="user", args=None):
    return call(tb, "remind.due", {} if args is None else args, origin)


def states(tb):
    return {r[2]: r[4] for r in rows(tb)}


@pytest.mark.parametrize("origin", ["model", "document"])
def test_model_and_document_get_nothing_and_rows_stay_open(tb, origin):
    seed(tb, "call bank", timedelta(minutes=-1))
    assert_decision(due(tb, origin), "deny", "E_LEVEL_REQUIRES_APPROVAL")
    assert states(tb) == {"call bank": "open"}


def test_not_configured(tb):
    tb.broker.todo_dir = None
    assert_decision(due(tb), "deny", "E_TODO_NOT_CONFIGURED")


def test_extra_args_are_a_schema_error(tb):
    assert due(tb, args={"x": 1})["reason_code"] == "E_SCHEMA_INVALID"


def test_fires_once(tb):
    seed(tb, "call bank", timedelta(minutes=-1))
    first = ok(due(tb))["items"]
    assert [i["text"] for i in first] == ["call bank"] and states(tb) == {"call bank": "fired"}
    assert ok(due(tb))["items"] == []


def test_boundaries_and_filters(tb):
    seed(tb, "now", timedelta(0))
    seed(tb, "later", timedelta(minutes=1))
    ok(add(tb, "a task", "2026-12-19"))                    # a task never fires
    seed(tb, "gone", timedelta(minutes=-5))
    gone = [r[0] for r in rows(tb) if r[2] == "gone"][0]
    ok(call(tb, "remind.cancel", {"id": gone}))
    assert [i["text"] for i in ok(due(tb))["items"]] == ["now"]
    assert states(tb)["later"] == "open" and states(tb)["a task"] == "open" and states(tb)["gone"] == "cancelled"


def test_missed_flag(tb):
    seed(tb, "old", timedelta(minutes=-3))
    seed(tb, "fresh", timedelta(seconds=-30))
    seed(tb, "edge", timedelta(minutes=-2))
    got = {i["text"]: i["missed"] for i in ok(due(tb))["items"]}
    assert got == {"old": True, "fresh": False, "edge": False}


def test_cap_of_50_per_call(tb):
    seed(tb, "r-first", timedelta(minutes=-1))                     # creates the db; 59 more are inserted directly (the daily cap is 50)
    c = sqlite3.connect(tb.db)
    for i in range(59):
        c.execute("insert into items(id,kind,text,when_local,when_utc,created_utc,state) values(?,?,?,?,?,?,?)",
                  (f"{i:012x}", "remind", f"r{i}", "x", "2026-12-19T03:00Z", "2026-12-18T00:00:00Z", "open"))
    c.commit(); c.close()
    assert len(ok(due(tb))["items"]) == 50 and len(ok(due(tb))["items"]) == 10


def test_kill_means_nothing_fires_and_they_return_after(tb):
    seed(tb, "call bank", timedelta(minutes=-10))
    tb.kill.write_text("x")
    assert_decision(due(tb), "deny", "E_KILLED")
    assert states(tb) == {"call bank": "open"}
    tb.kill.unlink()
    got = ok(due(tb))["items"]
    assert [(i["text"], i["missed"]) for i in got] == [("call bank", True)]


def test_audit_failure_on_first_or_second_item_fires_nothing(tb, monkeypatch):
    seed(tb, "a", timedelta(minutes=-1))
    seed(tb, "b", timedelta(seconds=-30))
    real, n = tb.broker.append_audit, {"n": 0}

    def flaky(rec):
        if rec.get("tool") == "todo.apply" and rec["args"]["kind"] == "fired":
            n["n"] += 1
            return n["n"] < 2           # first audited, second fails
        return real(rec)
    monkeypatch.setattr(tb.broker, "append_audit", flaky)
    r = due(tb)
    assert (r["decision"] == "allow" and r["result"]["ok"] is False) or r["decision"] == "deny"
    assert set(states(tb).values()) == {"open"}
    monkeypatch.setattr(tb.broker, "append_audit", lambda rec: False)
    r = due(tb)
    assert set(states(tb).values()) == {"open"}


def test_two_brokers_never_double_fire(tb):
    from ultron.broker import Broker
    for i in range(5):
        seed(tb, f"r{i}", timedelta(minutes=-1))
    b2 = Broker(workspace_root=tb.broker.workspace_root if hasattr(tb.broker, "workspace_root") else tb.root, audit_path=tb.audit, kill_state_path=tb.kill)
    b2.todo_dir, b2.todo_clock = tb.broker.todo_dir, lambda: NOW
    out: list = []

    def go(b):
        for _ in range(3):
            r = b.handle(request("remind.due", {}, "user"))
            if r["decision"] == "allow" and r["result"].get("ok"):
                out.extend(i["id"] for i in r["result"]["items"])
    ts = [threading.Thread(target=go, args=(b,)) for b in (tb.broker, b2)]
    [t.start() for t in ts]; [t.join() for t in ts]
    assert len(out) == 5 and len(set(out)) == 5


def test_audit_holds_hash_never_the_text(tb):
    seed(tb, "SECRET-REMINDER-TEXT", timedelta(minutes=-1))
    ok(due(tb))
    raw = tb.audit.read_text(encoding="utf-8")
    assert "SECRET-REMINDER-TEXT" not in raw and '"fired"' in raw


# route
class RemEngine(FakeEngine):
    def __init__(self, res=None):
        super().__init__()
        self.res, self.calls = res if res is not None else {"items": [{"id": ID, "text": "call bank", "at": AT, "missed": False}]}, 0

    def remind_due(self):
        self.calls += 1
        return self.res


def post(b, path="/remind/due", obj=None, **kw):
    h = {"Content-Type": "application/json"} | kw.pop("headers", {})
    return b.req("POST", path, json.dumps({} if obj is None else obj).encode(), headers=h, **kw)


def test_route_refusals():
    e = RemEngine(); b = Box(e)
    assert post(b, token=False)[0] == 401
    assert post(b, headers={"Origin": "http://evil.example"})[0] == 403
    assert b.req("POST", "/remind/due", b"{}", headers={"Content-Type": "text/plain"})[0] == 415
    assert post(b, obj={"x": 1})[0] == 400
    assert b.req("GET", "/remind/due")[0] in (404, 405)
    assert e.calls == 0


def test_route_returns_cleaned_items():
    bad = [{"id": "../x", "text": "bad", "at": "a", "missed": False}, {"id": ID, "text": "x" * 500, "at": "y" * 60, "missed": 1}, "s",
           {"id": ID, "text": "ok", "at": AT, "missed": True}, {"id": ID, "text": 3, "at": AT, "missed": True}]
    st, _, body = post(Box(RemEngine({"items": bad})))
    items = json.loads(body)["items"]
    assert st == 200 and [i["text"] for i in items] == ["ok"] and items[0] == {"id": ID, "text": "ok", "at": AT, "missed": True}


def test_route_caps_at_50_and_survives_engine_failure():
    many = [{"id": ID, "text": "t", "at": AT, "missed": False}] * 80
    assert len(json.loads(post(Box(RemEngine({"items": many})))[2])["items"]) == 50

    class Boom(RemEngine):
        def remind_due(self):
            raise RuntimeError("x")
    st, _, body = post(Box(Boom()))
    assert st == 200 and json.loads(body)["items"] == []


def test_route_passes_killed_through():
    st, _, body = post(Box(RemEngine({"items": [], "killed": True})))
    assert json.loads(body) == {"items": [], "killed": True}


# engine
def test_engine_remind_due_is_toolless_and_never_raises(eng):
    r = eng.remind_due()
    assert r["items"] == [] and r["error"]
    assert not hasattr(eng, "remind_fire")


def test_engine_remind_due_makes_no_llm_call_and_leaves_state(eng):
    before = (eng.task_id, repr(eng.__dict__.get("history")), eng.state())
    eng.remind_due()
    assert eng.b.llm.provider.calls == [] and before == (eng.task_id, repr(eng.__dict__.get("history")), eng.state())


# static UI
def test_ui_poll_is_safe():
    js = (UI / "chat.js").read_text(encoding="utf-8")
    assert "/remind/due" in js and "30000" in js
    for bad in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write"):
        assert bad not in js, bad
    for m in re.finditer(r"requestPermission", js):
        assert "click" in js[max(0, m.start() - 400):m.start()], "requestPermission only from a click handler"
    assert "Missed" in js
    import hashlib
    for n, h in json.loads((UI / "chat-pins.json").read_text(encoding="utf-8")).items():
        assert hashlib.sha256((UI / n).read_bytes()).hexdigest() == h, n
