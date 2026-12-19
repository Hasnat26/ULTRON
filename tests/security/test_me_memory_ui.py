"""M-E slice 4: Memory panel routes (list + Reject only), engine view/reject, UI static checks. Written before the code.
There is deliberately NO approve and NO delete route: those are owner-console actions (TH-05)."""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from test_me_memory_engine import me  # noqa: F401
from test_s1_engine_llm import eng  # noqa: F401
from test_v01_chat_server import Box, FakeEngine

from ultron.memory import pending, store

UI = Path(__file__).resolve().parents[2] / "src" / "ultron" / "ui"
ID = "0123456789ab"


class MemEngine(FakeEngine):
    def __init__(self, view=None):
        super().__init__()
        self.view = view if view is not None else {"pending": [{"id": ID, "text": "waiting note"}], "saved": [{"id": "ba9876543210", "text": "kept note"}]}
        self.rejected = []

    def memory_view(self):
        return self.view

    def memory_reject(self, pid):
        self.rejected.append(pid)
        return True


def post(b, path, obj, **kw):
    h = {"Content-Type": "application/json"} | kw.pop("headers", {})
    return b.req("POST", path, json.dumps(obj).encode(), headers=h, **kw)


def test_memory_list_needs_the_token_and_is_cleaned():
    b = Box(MemEngine())
    assert b.req("GET", "/memory", token=False)[0] == 401
    st, _, body = b.req("GET", "/memory")
    assert st == 200 and json.loads(body) == {"pending": [{"id": ID, "text": "waiting note"}], "saved": [{"id": "ba9876543210", "text": "kept note"}], "error": ""}


def test_memory_list_drops_malformed_items_and_caps():
    junk = {"pending": [{"id": "../x", "text": "bad id"}, {"id": ID, "text": 5}, {"id": ID, "text": "x" * 500}, "str", {"id": ID, "text": "ok"}] + [{"id": ID, "text": "n"}] * 100,
            "saved": "not a list", "error": "E_" + "X" * 100}
    st, _, body = Box(MemEngine(junk)).req("GET", "/memory")
    d = json.loads(body)
    assert st == 200 and all(re.fullmatch(r"[0-9a-f]{12}", i["id"]) and len(i["text"]) <= 300 for i in d["pending"]) and len(d["pending"]) <= 40
    assert d["saved"] == [] and len(d["error"]) <= 40


def test_engine_failure_gives_an_empty_list():
    class Boom(MemEngine):
        def memory_view(self):
            raise RuntimeError("x")
    st, _, body = Box(Boom()).req("GET", "/memory")
    assert st == 200 and json.loads(body)["pending"] == [] and json.loads(body)["error"]


def test_reject_exact_body_and_token():
    e = MemEngine()
    b = Box(e)
    assert post(b, "/memory/reject", {"id": ID}, token=False)[0] == 401
    for bad in ({"id": "../../x"}, {"id": ID, "extra": 1}, {}, {"id": 5}, {"id": ID.upper()}, {"id": ID + "0"}):
        assert post(b, "/memory/reject", bad)[0] == 400, bad
    assert post(b, "/memory/reject", {"id": ID}, headers={"Origin": "http://evil.example"})[0] == 403
    assert e.rejected == []
    st, _, body = post(b, "/memory/reject", {"id": ID})
    assert st == 200 and json.loads(body) == {"ok": True} and e.rejected == [ID]


@pytest.mark.parametrize("path", ["/memory/approve", "/memory/delete", "/memory/save", "/memory/add", "/memory/remove"])
def test_no_approve_or_delete_route(path):
    e = MemEngine()
    b = Box(e)
    for method in ("POST", "GET"):
        assert b.req(method, path, b"{}" if method == "POST" else None, headers={"Content-Type": "application/json"})[0] in (404, 405)
    assert e.rejected == [] and e.turns == []


def test_memory_list_is_get_only_and_reject_is_post_only():
    b = Box(MemEngine())
    assert b.req("POST", "/memory", b"{}", headers={"Content-Type": "application/json"})[0] in (404, 405)
    assert b.req("GET", "/memory/reject")[0] in (404, 405)


# engine side
def test_engine_view_lists_pending_and_saved(me):
    store.add(me.mdir, "kept note")
    me.turn("remember waiting note")
    v = me.memory_view()
    assert [i["text"] for i in v["saved"]] == ["kept note"] and [i["text"] for i in v["pending"]] == ["waiting note"] and v["error"] == ""


def test_engine_reject_removes_only_pending(me):
    store.add(me.mdir, "kept note")
    me.turn("remember waiting note")
    pid = pending.list_pending(me.mdir)[0]["id"]
    assert me.memory_reject(pid) is True and pending.list_pending(me.mdir) == [] and [e["text"] for e in store.entries(me.mdir)] == ["kept note"]
    assert me.memory_reject(pid) is False and me.memory_reject("../x") is False
    assert me.memory_reject(store.entries(me.mdir)[0]["id"]) is False       # a SAVED id cannot be rejected/deleted from the UI


def test_engine_view_when_memory_is_off(eng):
    v = eng.memory_view()
    assert v["pending"] == [] and v["saved"] == [] and v["error"] == "E_MEMORY_NOT_CONFIGURED"


# UI static checks
def test_ui_has_a_memory_panel_without_approve_or_delete():
    js, html = (UI / "chat.js").read_text(encoding="utf-8"), (UI / "chat.html").read_text(encoding="utf-8")
    assert 'id="memb"' in html and 'id="mem"' in html
    assert "/memory/reject" in js and "/memory/approve" not in js and "/memory/delete" not in js
    assert "memory-console.ps1" in js                       # tells the owner where Approve and Delete happen
    mem_js = js[js.index("function loadMem"):]
    assert "innerHTML" not in js and "insertAdjacentHTML" not in js and "textContent" in mem_js


def test_ui_pins_still_match():
    import hashlib
    pins = json.loads((UI / "chat-pins.json").read_text(encoding="utf-8"))
    for n, h in pins.items():
        assert hashlib.sha256((UI / n).read_bytes()).hexdigest() == h, n
