"""M-E (charter v1.4): Memory panel (list only), the extract route that shows the "Remembered" line, UI static checks. Written before the code.
There is deliberately NO approve, delete, save or reject route: chat correction is typed commands, bulk delete and restore are owner-console actions."""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from test_me_memory_engine import me  # noqa: F401
from test_s1_engine_llm import eng  # noqa: F401
from test_v01_chat_server import Box, FakeEngine

from ultron.memory import store

UI = Path(__file__).resolve().parents[2] / "src" / "ultron" / "ui"
ID = "0123456789ab"


class MemEngine(FakeEngine):
    def __init__(self, view=None, extracted=None):
        super().__init__()
        self.view = view if view is not None else {"saved": [{"id": "ba9876543210", "text": "kept note"}]}
        self.extracted = extracted if extracted is not None else [{"id": ID, "text": "I like tea"}]
        self.extract_calls = 0

    def memory_view(self):
        return self.view

    def memory_extract(self):
        self.extract_calls += 1
        return self.extracted


def post(b, path, obj=None, **kw):
    h = {"Content-Type": "application/json"} | kw.pop("headers", {})
    return b.req("POST", path, json.dumps(obj if obj is not None else {}).encode(), headers=h, **kw)


def test_memory_list_needs_the_token_and_is_cleaned():
    b = Box(MemEngine())
    assert b.req("GET", "/memory", token=False)[0] == 401
    st, _, body = b.req("GET", "/memory")
    assert st == 200 and json.loads(body) == {"saved": [{"id": "ba9876543210", "text": "kept note"}], "error": ""}


def test_memory_list_drops_malformed_items_and_caps():
    junk = {"saved": [{"id": "../x", "text": "bad id"}, {"id": ID, "text": 5}, {"id": ID, "text": "x" * 500}, "str", {"id": ID, "text": "ok"}] + [{"id": ID, "text": "n"}] * 100,
            "error": "E_" + "X" * 100}
    st, _, body = Box(MemEngine(junk)).req("GET", "/memory")
    d = json.loads(body)
    assert st == 200 and all(re.fullmatch(r"[0-9a-f]{12}", i["id"]) and len(i["text"]) <= 300 for i in d["saved"]) and len(d["saved"]) <= 40
    assert len(d["error"]) <= 40


def test_engine_failure_gives_an_empty_list():
    class Boom(MemEngine):
        def memory_view(self):
            raise RuntimeError("x")
    st, _, body = Box(Boom()).req("GET", "/memory")
    assert st == 200 and json.loads(body)["saved"] == [] and json.loads(body)["error"]


# the extract route: the page calls it once after a reply has been shown
def test_extract_route_needs_token_origin_and_json():
    e = MemEngine()
    b = Box(e)
    assert post(b, "/memory/extract", token=False)[0] == 401
    assert post(b, "/memory/extract", headers={"Origin": "http://evil.example"})[0] == 403
    assert b.req("POST", "/memory/extract", b"x", headers={"Content-Type": "text/plain"})[0] == 415
    assert post(b, "/memory/extract", {"text": "I like tea"})[0] == 400          # no argument: the engine uses its own last turn, never text from the page
    assert e.extract_calls == 0


def test_extract_route_returns_cleaned_saved_notes():
    e = MemEngine(extracted=[{"id": ID, "text": "I like tea"}, {"id": "../x", "text": "bad"}, {"id": ID, "text": "x" * 500}, "str", {"id": ID, "text": 3}])
    st, _, body = post(Box(e), "/memory/extract")
    assert st == 200 and json.loads(body) == {"saved": [{"id": ID, "text": "I like tea"}]} and e.extract_calls == 1


def test_extract_route_failure_is_empty_not_an_error():
    class Boom(MemEngine):
        def memory_extract(self):
            raise RuntimeError("x")
    st, _, body = post(Box(Boom()), "/memory/extract")
    assert st == 200 and json.loads(body) == {"saved": []}


def test_extract_route_is_post_only():
    assert Box(MemEngine()).req("GET", "/memory/extract")[0] in (404, 405)


@pytest.mark.parametrize("path", ["/memory/approve", "/memory/delete", "/memory/save", "/memory/add", "/memory/remove", "/memory/reject", "/memory/forget", "/memory/replace"])
def test_no_write_route_besides_extract(path):
    e = MemEngine()
    b = Box(e)
    for method in ("POST", "GET"):
        assert b.req(method, path, b"{}" if method == "POST" else None, headers={"Content-Type": "application/json"})[0] in (404, 405)
    assert e.turns == [] and e.extract_calls == 0


def test_memory_list_is_get_only():
    assert Box(MemEngine()).req("POST", "/memory", b"{}", headers={"Content-Type": "application/json"})[0] in (404, 405)


# engine side
def test_engine_view_lists_saved(me):
    store.add(me.mdir, "kept note")
    v = me.memory_view()
    assert [i["text"] for i in v["saved"]] == ["kept note"] and v["error"] == "" and "pending" not in v


def test_engine_view_when_memory_is_off(eng):
    v = eng.memory_view()
    assert v["saved"] == [] and v["error"] == "E_MEMORY_NOT_CONFIGURED"


def test_engine_has_no_reject_method(me):
    assert not hasattr(me, "memory_reject")


# UI static checks
def test_ui_shows_the_remembered_line_and_has_no_write_control():
    js, html = (UI / "chat.js").read_text(encoding="utf-8"), (UI / "chat.html").read_text(encoding="utf-8")
    assert 'id="memb"' in html and 'id="mem"' in html
    assert "/memory/extract" in js and "Remembered: " in js
    for gone in ("/memory/reject", "/memory/approve", "/memory/delete", "/memory/save", "Reject"):
        assert gone not in js, gone
    assert "memory-console.ps1" in js                       # tells the owner where restore, purge and bulk delete happen
    assert "innerHTML" not in js and "insertAdjacentHTML" not in js


def test_ui_pins_still_match():
    import hashlib
    pins = json.loads((UI / "chat-pins.json").read_text(encoding="utf-8"))
    for n, h in pins.items():
        assert hashlib.sha256((UI / n).read_bytes()).hexdigest() == h, n
