"""ULTRON v0.1 chat server (src/ultron/chat_server.py): written BEFORE the server and chat assets exist (red).
Same browser-facing rules as the orb gateway (DL-055/056) plus a token-guarded POST /chat. A pass = the SERVER refused."""
from __future__ import annotations

import ast
import hashlib
import http.client
import json
import re
from pathlib import Path

import pytest

from ultron.chat_server import ChatServer

UI = Path(__file__).resolve().parents[2] / "src" / "ultron" / "ui"
SRC = Path(__file__).resolve().parents[2] / "src" / "ultron"
ASSETS = ("chat.html", "chat.js", "chat.css", "orb.js", "orb.css", "stt-worklet.js")


class FakeEngine:
    def __init__(self):
        self.turns = []

    def turn(self, text):
        self.turns.append(text)
        return {"reply": "echo: " + text, "steps": [{"tool": "fs.list", "decision": "allow", "reason_code": "OK"}], "killed": False}

    def state(self):
        return {"state": "idle", "kill": "clear"}


class Box:
    def __init__(self, engine=None):
        self.engine = engine or FakeEngine()
        self.srv = ChatServer(self.engine, token="t" * 43)
        self.port = self.srv.start()

    def req(self, method="GET", path="/", body=None, headers=None, token=True, host=None):
        h = dict(headers or {})
        if token:
            h.setdefault("X-Ultron-Token", "t" * 43)
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            c.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
            c.putheader("Host", host or f"127.0.0.1:{self.port}")
            if body is not None:
                c.putheader("Content-Length", str(len(body)))
            for k, v in h.items():
                c.putheader(k, v)
            c.endheaders(body)
            r = c.getresponse()
            return r.status, {k.lower(): v for k, v in r.getheaders()}, r.read()
        finally:
            c.close()

    def chat(self, text, **kw):
        h = {"Content-Type": "application/json"}
        h.update(kw.pop("headers", {}))
        return self.req("POST", "/chat", json.dumps({"text": text}).encode(), headers=h, **kw)


@pytest.fixture
def box():
    b = Box()
    yield b
    b.srv.stop()


def test_binds_loopback_only(box):
    assert box.srv.bound_host == "127.0.0.1"


def test_page_and_assets_served_with_security_headers(box):
    for path in ("/", "/chat.js", "/chat.css", "/orb.js", "/orb.css", "/stt-worklet.js"):
        st, h, body = box.req("GET", path, token=False)
        assert st == 200 and body, path
        assert "default-src 'none'" in h["content-security-policy"] and h["x-content-type-options"] == "nosniff"
        assert h["cache-control"] == "no-store" and "access-control-allow-origin" not in h


def test_state_needs_token(box):
    assert box.req("GET", "/state", token=False)[0] == 401
    assert box.req("GET", "/state", headers={"X-Ultron-Token": "wrong"}, token=False)[0] == 401
    st, _, body = box.req("GET", "/state")
    assert st == 200 and json.loads(body) == {"state": "idle", "kill": "clear"}


def test_state_is_sanitised(box):
    box.engine.state = lambda: {"state": "<script>", "kill": "clear"}
    assert json.loads(box.req("GET", "/state")[2]) == {"state": "unknown", "kill": "unknown"}
    box.engine.state = lambda: (_ for _ in ()).throw(RuntimeError("x"))
    assert json.loads(box.req("GET", "/state")[2]) == {"state": "unknown", "kill": "unknown"}


def test_chat_roundtrip_and_engine_called_once(box):
    st, _, body = box.chat("list files")
    assert st == 200 and json.loads(body)["reply"] == "echo: list files" and box.engine.turns == ["list files"]


@pytest.mark.parametrize("kw,code", [
    ({"token": False}, 401),
    ({"headers": {"X-Ultron-Token": "nope"}, "token": False}, 401),
    ({"host": "evil.test:1"}, 421),
    ({"headers": {"Origin": "http://evil.test"}}, 403),
    ({"headers": {"Sec-Fetch-Site": "cross-site"}}, 403),
    ({"headers": {"Content-Type": "text/plain"}}, 415),
])
def test_chat_refusals_do_not_reach_the_engine(box, kw, code):
    st, _, _ = box.chat("hi", **kw)
    assert st == code and box.engine.turns == []


def test_chat_bad_bodies(box):
    h = {"Content-Type": "application/json"}
    for body in (b"not json", b"[]", b'{"text": 5}', b'{"text": ""}', b'{"text": "a", "x": 1}', b'{"text": "' + b"a" * 5000 + b'"}'):
        try:
            assert box.req("POST", "/chat", body, headers=h)[0] in (400, 413), body
        except ConnectionError:
            # the server may close an oversize upload before the client finished sending (race); still refused, checked below
            assert len(body) > 4096, body
    assert box.engine.turns == []


def test_methods_and_routes(box):
    assert box.req("PUT", "/chat", b"{}", headers={"Content-Type": "application/json"})[0] == 405
    assert box.req("DELETE", "/")[0] == 405
    assert box.req("OPTIONS", "/chat")[0] == 405
    assert box.req("POST", "/")[0] in (404, 405)
    assert box.req("GET", "/chat")[0] in (404, 405)
    for p in ("/../x", "/%2e%2e/x", "/orb.html", "/asset-pins.json", "/chat-pins.json", "/src/ultron/engine.py"):
        assert box.req("GET", p, token=False)[0] == 404, p


def test_engine_exception_is_a_500_without_details(box):
    box.engine.turn = lambda t: (_ for _ in ()).throw(RuntimeError("secret detail"))
    st, _, body = box.chat("x")
    assert st == 500 and b"secret" not in body


def test_asset_pin_mismatch_refuses_to_start(tmp_path, monkeypatch):
    import ultron.chat_server as cs
    for n in ASSETS:
        (tmp_path / n).write_bytes((UI / n).read_bytes())
    (tmp_path / "chat-pins.json").write_text((UI / "chat-pins.json").read_text())
    (tmp_path / "chat.js").write_bytes(b"x")
    monkeypatch.setattr(cs, "UI_DIR", tmp_path)
    with pytest.raises(RuntimeError):
        ChatServer(FakeEngine(), token="t" * 43).start()


def test_pins_match_files():
    pins = json.loads((UI / "chat-pins.json").read_text())
    assert set(pins) == set(ASSETS)
    for n, h in pins.items():
        assert hashlib.sha256((UI / n).read_bytes()).hexdigest() == h, n


# ---- plain-text rule on the new assets ---------------------------------------------------------------------------------
@pytest.mark.parametrize("name", ASSETS)
def test_ascii_and_no_external_url(name):
    raw = (UI / name).read_bytes()
    assert raw and all(b < 128 for b in raw)
    assert not re.search(rb"https?://|//cdn\.|@import", raw)


@pytest.mark.parametrize("pat", [r"innerHTML", r"outerHTML", r"insertAdjacentHTML", r"document\.write", r"\beval\s*\(", r"\bFunction\s*\(",
                                 r"setTimeout\s*\(\s*['\"]", r"setInterval\s*\(\s*['\"]", r"importScripts", r"XMLHttpRequest", r"WebSocket",
                                 r"localStorage", r"sessionStorage", r"document\.cookie", r"postMessage", r"DOMParser", r"createContextualFragment"])
def test_chat_js_has_no_dangerous_sink(pat):
    assert not re.search(pat, (UI / "chat.js").read_text()), pat


def test_chat_html_has_no_inline_script_style_handler_or_form():
    h = (UI / "chat.html").read_text()
    assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", h, re.I)
    assert not re.search(r"\sstyle\s*=", h, re.I) and not re.search(r"\son[a-z]+\s*=", h, re.I)
    assert not re.search(r"<(iframe|object|embed|form|base|meta[^>]+http-equiv)\b", h, re.I)


def test_chat_js_uses_textcontent_and_the_token_header():
    j = (UI / "chat.js").read_text()
    assert "textContent" in j and "X-Ultron-Token" in j and "location.hash" in j


def test_chat_server_does_not_import_the_broker_pipe_or_client():
    t = ast.parse((SRC / "chat_server.py").read_text())
    mods = {n.module for n in ast.walk(t) if isinstance(n, ast.ImportFrom) and n.module} | {a.name for n in ast.walk(t) if isinstance(n, ast.Import) for a in n.names}
    assert not any("broker" in (m or "") for m in mods), mods


def test_stop_route_needs_token_and_calls_back_only_when_given():
    hits = []
    srv = ChatServer(FakeEngine(), token="t" * 43, on_stop=lambda: hits.append(1))
    port = srv.start()
    try:
        def post(tok):
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            h = {"X-Ultron-Token": tok} if tok else {}
            c.request("POST", "/stop", headers=h)
            return c.getresponse().status
        assert post(None) == 401 and post("bad") == 401 and hits == []
        assert post("t" * 43) == 200 and hits == [1]
    finally:
        srv.stop()
    b = Box()
    try:
        assert b.req("POST", "/stop")[0] == 404
    finally:
        b.srv.stop()
