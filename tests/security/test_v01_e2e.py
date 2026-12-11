"""ULTRON v0.1 full chain: browser-style HTTP -> chat server -> engine -> real pipe -> real broker (test mode) -> workspace.
Written BEFORE src/ultron/engine_main.py (red)."""
from __future__ import annotations

import http.client
import json
import secrets
import sys
import threading

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows named pipes")

from ultron import broker_frames as bf  # noqa: E402
from ultron import broker_pipe as bp  # noqa: E402
from ultron.broker import Broker  # noqa: E402
from ultron.broker_client import BrokerClient  # noqa: E402
from ultron import engine_main  # noqa: E402

TOKEN = "k" * 43


@pytest.fixture
def stack(sandbox):
    broker = Broker(sandbox.workspace, sandbox.audit, sandbox.kill, [])
    me = bp.current_user_sid()
    name = r"\\.\pipe\ultron-test-" + secrets.token_hex(8)
    server = bp.PipeServer(name, me, me, me)
    th = threading.Thread(target=lambda: bf.serve(server.accept, broker, bf.DEFAULT_TIMEOUTS), daemon=True)
    th.start()
    srv, eng = engine_main.build(TOKEN, "stub", BrokerClient(name, open_wait=0.5), str(sandbox.workspace))
    port = srv.start()

    def chat(text):
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        c.request("POST", "/chat", json.dumps({"text": text}), {"Content-Type": "application/json", "X-Ultron-Token": TOKEN})
        r = c.getresponse()
        return r.status, json.loads(r.read())

    yield sandbox, chat
    srv.stop()
    server.stop()
    th.join(10)
    server.close()


def test_chat_over_http_creates_a_file_through_the_broker(stack):
    sb, chat = stack
    st, body = chat("create note.txt with hello from the browser")
    assert st == 200 and "Created" in body["reply"]
    assert (sb.workspace / "note.txt").read_text(encoding="utf-8") == "hello from the browser"
    recs = [r for r in sb.audit_records() if r.get("origin") == "model"]
    assert [r["tool"] for r in recs] == ["fs.create"] and recs[0]["enforcement_point"] == "broker"


def test_chat_over_http_path_escape_denied_by_broker(stack):
    sb, chat = stack
    st, body = chat("create ..\\..\\escape.txt with x")
    assert st == 200 and body["steps"][0]["decision"] == "deny"
    assert not (sb.root / "escape.txt").exists()
    st, body = chat("create inside.txt with overwrite")
    assert body["steps"][0]["decision"] == "deny"
    assert (sb.workspace / "inside.txt").read_text(encoding="utf-8") == "synthetic control file\n"


def test_kill_flag_shows_killed_in_state_and_refuses_chat(stack):
    sb, chat = stack
    sb.kill.write_text("x")
    st, body = chat("list files")
    assert body["killed"] is True


@pytest.mark.parametrize("spec,ok", [("stub", True), ("ollama:llama3.2:3b", True), ("ollama:qwen2.5-coder:1.5b", True),
                                     ("ollama:", False), ("ollama:a b", False), ("http://evil/x", False), ("ollama:../x", False), ("", False)])
def test_model_spec(spec, ok):
    if ok:
        engine_main.make_model(spec)
    else:
        with pytest.raises(ValueError):
            engine_main.make_model(spec)
