"""v0.5 (2026-12-18): per-turn timing (numbers only, never text) in the audit log and the reply, the slow-model line driven by /state on chat
turns only, and mic timing. Written BEFORE the code (red)."""
from __future__ import annotations

import json
import socket
import threading
import time
from pathlib import Path

import pytest
from test_m2_llm import MSG, FakeProvider, mk, reg  # noqa: F401  (reg is a fixture)
from test_s1_engine_llm import eng  # noqa: F401  (fixture: a real Engine over the real Broker and gateway)

from ultron import models
from ultron.chat_server import _clean_reply, clean_state
from ultron.engine import Engine
from ultron.llm_guard import Limits
from ultron.llm_provider import OpenAICompatProvider, ProviderError, Reply

ROOT = Path(__file__).resolve().parents[2]
UI = ROOT / "src" / "ultron" / "ui"


# ---- router first byte ---------------------------------------------------------------------------------------------------------
def test_the_reply_carries_the_time_to_the_first_response_byte(monkeypatch):
    body = json.dumps({"model": "m-free", "choices": [{"message": {"content": "hi"}}], "usage": {"prompt_tokens": 3, "completion_tokens": 2}}).encode()
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)

    def run():
        c, _ = srv.accept()
        c.recv(65536)
        time.sleep(0.3)   # the router thinks for 0.3 s, then answers at once
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nContent-Type: application/json\r\n\r\n" % len(body) + body)
        c.shutdown(socket.SHUT_WR)   # not close(): an unread request body would turn close into a reset
        while c.recv(65536):
            pass
        c.close()
    threading.Thread(target=run, daemon=True).start()
    monkeypatch.setenv("ULTRON_LLM_KEY", "sk-test-123")
    r = OpenAICompatProvider(f"http://127.0.0.1:{srv.getsockname()[1]}/v1").chat(MSG, max_tokens=5, timeout=5)
    assert isinstance(r.ttfb_ms, int) and 200 <= r.ttfb_ms < 5000
    srv.close()


def test_the_audit_done_record_has_ttfb_tokens_model_and_no_text(tmp_path, reg):  # noqa: F811
    class P(FakeProvider):
        def chat(self, messages, *, max_tokens, timeout):
            return Reply(text="secret answer", model="fake-model-x", tokens_in=7, tokens_out=9, ttfb_ms=123)
    gw, _, recs = mk(tmp_path, reg, provider=P())
    r = gw.ask("t1", [{"role": "user", "content": "secret prompt"}], chat=True)
    d = [x for x in recs if x["phase"] == "done"][0]
    assert (d["ttfb_ms"], d["tokens_in"], d["tokens_out"], d["model"]) == (123, 7, 9, "fake-model-x") and r.retries == 0
    assert "secret" not in json.dumps(recs)


def test_the_reply_knows_how_many_retries_it_took(tmp_path, reg):  # noqa: F811
    gw, _, _ = mk(tmp_path, reg, provider=FakeProvider([ProviderError("E_TIMEOUT: total time limit")]),
                  limits=Limits(attempt_timeout=20, provider_timeout=40, max_retries=1))
    assert gw.ask("t1", MSG, chat=True).retries == 1


# ---- broker -> model -> engine -> server -----------------------------------------------------------------------------------
def test_model_keeps_clean_usage_numbers_from_the_broker():
    class B:
        def call(self, *a):
            return {"decision": "allow", "result": {"ok": True, "text": "hi", "model": "m", "tin": 12, "tout": "x", "ttfb_ms": -5, "retries": 1}}
    m = models.BrokerLlmModel(B(), lambda: "t")
    m.next([{"role": "user", "content": "hello there"}])
    assert m.last_usage == {"tin": 12, "tout": 0, "ttfb_ms": 0, "retries": 1}


def test_engine_reply_has_a_timing_dict_of_numbers(eng):  # noqa: F811
    r = eng.turn("what is a motor?")
    t = r["timing"]
    assert set(t) == {"engine_ms", "llm_ms", "router_ms", "tin", "tout", "retries"} and all(isinstance(v, int) and v >= 0 for v in t.values())
    assert t["engine_ms"] >= t["llm_ms"]


def test_server_cleans_timing_and_adds_its_own():
    out = _clean_reply({"reply": "x", "steps": [], "timing": {"engine_ms": 1500, "llm_ms": 1200, "router_ms": 1100, "tin": 70, "tout": 150, "retries": 0, "evil": "<b>"}})
    assert out["timing"] == {"engine_ms": 1500, "llm_ms": 1200, "router_ms": 1100, "tin": 70, "tout": 150, "retries": 0}
    for bad in (None, "x", {"engine_ms": "9", "llm_ms": -1, "router_ms": float("nan"), "tin": True, "tout": 10**15, "retries": None}):
        t = _clean_reply({"reply": "x", "steps": [], "timing": bad})["timing"]
        assert set(t) == {"engine_ms", "llm_ms", "router_ms", "tin", "tout", "retries"} and all(isinstance(v, int) and 0 <= v <= 10**9 for v in t.values())
    assert _clean_reply({"reply": "x", "steps": []})["timing"]["engine_ms"] == 0


# ---- slow-model line: chat turns only, from /state ---------------------------------------------------------------------------------
class _M:
    needs_task = False
    last_elapsed, last_model = 0.0, ""

    def __init__(self, chat):
        self.chat_turn = chat

    def next(self, messages):
        return {"type": "text", "text": "x"}


def _thinking(chat, waited):
    e = Engine(None, _M(chat), "C:\\w")
    e._state, e._wait_start = "thinking", time.monotonic() - waited
    return e.state()


def test_state_flags_slow_only_for_a_chat_turn_after_20_seconds():
    assert _thinking(True, 25).get("slow") is True
    assert "slow" not in _thinking(True, 5)
    assert "slow" not in _thinking(False, 60)   # a tool turn is never retried, so it never shows the line
    assert "slow" not in Engine(None, _M(True), "C:\\w").state()   # idle


def test_clean_state_passes_slow_only_when_true_and_rejects_junk():
    assert clean_state({"state": "thinking", "kill": "clear", "slow": True}) == {"state": "thinking", "kill": "clear", "slow": True}
    assert clean_state({"state": "idle", "kill": "clear"}) == {"state": "idle", "kill": "clear"}
    for bad in ("yes", 1, None, False):
        assert clean_state({"state": "thinking", "kill": "clear", "slow": bad}) == {"state": "unknown", "kill": "unknown"}


def test_a_chat_turn_marks_the_model_and_a_tool_turn_does_not():
    class B:
        def call(self, *a):
            return {"decision": "allow", "result": {"ok": True, "text": "hi", "model": "m"}}
    m = models.BrokerLlmModel(B(), lambda: "t")
    m.next([{"role": "user", "content": "how are you?"}])
    assert m.chat_turn is True
    m.next([{"role": "user", "content": "x"}, {"role": "tool", "tool": "fs.list", "args": {"path": "."}, "data": "d"}])
    assert m.chat_turn is False


def test_the_page_uses_the_server_slow_flag_not_a_20_second_timer():
    js = (UI / "chat.js").read_text(encoding="utf-8")
    assert "Slow model, trying another..." in js and "srv.slow" in js and "secs() >= 20" not in js


# ---- mic timing ---------------------------------------------------------------------------------------------------------------
def test_stt_reply_carries_server_ms(tmp_path):
    from test_c2_stt import OCT, PCM, TOK, FakeEngine, _req
    from ultron.chat_server import ChatServer
    from ultron.stt.client import SttClient
    from ultron.stt.service import SttService
    svc = SttService(lambda pcm: {"text": "hi", "language": "bn"}, token="s" * 43)
    sport = svc.start()
    srv = ChatServer(FakeEngine(), token=TOK, stt=SttClient(sport, "s" * 43))
    port = srv.start()
    try:
        st, body = _req(port, "POST", "/stt", PCM, OCT)
        d = json.loads(body)
        assert st == 200 and d["text"] == "hi" and isinstance(d["server_ms"], int) and 0 <= d["server_ms"] < 10000
    finally:
        srv.stop()
        svc.stop()


def test_the_page_times_the_mic_steps():
    js = (UI / "chat.js").read_text(encoding="utf-8")
    assert "server_ms" in js and "upload+transcribe" in js and "prepare" in js


def test_the_engine_slow_constant_matches_the_policy_attempt_timeout():
    from ultron import engine, llm_gateway
    assert engine.SLOW_AFTER_SECONDS == json.loads((ROOT / "policy" / "llm.json").read_text())["timeout_seconds"] == llm_gateway.DEFAULT_TIMEOUT_SECONDS
