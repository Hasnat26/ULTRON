"""v0.2 fixes 3 + 4 and the elapsed display (2026-12-18). Written BEFORE the UI and model changes (red).
The page script runs offline in node against a fake DOM (tests\\security\\v02_ui_harness.js); the real browser look is the owner's check."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from ultron import models
from ultron.chat_server import ChatServer

ROOT = Path(__file__).resolve().parents[2]
UI = ROOT / "src" / "ultron" / "ui"
HARNESS = Path(__file__).with_name("v02_ui_harness.js")
NODE = shutil.which("node")
TOKEN = "T" * 43
BN_MIC = "\u09ae\u09be\u0987\u0995"            # মাইক
BN_LISTEN = "\u09b6\u09c1\u09a8\u099b\u09bf"   # শুনছি
BN_WRITE = "\u09b2\u09bf\u0996\u099b\u09bf"    # লিখছি
BN_THINK = "\u09ad\u09be\u09ac\u099b\u09bf"    # ভাবছি
EXPIRED = "Session expired, restart ULTRON"
OK_STATE = {"status": 200, "json": {"state": "idle", "kill": "clear"}}


def run_ui(**sc):
    if NODE is None:
        pytest.skip("node not installed")
    r = subprocess.run([NODE, str(HARNESS), str(UI), json.dumps(sc)], capture_output=True, text=True, encoding="utf-8", timeout=30)
    out = json.loads(r.stdout.strip().splitlines()[-1])
    assert "harness_error" not in out, out
    return out


# ---- static: pins, plain text, CSP-safe, original avatar ----------------------------------------------------------------------
def test_chat_page_serves_exactly_these_assets_and_not_the_orb():
    pins = json.loads((UI / "chat-pins.json").read_text())
    assert set(pins) == {"chat.html", "chat.js", "chat.css", "stt-worklet.js"}
    h = (UI / "chat.html").read_text()
    assert "orb." not in h and "<canvas" not in h


def test_no_design_asset_01_or_02_and_no_external_reference_in_the_ui():
    for p in UI.glob("*"):
        if p.suffix in (".html", ".js", ".css", ".json"):
            t = p.read_text(encoding="utf-8")
            assert not re.search(r"01-android|02-laptop|android-reference|laptop-reference|docs/design|ULTRON_Visual_Design", t, re.I), p.name
    assert not (UI / "assets").exists()


def test_avatar_has_five_states_in_css_and_a_reduced_motion_rule():
    css = (UI / "chat.css").read_text()
    for s in ("idle", "listening", "thinking", "speaking", "error"):
        assert f".av-{s}" in css, s
    assert "prefers-reduced-motion" in css
    for tok in ("#080b10", "#ff304c", "#35a5ff", "#30dca0", "#ffb547", "#e4eaf2"):   # directive section 4 palette
        assert tok in css.lower(), tok
    assert "Segoe UI" in css and "@font-face" not in css


def test_avatar_markup_is_inline_svg_without_external_or_inline_style():
    h = (UI / "chat.html").read_text()
    assert 'id="avatar"' in h and "<svg" in h
    assert not re.search(r"<image\b|<img\b|xlink:href|href=\"http", h, re.I)


def test_page_script_uses_session_storage_not_local_storage_and_clears_the_hash():
    j = (UI / "chat.js").read_text()
    assert "sessionStorage" in j and "localStorage" not in j and "replaceState" in j


def test_page_script_parses():
    if NODE is None:
        pytest.skip("node not installed")
    assert subprocess.run([NODE, "--check", str(UI / "chat.js")], capture_output=True).returncode == 0


# ---- behaviour: token, 401, kill banner ------------------------------------------------------------------------------------------
def test_hash_token_is_kept_in_session_storage_and_removed_from_the_url():
    o = run_ui(hash="#" + TOKEN, fetch={"/state": OK_STATE})
    assert o["stored"].get("ultron-token") == TOKEN and o["replaced"] == ["/"]
    assert o["fetches"][0]["url"] == "/state" and o["fetches"][0]["token"] == TOKEN


def test_reload_without_a_hash_uses_the_stored_token():
    o = run_ui(hash="", stored={"ultron-token": TOKEN}, fetch={"/state": OK_STATE})
    assert o["fetches"][0]["token"] == TOKEN and o["banner"]["cls"].split().count("hidden") == 1


def test_a_401_shows_session_expired_and_never_the_kill_banner():
    o = run_ui(hash="", stored={"ultron-token": "old"}, fetch={"/state": {"status": 401, "json": {}}})
    assert o["banner"]["text"] == EXPIRED and "KILL" not in o["banner"]["text"].upper()
    assert "hidden" not in o["banner"]["cls"].split() and "av-error" in o["avatar"]


def test_a_missing_token_is_session_expired_too():
    o = run_ui(hash="", fetch={"/state": {"status": 401, "json": {}}})
    assert o["banner"]["text"] == EXPIRED


def test_only_the_real_kill_signal_shows_the_kill_banner():
    o = run_ui(hash="#" + TOKEN, fetch={"/state": {"status": 200, "json": {"state": "killed", "kill": "active"}}})
    assert o["banner"]["text"].startswith("KILL SWITCH ACTIVE") and "av-stopped" in o["avatar"]
    o = run_ui(hash="#" + TOKEN, fetch={"/state": {"status": 200, "json": {"state": "idle", "kill": "active"}}})
    assert o["banner"]["text"].startswith("KILL SWITCH ACTIVE")


def test_an_unreachable_server_is_state_unknown_not_a_kill_claim():
    o = run_ui(hash="#" + TOKEN, fetch={})
    assert o["banner"]["text"].startswith("STATE UNKNOWN") and "KILL" not in o["banner"]["text"].upper()


def test_server_unknown_state_is_explicit_not_kill():
    o = run_ui(hash="#" + TOKEN, fetch={"/state": {"status": 200, "json": {"state": "unknown", "kill": "unknown"}}})
    assert o["banner"]["text"].startswith("STATE UNKNOWN") and "av-unknown" in o["avatar"]


# ---- behaviour: Bangla labels and avatar states -------------------------------------------------------------------------------------
def test_mic_button_and_status_are_bangla():
    o = run_ui(hash="#" + TOKEN, fetch={"/state": OK_STATE})
    assert o["mic"] == BN_MIC and "av-idle" in o["avatar"] and o["status"] and re.search(r"[\u0980-\u09ff]", o["status"])


@pytest.mark.parametrize("state,word,cls", [("thinking", BN_THINK, "av-thinking"), ("speaking", BN_WRITE, "av-speaking"), ("listening", BN_LISTEN, "av-listening")])
def test_status_text_and_avatar_follow_the_engine_state(state, word, cls):
    o = run_ui(hash="#" + TOKEN, fetch={"/state": {"status": 200, "json": {"state": state, "kill": "clear"}}})
    assert word in o["status"] and cls in o["avatar"]


def test_english_command_hints_are_kept():
    h = (UI / "chat.html").read_text()
    assert "list files" in h and "read name.txt" in h and "create name.txt with text" in h


# ---- behaviour: thinking timer, STOP, elapsed -------------------------------------------------------------------------------------------
def test_thinking_shows_elapsed_seconds_and_stop_cancels_the_request_only():
    o = run_ui(hash="#" + TOKEN, now=1000, fetch={"/state": OK_STATE, "/chat": {"pending": True}},
               actions=[{"type": "type", "text": "hello"}, {"type": "click", "id": "send"}, {"type": "now", "value": 8000}, {"type": "interval"}])
    assert BN_THINK in o["status"] and "7" in o["status"] and "av-thinking" in o["avatar"]
    chat = [f for f in o["fetches"] if f["url"] == "/chat"][0]
    assert chat["signal"] is True and chat["token"] == TOKEN
    o = run_ui(hash="#" + TOKEN, now=1000, fetch={"/state": OK_STATE, "/chat": {"pending": True}, "/stop": {"status": 200, "json": {}}},
               actions=[{"type": "type", "text": "hello"}, {"type": "click", "id": "send"}, {"type": "click", "id": "stop"}])
    assert not [f for f in o["fetches"] if f["url"] == "/stop"]           # busy: STOP cancels the wait, it does not stop the engine
    assert any("cancel" in line.lower() for line in o["log"]) and o["send"]["disabled"] is False


def test_stop_when_idle_stops_the_engine():
    o = run_ui(hash="#" + TOKEN, fetch={"/state": OK_STATE, "/stop": {"status": 200, "json": {"stopping": True}}}, actions=[{"type": "click", "id": "stop"}])
    assert [f for f in o["fetches"] if f["url"] == "/stop"]


def test_model_line_shows_elapsed_seconds():
    reply = {"reply": "hi", "steps": [], "killed": False, "model": "llama-x", "elapsed": 7.2}
    o = run_ui(hash="#" + TOKEN, fetch={"/state": OK_STATE, "/chat": {"status": 200, "json": reply}},
               actions=[{"type": "type", "text": "hello"}, {"type": "click", "id": "send"}])
    assert any(line.endswith("model: llama-x \u00b7 7.2s") for line in o["log"]), o["log"]


def test_a_chat_401_says_session_expired():
    o = run_ui(hash="#" + TOKEN, fetch={"/state": OK_STATE, "/chat": {"status": 401, "json": {}}},
               actions=[{"type": "type", "text": "hello"}, {"type": "click", "id": "send"}])
    assert any(EXPIRED in line for line in o["log"]) and o["banner"]["text"] == EXPIRED
    assert not any("killed" in line.lower() for line in o["log"])


# ---- server and model side of the elapsed display --------------------------------------------------------------------------------------------
class FakeEngine:
    def __init__(self, extra):
        self.extra = extra

    def turn(self, text):
        return {"reply": "x", "steps": [], "killed": False, "model": "m"} | self.extra

    def state(self):
        return {"state": "idle", "kill": "clear"}


def _chat(extra):
    import http.client
    srv = ChatServer(FakeEngine(extra), token=TOKEN)
    port = srv.start()
    try:
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        c.request("POST", "/chat", json.dumps({"text": "hi"}), {"Content-Type": "application/json", "X-Ultron-Token": TOKEN})
        return json.loads(c.getresponse().read())
    finally:
        srv.stop()


@pytest.mark.parametrize("raw,want", [(7.234, 7.2), (0, 0.0), (None, 0.0), ("x", 0.0), (True, 0.0), (-3, 0.0), (1e12, 9999.0), (float("nan"), 0.0)])
def test_chat_server_passes_a_clean_elapsed(raw, want):
    assert _chat({"elapsed": raw})["elapsed"] == want


def test_chat_server_without_elapsed_gives_zero():
    assert _chat({})["elapsed"] == 0.0


class Broker:
    def __init__(self, result):
        self.result = result

    def call(self, tool, args, origin, task_id):
        return {"decision": "allow", "reason_code": "OK", "result": self.result}


def _clock(monkeypatch, *vals):
    it = iter(vals)
    monkeypatch.setattr(models.time, "monotonic", lambda: next(it))


def test_timeout_text_says_how_long_it_waited(monkeypatch):
    _clock(monkeypatch, 100.0, 160.4)
    m = models.BrokerLlmModel(Broker({"ok": False, "error": "E_TIMEOUT"}), lambda: "t")
    out = m.next([{"role": "user", "content": "what is rust?"}])
    assert out["type"] == "text" and "60.4" in out["text"] and "E_TIMEOUT" in out["text"] and m.last_elapsed == 60.4


def test_busy_is_shown_as_wait_not_as_a_failure(monkeypatch):
    _clock(monkeypatch, 5.0, 5.1)
    out = models.BrokerLlmModel(Broker({"ok": False, "error": "E_LLM_BUSY"}), lambda: "t").next([{"role": "user", "content": "hello"}])
    assert "busy" in out["text"].lower() and "wait" in out["text"].lower()


def test_success_records_elapsed(monkeypatch):
    _clock(monkeypatch, 10.0, 17.2)
    m = models.BrokerLlmModel(Broker({"ok": True, "text": "hi", "model": "x"}), lambda: "t")
    assert m.next([{"role": "user", "content": "hello"}])["text"] == "hi" and m.last_elapsed == 7.2


def test_engine_reports_the_summed_model_time():
    from ultron.engine import Engine

    class M:
        last_model = "x"
        last_elapsed = 2.5

        def next(self, messages):
            return {"type": "text", "text": "ok"}

    class B:
        def call(self, *a):
            return {"decision": "allow", "reason_code": "OK", "result": {"ok": True, "names": []}}
    out = Engine(B(), M(), r"C:\x").turn("hello")
    assert out["elapsed"] == 2.5
