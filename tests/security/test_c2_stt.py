"""Blueprint C2 voice input (Bangla STT), written BEFORE the code exists (red). Offline: fake engine, no model, no network, no numpy.
A pass = the SERVER refused (status from chat_server / stt service), never the browser or the model."""
from __future__ import annotations

import http.client
import json
import re
import subprocess
import sys
import types
from pathlib import Path

import pytest

from ultron.chat_server import ChatServer

ROOT = Path(__file__).resolve().parents[2]
UI = ROOT / "src" / "ultron" / "ui"
STT = ROOT / "src" / "ultron" / "stt"
TOK = "t" * 43
PCM = b"\x01\x00" * 1600   # 0.1 s of 16 kHz mono int16
HEADER = "Adapted from RealtimeSTT a0ecb7b, Apache-2.0, modified by ULTRON"


def _req(port, method, path, body=None, headers=None, host=None, token=TOK):
    h = dict(headers or {})
    if token:
        h.setdefault("X-Ultron-Token", token)
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        c.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        c.putheader("Host", host or f"127.0.0.1:{port}")
        if body is not None:
            c.putheader("Content-Length", str(len(body)))
        for k, v in h.items():
            c.putheader(k, v)
        c.endheaders(body)
        r = c.getresponse()
        return r.status, r.read()
    finally:
        c.close()


class FakeEngine:
    def __init__(self):
        self.turns = []

    def turn(self, text):
        self.turns.append(text)
        return {"reply": "x", "steps": [], "killed": False}

    def state(self):
        return {"state": "idle", "kill": "clear"}


@pytest.fixture
def stt_service():
    from ultron.stt.service import SttService
    calls = []

    def fake(pcm: bytes) -> str:
        calls.append(pcm)
        return {"text": "আমি ভালো আছি", "language": "bn"}

    svc = SttService(fake, token="s" * 43)
    port = svc.start()
    yield svc, port, calls
    svc.stop()


@pytest.fixture
def chat(stt_service):
    from ultron.stt.client import SttClient
    _, sport, _ = stt_service
    eng = FakeEngine()
    srv = ChatServer(eng, token=TOK, stt=SttClient(sport, "s" * 43))
    port = srv.start()
    yield srv, port, eng
    srv.stop()


OCT = {"Content-Type": "application/octet-stream"}


# ---- chat server /stt: browser-facing gate ---------------------------------------------------------------------------------------------------------------
def test_stt_ok_returns_text_and_never_calls_engine_turn(chat, stt_service):
    _, port, eng = chat
    _, _, calls = stt_service
    st, body = _req(port, "POST", "/stt", PCM, OCT)
    assert st == 200 and {k: v for k, v in json.loads(body).items() if k != "server_ms"} == {"text": "আমি ভালো আছি", "language": "bn", "duration": 0.1}
    assert calls == [PCM] and eng.turns == []   # transcript never becomes a chat turn


@pytest.mark.parametrize("kw,code", [
    (dict(token=None), 401),
    (dict(token="x" * 43), 401),
    (dict(host="evil.example:80"), 421),
    (dict(headers={"Origin": "http://evil.example", **OCT}), 403),
    (dict(headers={"Sec-Fetch-Site": "cross-site", **OCT}), 403),
    (dict(headers={"Content-Type": "application/json"}), 415),
])
def test_stt_gate_refusals(chat, stt_service, kw, code):
    _, port, _ = chat
    _, _, calls = stt_service
    kw.setdefault("headers", OCT)
    assert _req(port, "POST", "/stt", PCM, **kw)[0] == code
    assert calls == []


def test_stt_body_rules(chat, stt_service):
    _, port, _ = chat
    _, _, calls = stt_service
    assert _req(port, "POST", "/stt", b"", OCT)[0] == 400
    assert _req(port, "POST", "/stt", PCM + b"\x00", OCT)[0] == 400   # odd byte count is not int16
    assert _req(port, "POST", "/stt", b"\x00\x00" * (16000 * 60 + 1), OCT)[0] == 413   # > 60 s
    assert calls == []


def test_stt_methods_and_chat_limit_unchanged(chat):
    _, port, _ = chat
    assert _req(port, "GET", "/stt")[0] == 405
    big = json.dumps({"text": "a" * 2000}).encode() + b" " * 3000
    assert _req(port, "POST", "/chat", big, {"Content-Type": "application/json"})[0] == 413   # MAX_BODY 4096 still holds for /chat


def test_stt_unavailable_is_503_not_a_crash():
    srv = ChatServer(FakeEngine(), token=TOK)   # no stt given
    port = srv.start()
    try:
        assert _req(port, "POST", "/stt", PCM, OCT)[0] == 503
    finally:
        srv.stop()


def test_stt_backend_failure_is_500_without_detail(chat, stt_service):
    svc, _, _ = stt_service
    svc.transcribe = lambda pcm: (_ for _ in ()).throw(RuntimeError("secret path D:\\x"))
    _, port, _ = chat
    st, body = _req(port, "POST", "/stt", PCM, OCT)
    assert st == 500 and b"secret" not in body


# ---- stt service itself ---------------------------------------------------------------------------------------------------------------------------------------
def test_service_binds_loopback_only(stt_service):
    svc, _, _ = stt_service
    assert svc.bound_host == "127.0.0.1" and svc._httpd.server_address[0] == "127.0.0.1"


@pytest.mark.parametrize("kw,code", [(dict(token=None), 401), (dict(token="x" * 43), 401), (dict(host="evil.example:1"), 421)])
def test_service_gate(stt_service, kw, code):
    _, port, calls = stt_service
    assert _req(port, "POST", "/transcribe", PCM, OCT, **kw)[0] == code
    assert calls == []


# ---- adapted engine ---------------------------------------------------------------------------------------------------------------------------------------------
def test_engine_is_cpu_int8_bn_and_offline(monkeypatch, tmp_path):
    seen = {}

    class Seg:
        text = " হ্যালো "

    class WM:
        def __init__(self, **kw):
            seen["init"] = kw

        def transcribe(self, audio, **kw):
            seen["tr"] = kw
            return [Seg()], types.SimpleNamespace(language="bn", language_probability=0.9)

    fake = types.ModuleType("faster_whisper")
    fake.WhisperModel = WM
    fake.BatchedInferencePipeline = object
    monkeypatch.setitem(sys.modules, "faster_whisper", fake)
    from ultron.stt import faster_whisper_engine as fw
    eng = fw.make_engine(str(tmp_path))
    r = eng.transcribe([0.0] * 1600, language="bn")
    assert seen["init"]["device"] == "cpu" and seen["init"]["compute_type"] == "int8"
    assert seen["init"]["model_size_or_path"] == str(tmp_path) and seen["init"].get("local_files_only") is True
    assert seen["tr"]["language"] == "bn" and r.text == "হ্যালো"
    assert seen["tr"]["beam_size"] == 1   # speed: greedy decode
    assert eng.load_seconds >= 0


def test_make_engine_refuses_missing_model_dir(tmp_path):
    from ultron.stt import faster_whisper_engine as fw
    with pytest.raises(Exception):
        fw.make_engine(str(tmp_path / "nope"))   # never falls back to a download


# ---- provenance, vendor untouched, UI rules -------------------------------------------------------------------------------------------------------------
def test_adapted_files_carry_header_and_vendor_is_unmodified():
    for n in ("engine_base.py", "faster_whisper_engine.py"):
        assert HEADER in (STT / n).read_text(encoding="utf-8")[:400]
    out = subprocess.run(["git", "status", "--porcelain", "--", "vendor"], cwd=ROOT, capture_output=True, text=True, check=True).stdout
    assert out.strip() == ""


def test_ui_audio_rules():
    js = (UI / "chat.js").read_text(encoding="utf-8")
    assert "createScriptProcessor" not in js and "WebSocket" not in js
    assert "audioWorklet" in js and "/stt" in js
    assert len(re.findall(r"submit\(", js)) == 2   # definition + Enter key only: the transcript path never auto-sends
    w = (UI / "stt-worklet.js").read_text(encoding="utf-8")
    assert "registerProcessor" in w and "ScriptProcessor" not in w
    assert 'id="mic"' in (UI / "chat.html").read_text(encoding="utf-8")


def test_worklet_is_served_and_pinned():
    srv = ChatServer(FakeEngine(), token=TOK)
    port = srv.start()
    try:
        st, body = _req(port, "GET", "/stt-worklet.js", token=None)
        assert st == 200 and b"registerProcessor" in body
    finally:
        srv.stop()


# ---- added 2026-12-17: M1 acceptance guards (egress, no audio kept, mic never sends, busy, oversize) --------------------------------------------------
def test_service_makes_no_outbound_connection(stt_service, monkeypatch):
    """Every connect() made while a request is served must target 127.0.0.1 (the service never dials out)."""
    import socket
    seen = []
    real = socket.socket.connect

    def spy(self, addr):
        seen.append(addr)
        return real(self, addr)
    monkeypatch.setattr(socket.socket, "connect", spy)
    _, port, _ = stt_service
    assert _req(port, "POST", "/transcribe", PCM, OCT, token="s" * 43)[0] == 200
    assert seen and all(a[0] == "127.0.0.1" for a in seen)


def test_stt_package_has_no_network_client_and_keeps_no_audio():
    banned = re.compile(r"^\s*(import|from)\s+(urllib|requests|httpx|ssl|ftplib|smtplib|aiohttp|huggingface_hub|http\.client|tempfile|wave)\b", re.M)
    for n in ("service.py", "faster_whisper_engine.py", "engine_base.py"):
        t = (STT / n).read_text(encoding="utf-8")
        assert not banned.search(t), n
        assert not re.search(r"open\([^)]*[\"'][wa]b?\+?[\"']", t), n   # no file is ever opened for writing
    assert 'HF_HUB_OFFLINE' in (STT / "service.py").read_text(encoding="utf-8")


def test_service_rejects_oversize_and_odd_and_empty(stt_service):
    _, port, calls = stt_service
    assert _req(port, "POST", "/transcribe", b"\x00\x00" * (16000 * 60 + 1), OCT, token="s" * 43)[0] == 413
    assert _req(port, "POST", "/transcribe", PCM + b"\x00", OCT, token="s" * 43)[0] == 400
    assert _req(port, "POST", "/transcribe", b"", OCT, token="s" * 43)[0] == 400
    assert _req(port, "POST", "/transcribe", PCM, {"Content-Type": "application/json"}, token="s" * 43)[0] == 415
    assert calls == []


def test_service_is_one_at_a_time(stt_service):
    svc, port, _ = stt_service
    assert svc._busy.acquire(blocking=False)
    try:
        assert _req(port, "POST", "/transcribe", PCM, OCT, token="s" * 43)[0] == 429
    finally:
        svc._busy.release()


def test_mic_path_never_sends_or_calls_chat():
    js = (UI / "chat.js").read_text(encoding="utf-8")
    mic_src = "".join(re.findall(r"function (?:mic|rec|stopRec)\w*\(.*?\n  \}\n", js, re.S))
    assert mic_src and "submit" not in mic_src and "/chat" not in mic_src and "send.click" not in mic_src and ".click()" not in js and not re.search(r"requestSubmit|dispatchEvent|form\.submit", js)
    assert "msg.value" in mic_src   # the transcript lands in the editable box


def test_engine_main_wires_stt_only_when_port_and_token_are_valid(tmp_path):
    from ultron import engine_main
    ws = str(tmp_path)
    assert engine_main.build("t" * 43, "stub", workspace=ws)[0].stt is None
    assert engine_main.build("t" * 43, "stub", workspace=ws, stt_port=5555, stt_token="short")[0].stt is None   # token too short: off
    assert engine_main.build("t" * 43, "stub", workspace=ws, stt_port=0, stt_token="s" * 43)[0].stt is None
    c = engine_main.build("t" * 43, "stub", workspace=ws, stt_port=5555, stt_token="s" * 43)[0].stt
    assert c is not None and c.port == 5555


def test_service_main_accepts_token_with_bom_and_serves_fake():
    import subprocess
    code = "import sys;sys.path.insert(0,r'%s');from ultron.stt.service import main;sys.exit(main(fake=True))" % (ROOT / "src")
    p = subprocess.Popen([sys.executable, "-I", "-c", code], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        p.stdin.write(b"\xef\xbb\xbf" + b"k" * 43 + b"\r\n")
        p.stdin.flush()
        line = p.stdout.readline().decode()
        m = re.match(r"ULTRON-STT READY port=(\d+)\s*$", line)
        assert m and "k" * 43 not in line
        st, body = _req(int(m.group(1)), "POST", "/transcribe", PCM, OCT, token="k" * 43)
        assert st == 200 and json.loads(body)["text"] == "fake transcript"
    finally:
        p.kill()


def test_busy_service_is_429_not_500(chat, stt_service):
    svc, _, _ = stt_service
    _, port, _ = chat
    assert svc._busy.acquire(blocking=False)
    try:
        st, body = _req(port, "POST", "/stt", PCM, OCT)
    finally:
        svc._busy.release()
    assert st == 429 and json.loads(body) == {"error": "stt_busy"}


def test_ui_mic_failure_paths_release_the_mic():
    js = (UI / "chat.js").read_text(encoding="utf-8")
    assert "mic.disabled = true;\n    navigator.mediaDevices.getUserMedia" in js   # no second capture while one is starting
    assert re.search(r"getTracks\(\)\.forEach\(function \(t\) \{ t\.stop\(\); \}\);\n          if \(ctx\) \{ ctx\.close", js)   # AudioContext failure stops the tracks


# ---- language: forced Bangla by default, configurable (owner hands-on: bn was detected as hi) ------------------------------------------------------------
def test_stt_language_default_bn_and_configurable():
    from ultron.stt.service import stt_language
    assert stt_language({}) == "bn"
    assert stt_language({"ULTRON_STT_LANGUAGE": "en"}) == "en"
    assert stt_language({"ULTRON_STT_LANGUAGE": " EN "}) == "en"
    assert stt_language({"ULTRON_STT_LANGUAGE": "auto"}) is None   # explicit opt-in to detection
    assert stt_language({"ULTRON_STT_LANGUAGE": "../x"}) == "bn"   # junk never reaches the model


def test_make_transcribe_passes_language_to_engine():
    from ultron.stt.service import make_transcribe
    np = pytest.importorskip("numpy")   # numpy is not in .venv (pre-existing env gap, unrelated to v0.2)
    seen = {}

    class Eng:
        def transcribe(self, audio, language=None):
            seen["lang"] = language
            from ultron.stt.engine_base import TranscriptionInfo, TranscriptionResult
            return TranscriptionResult(text="x", info=TranscriptionInfo(language=language, language_probability=1.0))

    out = make_transcribe(Eng(), np, "bn")(b"\x00\x00" * 160)
    assert seen["lang"] == "bn" and out["language"] == "bn"


def test_stt_logs_timing_per_request_without_text(capsys):
    from ultron.stt.service import SttService
    svc = SttService(lambda pcm: {"text": "গোপন কথা", "language": "bn"}, token="s" * 43)
    svc.model_load_s = 1.5
    port = svc.start()
    try:
        assert _req(port, "POST", "/transcribe", PCM, OCT, token="s" * 43)[0] == 200
    finally:
        svc.stop()
    err = capsys.readouterr().err
    assert re.search(r"audio_s=0\.1 transcribe_s=\d+\.\d+ model_load_s=1\.5", err) and "গোপন" not in err
