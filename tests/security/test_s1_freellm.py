"""FreeLLMAPI chat (2026-12-18). Written BEFORE the code (red). Offline: a fake router on loopback, no real key, no network.
Proves: key file fallback (env wins), key-file safety, '*' allow-list, plain chat errors with no stub fallback, language prompt, launcher switch."""
from __future__ import annotations

import http.server
import json
import threading
from pathlib import Path

import pytest

from ultron.llm_provider import OpenAICompatProvider, ProviderError

ROOT = Path(__file__).resolve().parents[2]
ENTRY = {"provider": "p", "free_endpoint": "x", "billing": "none", "free_quota": "x", "paid_fallback": "off", "data_retention": "x",
         "last_verified": "2026-12-18", "zero_cost_confirmed": True, "data_classes_allowed": ["public"], "allowed_models": ["*"]}


class Router(http.server.BaseHTTPRequestHandler):
    status, seen = 200, []

    def do_POST(self):
        type(self).seen.append(self.headers.get("Authorization"))
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        body = json.dumps({"choices": [{"message": {"content": "ok"}}], "model": "some-router-pick", "usage": {}}).encode()
        self.send_response(type(self).status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


@pytest.fixture
def router():
    Router.status, Router.seen = 200, []
    s = http.server.HTTPServer(("127.0.0.1", 0), Router)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{s.server_port}/v1"
    s.shutdown()


def prov(url, kf):
    return OpenAICompatProvider(url, "auto", "ULTRON_LLM_KEY", key_file=str(kf))


def test_key_file_is_used_when_env_unset(router, tmp_path, monkeypatch):
    monkeypatch.delenv("ULTRON_LLM_KEY", raising=False)
    kf = tmp_path / "llm.key"
    kf.write_text("filekey123\r\n")
    assert prov(router, kf).chat([{"role": "user", "content": "x"}], max_tokens=5, timeout=5).text == "ok"
    assert Router.seen == ["Bearer filekey123"]


def test_env_wins_over_key_file(router, tmp_path, monkeypatch):
    monkeypatch.setenv("ULTRON_LLM_KEY", "envkey")
    kf = tmp_path / "llm.key"
    kf.write_text("filekey")
    prov(router, kf).chat([{"role": "user", "content": "x"}], max_tokens=5, timeout=5)
    assert Router.seen == ["Bearer envkey"]


@pytest.mark.parametrize("content", [None, "", "  \n", "bad key with spaces", "k\x00y"])
def test_missing_or_bad_key_file_fails_closed_without_leaking(router, tmp_path, monkeypatch, content):
    monkeypatch.delenv("ULTRON_LLM_KEY", raising=False)
    kf = tmp_path / "llm.key"
    if content is not None:
        kf.write_text(content)
    with pytest.raises(ProviderError) as e:
        prov(router, kf).chat([{"role": "user", "content": "x"}], max_tokens=5, timeout=5)
    assert str(e.value).split(":")[0] in ("E_NO_KEY", "E_BAD_KEY") and "spaces" not in str(e.value) and Router.seen == []


@pytest.mark.parametrize("code", [401, 403])
def test_wrong_key_is_E_AUTH(router, tmp_path, monkeypatch, code):
    monkeypatch.setenv("ULTRON_LLM_KEY", "k")
    Router.status = code
    with pytest.raises(ProviderError) as e:
        prov(router, tmp_path / "none").chat([{"role": "user", "content": "x"}], max_tokens=5, timeout=5)
    assert str(e.value).startswith("E_AUTH") and not e.value.transient


def test_wildcard_allows_any_router_model_but_not_an_empty_list(tmp_path):
    from ultron.llm_gateway import LlmGateway
    from ultron.llm_guard import CostGuard, Limits
    from ultron.llm_provider import Reply
    from ultron.llm_registry import Registry

    class P:
        model, base_url = "auto", "x"

        def chat(self, messages, *, max_tokens, timeout):
            return Reply(text="hi", model="nvidia/whatever-3")
    gw = LlmGateway(P(), CostGuard(tmp_path / "g.sqlite", Limits()), Registry([ENTRY]), lambda r: None)
    assert gw.ask("t", [{"role": "user", "content": "x"}]).model == "nvidia/whatever-3"
    gw.registry = Registry([dict(ENTRY, allowed_models=[])])
    from ultron.llm_gateway import GatewayRefused
    with pytest.raises(GatewayRefused):
        gw.ask("t2", [{"role": "user", "content": "x"}])


class FakeBroker:
    def __init__(self, dec):
        self.dec = dec

    def call(self, *a):
        return self.dec


def ask_err(code):
    from ultron.models import BrokerLlmModel
    m = BrokerLlmModel(FakeBroker({"decision": "allow", "result": {"ok": False, "error": code}}), lambda: "t")
    return m.next([{"role": "user", "content": "hi"}])["text"]


@pytest.mark.parametrize("code,word", [("E_NETWORK", "reach"), ("E_AUTH", "key"), ("E_NO_KEY", "key"), ("E_TIMEOUT", "time"), ("E_LLM_TIMEOUT", "time")])
def test_chat_errors_are_plain_and_never_the_stub(code, word):
    t = ask_err(code)
    assert word in t.lower() and code in t and "stub" not in t.lower() and "list files" not in t


@pytest.mark.parametrize("code", ["E_RATE_LIMITED", "E_COOLDOWN"])
def test_rate_limit_and_cooldown_show_the_busy_message(code):
    assert ask_err(code) == "All free models are busy right now. Try again in a minute. (E_RATE_LIMIT)"


def test_provider_429_reaches_chat_as_the_busy_message_through_the_broker_error_path():
    from ultron.broker import Broker
    from ultron.llm_provider import RateLimited

    class GW:
        def ask(self, *a, **k):
            raise RateLimited(900)
    b = Broker.__new__(Broker)
    b.llm = GW()
    res = b._llm_ask_now("t", [])
    assert res == {"ok": False, "error": "E_RATE_LIMITED"}
    from ultron.models import BrokerLlmModel
    m = BrokerLlmModel(FakeBroker({"decision": "allow", "result": res}), lambda: "t")
    assert m.next([{"role": "user", "content": "hi"}])["text"].endswith("(E_RATE_LIMIT)")


def test_system_prompt_tells_the_model_to_reply_in_the_users_language():
    from ultron.models import SYSTEM_PROMPT
    assert "language" in SYSTEM_PROMPT and "Bangla" in SYSTEM_PROMPT


def test_freellm_spec_builds_the_broker_model_and_uses_the_long_timeout():
    from ultron import engine_main
    from ultron.models import BrokerLlmModel
    assert isinstance(engine_main.make_model("freellm", broker=object(), task=lambda: "t"), BrokerLlmModel)
    assert engine_main.client_for("freellm").timeout == engine_main.client_for("llm").timeout > engine_main.client_for("stub").timeout


def test_launcher_accepts_freellm_and_keeps_llm_switch():
    t = (ROOT / "scripts" / "run-ultron.ps1").read_text(encoding="utf-8")
    assert "freellm" in t.split("function Test-ModelSpec")[1].split("\n")[0] and "[switch]$Llm" in t


def test_owner_key_script_never_rewrites_the_s4_secrets_acl():
    t = (ROOT / "scripts" / "llm-key-set.ps1").read_text(encoding="utf-8")
    code = "\n".join(l for l in t.split("#>", 1)[1].splitlines() if not l.lstrip().startswith("#"))
    assert "-AsSecureString" in t and "runtime\\secrets" in t and "ultron-broker" in t
    for bad in ("Set-Acl", "SetAccessRuleProtection", "SetAccessRule", "icacls", "SetOwner"):   # the folder/file ACL comes from s4-acls.ps1 (inherit only)
        assert bad not in code, bad
    assert "AreAccessRulesProtected" in code and "Write-Host $plain" not in code and "Write-Host $key" not in code


def test_non_ascii_key_file_is_E_BAD_KEY(router, tmp_path, monkeypatch):
    monkeypatch.delenv("ULTRON_LLM_KEY", raising=False)
    kf = tmp_path / "llm.key"
    kf.write_bytes("k\u00e9y".encode("utf-8"))
    with pytest.raises(ProviderError) as e:
        prov(router, kf).chat([{"role": "user", "content": "x"}], max_tokens=5, timeout=5)
    assert str(e.value).startswith("E_BAD_KEY")


def test_router_down_is_E_NETWORK_through_the_broker_error_extraction(tmp_path, monkeypatch):
    monkeypatch.setenv("ULTRON_LLM_KEY", "k")
    import socket
    s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()   # nothing listens
    with pytest.raises(ProviderError) as e:
        prov(f"http://127.0.0.1:{port}/v1", tmp_path / "none").chat([{"role": "user", "content": "x"}], max_tokens=5, timeout=5)
    assert str(e.value).split(":")[0].split(" ")[0] == "E_NETWORK"   # the same extraction broker.py uses for llm.ask


def test_shipped_policy_points_at_freellm_and_is_owner_confirmed():
    from ultron.llm_registry import Registry
    c = json.loads((ROOT / "policy" / "llm.json").read_text())
    assert c["base_url"] == "http://127.0.0.1:31415/v1" and c["model"] == "auto:fast" and c["key_env"] == "ULTRON_LLM_KEY"
    e = Registry.load(ROOT / "policy" / "provider-registry.json").confirmed()
    assert len(e) == 1 and e[0]["free_endpoint"] == c["base_url"] and e[0]["paid_fallback"] == "off" and "*" in e[0]["allowed_models"]
    assert set(e[0]["data_classes_allowed"]) == {"public", "synthetic"} and "sk-" not in json.dumps(e)
