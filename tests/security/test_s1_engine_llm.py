"""S1 / M2: engine side of llm.ask and key isolation (2026-12-17). Written BEFORE the code (red).
The engine (ultron-agent) never sees the key: no code path in agent-side modules reads the environment, the launcher refuses to start with
the key in its own environment and removes it before the engine is started, and the engine process refuses to start if the key is present."""
from __future__ import annotations

import ast
import json
from pathlib import Path

import pytest
from conftest import request

from ultron.engine import Engine
from ultron.llm_gateway import LlmGateway
from ultron.llm_guard import CostGuard, Limits
from ultron.llm_provider import Reply
from ultron.llm_registry import Registry

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src" / "ultron"
ENTRY = {"provider": "p", "free_endpoint": "x", "billing": "none", "free_quota": "x", "paid_fallback": "off", "data_retention": "x",
         "last_verified": "2026-12-17", "zero_cost_confirmed": True, "data_classes_allowed": ["public"], "allowed_models": ["m-free"]}


class Prov:
    model = "auto"

    def __init__(self):
        self.calls = []

    def chat(self, messages, *, max_tokens, timeout):
        self.calls.append(messages)
        return Reply(text="hi from model", model="m-free")


class InProc:
    """Stands in for the pipe client: every call still goes through Broker.handle (the broker decides)."""

    def __init__(self, broker):
        self.b = broker

    def call(self, tool, args, origin, task_id):
        return self.b.handle(request(tool, args, origin) | {"task_id": task_id})


@pytest.fixture
def eng(sandbox, tmp_path):
    from ultron.models import BrokerLlmModel
    p = tmp_path / "reg.json"
    p.write_text(json.dumps([ENTRY]))
    b = sandbox.broker
    b.llm = LlmGateway(Prov(), CostGuard(tmp_path / "g.sqlite", Limits(), clock=lambda: 1000.0), Registry.load(p),
                       lambda r: b.append_audit(r) or (_ for _ in ()).throw(RuntimeError()))
    cli = InProc(b)
    e = Engine(cli, BrokerLlmModel(cli, lambda: e.task_id), str(sandbox.workspace))
    e.b = b
    return e


def test_chat_turn_gets_a_real_answer_and_the_model_name(eng):
    out = eng.turn("hello there")
    assert out["reply"] == "hi from model" and out["model"] == "m-free" and out["killed"] is False
    assert len(eng.b.llm.provider.calls) == 1


def test_each_turn_uses_a_fresh_broker_issued_id(eng):
    eng.turn("one")
    first = eng.task_id
    eng.turn("two")
    assert eng.task_id != first and len(eng.task_id) == 32


def test_denied_call_gives_a_plain_refusal_and_no_model(eng):
    eng.b.llm.registry = Registry([dict(ENTRY, zero_cost_confirmed=False)])
    out = eng.turn("hello")
    assert "E_LLM_NOT_CONFIRMED" in out["reply"] and not out.get("model") and eng.b.llm.provider.calls == []


def test_stub_turn_reports_no_model(sandbox):
    from ultron.models import StubModel
    out = Engine(InProc(sandbox.broker), StubModel(), str(sandbox.workspace)).turn("list files")
    assert not out.get("model")


AGENT_SIDE = ["engine.py", "models.py", "chat_server.py", "engine_main.py", "broker_client.py", "gateway.py"]


@pytest.mark.parametrize("name", AGENT_SIDE)
def test_agent_side_modules_never_read_the_environment_or_the_key(name):
    src = (SRC / name).read_text(encoding="utf-8")
    assert "ULTRON_LLM_KEY" not in src
    for n in ast.walk(ast.parse(src)):
        assert not (isinstance(n, ast.Attribute) and n.attr in ("environ", "getenv", "environb")), f"{name}:{n.lineno}"


def test_engine_process_refuses_to_start_when_the_key_is_in_its_environment(monkeypatch):
    from ultron import engine_main
    monkeypatch.setenv("ULTRON_LLM_KEY", "sk-x")
    assert engine_main.main("t" * 40, "stub") == 2


def test_clean_reply_carries_a_capped_model_name_and_the_ui_uses_textcontent():
    from ultron.chat_server import _clean_reply
    assert _clean_reply({"reply": "x", "model": "m" * 500})["model"] == "m" * 120
    assert _clean_reply({"reply": "x"})["model"] == ""
    js = (SRC / "ui" / "chat.js").read_text(encoding="utf-8")
    assert "d.model" in js and "innerHTML" not in js


def test_launcher_keeps_the_key_away_from_the_engine():
    t = (ROOT / "scripts" / "run-ultron.ps1").read_text(encoding="utf-8")
    assert "ULTRON_LLM_KEY" in t and "[switch]$Llm" in t
    assert "Test-Path Env:\\ULTRON_LLM_KEY" in t                         # refuses to start with the key already in its environment
    remove = t.index("Remove-Item Env:\\ULTRON_LLM_KEY -ErrorAction SilentlyContinue")
    assert t.index("$brokerProc = Start-Bg") < remove < t.index("$sttProc = $r.Proc") < t.index("$engineProc = Start-Bg")
    assert "llm" in t.split("function Test-ModelSpec")[1].split("\n")[0]


def test_model_spec_llm_is_accepted_by_the_engine():
    from ultron.engine_main import make_model
    from ultron.models import BrokerLlmModel
    assert isinstance(make_model("llm", broker=object(), task=lambda: "t"), BrokerLlmModel)


def test_broker_service_builds_the_gateway_only_when_configured(tmp_path):
    from ultron import broker_service as s
    pol, st = tmp_path / "policy", tmp_path / "state"
    pol.mkdir(); st.mkdir()
    (pol / "llm.json").write_text(json.dumps({"base_url": "", "model": "auto", "key_env": "ULTRON_LLM_KEY", "limits": {}}))
    (pol / "provider-registry.json").write_text(json.dumps([ENTRY]))
    assert s.build_llm(pol, st, lambda r: None) is None            # empty base_url = off
    (pol / "llm.json").write_text(json.dumps({"base_url": "http://127.0.0.1:1/v1", "model": "auto", "key_env": "ULTRON_LLM_KEY", "limits": {}}))
    assert s.build_llm(pol, st, lambda r: None).registry.confirmed()
    (pol / "provider-registry.json").write_text("not json")
    assert s.build_llm(pol, st, lambda r: None) is None            # unreadable registry: off, fail closed


def test_provider_timeout_fits_inside_the_engine_call_timeout():
    # v0.2: ONE budget (retries share it), so the provider budget < broker wait (+10) < engine client ceiling (330 >= 300 max + 10)
    from ultron import engine_main
    from ultron.llm_guard import Limits
    lim = Limits()
    cli = engine_main.client_for("llm")
    assert lim.provider_timeout + 10 < cli.timeout and engine_main.client_for("stub").timeout < cli.timeout
