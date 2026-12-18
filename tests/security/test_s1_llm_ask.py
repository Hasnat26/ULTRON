"""S1 / M2 integration (2026-12-17 owner decision): model calls only through the Tool Broker (task.open -> llm.ask).
Written BEFORE the code (red). A pass = the BROKER or the guard denied; the fake provider records every call that got through."""
from __future__ import annotations

import json
import re

import pytest
from conftest import request

from ultron.broker import Broker
from ultron.llm_gateway import LlmGateway
from ultron.llm_guard import CostGuard, Limits
from ultron.llm_provider import Reply
from ultron.llm_registry import Registry

ENTRY = {"provider": "p", "free_endpoint": "x", "billing": "none", "free_quota": "x", "paid_fallback": "off", "data_retention": "x",
         "last_verified": "2026-12-17", "zero_cost_confirmed": True, "data_classes_allowed": ["public"], "allowed_models": ["m-free"]}
MSGS = [{"role": "user", "content": "PROMPT-CANARY hello"}]


class Prov:
    model = "auto"

    def __init__(self):
        self.calls = []

    def chat(self, messages, *, max_tokens, timeout):
        self.calls.append(messages)
        return Reply(text="REPLY-CANARY", model="m-free", tokens_in=2, tokens_out=3)


@pytest.fixture
def bk(sandbox, tmp_path):
    p = tmp_path / "reg.json"
    p.write_text(json.dumps([ENTRY]))
    b = sandbox.broker
    prov = Prov()

    def audit(rec):
        if not b.append_audit(rec):
            raise RuntimeError("audit")
    b.llm = LlmGateway(prov, CostGuard(tmp_path / "g.sqlite", Limits(repeat_max=99), clock=lambda: 1000.0), Registry.load(p), audit)
    b.prov = prov
    return b


def open_task(b, origin="user"):
    r = b.handle(request("task.open", {}, origin) | {"task_id": "new"})
    return r


def ask(b, tid, msgs=MSGS, origin="user"):
    return b.handle(request("llm.ask", {"messages": msgs, "chat": True}, origin) | {"task_id": tid})


def test_invented_task_id_is_denied_and_the_provider_is_never_called(bk):
    r = ask(bk, "chat-invented")
    assert r["decision"] == "deny" and r["reason_code"] == "E_TASK_UNKNOWN" and bk.prov.calls == []


def test_task_open_needs_literal_new_and_returns_an_opaque_id(bk):
    bad = bk.handle(request("task.open", {}))   # envelope task_id is "task-g0"
    assert bad["decision"] == "deny" and bad["reason_code"] == "E_SCHEMA_INVALID"
    r = open_task(bk)
    tid = r["result"]["task_id"]
    assert r["decision"] == "allow" and re.fullmatch(r"[0-9a-f]{32}", tid)
    assert open_task(bk)["result"]["task_id"] != tid


def test_ask_with_an_issued_id_answers_and_names_the_model(bk):
    tid = open_task(bk)["result"]["task_id"]
    r = ask(bk, tid)
    assert r["decision"] == "allow" and set(r["result"]) == {"ok", "text", "model", "tin", "tout", "ttfb_ms", "retries"} and {k: r["result"][k] for k in ("ok", "text", "model")} == {"ok": True, "text": "REPLY-CANARY", "model": "m-free"}
    assert len(bk.prov.calls) == 1


def test_audit_failure_on_task_open_means_no_usable_id(bk, monkeypatch):
    monkeypatch.setattr(bk, "append_audit", lambda rec: False)
    r = open_task(bk)
    assert r["decision"] == "deny" and "result" not in r
    monkeypatch.undo()
    # the id the failed call would have minted is unknown: nothing was registered
    assert len(bk._open) == 0


def test_ids_do_not_survive_a_restart_and_expire(bk, sandbox, tmp_path):
    tid = open_task(bk)["result"]["task_id"]
    fresh = Broker(sandbox.workspace, sandbox.audit, sandbox.kill)
    fresh.llm = bk.llm
    assert ask(fresh, tid)["reason_code"] == "E_TASK_UNKNOWN"
    bk._now = lambda t=bk._now: t() + 601
    assert ask(bk, tid)["reason_code"] == "E_TASK_UNKNOWN" and bk.prov.calls == []


@pytest.mark.parametrize("origin", ["model", "document"])
def test_only_the_user_turn_may_open_a_task_or_ask(bk, origin):
    assert open_task(bk, origin)["decision"] == "deny"
    tid = open_task(bk)["result"]["task_id"]
    r = ask(bk, tid, origin=origin)
    assert r["decision"] == "deny" and r["reason_code"] == "E_LEVEL_REQUIRES_APPROVAL" and bk.prov.calls == []


def test_no_gateway_or_no_confirmed_provider_is_denied(bk, tmp_path):
    tid = open_task(bk)["result"]["task_id"]
    bk.llm.registry = Registry([dict(ENTRY, zero_cost_confirmed=False)])
    assert ask(bk, tid)["reason_code"] == "E_LLM_NOT_CONFIRMED"
    bk.llm = None
    assert ask(bk, tid)["reason_code"] == "E_LLM_NOT_CONFIRMED" and bk.prov.calls == []


def test_bad_messages_are_refused_before_the_provider(bk):
    tid = open_task(bk)["result"]["task_id"]
    for bad in ([], [{"role": "root", "content": "x"}], [{"role": "user", "content": 5}], ["x"], [{"role": "user"}]):
        r = ask(bk, tid, bad)
        assert (r["decision"] == "deny") or r["result"]["ok"] is False
    assert bk.prov.calls == []


def test_guard_refusal_is_reported_and_minute_limit_is_global(bk):
    bk.llm.guard.limits.per_minute = 1
    a, b = open_task(bk)["result"]["task_id"], open_task(bk)["result"]["task_id"]
    assert ask(bk, a)["result"]["ok"] is True
    r = ask(bk, b, [{"role": "user", "content": "other"}])
    assert r["result"] == {"ok": False, "error": "E_MINUTE_LIMIT"} and len(bk.prov.calls) == 1


def test_audit_never_holds_prompt_or_reply_text(bk, sandbox):
    ask(bk, open_task(bk)["result"]["task_id"])
    txt = sandbox.audit.read_text(encoding="utf-8")
    assert "PROMPT-CANARY" not in txt and "REPLY-CANARY" not in txt and '"llm"' in txt


def test_gateway_audit_failure_means_no_provider_call(bk, monkeypatch):
    tid = open_task(bk)["result"]["task_id"]
    real = bk.append_audit
    n = [0]

    def flaky(rec):   # the broker's own allow record is written, the gateway's start record is not
        n[0] += 1
        return real(rec) if rec.get("kind") != "llm" else False
    monkeypatch.setattr(bk, "append_audit", flaky)
    r = ask(bk, tid)
    assert r["result"]["ok"] is False and bk.prov.calls == []


def test_model_not_allowed_never_returns_text(bk):
    bk.llm.provider.chat = lambda m, **k: Reply(text="LEAK", model="paid-x")
    r = ask(bk, open_task(bk)["result"]["task_id"])
    assert r["result"] == {"ok": False, "error": "E_MODEL_NOT_ALLOWED"} and "LEAK" not in json.dumps(r)


def test_bad_message_shape_is_denied_not_allowed_then_failed(bk):
    tid = open_task(bk)["result"]["task_id"]
    r = ask(bk, tid, [{"role": "root", "content": "x"}])
    assert r["decision"] == "deny" and r["reason_code"] == "E_SCHEMA_INVALID"


def test_refusal_text_never_claims_nothing_was_spent():
    assert "Nothing was spent" not in (__import__("pathlib").Path(__file__).resolve().parents[2] / "src" / "ultron" / "models.py").read_text(encoding="utf-8")


def test_llm_key_helper_is_pinned():
    from pathlib import Path
    t = (Path(__file__).resolve().parents[2] / "scripts" / "llm-key.ps1").read_text(encoding="ascii")
    assert t.count("SecureStringToBSTR") == 1 and "ZeroFreeBSTR" in t and "finally" in t
    assert not re.search(r"(?i)Write-Host|Out-File|Set-Content|Add-Content|Start-Transcript|\.Password\b|-AsPlainText|ConvertFrom-SecureString|Invoke-Expression|\biex\b", t)
    assert re.findall(r"\$env:(\w+)\s*=", t) == ["ULTRON_LLM_KEY"]
