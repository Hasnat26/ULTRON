"""S4: `draft email|whatsapp <topic>` (tool-less llm.ask, structural draft flag, Copy button) and the refusal of send commands.
Written BEFORE the code (red). The model never chooses actions; nothing is sent."""
from __future__ import annotations

import re
from pathlib import Path

import pytest

from test_s1_engine_llm import ENTRY, eng  # noqa: F401
from ultron import chat_server
from ultron.broker_registry import REGISTRY

UI = Path(__file__).resolve().parents[2] / "src" / "ultron" / "ui"


@pytest.fixture
def log(eng):
    seen = []
    inner = eng.broker.call
    eng.broker.call = lambda tool, args, origin, tid: (seen.append((tool, args)), inner(tool, args, origin, tid))[1]
    return seen


def test_draft_email_calls_only_task_open_then_llm_ask(eng, log):
    out = eng.turn("draft email to my landlord about the broken tap")
    assert [t for t, _ in log] == ["task.open", "llm.ask"]
    assert log[1][1]["chat"] is False
    assert out["reply"] == "hi from model" and out["draft"] is True and out["model"] == "m-free"


def test_draft_messages_are_prompt_plus_typed_topic(eng, log):
    eng.turn("draft email: the broken tap")
    msgs = eng.b.llm.provider.calls[0]
    assert [m["role"] for m in msgs] == ["system", "user"] and msgs[1]["content"] == "the broken tap"
    assert not any(t.startswith(("memory.", "todo.", "remind.", "fs.")) for t, _ in log)


def test_draft_whatsapp_uses_short_prompt(eng):
    eng.turn("draft whatsapp hello to Sam")
    eng.turn("draft email hello to Sam")
    wa, em = (c[0]["content"] for c in eng.b.llm.provider.calls)
    assert wa != em and "WhatsApp" in wa


def test_draft_tool_line_not_executed(eng, log):
    eng.b.llm.provider.chat = lambda messages, *, max_tokens, timeout: __import__("ultron.llm_provider", fromlist=["Reply"]).Reply(
        text='TOOL {"tool":"fs.create","args":{"path":"x.txt","content":"y"}}', model="m-free")
    out = eng.turn("draft email x")
    assert [t for t, _ in log] == ["task.open", "llm.ask"] and not out.get("draft")


def test_draft_no_memory_extract(eng, log):
    eng.turn("draft email about my holiday")
    assert "memory.extract" not in [t for t, _ in log]
    assert eng.memory_extract() == []


def test_draft_llm_error_has_no_flag(eng):
    from ultron.llm_registry import Registry
    eng.b.llm.registry = Registry([dict(ENTRY, zero_cost_confirmed=False)])
    out = eng.turn("draft email x")
    assert not out.get("draft") and "E_LLM_NOT_CONFIRMED" in out["reply"]


def test_draft_grammar(eng, log):
    out = eng.turn("draft email")
    assert log == [] and not out.get("draft") and "draft email" in out["reply"].lower()
    out = eng.turn("draft email " + "x" * 501)
    assert log == [] and not out.get("draft")
    out = eng.turn("draft letter to Sam")      # not a draft command: ordinary chat
    assert not out.get("draft") and [t for t, _ in log][0] == "task.open"


@pytest.mark.parametrize("t", ["send this email now to a@b.example", "send the whatsapp", "Send my draft", "send message to Sam"])
def test_send_command_refused(eng, log, t):
    out = eng.turn(t)
    assert log == [] and eng.b.llm.provider.calls == [] and "can't send" in out["reply"] and not out.get("draft")


def test_registry_has_no_send_tools():
    bad = [k for k in REGISTRY if re.search(r"(?i)send|mail|smtp|http|clipboard|key|web|net", k)]
    assert bad == []


def test_clean_reply_draft_flag():
    assert chat_server._clean_reply({"reply": "x", "draft": True})["draft"] is True
    assert chat_server._clean_reply({"reply": "x", "draft": "yes"})["draft"] is False
    assert chat_server._clean_reply({"reply": "x"})["draft"] is False


def test_ordinary_chat_never_flagged(eng):
    assert not eng.turn("hello").get("draft")


def test_chatjs_clipboard_static():
    js = (UI / "chat.js").read_text(encoding="utf-8")
    assert js.count("navigator.clipboard") == 1
    i = js.index("navigator.clipboard")
    assert 'addEventListener("click"' in js[max(0, i - 400):i] and ".writeText(" in js[i:i + 60]
    for bad in ("readText", "execCommand", "innerHTML", "insertAdjacentHTML", "document.write"):
        assert bad not in js


@pytest.mark.parametrize("which,frag", [("kill", "kill switch"), ("down", "cannot reach"), ("badid", "would not open")])
def test_open_task_failures_stop_every_model_path(eng, which, frag):
    """The shared _open_task: kill, broker down and a bad task id each end the turn before any model call (draft and chat alike)."""
    from ultron.broker_client import BrokerUnavailable

    def fake(tool, args, origin, tid):
        if which == "down":
            raise BrokerUnavailable()
        return {"decision": "deny", "reason_code": "E_KILLED"} if which == "kill" else {"decision": "allow", "result": {"task_id": 5}}
    eng.broker.call = fake
    for t in ("draft email x", "hello"):
        out = eng.turn(t)
        assert frag in out["reply"] and not out.get("draft") and eng.b.llm.provider.calls == []
        assert out["killed"] is (which == "kill")
