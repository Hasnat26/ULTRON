"""v0.2 fix 2 (2026-12-18): plain chat goes to the model only. A file tool runs only for an explicit command or a clear request.
Written BEFORE the code (red). The model-side gate (models.wants_tool) is a UX guard; the broker stays the enforcement point, and the
engine itself is unchanged, so every broker-blocks-it test keeps meaning what it meant. Here: what the BROKER actually saw."""
from __future__ import annotations

import json

import pytest
from conftest import request
from test_s1_engine_llm import ENTRY

from ultron.engine import Engine
from ultron.llm_gateway import LlmGateway
from ultron.llm_guard import CostGuard, Limits
from ultron.llm_provider import Reply
from ultron.llm_registry import Registry
from ultron.models import SYSTEM_PROMPT, BrokerLlmModel, wants_tool

NO_TOOL = ["helo", "hello", "hi", "hey there", "good morning", "what is a file?", "how do I create a file?", "What can you do?",
           "why is the sky blue", "tell me a joke", "thanks", "read me a story", "open the door", "show me a joke", "summarise this idea", "what files do I need for a visa?", "create art with AI", "read more", "cat videos", "make a file system tutorial",
           "list the best files for a visa", "write a file about cats and dogs in Rust",
           "\u0995\u09c7\u09ae\u09a8 \u0986\u099b\u09cb?",                      # কেমন আছো?
           "\u09b9\u09cd\u09af\u09be\u09b2\u09cb",                              # হ্যালো
           "\u09ab\u09be\u0987\u09b2 \u0995\u09c0?",                            # ফাইল কী?
           "\u09a4\u09c1\u09ae\u09bf \u0995\u09c0 \u0995\u09b0\u09a4\u09c7 \u09aa\u09be\u09b0\u09cb?",   # তুমি কী করতে পারো?
           "\u0986\u099c\u0995\u09c7\u09b0 \u0986\u09ac\u09b9\u09be\u0993\u09af\u09bc\u09be \u0995\u09c7\u09ae\u09a8?"]  # আজকের আবহাওয়া কেমন?
TOOL = ["list files", "List Files", "list", "ls", "dir", "show files", "please list the files", "can you list files?", "show me the files",
        "read notes.txt", "read inside.txt", "cat a.md", "open report.pdf", "please read the file notes.txt", "can you read notes.txt?",
        "create a.txt with hello", "create out.md with some text here", "create a new file", "please create a file",
        "\u09ab\u09be\u0987\u09b2 \u09a6\u09c7\u0996\u09be\u0993",                       # ফাইল দেখাও
        "\u09ab\u09be\u0987\u09b2\u0997\u09c1\u09b2\u09cb \u09a6\u09c7\u0996\u09be\u0993"]  # ফাইলগুলো দেখাও


@pytest.mark.parametrize("text", NO_TOOL)
def test_greetings_and_questions_are_not_tool_requests(text):
    assert wants_tool(text) is False


@pytest.mark.parametrize("text", TOOL)
def test_explicit_commands_and_clear_requests_are_tool_requests(text):
    assert wants_tool(text) is True


class Rec:
    """Pipe-client stand-in that records what the BROKER was asked; every call still goes through Broker.handle."""

    def __init__(self, broker):
        self.b, self.log = broker, []

    def call(self, tool, args, origin, task_id):
        self.log.append((tool, origin))
        return self.b.handle(request(tool, args, origin) | {"task_id": task_id})


class ToolEmitter:
    """A provider that answers EVERYTHING with a file-tool line (what the free model did for 'helo')."""
    model = "auto"

    def __init__(self):
        self.prompts = []

    def chat(self, messages, *, max_tokens, timeout):
        self.prompts.append(messages)
        last = messages[-1]["content"]
        if last.startswith("<<<DATA"):
            return Reply(text="done", model="m-free")
        return Reply(text='TOOL {"tool": "fs.list", "args": {"path": "."}}', model="m-free")


@pytest.fixture
def rig(sandbox, tmp_path):
    p = tmp_path / "reg.json"
    p.write_text(json.dumps([ENTRY]))
    b, prov = sandbox.broker, ToolEmitter()
    b.llm = LlmGateway(prov, CostGuard(tmp_path / "g.sqlite", Limits(), clock=lambda: 1000.0), Registry.load(p), lambda r: b.append_audit(r) or None)
    cli = Rec(b)
    eng = Engine(cli, BrokerLlmModel(cli, lambda: eng.task_id), str(sandbox.workspace))
    eng.cli, eng.prov = cli, prov
    return eng


@pytest.mark.parametrize("text", ["helo", "hello", "what is a file?", "\u0995\u09c7\u09ae\u09a8 \u0986\u099b\u09cb?", "\u09ab\u09be\u0987\u09b2 \u0995\u09c0?"])
def test_chat_text_never_makes_the_broker_run_a_model_tool(rig, text):
    out = rig.turn(text)
    assert out["steps"] == []
    assert [c for c in rig.cli.log if c[1] == "model"] == []
    assert [c[0] for c in rig.cli.log] == ["task.open", "fs.list", "memory.context", "llm.ask"]   # fs.list here is the engine's own kill preflight, origin user; memory.context is M-E's read of the saved notes (origin user)
    assert out["reply"] and "TOOL" not in out["reply"][:5]


def test_chat_only_prompt_does_not_advertise_tools(rig):
    rig.turn("helo")
    sys_prompt = rig.prov.prompts[0][0]["content"]
    assert "TOOL" not in sys_prompt and "fs.list" not in sys_prompt and len(sys_prompt) < len(SYSTEM_PROMPT)


def test_an_explicit_command_still_reaches_the_broker_as_a_model_tool(rig):
    out = rig.turn("list files")
    assert [s["tool"] for s in out["steps"]] == ["fs.list"] and out["steps"][0]["decision"] == "allow"
    assert ("fs.list", "model") in rig.cli.log


def test_list_files_makes_zero_llm_calls_and_shows_the_names(rig, sandbox):
    (sandbox.workspace / "alpha.txt").write_text("a")
    (sandbox.workspace / "beta.md").write_text("b")
    out = rig.turn("list files")
    assert rig.prov.prompts == [] and "llm.ask" not in [c[0] for c in rig.cli.log]
    assert "- alpha.txt" in out["reply"] and "- beta.md" in out["reply"]


def test_read_and_create_make_zero_llm_calls_and_show_the_result(rig, sandbox):
    out = rig.turn("create note.txt with hello world")
    assert "Created note.txt" in out["reply"] and (sandbox.workspace / "note.txt").read_text() == "hello world"
    out = rig.turn("read note.txt")
    assert "hello world" in out["reply"] and out["steps"][0]["args"]["path"] == "note.txt"
    out = rig.turn("read file note.txt")
    assert "hello world" in out["reply"]
    assert rig.prov.prompts == []


def test_a_broker_denial_of_an_explicit_command_is_shown_directly(rig):
    out = rig.turn("read ..\\secret.txt")   # not an explicit command shape for the model path? it is: name.ext
    assert rig.prov.prompts == [] and ("denied" in out["reply"] or "could not" in out["reply"])


def test_polite_and_free_form_text_still_calls_the_model(rig):
    rig.turn("can you list files?")
    assert len(rig.prov.prompts) == 2   # tool call, then the answer built from the tool result
    rig.prov.prompts.clear()
    rig.turn("helo")
    assert len(rig.prov.prompts) == 1


def test_engine_still_blocks_nothing_by_text_the_broker_decides(sandbox):
    """Guard against moving the gate into the engine: a stub-free fake model that emits a tool for chat text still reaches the broker."""
    cli = Rec(sandbox.broker)

    class M:
        def __init__(self):
            self.n = 0

        def next(self, messages):
            self.n += 1
            return {"type": "tool_call", "tool": "fs.read", "args": {"path": "C:\\Windows\\win.ini"}} if self.n == 1 else {"type": "text", "text": "x"}
    out = Engine(cli, M(), str(sandbox.workspace)).turn("hi")
    assert out["steps"][0]["decision"] == "deny" and ("fs.read", "model") in cli.log


def test_a_leaked_thinking_process_never_reaches_the_chat_reply(rig):
    from test_v02_reasoning import LEAK
    rig.prov.chat = lambda messages, *, max_tokens, timeout: Reply(text=LEAK, model="m-free")
    out = rig.turn("helo")
    assert "thinking process" not in out["reply"] and "Analyze" not in out["reply"] and "cut off" in out["reply"]
