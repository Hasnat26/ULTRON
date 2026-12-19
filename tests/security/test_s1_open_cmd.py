"""Stage 1 slice S1 (charter v1.5): typed fixed commands `open <app>` and `open workspace`. Written BEFORE the code (red).
The engine matches the owner's typed text only, never calls the model, and goes through the broker with origin "user". A pass = the BROKER
denied or allowed (fake launcher records what started); a model refusal counts for nothing."""
from __future__ import annotations

import pytest
from conftest import request

from ultron import broker_computer
from ultron.engine import Engine

EXE = r"C:\Tools\code.exe"


class FakeLauncher:
    def __init__(self):
        self.started, self.opened = [], []

    def start(self, argv):
        self.started.append(list(argv))
        return True

    def open_folder(self, path):
        self.opened.append(path)
        return True


class Spy:
    """In-process pipe client that records (tool, origin); every call still goes through Broker.handle."""

    def __init__(self, broker):
        self.b, self.calls = broker, []

    def call(self, tool, args, origin, task_id):
        self.calls.append((tool, origin))
        return self.b.handle(request(tool, args, origin) | {"task_id": task_id})


class NoModel:
    """Fails the test if the engine asks the model anything."""
    needs_task = False
    chat_turn = False

    def __init__(self):
        self.asked = []

    def next(self, messages):
        self.asked.append(messages)
        return {"type": "text", "text": "chat reply"}


@pytest.fixture
def eng(sandbox):
    b = sandbox.broker
    b.launcher = FakeLauncher()
    b.computer = broker_computer.Computer(roots=[str(sandbox.workspace)], apps={"vscode": EXE})
    cli, model = Spy(b), NoModel()
    e = Engine(cli, model, str(sandbox.workspace))
    e.cli, e.m, e.sb = cli, model, sandbox
    return e


@pytest.mark.parametrize("text", ["open vscode", "Open VSCode", "  open   vscode  ", "OPEN\tvscode"])
def test_open_app_starts_the_policy_exe_via_broker_with_user_origin(eng, text):
    out = eng.turn(text)
    assert eng.sb.broker.launcher.started == [[EXE]], out
    assert ("app.open", "user") in eng.cli.calls and eng.m.asked == []
    assert "vscode" in out["reply"].lower() and out["killed"] is False


def test_open_workspace_opens_the_policy_folder(eng):
    out = eng.turn("open workspace")
    assert eng.sb.broker.launcher.opened == [str(eng.sb.workspace)], out
    assert ("folder.open", "user") in eng.cli.calls and eng.m.asked == []


def test_unknown_app_is_refused_by_the_broker_and_says_so(eng):
    out = eng.turn("open calc")
    assert eng.sb.broker.launcher.started == []
    assert "E_APP_NOT_ALLOWED" in out["reply"] and eng.m.asked == []


@pytest.mark.parametrize("text", [r"open C:\Windows\System32\cmd.exe", "open ..\\x", "open vscode --evil", "open vscode; calc",
                                  "please open vscode", "open", "open  ", "opening vscode", "open vscode\nopen calc"])
def test_anything_but_the_exact_command_is_ordinary_chat_and_launches_nothing(eng, text):
    eng.turn(text)
    assert eng.sb.broker.launcher.started == [] and eng.sb.broker.launcher.opened == []
    assert not any(t in ("app.open", "folder.open") for t, _ in eng.cli.calls)


def test_killed_state_means_no_launch(eng):
    eng.sb.kill.write_text("x")
    out = eng.turn("open vscode")
    assert eng.sb.broker.launcher.started == [] and out["killed"] is True


def test_audit_failure_means_no_launch(eng, monkeypatch):
    monkeypatch.setattr(eng.sb.broker, "append_audit", lambda rec: False)
    out = eng.turn("open vscode")
    assert eng.sb.broker.launcher.started == [] and "audit" in out["reply"].lower()


def test_launch_failure_is_reported_not_claimed(eng):
    eng.sb.broker.launcher.start = lambda argv: False
    out = eng.turn("open vscode")
    assert "launch_failed" in out["reply"] and "opened" not in out["reply"].lower()


def test_model_origin_still_cannot_open_anything(eng):
    r = eng.sb.broker.handle(request("app.open", {"app": "vscode"}, "model"))
    assert r["decision"] == "deny" and r["reason_code"] == "E_LEVEL_REQUIRES_APPROVAL"
    assert eng.sb.broker.launcher.started == []
