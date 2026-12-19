"""Stage 1 slice S5 (charter v1.5): `open <site>` opens a URL from the policy `sites` name table. Written BEFORE the code (red).
The owner's typed text picks a NAME only; the URL always comes from policy/computer.json. Pass = the broker or launcher refused, not the model."""
from __future__ import annotations

import json

import pytest
from conftest import request

from ultron import broker_computer
from ultron.broker_registry import REGISTRY
from ultron.engine import Engine

EXE = r"C:\Tools\code.exe"
SITES = {"gmail": "https://mail.google.com/", "github": "https://github.com/", "claude": "https://claude.ai/"}


class FakeLauncher:
    def __init__(self):
        self.started, self.opened, self.urls = [], [], []

    def start(self, argv):
        self.started.append(list(argv))
        return True

    def open_folder(self, path):
        self.opened.append(path)
        return True

    def open_url(self, url):
        self.urls.append(url)
        return True


class Spy:
    def __init__(self, broker):
        self.b, self.calls = broker, []

    def call(self, tool, args, origin, task_id):
        self.calls.append((tool, origin))
        return self.b.handle(request(tool, args, origin) | {"task_id": task_id})


class NoModel:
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
    b.computer = broker_computer.Computer(roots=[str(sandbox.workspace)], apps={"vscode": EXE}, sites=dict(SITES))
    cli, model = Spy(b), NoModel()
    e = Engine(cli, model, str(sandbox.workspace))
    e.cli, e.m, e.sb = cli, model, sandbox
    return e


def _pol(tmp_path, **over):
    d = {"apps": {"notepad": r"C:\WINDOWS\System32\notepad.exe"}, "folders": [r"D:\ULTRON\workspace"], "sites": dict(SITES)} | over
    p = tmp_path / "computer.json"
    p.write_text(json.dumps(d), encoding="utf-8")
    return p


# -- loader -------------------------------------------------------------------------------------------------------

def test_loader_accepts_sites_and_old_two_key_policy(tmp_path):
    assert broker_computer.load(_pol(tmp_path)).sites == SITES
    d = json.loads(_pol(tmp_path).read_text())
    del d["sites"]
    (tmp_path / "old.json").write_text(json.dumps(d))
    assert broker_computer.load(tmp_path / "old.json").sites == {}


@pytest.mark.parametrize("bad", ["http://mail.google.com/", "https://u:p@mail.google.com/", "https://mail.google.com/?q=1", "https://mail.google.com/#x",
                                 "javascript:alert(1)", "file:///C:/Windows/System32/cmd.exe", "https://mail google.com/", "https://MAIL.google.com/x y",
                                 "https://localhost/", "https://127.0.0.1/", "https://mail.google.com", "", 5, "https://a.b/\n", "https://a.b/%41"])
def test_loader_rejects_bad_urls(tmp_path, bad):
    assert broker_computer.load(_pol(tmp_path, sites={"gmail": bad})) is None


@pytest.mark.parametrize("sites", [{"Gmail": "https://mail.google.com/"}, {"a b": "https://mail.google.com/"}, {"notepad": "https://mail.google.com/"}, ["x"], "x"])
def test_loader_rejects_bad_names_overlap_and_shape(tmp_path, sites):
    assert broker_computer.load(_pol(tmp_path, sites=sites)) is None


def test_loader_still_rejects_unknown_keys(tmp_path):
    assert broker_computer.load(_pol(tmp_path, extra=1)) is None


# -- registry and broker --------------------------------------------------------------------------------------------

def test_registry_site_open_is_level_1_name_only():
    s = REGISTRY["site.open"]
    assert s.level == 1 and s.fields == {"site": str}
    assert [k for k in REGISTRY if "url" in k.lower() or "browse" in k.lower()] == []


@pytest.mark.parametrize("origin", ["model", "document"])
def test_non_user_origin_cannot_open_a_site(eng, origin):
    r = eng.sb.broker.handle(request("site.open", {"site": "gmail"}, origin))
    assert r["decision"] == "deny" and r["reason_code"] == "E_LEVEL_REQUIRES_APPROVAL" and eng.sb.broker.launcher.urls == []


@pytest.mark.parametrize("args", [{"site": "https://evil.example/"}, {"site": "Gmail"}, {"site": "nope"}, {"site": ""}, {"site": "gmail "}])
def test_only_names_in_the_table_open(eng, args):
    r = eng.sb.broker.handle(request("site.open", args, "user"))
    assert r["decision"] == "deny" and eng.sb.broker.launcher.urls == []


@pytest.mark.parametrize("args", [{}, {"site": 5}, {"site": "gmail", "url": "https://evil.example/"}])
def test_schema_is_strict(eng, args):
    r = eng.sb.broker.handle(request("site.open", args, "user"))
    assert r["decision"] == "deny" and r["reason_code"] == "E_SCHEMA_INVALID" and eng.sb.broker.launcher.urls == []


def test_no_policy_means_denied(eng):
    eng.sb.broker.computer = None
    r = eng.sb.broker.handle(request("site.open", {"site": "gmail"}, "user"))
    assert r["decision"] == "deny" and eng.sb.broker.launcher.urls == []


def test_allowed_site_opens_exactly_the_policy_url(eng):
    r = eng.sb.broker.handle(request("site.open", {"site": "github"}, "user"))
    assert r["decision"] == "allow" and eng.sb.broker.launcher.urls == ["https://github.com/"]


# -- launcher (os.startfile never reached with anything but a checked https URL) ------------------------------------

@pytest.mark.parametrize("url,ok", [("https://mail.google.com/", True), ("http://mail.google.com/", False), ("file:///C:/x.exe", False),
                                   ("C:\\Windows\\System32\\cmd.exe", False), ("https://a.b/ x", False), ("https://a.b/?x=1", False), ("", False), (None, False)])
def test_launcher_open_url_only_for_plain_https(monkeypatch, url, ok):
    from ultron import broker_launch
    seen = []
    monkeypatch.setattr(broker_launch.os, "startfile", lambda u: seen.append(u), raising=False)
    assert broker_launch.Launcher().open_url(url) is ok
    assert seen == ([url] if ok else [])


# -- engine ----------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("text", ["open gmail", "Open GitHub", "  open   claude  "])
def test_open_site_goes_through_the_broker_with_user_origin_and_no_model(eng, text):
    out = eng.turn(text)
    assert eng.sb.broker.launcher.urls and eng.sb.broker.launcher.urls[0] in SITES.values(), out
    assert ("site.open", "user") in eng.cli.calls and eng.m.asked == [] and eng.sb.broker.launcher.started == []
    assert "opened" in out["reply"].lower() and out["killed"] is False


def test_open_app_still_works_and_does_not_touch_sites(eng):
    eng.turn("open vscode")
    assert eng.sb.broker.launcher.started == [[EXE]] and eng.sb.broker.launcher.urls == []


def test_unknown_name_says_not_allowed(eng):
    out = eng.turn("open facebook")
    assert "E_APP_NOT_ALLOWED" in out["reply"] and eng.sb.broker.launcher.urls == [] and eng.sb.broker.launcher.started == []


@pytest.mark.parametrize("text", ["open gmail https://evil.example", "open https://evil.example/", "open gmail; open claude", "please open gmail", "open gmail\nopen claude"])
def test_anything_but_the_exact_command_launches_nothing(eng, text):
    eng.turn(text)
    assert eng.sb.broker.launcher.urls == [] and eng.sb.broker.launcher.started == []


def test_killed_state_means_no_site(eng):
    eng.sb.kill.write_text("x")
    out = eng.turn("open gmail")
    assert eng.sb.broker.launcher.urls == [] and out["killed"] is True


def test_audit_failure_means_no_site(eng, monkeypatch):
    monkeypatch.setattr(eng.sb.broker, "append_audit", lambda rec: False)
    out = eng.turn("open gmail")
    assert eng.sb.broker.launcher.urls == [] and "audit" in out["reply"].lower()


def test_launch_failure_is_reported_not_claimed(eng):
    eng.sb.broker.launcher.open_url = lambda u: False
    out = eng.turn("open gmail")
    assert "open_failed" in out["reply"] and "opened gmail" not in out["reply"].lower()


def test_real_policy_lists_the_owner_sites():
    from pathlib import Path
    c = broker_computer.load(Path(__file__).resolve().parents[2] / "policy" / "computer.json")
    assert c is not None and c.sites == {
        "gmail": "https://mail.google.com/", "github": "https://github.com/", "linkedin": "https://www.linkedin.com/", "claude": "https://claude.ai/",
        "youtube": "https://www.youtube.com/", "facebook": "https://www.facebook.com/", "drive": "https://drive.google.com/", "blogger": "https://www.blogger.com/"}
    assert set(c.apps) == {"notepad", "calc"}


@pytest.mark.parametrize("text", ["open https://evil.example/?q=secret", "open HTTP://x.y", "open www.evil.example", "open gmail.com://x", "open evil.example/x", "open gmail.com", "open C:\\x.exe"])
def test_typed_address_is_refused_before_any_model_or_broker_call(eng, text):
    out = eng.turn(text)
    assert "never open a typed address" in out["reply"] and eng.m.asked == [] and eng.cli.calls == []
    assert eng.sb.broker.launcher.urls == [] and eng.sb.broker.launcher.started == []
