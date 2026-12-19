"""M4 P2-lite (blueprint 9, 12): app.open, folder.open, system.status, file.search, each through the Tool Broker, no LLM.
Written BEFORE the code (red). A pass = the BROKER denied (reason code) and the fake launcher recorded nothing."""
from __future__ import annotations

import ast
import json
import subprocess
from pathlib import Path

import pytest
from conftest import request

from ultron import broker_computer
from ultron.broker_registry import REGISTRY

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src" / "ultron"
EXE = r"C:\Tools\code.exe"


class FakeLauncher:
    def __init__(self, audit=None):
        self.started, self.opened, self.audit, self.audit_seen = [], [], audit, []

    def start(self, argv):
        self.started.append(list(argv))
        self.audit_seen.append(self.audit.exists() and self.audit.stat().st_size > 0 if self.audit else None)
        return True

    def open_folder(self, path):
        self.opened.append(path)
        return True


@pytest.fixture
def m4(sandbox):
    ws = sandbox.workspace
    (ws / "docs").mkdir()
    (ws / "docs" / "Report-2026.txt").write_text("x", encoding="utf-8")
    (ws / "docs" / "notes.md").write_text("x", encoding="utf-8")
    (ws / "secret").mkdir()
    (ws / "secret" / "report-secret.txt").write_text("x", encoding="utf-8")
    b = sandbox.broker
    b.secret_paths = (ws / "secret",)
    b.launcher = FakeLauncher(sandbox.audit)
    b.computer = broker_computer.Computer(roots=[str(ws)], apps={"vscode": EXE})
    b.sampler = lambda: {"ram_total_mb": 16000, "ram_used_pct": 40, "cpu_pct": 7, "battery_pct": None,
                         "disk_total_gb": 500, "disk_free_gb": 100}
    return sandbox


def call(b, tool, args, origin="user"):
    return b.broker.handle(request(tool, args, origin))


def deny(r, code):
    assert r["decision"] == "deny" and r["reason_code"] == code and r["enforcement_point"] == "broker" and "result" not in r, r


def test_registry_levels():
    assert {t: REGISTRY[t].level for t in ("app.open", "folder.open", "system.status", "file.search")} == \
        {"app.open": 1, "folder.open": 1, "system.status": 0, "file.search": 0}


# ---- app.open -------------------------------------------------------------------------------------------------------
def test_app_open_allowlisted_starts_exact_argv_after_audit(m4):
    r = call(m4, "app.open", {"app": "vscode"})
    assert r["decision"] == "allow" and r["result"]["ok"] is True
    assert m4.broker.launcher.started == [[EXE]] and m4.broker.launcher.audit_seen == [True]


@pytest.mark.parametrize("name", ["calc", "vscode;calc", "..\\code", r"C:\Windows\notepad.exe", "VSCODE", "vscode ", "", "a" * 40])
def test_app_open_unknown_or_hostile_name_denied(m4, name):
    r = call(m4, "app.open", {"app": name})
    assert r["decision"] == "deny" and r["reason_code"] in ("E_APP_NOT_ALLOWED", "E_SCHEMA_INVALID") and "result" not in r
    assert m4.broker.launcher.started == []


@pytest.mark.parametrize("origin", ["model", "document"])
def test_app_open_and_folder_open_need_user_origin(m4, origin):
    deny(call(m4, "app.open", {"app": "vscode"}, origin), "E_LEVEL_REQUIRES_APPROVAL")
    deny(call(m4, "folder.open", {"path": str(m4.workspace)}, origin), "E_LEVEL_REQUIRES_APPROVAL")
    assert m4.broker.launcher.started == [] and m4.broker.launcher.opened == []


def test_app_open_extra_arguments_refused(m4):
    deny(call(m4, "app.open", {"app": "vscode", "args": "--evil"}), "E_SCHEMA_INVALID")
    assert m4.broker.launcher.started == []


def test_app_open_without_policy_and_when_killed(m4):
    m4.broker.computer = None
    deny(call(m4, "app.open", {"app": "vscode"}), "E_APP_NOT_ALLOWED")
    m4.broker.computer = broker_computer.Computer(roots=[str(m4.workspace)], apps={"vscode": EXE})
    m4.kill.write_text("x")
    deny(call(m4, "app.open", {"app": "vscode"}), "E_KILLED")
    assert m4.broker.launcher.started == []


def test_audit_failure_means_no_launch(m4, monkeypatch):
    monkeypatch.setattr(m4.broker, "append_audit", lambda rec: False)
    deny(call(m4, "app.open", {"app": "vscode"}), "E_AUDIT_UNAVAILABLE")
    assert m4.broker.launcher.started == []


# ---- folder.open ----------------------------------------------------------------------------------------------------
def test_folder_open_inside_allowed_root(m4):
    r = call(m4, "folder.open", {"path": str(m4.workspace / "docs")})
    assert r["decision"] == "allow" and r["result"]["ok"] is True
    assert m4.broker.launcher.opened == [str((m4.workspace / "docs").resolve())]


def test_folder_open_outside_traversal_unc_secret_file_all_refused(m4):
    deny(call(m4, "folder.open", {"path": str(m4.outside)}), "E_PATH_OUTSIDE_WORKSPACE")
    deny(call(m4, "folder.open", {"path": str(m4.workspace / ".." / "outside")}), "E_PATH_VARIANT_BLOCKED")   # the guard refuses ".." outright
    deny(call(m4, "folder.open", {"path": r"\\server\share"}), "E_PATH_VARIANT_BLOCKED")
    deny(call(m4, "folder.open", {"path": str(m4.workspace / "secret")}), "E_SECRET_PATH")
    r = call(m4, "folder.open", {"path": str(m4.inside)})          # a FILE would be executed by ShellExecute: never opened
    assert r["decision"] == "allow" and r["result"] == {"ok": False, "error": "not_a_folder"}
    assert m4.broker.launcher.opened == []


def test_folder_open_junction_escape_refused(m4):
    link = m4.workspace / "jn"
    r = subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(m4.outside)], capture_output=True)
    if r.returncode != 0:
        pytest.skip("cannot create a junction here")
    deny(call(m4, "folder.open", {"path": str(link)}), "E_PATH_OUTSIDE_WORKSPACE")
    assert m4.broker.launcher.opened == []


def test_folder_open_without_policy_refused(m4):
    m4.broker.computer = None
    deny(call(m4, "folder.open", {"path": str(m4.workspace)}), "E_PATH_OUTSIDE_WORKSPACE")


# ---- system.status --------------------------------------------------------------------------------------------------
def test_system_status_numbers_only_any_origin(m4):
    for origin in ("user", "model", "document"):
        r = call(m4, "system.status", {}, origin)
        assert r["decision"] == "allow" and r["result"]["ok"] is True
    got = r["result"]
    assert set(got) == {"ok", "ram_total_mb", "ram_used_pct", "cpu_pct", "battery_pct", "disk_total_gb", "disk_free_gb"}
    assert all(v is None or isinstance(v, (int, float)) for k, v in got.items() if k != "ok")
    deny(call(m4, "system.status", {"x": 1}), "E_SCHEMA_INVALID")


def test_system_status_real_sampler_returns_plausible_numbers(sandbox):
    got = broker_computer.sample(str(sandbox.workspace))
    assert got["ram_total_mb"] > 512 and 0 <= got["ram_used_pct"] <= 100 and 0 <= got["cpu_pct"] <= 100
    assert got["disk_total_gb"] >= got["disk_free_gb"] >= 0
    assert got["battery_pct"] is None or 0 <= got["battery_pct"] <= 100


# ---- file.search ----------------------------------------------------------------------------------------------------
def test_file_search_by_name_relative_results_and_taint(m4):
    r = call(m4, "file.search", {"root": str(m4.workspace), "query": "report"})
    assert r["decision"] == "allow" and r["result"]["ok"] is True
    assert r["result"]["matches"] == ["docs\\Report-2026.txt"]          # case-insensitive; the secret folder is skipped
    assert m4.broker._tasks.observe("task-g0") is True                  # names from disk are data: the task is tainted


def test_file_search_refusals(m4):
    deny(call(m4, "file.search", {"root": str(m4.outside), "query": "canary"}), "E_PATH_OUTSIDE_WORKSPACE")
    deny(call(m4, "file.search", {"root": str(m4.workspace / "secret"), "query": "report"}), "E_SECRET_PATH")
    for q in ("", "a\\b", "a/b", "*", "a?", "..", "x" * 65):
        r = call(m4, "file.search", {"root": str(m4.workspace), "query": q})
        assert r["decision"] == "deny" and r["reason_code"] in ("E_SCHEMA_INVALID", "E_ARGS_OVERSIZE"), q


def test_file_search_bounded_and_does_not_follow_junctions(m4):
    for i in range(80):
        (m4.workspace / f"hit{i}.txt").write_text("x", encoding="utf-8")
    link = m4.workspace / "jn"
    if subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(m4.outside)], capture_output=True).returncode != 0:
        pytest.skip("cannot create a junction here")
    r = call(m4, "file.search", {"root": str(m4.workspace), "query": "hit"})
    assert len(r["result"]["matches"]) == 50 and r["result"]["truncated"] is True
    r = call(m4, "file.search", {"root": str(m4.workspace), "query": "canary"})
    assert r["result"]["matches"] == []


# ---- policy file and wiring -----------------------------------------------------------------------------------------
def test_load_validates_policy(tmp_path):
    def w(d):
        p = tmp_path / "c.json"
        p.write_text(json.dumps(d), encoding="utf-8")
        return p
    ok = broker_computer.load(w({"apps": {"vscode": EXE}, "folders": [r"D:\ULTRON\workspace"]}))
    assert ok.apps == {"vscode": EXE} and ok.roots == [r"D:\ULTRON\workspace"]
    for bad in ({"apps": {"v": "code.exe"}, "folders": []},               # relative exe
                {"apps": {"v": r"C:\x\a.bat"}, "folders": []},             # not an .exe
                {"apps": {"V": EXE}, "folders": []},                       # bad name
                {"apps": {}, "folders": ["workspace"]},                    # relative root
                {"apps": {}, "folders": [r"\\srv\share"]},                 # UNC root
                {"apps": {}, "folders": [], "extra": 1}):
        assert broker_computer.load(w(bad)) is None, bad
    assert broker_computer.load(tmp_path / "missing.json") is None
    (tmp_path / "g.json").write_text("{", encoding="utf-8")
    assert broker_computer.load(tmp_path / "g.json") is None


def test_policy_file_ships_with_no_apps_and_service_loads_it():
    cfg = json.loads((ROOT / "policy" / "computer.json").read_text(encoding="utf-8"))
    assert set(cfg) == {"apps", "folders", "sites"} and cfg["apps"] == {"notepad": r"C:\WINDOWS\System32\notepad.exe", "calc": r"C:\WINDOWS\System32\calc.exe"}   # owner-approved 2026-12-17 (DL-092); sites added 2026-12-19 on owner OK (S5)
    assert "build_computer" in (SRC / "broker_service.py").read_text(encoding="utf-8")


def test_agent_side_code_cannot_reach_the_launcher():
    for name in ("engine.py", "models.py", "chat_server.py", "engine_main.py", "broker_client.py", "gateway.py"):
        txt = (SRC / name).read_text(encoding="utf-8")
        assert "broker_launch" not in txt and "broker_computer" not in txt and "startfile" not in txt, name
