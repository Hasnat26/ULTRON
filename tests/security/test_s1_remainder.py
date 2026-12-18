"""S1 remainder (2026-12-17): job object (STOP leaves no child), llm.ask total + broker-side per-call timeout, owner-run script guards.
Written BEFORE the code (red). Real processes and a real loopback server; no fakes for the parts claimed."""
from __future__ import annotations

import ast
import socket
import subprocess
import sys
import textwrap
import threading
import time
from pathlib import Path

import pytest
from conftest import request

from ultron.llm_provider import OpenAICompatProvider, ProviderError

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src" / "ultron"
MSGS = [{"role": "user", "content": "hi"}]


def alive(pid: int) -> bool:
    out = subprocess.run(["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"], capture_output=True, text=True).stdout
    return f'"{pid}"' in out


def wait_gone(pid: int, secs: float = 5) -> bool:
    end = time.time() + secs
    while time.time() < end:
        if not alive(pid):
            return True
        time.sleep(0.1)
    return False


# ---- (c) job object -------------------------------------------------------------------------------------------------
def test_launcher_child_dies_when_the_launcher_process_is_killed(tmp_path):
    """REAL: a process that owns a Launcher starts a child; the owner is terminated hard (what KillSwitch does); the child must die."""
    script = tmp_path / "own.py"
    script.write_text(textwrap.dedent(f"""
        import sys, time
        sys.path.insert(0, {str(ROOT / 'src')!r})
        from ultron.broker_launch import Launcher
        L = Launcher()
        ok = L._create(sys.executable, '"' + sys.executable + '" -c "import time; time.sleep(120)"')   # test seam: start() takes no arguments
        print("started", ok, L.last_pid, flush=True)
        time.sleep(120)
    """), encoding="utf-8")
    p = subprocess.Popen([sys.executable, "-I", str(script)], stdout=subprocess.PIPE, text=True)
    try:
        line = p.stdout.readline().split()
        assert line[:2] == ["started", "True"], line
        child = int(line[2])
        assert alive(child)
        subprocess.run(["taskkill", "/F", "/PID", str(p.pid)], capture_output=True)   # hard kill, no cleanup code runs
        assert wait_gone(child), "the child outlived its launcher: no job object"
    finally:
        p.kill()


def test_launched_child_does_not_inherit_the_broker_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("ULTRON_LLM_KEY", "sk-CANARY-env")
    out = tmp_path / "env.txt"
    from ultron.broker_launch import Launcher
    L = Launcher()
    code = f"import os;open(r'{out}','w').write(str('ULTRON_LLM_KEY' in os.environ)+'|'+str('SystemRoot' in os.environ))"
    assert L._create(sys.executable, '"' + sys.executable + '" -c "' + code + '"')
    end = time.time() + 10
    while time.time() < end and not out.exists():
        time.sleep(0.1)
    time.sleep(0.2)
    assert out.read_text() == "False|True"
    L.close()


def test_launcher_refuses_a_bad_argv():
    from ultron.broker_launch import Launcher
    L = Launcher()
    for bad in ([], ["relative.exe"], [r"C:\x\a.exe", "extra"], "C:\\x\\a.exe", [r"C:\missing\nothing.exe"]):
        assert L.start(bad) is False
    L.close()


def test_only_the_launcher_module_may_spawn():
    banned = {"subprocess", "multiprocessing", "pty", "concurrent"}
    for p in SRC.glob("*.py"):
        t = p.read_text(encoding="utf-8")
        tree = ast.parse(t)
        mods = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names} | \
               {(n.module or "").split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
        if p.name.startswith(("broker", "llm_", "audit_chain")) and p.name != "broker_launch.py":
            assert not banned & mods, p.name
            assert "startfile" not in t and "shell=True" not in t, p.name
            for bad in ("os.system", "os.spawn", "os.popen", "os.exec", "CreateProcess", "WinExec", "ShellExecute"):
                assert bad not in t, (p.name, bad)
    t = (SRC / "broker_launch.py").read_text(encoding="utf-8")
    assert "shell=True" not in t and "KILL_ON_JOB_CLOSE" in t and "CREATE_SUSPENDED" in t


# ---- 3: total time limit + broker-side per-call timeout -------------------------------------------------------------
def _drip_server():
    """A loopback server that sends valid headers and then one byte per 0.2 s forever (resets every per-read timeout)."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)

    def run():
        try:
            c, _ = srv.accept()
            c.recv(65536)
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100000\r\n\r\n")
            for _ in range(200):
                c.sendall(b" ")
                time.sleep(0.2)
        except OSError:
            pass
    threading.Thread(target=run, daemon=True).start()
    return srv


def test_provider_total_time_limit_beats_a_slow_drip(monkeypatch):
    monkeypatch.setenv("ULTRON_LLM_KEY", "sk-test-123")
    srv = _drip_server()
    p = OpenAICompatProvider(f"http://127.0.0.1:{srv.getsockname()[1]}/v1")
    t0 = time.monotonic()
    with pytest.raises(ProviderError) as e:
        p.chat(MSGS, max_tokens=10, timeout=1.0)
    assert time.monotonic() - t0 < 3.0 and "E_TIMEOUT" in str(e.value) and e.value.transient is False
    srv.close()


class SlowGateway:
    registry = type("R", (), {"confirmed": lambda s: [1]})()

    def __init__(self, secs):
        self.secs, self.calls, self.done = secs, 0, threading.Event()

    discard_seen = None

    def ask(self, task, messages, discard=None, chat=False):
        self.calls += 1
        time.sleep(self.secs)
        self.discard_seen = discard is not None and discard.is_set()   # the broker must tell an abandoned call that nobody is waiting
        self.done.set()
        from ultron.llm_provider import Reply
        return Reply(text="late", model="m")


def _ask(b):
    tid = b.handle(request("task.open", {}) | {"task_id": "new"})["result"]["task_id"]
    return b.handle(request("llm.ask", {"messages": MSGS, "chat": True}) | {"task_id": tid}), tid


def test_broker_per_call_timeout_frees_the_pipe_and_blocks_overlap(sandbox):
    b = sandbox.broker
    b.llm, b.llm_timeout = SlowGateway(1.0), 0.3
    t0 = time.monotonic()
    r, tid = _ask(b)
    assert time.monotonic() - t0 < 0.9
    assert r["decision"] == "allow" and r["result"] == {"ok": False, "error": "E_LLM_TIMEOUT"}
    r2 = b.handle(request("llm.ask", {"messages": MSGS, "chat": True}) | {"task_id": tid})   # the abandoned call is still running
    assert r2["result"] == {"ok": False, "error": "E_LLM_BUSY"} and b.llm.calls == 1
    assert b.llm.done.wait(3)
    time.sleep(0.2)
    assert b.llm.discard_seen is True
    b.llm.secs = 0
    r3 = b.handle(request("llm.ask", {"messages": MSGS, "chat": True}) | {"task_id": tid})
    assert r3["result"]["ok"] is True and b.llm.calls == 2


def test_broker_timeout_does_not_touch_fast_calls(sandbox):
    b = sandbox.broker
    b.llm, b.llm_timeout = SlowGateway(0.0), 5.0
    r, _ = _ask(b)
    assert set(r["result"]) == {"ok", "text", "model", "tin", "tout", "ttfb_ms", "retries"} and {k: r["result"][k] for k in ("ok", "text", "model")} == {"ok": True, "text": "late", "model": "m"}


# ---- (a)(b) owner-run scripts: parse + guard rails (they are NOT run here) -------------------------------------------
SCRIPTS = ["s1-firewall.ps1", "s1-owner-proof.ps1"]


@pytest.mark.parametrize("name", SCRIPTS)
def test_owner_script_parses_and_has_guard_rails(name):
    path = ROOT / "scripts" / name
    txt = path.read_text(encoding="utf-8")
    ps = ("$e=$null;[void][System.Management.Automation.Language.Parser]::ParseFile('%s',[ref]$null,[ref]$e);"
          "if($e.Count){$e|%%{$_.Message};exit 1}" % str(path).replace("'", "''"))
    r = subprocess.run(["powershell.exe", "-NoProfile", "-Command", ps], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "-cne 'YES'" in txt or "-cne \"YES\"" in txt                     # owner types YES
    assert "Start-Transcript" in txt and "RESULT" in txt
    for bad in ("Set-Acl", "icacls", "Add-LocalGroupMember", "New-LocalUser", "Set-ExecutionPolicy", "Read-Host -AsSecureString"):
        assert bad not in txt, bad


def test_firewall_script_has_apply_verify_rollback_and_only_its_own_rule():
    t = (ROOT / "scripts" / "s1-firewall.ps1").read_text(encoding="utf-8")
    for mode in ("Apply", "Verify", "Rollback"):
        assert mode in t
    assert "ULTRON-S1-agent-block-gateway" in t and "New-NetFirewallRule" in t and "Remove-NetFirewallRule" in t
    assert "Set-NetFirewallProfile" not in t and "Disable-NetFirewallRule" not in t and "-Action Allow" not in t
    assert "-Direction Outbound" in t and "-Action Block" in t and "-LocalUser" in t


def test_owner_proof_checks_key_isolation_and_broker_write():
    t = (ROOT / "scripts" / "s1-owner-proof.ps1").read_text(encoding="utf-8")
    for needle in ("ULTRON_LLM_KEY", "OpenProcess", "ultron-agent", "ultron-broker", "llm-guard", "gateway", "Rollback"):
        assert needle in t, needle
