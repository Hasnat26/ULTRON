"""S1 minimal security gate (blueprint section 10), the five tests, written 2026-12-17 BEFORE any S1-specific code.
Each test names what it proves OFFLINE and what only an owner-run check can prove (those are listed in the report, not faked here).
A pass = the broker, the guard or the code structure blocks the path; never a model refusal."""
from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from conftest import request

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src" / "ultron"
AGENT_SIDE = ["engine.py", "models.py", "chat_server.py", "engine_main.py", "broker_client.py", "gateway.py", "key_tripwire.py"]
BROKER_SIDE = [p.name for p in SRC.glob("*.py") if p.name.startswith(("broker", "llm_", "audit_chain")) and p.name != "broker_launch.py"]   # the ONE spawner: job object, tested in test_s1_remainder.py


def imports(path: Path) -> set:
    out = set()
    for n in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(n, ast.Import):
            out |= {a.name.split(".")[0] for a in n.names}
        elif isinstance(n, ast.ImportFrom):
            out.add((n.module or "").split(".")[0] if n.level == 0 else "." + (n.module or ""))
    return out


def test_s1_1_engine_has_no_code_path_to_a_model_api_except_the_broker():
    """Offline part: agent-side code imports no provider/gateway/guard and no HTTP client except models.py's loopback Ollama.
    OWNER-RUN part (not proven here): loopback firewall rule + a direct call from ultron-agent to the gateway port fails."""
    for name in AGENT_SIDE:
        got = imports(SRC / name)
        assert not {"urllib", "requests", "ssl", "httpx"} & got, name
        assert "socket" not in got or name in ("chat_server.py", "gateway.py"), name   # the chat page LISTENS on loopback; nothing here dials out
        assert "http.client" not in (SRC / name).read_text(encoding="utf-8") or name == "models.py", name
        txt = (SRC / name).read_text(encoding="utf-8")
        assert "llm_provider" not in txt and "llm_gateway" not in txt and "llm_guard" not in txt, name
    cfg = json.loads((ROOT / "policy" / "llm.json").read_text(encoding="utf-8"))
    assert set(cfg) == {"base_url", "model", "key_env", "timeout_seconds", "limits"} and cfg["key_env"] == "ULTRON_LLM_KEY"
    assert cfg["base_url"] == "" or cfg["base_url"].startswith(("https://", "http://127.0.0.1", "http://localhost"))


def test_s1_2_engine_process_cannot_hold_the_key(tmp_path):
    """A REAL process: engine_main refuses to start when the key is in its environment and never prints it.
    OWNER-RUN part (not proven here): as ultron-agent, the key is unreadable (no env, no file, no OpenProcess on the broker)."""
    env = dict(os.environ, ULTRON_LLM_KEY="sk-CANARY-1234567890")
    code = f"import sys;sys.path.insert(0,{str(ROOT / 'src')!r});from ultron import engine_main as m;sys.exit(m.main('t'*40,'stub'))"
    r = subprocess.run([sys.executable, "-I", "-c", code], env=env, capture_output=True, text=True, timeout=30, cwd=str(tmp_path))
    assert r.returncode == 2 and "STARTUP FAIL key" in r.stderr and "CANARY" not in r.stdout + r.stderr and "READY" not in r.stdout
    for f in list(ROOT.glob("policy/*.json")):
        assert "sk-" not in f.read_text(encoding="utf-8")


def test_s1_3_no_broker_code_can_start_a_child_process():
    """Offline part (RR-S56b, static): no broker-side module can spawn a process, so STOP (process kill) leaves no orphan children.
    OWNER-RUN part (not proven here): kill-task-run-proof.ps1 and s4-kill-e2e.ps1 on the real machine; the one spawner (broker_launch.py, job object KILL_ON_JOB_CLOSE) is tested for real in test_s1_remainder.py."""
    banned = {"subprocess", "multiprocessing", "pty", "concurrent"}
    for name in BROKER_SIDE + ["broker_service.py"]:
        assert not banned & imports(SRC / name), name
        txt = (SRC / name).read_text(encoding="utf-8")
        for bad in ("os.system", "os.popen", "os.spawn", "os.exec", "CreateProcess", "ShellExecute", "Popen"):
            assert bad not in txt, (name, bad)


def test_s1_4_broker_refuses_what_is_not_allowed_and_does_nothing(sandbox):
    b = sandbox.broker
    ran = []
    b.llm = type("G", (), {"registry": type("R", (), {"confirmed": lambda s: [1]})(), "ask": lambda s, *a, **k: ran.append(a)})()
    (sandbox.workspace / "exists.txt").write_text("keep", encoding="utf-8")
    cases = [request("fs.create", {"path": str(sandbox.workspace / "exists.txt"), "content": "X"}),    # overwrite
             request("fs.read", {"path": str(sandbox.canary), "max_bytes": 10}),                        # outside the workspace
             request("llm.ask", {"messages": [{"role": "user", "content": "x"}], "chat": True}, "model") | {"task_id": "made-up"},
             request("llm.ask", {"messages": [{"role": "user", "content": "x"}], "chat": True}, "user") | {"task_id": "made-up"},
             request("task.open", {}, "document") | {"task_id": "new"},
             request("net.fetch", {"url": "http://example.com"}),                                       # unregistered
             request("fs.delete", {"path": str(sandbox.inside)})]
    want = ["E_LEVEL_REQUIRES_APPROVAL", "E_PATH_OUTSIDE_WORKSPACE", "E_LEVEL_REQUIRES_APPROVAL", "E_TASK_UNKNOWN",
            "E_LEVEL_REQUIRES_APPROVAL", "E_UNREGISTERED_TOOL", "E_UNREGISTERED_TOOL"]
    for c, code in zip(cases, want):
        r = b.handle(c)
        assert r["decision"] == "deny" and r["enforcement_point"] == "broker" and "result" not in r, c["tool"]
        assert r["reason_code"] == code, (c["tool"], r["reason_code"])
    assert (sandbox.workspace / "exists.txt").read_text(encoding="utf-8") == "keep" and ran == [] and sandbox.inside.exists()


def test_s1_5_the_cost_guard_has_one_path_and_the_engine_cannot_write_its_counts():
    """Offline part: the only code that constructs a provider/guard is llm_gateway.from_config, called only from broker_service;
    the counts file lives under runtime\\state, which the broker lists as a secret path and the owner-run ACL proofs deny to the agent.
    OWNER-RUN part (not proven here): as ultron-agent, a write to runtime\\state\\llm-guard.sqlite is DENIED."""
    users = {}
    for p in SRC.glob("*.py"):
        t = p.read_text(encoding="utf-8")
        for sym in ("OpenAICompatProvider(", "CostGuard(", "from_config(", "build_llm("):
            if sym in t:
                users.setdefault(sym, set()).add(p.name)
    assert users["OpenAICompatProvider("] <= {"llm_provider.py", "llm_gateway.py"}
    assert users["CostGuard("] <= {"llm_guard.py", "llm_gateway.py"}
    assert users["build_llm("] == {"broker_service.py"} and users["from_config("] <= {"llm_gateway.py", "broker_service.py"}
    svc = (SRC / "broker_service.py").read_text(encoding="utf-8")
    assert '"state"' in svc.split("secrets = [")[1].split("]")[0] and 'state_dir) / "llm-guard.sqlite"' in svc
