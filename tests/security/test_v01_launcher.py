"""ULTRON v0.1 launcher, REAL Windows PowerShell 5.1 (lesson: offline mocks twice missed real PS behaviour).
run-ultron.ps1 -TestMode starts a real broker (test mode) and the real engine as separate processes under the current user on a test
pipe; the test then chats over HTTP, checks the audit file, runs stop-ultron.ps1 and checks both processes are gone."""
from __future__ import annotations

import http.client
import json
import re
import subprocess
import sys
import time
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows only")
REPO = Path(r"D:\ULTRON")
PS = ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File"]


class R:
    pass


def _ps51_env():
    """Windows PowerShell 5.1 cannot load its Security module (Get-Acl) when the parent shell is PowerShell 7 and passes its
    PSModulePath down; the real launcher is started from Windows PowerShell 5.1, so the test does the same (fails closed otherwise)."""
    import os
    return {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"}


def ps(script, *args, timeout=120):
    """Output goes to FILES: the launcher's children inherit pipes and would keep a pipe-reading parent waiting for them to end."""
    import tempfile
    d = REPO / ".pytest_tmp"
    d.mkdir(exist_ok=True)
    with tempfile.TemporaryFile(dir=d) as o, tempfile.TemporaryFile(dir=d) as e:
        p = subprocess.run(PS + [str(REPO / "scripts" / script), *args], stdout=o, stderr=e, stdin=subprocess.DEVNULL, timeout=timeout, env=_ps51_env())
        o.seek(0)
        e.seek(0)
        r = R()
        r.returncode, r.stdout, r.stderr = p.returncode, o.read().decode("utf-8", "replace"), e.read().decode("utf-8", "replace")
        return r


def alive(pid):
    out = subprocess.run(["tasklist", "/FI", f"PID eq {pid}", "/NH"], capture_output=True, text=True).stdout
    return str(pid) in out


@pytest.fixture
def root(tmp_path):
    r = tmp_path / "root"
    for d in ("workspace", "runtime/kill", "runtime/audit"):
        (r / d).mkdir(parents=True)
    (r / "workspace" / "inside.txt").write_text("synthetic control file\n")
    assert str(r).startswith(str(REPO / ".pytest_tmp"))
    return r


def test_parse_clean_under_ps51():
    for s in ("run-ultron.ps1", "stop-ultron.ps1"):
        r = subprocess.run(["powershell.exe", "-NoProfile", "-Command",
                            f"$e=$null;$t=$null;[void][Management.Automation.Language.Parser]::ParseFile('{REPO}\\scripts\\{s}',[ref]$t,[ref]$e);$e.Count"],
                           capture_output=True, text=True)
        assert r.stdout.strip() == "0", (s, r.stdout, r.stderr)


def test_scripts_are_ascii_lf_and_never_touch_passwords():
    for s in ("run-ultron.ps1", "stop-ultron.ps1"):
        b = (REPO / "scripts" / s).read_bytes()
        assert all(x < 128 for x in b)
        t = b.decode("ascii")
        assert not re.search(r"(?i)-AsPlainText|GetNetworkCredential|ConvertFrom-SecureString|SecureStringToBSTR|\.Password\b|Invoke-Expression|\biex\b|cmd\.exe", t)


def test_dry_run_changes_nothing_and_asks_nothing():
    r = ps("run-ultron.ps1", "-DryRun")
    assert r.returncode == 0 and "DRY RUN" in r.stdout and "xxxxxxxx" in r.stdout, r.stdout + r.stderr


@pytest.mark.parametrize("model", ["http://x", "stub; calc", "ollama:../x", ""])
def test_bad_model_refused(model):
    r = ps("run-ultron.ps1", "-DryRun", "-Model", model) if model else None
    if r is not None:
        assert r.returncode != 0 and "STOPPED" in (r.stdout + r.stderr)


def test_test_root_outside_pytest_tmp_refused():
    r = ps("run-ultron.ps1", "-TestMode", "-TestRoot", r"D:\ULTRON\workspace", "-DryRun")
    assert r.returncode != 0 and "STOPPED" in (r.stdout + r.stderr)


def test_full_start_chat_stop(root):
    r = ps("run-ultron.ps1", "-TestMode", "-TestRoot", str(root), "-NoBrowser", "-NoWait")
    assert r.returncode == 0, r.stdout + r.stderr
    m = re.search(r"Run record \(for stop-ultron.ps1\): (\S+\.json)", r.stdout)
    assert m, r.stdout
    rec = Path(m.group(1))
    run = json.loads(rec.read_text())
    try:
        assert alive(run["brokerPid"]) and alive(run["enginePid"])

        def post(path, body=None, tok=run["token"]):
            c = http.client.HTTPConnection("127.0.0.1", run["port"], timeout=15)
            h = {"X-Ultron-Token": tok}
            if body is not None:
                h["Content-Type"] = "application/json"
            c.request("POST", path, json.dumps(body) if body is not None else None, h)
            resp = c.getresponse()
            return resp.status, resp.read()

        st, b = post("/chat", {"text": "create launched.txt with it works"})
        assert st == 200 and "Created" in json.loads(b)["reply"]
        assert (root / "workspace" / "launched.txt").read_text() == "it works"
        st, b = post("/chat", {"text": "read ..\\x"})
        assert json.loads(b)["steps"][0]["decision"] == "deny"
        recs = [json.loads(x) for f in (root / "runtime" / "audit").glob("*.jsonl") for x in f.read_text().splitlines() if x.strip()]
        assert any(x.get("origin") == "model" and x.get("tool") == "fs.create" and x["decision"] == "allow" for x in recs)
        assert any(x.get("origin") == "model" and x["decision"] == "deny" for x in recs)
        assert post("/stop", tok="wrong")[0] == 401
        # C2 voice: the launcher started the STT service (test mode = fake transcriber) and wired it into the engine
        assert run["sttPid"] > 0 and alive(run["sttPid"]) and "sttToken" not in run
        c = http.client.HTTPConnection("127.0.0.1", run["port"], timeout=15)
        c.request("POST", "/stt", b"\x01\x00" * 1600, {"X-Ultron-Token": run["token"], "Content-Type": "application/octet-stream"})
        resp = c.getresponse()
        assert resp.status == 200 and json.loads(resp.read())["text"] == "fake transcript"
        # the STT token is in no run record or output file; it exists only in the engine bootstrap (.in, hasna-only logs\\, removed by stop-ultron.ps1)
        assert not any("stt_token" in f.read_text(errors="ignore") for f in REPO.joinpath("logs").glob(f"ultron-run-{run['stamp']}.*") if f.suffix != ".in")
    finally:
        s = ps("stop-ultron.ps1", "-RunFile", str(rec))
    assert "Engine: asked to stop" in s.stdout and "Broker: stopped" in s.stdout, s.stdout + s.stderr
    assert "STT: stopped" in s.stdout, s.stdout
    stt_pid = run["sttPid"]
    assert not rec.exists()
    assert not list(REPO.joinpath("logs").glob(f"ultron-run-{run['stamp']}.*")) or all(
        not p.name.endswith(".in") for p in REPO.joinpath("logs").glob(f"ultron-run-{run['stamp']}.*")), "bootstrap files with the token must be gone"
    for _ in range(40):
        if not alive(run["brokerPid"]) and not alive(run["enginePid"]):
            break
        time.sleep(0.25)
    assert not alive(run["brokerPid"]) and not alive(run["enginePid"]) and not alive(stt_pid)


def test_stt_token_never_in_argv_or_run_record_or_dryrun():
    t = (REPO / "scripts" / "run-ultron.ps1").read_text()
    assert "sttToken" not in t.split("$run = @{")[1].split("\n")[0]            # run record has the pid, never the token
    assert "ArgumentList" not in t.split("function Start-Stt")[1].split("\n}\n")[0]   # token goes over a stdin pipe, not argv
    assert "RedirectStandardInput = $true" in t.split("function Start-Stt")[1] or "RedirectStandardInput=$true" in t
    r = ps("run-ultron.ps1", "-DryRun")
    assert r.returncode == 0 and "STT service" in r.stdout and not re.search(r"[A-Za-z0-9_-]{43}", r.stdout.replace("x" * 43, ""))
