"""M4 close-out (2026-12-17): demo script, Explorer-window close on STOP, reason codes in the contract doc. Written BEFORE the code (red).
The demo runs a REAL broker (test mode, as the current user) and calls every tool through BrokerClient, the engine's own path."""
from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"


def ps_parse_errors(path: Path) -> str:
    ps = ("$e=$null;[void][System.Management.Automation.Language.Parser]::ParseFile('%s',[ref]$null,[ref]$e);"
          "if($e.Count){$e|%%{$_.Message};exit 1}" % str(path).replace("'", "''"))
    r = subprocess.run(["powershell.exe", "-NoProfile", "-Command", ps], capture_output=True, text=True)
    return "" if r.returncode == 0 else r.stdout + r.stderr


@pytest.mark.parametrize("name", ["m4-demo.ps1", "close-folder-windows.ps1", "stop-ultron.ps1"])
def test_scripts_parse_and_have_no_forbidden_calls(name):
    path = SCRIPTS / name
    assert ps_parse_errors(path) == ""
    t = path.read_text(encoding="utf-8")
    for bad in ("Set-Acl", "icacls", "Add-LocalGroupMember", "New-LocalUser", "Set-ExecutionPolicy", "Read-Host -AsSecureString",
                "Stop-Process", "taskkill /IM", "Remove-Item -Recurse"):
        assert bad not in t, (name, bad)


def test_stop_calls_the_explorer_closer_and_the_closer_is_scoped():
    stop = (SCRIPTS / "stop-ultron.ps1").read_text(encoding="utf-8")
    assert "close-folder-windows.ps1" in stop and "computer.json" in stop
    c = (SCRIPTS / "close-folder-windows.ps1").read_text(encoding="utf-8")
    assert "Shell.Application" in c and "explorer.exe" in c.lower() and "-Roots" in c
    assert "Quit()" in c and "Stop-Process" not in c   # a window is closed, no process is killed


def test_demo_runs_every_tool_through_the_broker_client_and_prints_pass_fail_and_denials():
    r = subprocess.run(["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(SCRIPTS / "m4-demo.ps1"), "-SkipGui"],
                       capture_output=True, text=True, timeout=120)
    out = r.stdout
    assert r.returncode == 0, out + r.stderr
    for tool in ("system.status", "file.search"):
        assert re.search(rf"^PASS\s+{re.escape(tool)}\b", out, re.M), out
    for tool in ("app.open", "folder.open"):
        assert re.search(rf"^SKIP\s+{re.escape(tool)}\b", out, re.M), out        # -SkipGui: nothing opens on the owner's desktop
    for code in ("E_APP_NOT_ALLOWED", "E_LEVEL_REQUIRES_APPROVAL", "E_PATH_OUTSIDE_WORKSPACE", "E_SCHEMA_INVALID"):
        assert re.search(rf"^DENIED\s+.*{code}", out, re.M), (code, out)
    assert "FAIL" not in re.sub(r"(?m)^SUMMARY.*$", "", out) and re.search(r"^SUMMARY: \d+ passed, 0 failed", out, re.M), out


def test_demo_never_touches_the_real_policy_or_workspace():
    t = (SCRIPTS / "m4-demo.ps1").read_text(encoding="utf-8")
    assert ".pytest_tmp" in t and "--test-root" in t and "BrokerClient" in (SCRIPTS / "m4-demo.py").read_text(encoding="utf-8")


def test_policy_file_with_a_utf8_bom_still_loads(tmp_path):
    """Windows PowerShell 5.1 and Notepad write a BOM; before this the loader failed closed and every folder tool said 'outside'."""
    from ultron import broker_computer
    p = tmp_path / "computer.json"
    p.write_bytes(b"\xef\xbb\xbf" + b'{"apps": {"calc": "C:\\\\Windows\\\\System32\\\\calc.exe"}, "folders": ["D:\\\\ULTRON\\\\workspace"]}')
    c = broker_computer.load(p)
    assert c is not None and c.apps == {"calc": "C:\\Windows\\System32\\calc.exe"} and c.roots == ["D:\\ULTRON\\workspace"]
    p.write_bytes(b'{"apps": {"x": "relative.exe"}, "folders": []}')
    assert broker_computer.load(p) is None   # still fail closed on a bad entry


def test_new_reason_codes_are_in_the_broker_contract():
    doc = (ROOT / "docs" / "architecture" / "broker-interface-v1.md").read_text(encoding="utf-8")
    for code in ("E_APP_NOT_ALLOWED", "E_LLM_TIMEOUT", "E_LLM_BUSY"):
        assert code in doc, code
