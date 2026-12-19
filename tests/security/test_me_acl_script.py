"""M-E slice 3: the pure SDDL functions of scripts\\memory-acl-apply.ps1 (dot-sourced; nothing is created or changed).
Evidence of the real ACLs comes only from the owner running the script; this proves the expected ACLs say what the charter says."""
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "memory-acl-apply.ps1"
H, A, B = "S-1-5-21-1-2-3-1001", "S-1-5-21-1-2-3-1002", "S-1-5-21-1-2-3-1003"


def ps(body: str) -> list[str]:
    code = f". '{SCRIPT}'; $H='{H}'; $A='{A}'; $B='{B}'; " + body
    r = subprocess.run(["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", code], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    return [x for x in r.stdout.splitlines() if x.strip()]


def test_script_parses():
    out = ps("$e=$null; [void][Management.Automation.Language.Parser]::ParseFile('%s',[ref]$null,[ref]$e); $e.Count" % SCRIPT)
    assert out[-1] == "0"


def test_memory_acl_exact_and_agent_is_read_only():
    out = ps("$s=Get-MemorySddl $H $A $B; (Test-AclSddlExact $s (Get-MemoryWant $H $A $B)).Ok; $s")
    assert out[0] == "True"
    sddl = out[1]
    assert f"(A;OICI;0x1200a9;;;{A})" in sddl                      # the agent: read and execute only
    assert f"(A;OICI;0x1301bf;;;{B})" in sddl                      # the broker: modify, no WRITE_DAC / WRITE_OWNER / DELETE_CHILD
    assert sddl.startswith("D:PAI(") and "(D;" not in sddl


def test_approvals_acl_exact_agent_denied_broker_read_only():
    out = ps("$s=Get-ApprovalsSddl $H $A $B; (Test-AclSddlExact $s (Get-ApprovalsWant $H $A $B)).Ok; $s")
    assert out[0] == "True"
    sddl = out[1]
    assert sddl.startswith(f"D:PAI(D;OICI;0x1f01ff;;;{A})")        # deny agent first
    assert f"(A;OICI;0x1200a9;;;{B})" in sddl                      # the broker can read approvals and nothing more
    assert f"(A;OICI;0x1301bf;;;{B})" not in sddl and f";;;{A})(A" not in sddl.split(f"(D;OICI;0x1f01ff;;;{A})")[1]


@pytest.mark.parametrize("what,expr", [
    ("agent gets write on memory", "$s=(Get-MemorySddl $H $A $B).Replace('0x1200a9;;;'+$A,'0x1301bf;;;'+$A); (Test-AclSddlExact $s (Get-MemoryWant $H $A $B)).Ok"),
    ("broker gets write on approvals", "$s=(Get-ApprovalsSddl $H $A $B).Replace('0x1200a9;;;'+$B,'0x1301bf;;;'+$B); (Test-AclSddlExact $s (Get-ApprovalsWant $H $A $B)).Ok"),
    ("inheritance on", "$s=(Get-ApprovalsSddl $H $A $B).Replace('D:PAI','D:AI'); (Test-AclSddlExact $s (Get-ApprovalsWant $H $A $B)).Ok"),
    ("extra Users ACE", "$s=(Get-MemorySddl $H $A $B)+'(A;OICI;0x1f01ff;;;S-1-5-32-545)'; (Test-AclSddlExact $s (Get-MemoryWant $H $A $B)).Ok"),
    ("deny after allow", "$s='D:PAI(A;OICI;0x1f01ff;;;'+$H+')(D;OICI;0x1f01ff;;;'+$A+')'; (Test-AclSddlExact $s (Get-ApprovalsWant $H $A $B)).Ok"),
])
def test_wrong_acls_are_refused(what, expr):
    assert ps(expr)[-1] == "False", what


def test_preflight_refuses_existing_folders_and_non_owner():
    out = ps("$f=@{Elevated=$true;UserName='PC\\hasna';AgentSid=$A;BrokerSid=$B;ApprovalsParentExists=$true;MemExists=$true;ApprExists=$false}; "
             "(Test-ApplyPreflight $f).Ok; $f.MemExists=$false; (Test-ApplyPreflight $f).Ok; $f.UserName='PC\\other'; (Test-ApplyPreflight $f).Ok")
    assert out == ["False", "True", "False"]


def test_owner_rights_reaches_the_pending_subfolder():
    sddl = ps("Get-MemorySddl $H $A $B")[0]
    assert "(A;OICIIO;0x1301bf;;;S-1-3-4)" in sddl                  # flags 11: files and subfolders, so the broker gets no implicit WRITE_DAC on pending\
    assert ps("$s=(Get-MemorySddl $H $A $B).Replace('OICIIO','OIIO'); (Test-AclSddlExact $s (Get-MemoryWant $H $A $B)).Ok")[-1] == "False"
