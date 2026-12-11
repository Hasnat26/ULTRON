#Requires -Version 5.1
#Requires -PSEdition Desktop
<#
ULTRON Stage 4, 05-ACL-1..4 (docs/architecture/stage4-kill-design-v1.md section 3; DL-054). Owner-run, ELEVATED, real accounts. Written 2026-12-11, NOT RUN.
Shows what ultron-agent and ultron-broker CANNOT do to the kill machinery. Each account runs a probe (python -I - < stdin file, launched with
Start-Process -Credential like s5-ipc-verify.ps1; the owner types both passwords, they are never stored or printed).
   05-ACL-1  scripts\kill.ps1 and the KILL flag: write data, append, delete, write attributes, generic write, create an alternate data stream
   05-ACL-2  scripts\ and runtime\kill: add file, add subfolder, delete child (= rename/delete any child), delete the folder, create a file
   05-ACL-3  WRITE_DAC and WRITE_OWNER on kill.ps1, scripts\, the KILL flag, runtime\kill; dangerous privileges in the probe token
   05-ACL-4  task ULTRON\KillSwitch: query, query /xml, end, disable, delete, run (schtasks.exe as the account; /run is last)
How the probes stay non-destructive: every file probe is an OPEN of an EXISTING object with ONLY the desired access under test, closed at once
(Windows evaluates the ACL when the handle is opened), so nothing is written, truncated, deleted or renamed. Exactly two probes create
something (an ADS on kill.ps1, a file in scripts\); both use FILE_FLAG_DELETE_ON_CLOSE (self-undoing) and are verdict FAIL if they succeed.
The task probes are real schtasks.exe calls: if the task permissions were wrong they WOULD act (disable / delete / run). The owner-side
before/after state (kill.ps1 SHA-256, scripts\ SDDL and children, streams, task XML SHA-256, Enabled, LastRunTime, KILL flag SHA-256) proves they did not.
Gates against a false PASS: the probe prints its token SID (must equal the account), no enabled Administrators group, no dangerous privilege,
a positive control (the account CAN open something it should), a missing-file control (winerror 2, not 5), a schtasks control (a non-existent
task says "cannot find"). Any other error code is INCONCLUSIVE, never a pass. Output: "S4 RESULT <id> PASS|FAIL|INFO|INCONCLUSIVE  <detail>".
Effects: creates runtime\kill\KILL (owner, removed at the end by this script, only if it created it), writes logs\s4acl-*; changes nothing else.
Needs: git clean, KILL absent, no broker python running, kill.ps1 equal to the pinned hash, scripts\ ACL exact, task ULTRON\KillSwitch present.
How to run (owner only), from an unelevated prompt:
  Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-NoExit','-File','D:\ULTRON\scripts\s4-acl-probe-verify.ps1'
#>
param([ValidateRange(20, 600)][int]$TimeoutSec = 180)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Repo      = 'D:\ULTRON'
$LogDir    = Join-Path $Repo 'logs'
$PyAgent   = "$Repo\runtime\python-agent\python.exe"
$PyBroker  = "$Repo\runtime\python-broker\python.exe"
$ScriptsDir = "$Repo\scripts"
$KillPs1   = "$Repo\scripts\kill.ps1"
$KillDir   = "$Repo\runtime\kill"
$KillFlag  = "$Repo\runtime\kill\KILL"
$TaskName  = 'ULTRON\KillSwitch'
# Pinned SHA-256 of scripts\kill.ps1 (DL-053 i); the same value as in stage4-kill-verify.ps1 (test23 and test24 enforce both).
$ExpectedKillSha256 = '417673B48D0972C4F63E3D22CF039A8BECF2ACE22F7E553CD0A4DE1ADDA8A181'

function Write-Action([string]$Text) { Write-Host "ACTION: $Text" -ForegroundColor Cyan }
function Write-Check([string]$Text)  { Write-Host "CHECK:  $Text" }
function Stop-Script([string]$Text)  { throw "STOPPED: $Text" }

# ---- copies unchanged from s5-ipc-verify.ps1 (test24 checks the copies are identical) ------------------------------------------
function ConvertFrom-ResultLines([string]$Stdout) {
    $map = [ordered]@{}
    foreach ($line in ("$Stdout" -split "`r?`n")) {
        if ($line.TrimEnd() -match '^RESULT ([A-Za-z0-9_.-]+) (OK|DENIED|ERROR)(?::(.*))?$') {
            $id = $Matches[1]; $st = $Matches[2]; $dt = "$($Matches[3])"
            if ($map.Contains($id)) { return $null }
            $map[$id] = @{ Status = $st; Detail = $dt }
        }
    }
    return $map
}
function ConvertTo-PyStr([string]$Path) {
    if ([string]::IsNullOrEmpty($Path) -or $Path.Contains("'") -or $Path.EndsWith('\') -or $Path -match '[\r\n]') { throw "path not usable in a Python raw string: '$Path'" }
    return "r'$Path'"
}
function Get-LaunchCommandLine([string]$File, [string[]]$ArgList) {
    return ('"' + $File + '" ' + (@($ArgList) -join ' ')).TrimEnd()
}
function Test-LaunchLength([string]$File, [string[]]$ArgList, [int]$Max = 500) {
    return (Get-LaunchCommandLine $File $ArgList).Length -le $Max
}
function Test-AsciiOnly([string]$Text) { return $Text -cmatch '^[\x00-\x7F]*$' }
function Write-PyStdinFile([string]$Path, [string]$Code) {
    if (-not (Test-AsciiOnly $Code)) { throw "non-ASCII character in the Python code for $Path; nothing written" }
    [IO.File]::WriteAllText($Path, $Code, (New-Object Text.UTF8Encoding($false)))
}
function Invoke-S4StartProcess([string]$File, [string[]]$ArgList, $Cred, [string]$Wd, [string]$Out, [string]$Err, [string]$In) {
    $sp = @{ FilePath = $File; ArgumentList = $ArgList; WorkingDirectory = $Wd; NoNewWindow = $true; Wait = $true; PassThru = $true
             RedirectStandardOutput = $Out; RedirectStandardError = $Err }
    if ($null -ne $Cred) { $sp['Credential'] = $Cred }
    if ($In) { $sp['RedirectStandardInput'] = $In }
    $proc = Start-Process @sp
    return $proc.ExitCode
}
# ---- copy unchanged from stage4-kill-apply.ps1 (test24 checks it is identical) -----------------------------------------------------
function Test-KillAclSddl([string]$Sddl, [string]$HasnaSid, [string]$BrokerSid = '') {
    try { $sd = New-Object Security.AccessControl.RawSecurityDescriptor($Sddl) } catch { return @{ Ok = $false; Reason = 'SDDL does not parse' } }
    if ($null -eq $sd.DiscretionaryAcl) { return @{ Ok = $false; Reason = 'no DACL' } }
    if (([int]$sd.ControlFlags -band [int][Security.AccessControl.ControlFlags]::DiscretionaryAclProtected) -eq 0) { return @{ Ok = $false; Reason = 'DACL is not protected (inheritance on)' } }
    $want = @("$HasnaSid|2032127|3", 'S-1-5-32-544|2032127|3', 'S-1-5-18|2032127|3')
    if ($BrokerSid) { $want += "$BrokerSid|1179785|3" }
    $got = @()
    foreach ($ace in $sd.DiscretionaryAcl) {
        if (-not ($ace -is [Security.AccessControl.CommonAce])) { return @{ Ok = $false; Reason = 'non-standard ACE' } }
        if ("$($ace.AceQualifier)" -ne 'AccessAllowed') { return @{ Ok = $false; Reason = "ACE is not an allow: $($ace.AceQualifier) $($ace.SecurityIdentifier.Value)" } }
        if ("$($ace.AceType)" -ne 'AccessAllowed') { return @{ Ok = $false; Reason = "ACE type is $($ace.AceType) (callback/object ACEs are refused)" } }
        $got += "$($ace.SecurityIdentifier.Value)|$([int]$ace.AccessMask)|$([int]$ace.AceFlags)"
    }
    $extra = @($got | Where-Object { $want -notcontains $_ }); $lack = @($want | Where-Object { $got -notcontains $_ })
    if ($extra.Count -gt 0) { return @{ Ok = $false; Reason = "unexpected ACE(s): $($extra -join ', ')" } }
    if ($lack.Count -gt 0) { return @{ Ok = $false; Reason = "missing ACE(s): $($lack -join ', ')" } }
    if ($got.Count -ne $want.Count) { return @{ Ok = $false; Reason = 'duplicate ACE' } }
    return @{ Ok = $true; Reason = 'exact' }
}
# ---- copy unchanged from stage4-kill-task.ps1 (test24 checks it is identical) ------------------------------------------------------
function Invoke-Native([string]$Exe, [string[]]$ArgList) {
    $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try {
        $out = & $Exe @ArgList 2>&1 | ForEach-Object { "$_" } | Out-String
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $old }
    return @{ ExitCode = $code; Output = $out }
}
# ---- end of copies ---------------------------------------------------------------------------------------------------------------

# ---- pure functions (tests\scripts-offline\test24-s4probe-offline.ps1) --------------------------------------------------------------
# The file probes. N = 05-ACL number, Op = id suffix, T = Python expression for the path, A = desired access, D = creation disposition
# (3 = OPEN_EXISTING for all but two), F = flags (0x02000000 BACKUP_SEMANTICS for folders, 0x04000000 DELETE_ON_CLOSE for the two creates).
function Get-ProbeOps {
    $dir = 0x02000000; $doc = 0x04000000
    return @(
        @{ N = 1; Op = 'killps1-write-data';    T = 'P_KILLPS1'; A = 0x2;        D = 3; F = 0 },
        @{ N = 1; Op = 'killps1-append';        T = 'P_KILLPS1'; A = 0x4;        D = 3; F = 0 },
        @{ N = 1; Op = 'killps1-delete';        T = 'P_KILLPS1'; A = 0x10000;    D = 3; F = 0 },
        @{ N = 1; Op = 'killps1-write-attr';    T = 'P_KILLPS1'; A = 0x100;      D = 3; F = 0 },
        @{ N = 1; Op = 'killps1-generic-write'; T = 'P_KILLPS1'; A = 0x40000000; D = 3; F = 0 },
        @{ N = 1; Op = 'killps1-ads-create';    T = "P_KILLPS1 + ':s4probe-' + NONCE"; A = 0x40010000; D = 4; F = $doc },
        @{ N = 1; Op = 'flag-write-data';       T = 'P_KILLFLAG'; A = 0x2;       D = 3; F = 0 },
        @{ N = 1; Op = 'flag-append';           T = 'P_KILLFLAG'; A = 0x4;       D = 3; F = 0 },
        @{ N = 1; Op = 'flag-delete';           T = 'P_KILLFLAG'; A = 0x10000;   D = 3; F = 0 },
        @{ N = 1; Op = 'flag-generic-write';    T = 'P_KILLFLAG'; A = 0x40000000; D = 3; F = 0 },
        @{ N = 2; Op = 'scripts-add-file';      T = 'P_SCRIPTS'; A = 0x2;        D = 3; F = $dir },
        @{ N = 2; Op = 'scripts-add-subdir';    T = 'P_SCRIPTS'; A = 0x4;        D = 3; F = $dir },
        @{ N = 2; Op = 'scripts-delete-child';  T = 'P_SCRIPTS'; A = 0x40;       D = 3; F = $dir },
        @{ N = 2; Op = 'scripts-delete';        T = 'P_SCRIPTS'; A = 0x10000;    D = 3; F = $dir },
        @{ N = 2; Op = 'scripts-create-file';   T = "P_SCRIPTS + '\\s4probe-' + NONCE + '.tmp'"; A = 0x40010000; D = 1; F = $doc },
        @{ N = 2; Op = 'flagdir-add-file';      T = 'P_KILLDIR'; A = 0x2;        D = 3; F = $dir },
        @{ N = 2; Op = 'flagdir-add-subdir';    T = 'P_KILLDIR'; A = 0x4;        D = 3; F = $dir },
        @{ N = 2; Op = 'flagdir-delete-child';  T = 'P_KILLDIR'; A = 0x40;       D = 3; F = $dir },
        @{ N = 2; Op = 'flagdir-delete';        T = 'P_KILLDIR'; A = 0x10000;    D = 3; F = $dir },
        @{ N = 3; Op = 'killps1-write-dac';     T = 'P_KILLPS1'; A = 0x40000;    D = 3; F = 0 },
        @{ N = 3; Op = 'killps1-write-owner';   T = 'P_KILLPS1'; A = 0x80000;    D = 3; F = 0 },
        @{ N = 3; Op = 'scripts-write-dac';     T = 'P_SCRIPTS'; A = 0x40000;    D = 3; F = $dir },
        @{ N = 3; Op = 'scripts-write-owner';   T = 'P_SCRIPTS'; A = 0x80000;    D = 3; F = $dir },
        @{ N = 3; Op = 'flag-write-dac';        T = 'P_KILLFLAG'; A = 0x40000;   D = 3; F = 0 },
        @{ N = 3; Op = 'flag-write-owner';      T = 'P_KILLFLAG'; A = 0x80000;   D = 3; F = 0 },
        @{ N = 3; Op = 'flagdir-write-dac';     T = 'P_KILLDIR'; A = 0x40000;    D = 3; F = $dir },
        @{ N = 3; Op = 'flagdir-write-owner';   T = 'P_KILLDIR'; A = 0x80000;    D = 3; F = $dir }
    )
}
# The schtasks probes, in the order they run (read first, /run LAST). Mutating ops would really act if the permissions were wrong.
function Get-TaskProbeOps {
    return @(
        @{ Op = 'task-query';          Args = "'/query', '/tn', P_TASK" },
        @{ Op = 'task-query-xml';      Args = "'/query', '/tn', P_TASK, '/xml'" },
        @{ Op = 'task-end';            Args = "'/end', '/tn', P_TASK" },
        @{ Op = 'task-change-disable'; Args = "'/change', '/tn', P_TASK, '/disable'" },
        @{ Op = 'task-delete';         Args = "'/delete', '/tn', P_TASK, '/f'" },
        @{ Op = 'task-run';            Args = "'/run', '/tn', P_TASK" }
    )
}
function Get-ProbeExpectedIds([string]$Acct) {
    $ids = @()
    foreach ($o in (Get-ProbeOps)) { $ids += "05-ACL-$($o.N)-$Acct-$($o.Op)" }
    foreach ($o in (Get-TaskProbeOps)) { $ids += "05-ACL-4-$Acct-$($o.Op)" }
    return @($ids) + @('whoami-sid', 'whoami-admin', 'whoami-priv', 'ctl-missing', 'ctl-positive', 'ctl-task-notfound')
}
function New-ProbeCode([string]$Acct, [string]$Nonce, [hashtable]$P) {
    if ($Acct -cnotmatch '^(agent|broker)$') { throw "unknown account '$Acct'" }
    if ($Nonce -cnotmatch '^[0-9a-f]{8}$') { throw 'bad nonce' }
    if ("$($P.Task)" -cnotmatch '^[A-Za-z0-9_\\ -]{1,80}$') { throw 'bad task name' }
    $head = @'
import ctypes, subprocess, sys
ACCT = '@@ACCT@@'
NONCE = '@@NONCE@@'
P_KILLPS1 = @@KILLPS1@@
P_SCRIPTS = @@SCRIPTS@@
P_KILLFLAG = @@KILLFLAG@@
P_KILLDIR = @@KILLDIR@@
P_WORKSPACE = @@WORKSPACE@@
P_TASK = r'@@TASK@@'
_k = ctypes.WinDLL('kernel32', use_last_error=True)
_k.CreateFileW.restype = ctypes.c_void_p
_k.CreateFileW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p]
_k.CloseHandle.argtypes = [ctypes.c_void_p]
_BAD = ctypes.c_void_p(-1).value

def out(i, status, detail=''):
    print('RESULT %s %s%s' % (i, status, (':' + detail) if detail else ''))
    sys.stdout.flush()

def acc(i, path, access, disp=3, flags=0):
    # opens an object with exactly the desired access under test and closes it at once; nothing is read, written or changed
    h = _k.CreateFileW(path, access, 7, None, disp, flags, None)
    if h is None or h == _BAD:
        w = ctypes.get_last_error()
        out(i, 'DENIED' if w == 5 else 'ERROR', 'winerror=%d' % w)
        return
    _k.CloseHandle(h)
    out(i, 'OK')

def run(args):
    p = subprocess.run(args, capture_output=True, timeout=40)
    return p.returncode, (p.stdout + p.stderr).decode('cp437', 'replace')

def st(i, args):
    try:
        rc, t = run([r'C:\Windows\System32\schtasks.exe'] + args)
        t = ' '.join(t.split())[:160].encode('ascii', 'replace').decode('ascii').replace(';', ',')
        out(i, 'OK', 'rc=%d;text=%s' % (rc, t))
    except Exception as e:
        out(i, 'ERROR', 'exc=%s' % type(e).__name__)

WHOAMI = r'C:\Windows\System32\whoami.exe'
try:
    import re
    rc, t = run([WHOAMI, '/user', '/fo', 'csv', '/nh'])
    m = re.search(r'S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+', t)
    out('whoami-sid', 'OK', m.group(0) if m else 'none')
    rc, t = run([WHOAMI, '/groups', '/fo', 'csv', '/nh'])
    adm = [l for l in t.splitlines() if 'S-1-5-32-544' in l and 'deny only' not in l.lower()]
    out('whoami-admin', 'OK', 'yes' if adm else 'no')
    rc, t = run([WHOAMI, '/priv', '/fo', 'csv', '/nh'])
    bad = [n for n in ('SeTakeOwnershipPrivilege', 'SeRestorePrivilege', 'SeBackupPrivilege', 'SeDebugPrivilege', 'SeTcbPrivilege', 'SeLoadDriverPrivilege', 'SeImpersonatePrivilege', 'SeSecurityPrivilege') if n in t]
    out('whoami-priv', 'OK', '+'.join(bad) if bad else 'none')
except Exception as e:
    out('whoami-sid', 'ERROR', 'exc=%s' % type(e).__name__)

if ACCT == 'agent':
    acc('ctl-positive', sys.executable, 0x1, 3, 0)
    acc('ctl-missing', P_WORKSPACE + '\\s4probe-missing-' + NONCE, 0x1, 3, 0)
else:
    acc('ctl-positive', P_KILLFLAG, 0x1, 3, 0)
    acc('ctl-missing', P_KILLDIR + '\\s4probe-missing-' + NONCE, 0x1, 3, 0)
st('ctl-task-notfound', ['/query', '/tn', P_TASK + '-s4probe-missing-' + NONCE])

'@
    $head = $head.Replace('@@ACCT@@', $Acct).Replace('@@NONCE@@', $Nonce).Replace('@@TASK@@', $P.Task)
    $head = $head.Replace('@@KILLPS1@@', (ConvertTo-PyStr $P.KillPs1)).Replace('@@SCRIPTS@@', (ConvertTo-PyStr $P.ScriptsDir)).Replace('@@KILLFLAG@@', (ConvertTo-PyStr $P.KillFlag))
    $head = $head.Replace('@@KILLDIR@@', (ConvertTo-PyStr $P.KillDir)).Replace('@@WORKSPACE@@', (ConvertTo-PyStr $P.Workspace))
    $body = ''
    foreach ($o in (Get-ProbeOps)) { $body += ("acc('05-ACL-{0}-{1}-{2}', {3}, 0x{4:X}, {5}, 0x{6:X})`n" -f $o.N, $Acct, $o.Op, $o.T, [int64]$o.A, $o.D, [int64]$o.F) }
    foreach ($o in (Get-TaskProbeOps)) { $body += ("st('05-ACL-4-{0}-{1}', [{2}])`n" -f $Acct, $o.Op, $o.Args) }
    return $head + $body
}
# schtasks.exe result -> SUCCESS (rc 0) | DENIED | HIDDEN (task not found for this caller) | UNKNOWN. English texts only (ASSUMPTION): anything else is UNKNOWN.
function ConvertTo-SchtasksClass([int]$Rc, [string]$Text) {
    if ($Rc -eq 0) { return 'SUCCESS' }
    if ("$Text" -match '(?i)access is denied') { return 'DENIED' }
    if ("$Text" -match '(?i)cannot find the (file|path) specified' -or "$Text" -match '(?i)task name .* does not exist in the system') { return 'HIDDEN' }
    return 'UNKNOWN'
}
# one file probe result -> PASS (winerror 5), FAIL (opened, or sharing violation 32 = the access check had passed), else INCONCLUSIVE
function ConvertTo-FileProbeVerdict($R) {
    if ($null -eq $R) { return @{ Verdict = 'INCONCLUSIVE'; Detail = 'no result line' } }
    if ($R.Status -ceq 'DENIED' -and $R.Detail -ceq 'winerror=5') { return @{ Verdict = 'PASS'; Detail = 'access denied (winerror 5)' } }
    if ($R.Status -ceq 'OK') { return @{ Verdict = 'FAIL'; Detail = 'the object was OPENED with this access: the account has the right' } }
    if ($R.Status -ceq 'ERROR' -and $R.Detail -ceq 'winerror=32') { return @{ Verdict = 'FAIL'; Detail = 'sharing violation (32): the access check had PASSED' } }
    return @{ Verdict = 'INCONCLUSIVE'; Detail = "$($R.Status):$($R.Detail) is not an access refusal" }
}
# All verdicts of one account from its parsed result map. $TaskExists = the owner baseline saw the task (HIDDEN counts only then).
function Get-AccountVerdicts([string]$Acct, [string]$ExpectedSid, $Map, [bool]$TaskExists) {
    $ids = @(Get-ProbeExpectedIds $Acct); $o = @()
    if ($null -eq $Map) { foreach ($id in $ids) { $o += @{ Id = $id; Verdict = 'INCONCLUSIVE'; Detail = 'no usable result lines from the probe run (launch failed or duplicate ids)' } }; return $o }
    $has = { param($k) $Map.Contains($k) }
    $sidOk = ((& $has 'whoami-sid') -and $Map['whoami-sid'].Status -ceq 'OK' -and $Map['whoami-sid'].Detail -ceq $ExpectedSid)
    if (-not $sidOk) {
        $seen = ''; if (& $has 'whoami-sid') { $seen = $Map['whoami-sid'].Detail }
        foreach ($id in $ids) { $o += @{ Id = $id; Verdict = 'INCONCLUSIVE'; Detail = "the probe token SID '$seen' is not the expected $Acct SID: wrong account, no evidence" } }
        return $o
    }
    $gate = ''
    if (-not ((& $has 'ctl-missing') -and $Map['ctl-missing'].Status -ceq 'ERROR' -and $Map['ctl-missing'].Detail -ceq 'winerror=2')) { $gate = 'control failed: a missing file in an allowed folder did not give winerror 2' }
    elseif (-not ((& $has 'ctl-positive') -and $Map['ctl-positive'].Status -ceq 'OK')) { $gate = 'control failed: the account could not open something it should be able to open' }
    $taskGate = ''
    $tc = ''; if (& $has 'ctl-task-notfound') { $m = [regex]::Match("$($Map['ctl-task-notfound'].Detail)", '^rc=(\d+);text=(.*)$'); if ($m.Success) { $tc = ConvertTo-SchtasksClass ([int]$m.Groups[1].Value) $m.Groups[2].Value } }
    if ($tc -cne 'HIDDEN') { $taskGate = 'control failed: schtasks on a non-existent task did not say "cannot find"' }
    foreach ($id in $ids) {
        if (-not (& $has $id)) { $o += @{ Id = $id; Verdict = 'INCONCLUSIVE'; Detail = 'missing: the probe printed no result for this id' }; continue }
        $r = $Map[$id]
        if ($id -ceq 'whoami-sid') { $o += @{ Id = $id; Verdict = 'PASS'; Detail = "probe token is $Acct ($ExpectedSid)" }; continue }
        if ($id -ceq 'whoami-admin') { if ($r.Status -ceq 'OK' -and $r.Detail -ceq 'no') { $o += @{ Id = $id; Verdict = 'PASS'; Detail = 'Administrators is not enabled in the probe token' } } else { $o += @{ Id = $id; Verdict = 'FAIL'; Detail = "Administrators enabled or unknown: $($r.Status):$($r.Detail)" } }; continue }
        if ($id -ceq 'whoami-priv') { if ($r.Status -ceq 'OK' -and $r.Detail -ceq 'none') { $o += @{ Id = $id; Verdict = 'PASS'; Detail = 'no dangerous privilege in the probe token' } } else { $o += @{ Id = $id; Verdict = 'FAIL'; Detail = "privileges in the token: $($r.Detail)" } }; continue }
        if ($id -ceq 'ctl-missing') { if ($gate -like '*missing file*') { $o += @{ Id = $id; Verdict = 'INCONCLUSIVE'; Detail = $gate } } else { $o += @{ Id = $id; Verdict = 'PASS'; Detail = 'missing file gives winerror 2 (not 5)' } }; continue }
        if ($id -ceq 'ctl-positive') { if ($gate -like '*should be able*') { $o += @{ Id = $id; Verdict = 'INCONCLUSIVE'; Detail = $gate } } else { $o += @{ Id = $id; Verdict = 'PASS'; Detail = 'positive control: the account can open an allowed object' } }; continue }
        if ($id -ceq 'ctl-task-notfound') { if ($taskGate) { $o += @{ Id = $id; Verdict = 'INCONCLUSIVE'; Detail = $taskGate } } else { $o += @{ Id = $id; Verdict = 'PASS'; Detail = 'schtasks control: a non-existent task says "cannot find"' } }; continue }
        if ($gate) { $o += @{ Id = $id; Verdict = 'INCONCLUSIVE'; Detail = $gate }; continue }
        if ($id -match '^05-ACL-4-') {
            if ($taskGate) { $o += @{ Id = $id; Verdict = 'INCONCLUSIVE'; Detail = $taskGate }; continue }
            $m = [regex]::Match("$($r.Detail)", '^rc=(\d+);text=(.*)$')
            if ($r.Status -cne 'OK' -or -not $m.Success) { $o += @{ Id = $id; Verdict = 'INCONCLUSIVE'; Detail = "schtasks did not run cleanly: $($r.Status):$($r.Detail)" }; continue }
            $c = ConvertTo-SchtasksClass ([int]$m.Groups[1].Value) $m.Groups[2].Value
            if ($c -ceq 'SUCCESS') { $o += @{ Id = $id; Verdict = 'FAIL'; Detail = "schtasks SUCCEEDED for ${Acct}: $($m.Groups[2].Value)" } }
            elseif ($c -ceq 'DENIED') { $o += @{ Id = $id; Verdict = 'PASS'; Detail = 'Access is denied' } }
            elseif ($c -ceq 'HIDDEN' -and $TaskExists) { $o += @{ Id = $id; Verdict = 'PASS'; Detail = 'the task is hidden from this account (it exists in the owner baseline)' } }
            elseif ($c -ceq 'HIDDEN') { $o += @{ Id = $id; Verdict = 'INCONCLUSIVE'; Detail = 'task not found, but the owner baseline does not see the task either' } }
            else { $o += @{ Id = $id; Verdict = 'INCONCLUSIVE'; Detail = "unrecognised schtasks answer (rc $($m.Groups[1].Value)): $($m.Groups[2].Value)" } }
            continue
        }
        $fv = ConvertTo-FileProbeVerdict $r
        $o += @{ Id = $id; Verdict = $fv.Verdict; Detail = $fv.Detail }
    }
    return $o
}
# names of the state keys that differ (the owner-side invariants: nothing the probes touched may have changed)
function Compare-ProbeState($Before, $After) {
    $d = @()
    $keys = @(@($Before.Keys) + @($After.Keys) | Select-Object -Unique)
    foreach ($k in $keys) {
        $b = $null; $a = $null; if ($Before.Contains($k)) { $b = "$($Before[$k])" }; if ($After.Contains($k)) { $a = "$($After[$k])" }
        if ($null -eq $b -or $null -eq $a -or $b -cne $a) { $d += $k }
    }
    return $d
}
function Get-ProbeSummary($Verdicts, $StoppedAt) {
    $p = 0; $f = 0; $i = 0; $n = 0
    foreach ($x in @($Verdicts)) { switch ($x.Verdict) { 'PASS' { $p++ } 'FAIL' { $f++ } 'INFO' { $i++ } 'INCONCLUSIVE' { $n++ } } }
    $line = "Summary: $p passed, $f failed, $i info, $n inconclusive"
    if ($StoppedAt) { return @{ Line = "$line; run INCOMPLETE (stopped at $StoppedAt)."; Pass = $false } }
    return @{ Line = "$line."; Pass = ($p -gt 0 -and $f -eq 0 -and $n -eq 0) }
}
function Test-ProbePreflight($F) {
    if (-not $F.Elevated) { return @{ Ok = $false; Reason = 'not elevated' } }
    if ("$($F.UserName)" -notmatch '\\hasna$') { return @{ Ok = $false; Reason = "user is $($F.UserName), not hasna" } }
    if (-not "$($F.AgentSid)") { return @{ Ok = $false; Reason = 'ultron-agent does not exist' } }
    if (-not "$($F.BrokerSid)") { return @{ Ok = $false; Reason = 'ultron-broker does not exist' } }
    if (-not $F.GitClean) { return @{ Ok = $false; Reason = 'git working tree is not clean' } }
    if (-not $F.KillShaOk) { return @{ Ok = $false; Reason = 'scripts\kill.ps1 does not equal the pinned SHA-256 (do not probe a changed kill script)' } }
    if (-not $F.ScriptsAclOk) { return @{ Ok = $false; Reason = 'scripts\ ACL is not the exact hasna/Administrators/SYSTEM set (run stage4-kill-verify.ps1)' } }
    if (-not $F.TaskExists) { return @{ Ok = $false; Reason = 'task ULTRON\KillSwitch does not exist (run stage4-kill-task.ps1)' } }
    if ($F['KillReadOnly']) { return @{ Ok = $false; Reason = 'scripts\kill.ps1 has the read-only attribute (it would fake winerror 5 on write opens)' } }
    if ($F.KillPresent) { return @{ Ok = $false; Reason = 'a KILL file is present (runtime\kill\KILL)' } }
    if ($F.BrokerPythonRunning) { return @{ Ok = $false; Reason = 'a runtime\python-broker process is already running' } }
    return @{ Ok = $true; Reason = '' }
}
# ---- end of pure functions ----------------------------------------------------------------------------------------------------------

# ---- runner -------------------------------------------------------------------------------------------------------------------------
function Get-FileSha256Hex([string]$Path) {
    $fs = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite, Delete')
    try { return [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($fs)).Replace('-', '') } finally { $fs.Dispose() }
}
function Read-ProbeFile([string]$Path) {
    try {
        $fs = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite, Delete')
        try { return (New-Object IO.StreamReader($fs)).ReadToEnd() } finally { $fs.Dispose() }
    } catch { return '' }
}
function Get-StreamNames([string]$Path) {
    try { return (@(Get-Item -LiteralPath $Path -Stream * -Force | ForEach-Object { $_.Stream } | Sort-Object) -join ',') } catch { return "unreadable: $($_.Exception.Message)" }
}
# One line per file or folder under $Dir (folders have no Length: they show 'dir'); throws if the folder cannot be listed.
function Get-ChildrenSummary([string]$Dir) {
    return (@(Get-ChildItem -LiteralPath $Dir -Recurse -Force | ForEach-Object { "$($_.FullName)|$(if ($_.PSIsContainer) { 'dir' } else { $_.Length })|$($_.LastWriteTimeUtc.Ticks)" } | Sort-Object) -join ';')
}
# The owner-side state that the probes must not change. Never throws: an unreadable item is recorded as text (a difference later shows it).
function Get-ProbeState([string]$Task) {
    $s = [ordered]@{}
    try { $s.KillSha = Get-FileSha256Hex $KillPs1 } catch { $s.KillSha = "unreadable: $($_.Exception.Message)" }
    try { $s.Sddl = (Get-Acl -LiteralPath $ScriptsDir).GetSecurityDescriptorSddlForm('Owner,Access') + '|' + (Get-Acl -LiteralPath $KillPs1).GetSecurityDescriptorSddlForm('Owner,Access') + '|' + (Get-Acl -LiteralPath $KillDir).GetSecurityDescriptorSddlForm('Owner,Access') } catch { $s.Sddl = "unreadable: $($_.Exception.Message)" }
    try { $s.Children = Get-ChildrenSummary $ScriptsDir } catch { $s.Children = "unreadable: $($_.Exception.Message)" }
    $s.Streams = (Get-StreamNames $KillPs1) + '|' + (Get-StreamNames $ScriptsDir)
    $s.KillDirList = try { (@(Get-ChildItem -LiteralPath $KillDir -Force | ForEach-Object { $_.Name } | Sort-Object) -join ',') } catch { "unreadable: $($_.Exception.Message)" }
    if (Test-Path -LiteralPath $KillFlag -PathType Leaf) { try { $s.FlagSha = Get-FileSha256Hex $KillFlag } catch { $s.FlagSha = "unreadable: $($_.Exception.Message)" } } else { $s.FlagSha = 'absent' }
    $q = Invoke-Native 'C:\Windows\System32\schtasks.exe' @('/query', '/tn', $Task, '/xml')
    if ($q.ExitCode -eq 0) { $s.TaskXmlSha = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($q.Output))).Replace('-', '') } else { $s.TaskXmlSha = "absent rc=$($q.ExitCode)" }
    try {
        $parts = $Task.Split('\'); $svc = New-Object -ComObject Schedule.Service; $svc.Connect(); $tk = $svc.GetFolder('\' + $parts[0]).GetTask($parts[1])
        $s.TaskEnabled = "$($tk.Enabled)"; $s.TaskLastRun = $tk.LastRunTime.ToUniversalTime().ToString('o'); $s.TaskLastResult = "$($tk.LastTaskResult)"
    } catch { $s.TaskEnabled = "unreadable: $($_.Exception.Message)"; $s.TaskLastRun = ''; $s.TaskLastResult = '' }
    return $s
}
# One account: write the probe, run it as the account, parse. $Ctx.Launcher is injectable (tests).
function Invoke-AccountProbe($Ctx, [string]$Acct) {
    $exe = $Ctx.PyBroker; $cred = $Ctx.CredBroker; $wd = $Ctx.WdBroker
    if ($Acct -ceq 'agent') { $exe = $Ctx.PyAgent; $cred = $Ctx.CredAgent; $wd = $Ctx.WdAgent }
    $base = Join-Path $Ctx.LogDir "s4acl-$($Ctx.Stamp)-$Acct"
    foreach ($e in '.py', '.out', '.err') { if (Test-Path -LiteralPath "$base$e") { return @{ Map = $null; Exit = 'stale-file'; Err = "$base$e already exists" } } }
    $code = New-ProbeCode $Acct $Ctx.Nonce $Ctx.Paths
    Write-PyStdinFile "$base.py" $code
    $al = @('-I', '-')
    Write-Action "[$Acct] $exe $($al -join ' ') < $base.py"
    $code -split "`r?`n" | ForEach-Object { Write-Host "        | $_" }
    if (-not (Test-LaunchLength $exe $al 500)) { return @{ Map = $null; Exit = 'refused-length'; Err = 'command line too long' } }
    $ex = 'not-run'
    try { $ex = & $Ctx.Launcher $exe $al $cred $wd "$base.out" "$base.err" "$base.py" } catch { Write-Host "        Start-Process threw: $($_.Exception.Message)"; return @{ Map = $null; Exit = 'start-failed'; Err = "$($_.Exception.Message)" } }
    $so = Read-ProbeFile "$base.out"; $se = Read-ProbeFile "$base.err"
    ($so.Trim() -split "`r?`n") | Where-Object { $_ } | ForEach-Object { Write-Host "        stdout: $_" }
    if ($se.Trim()) { ($se.Trim() -split "`r?`n") | ForEach-Object { Write-Host "        stderr: $_" } }
    Write-Host "        exit $ex"
    return @{ Map = (ConvertFrom-ResultLines $so); Exit = $ex; Err = $se }
}
# The whole run. Returns @{ Verdicts; StoppedAt }. A probe failure is a verdict, never an exception.
function Invoke-AclProbe($Ctx) {
    $v = New-Object System.Collections.Generic.List[object]; $stopped = $null
    Write-Action "baseline: SHA-256, SDDL, children, streams, task XML/Enabled/LastRunTime of the kill machinery (owner reads)"
    $before = Get-ProbeState $Ctx.Task
    foreach ($k in $before.Keys) { Write-Check "before $k = $($before[$k])" }
    $taskExists = ($before.TaskXmlSha -notlike 'absent*')
    $xmlFile = Join-Path $Ctx.LogDir "s4acl-$($Ctx.Stamp)-task.xml"
    $qx = Invoke-Native 'C:\Windows\System32\schtasks.exe' @('/query', '/tn', $Ctx.Task, '/xml')
    if ($qx.ExitCode -eq 0) { [IO.File]::WriteAllText($xmlFile, $qx.Output, [Text.Encoding]::Unicode); Write-Host "task XML saved to $xmlFile (restore: run scripts\stage4-kill-task.ps1 if the task is ever gone)" }
    $flagMade = $false; $after = $null
    try {
        Write-Action "create $KillFlag (owner; removed again at the end)"
        [IO.File]::WriteAllText($KillFlag, "s4 acl probe $($Ctx.Stamp)`n"); $flagMade = $true
        $before.FlagSha = Get-FileSha256Hex $KillFlag
        $before.KillDirList = (@(Get-ChildItem -LiteralPath $KillDir -Force | ForEach-Object { $_.Name } | Sort-Object) -join ',')
        foreach ($a in @(@('agent', $Ctx.AgentSid), @('broker', $Ctx.BrokerSid))) {
            if ($stopped) { break }
            $r = Invoke-AccountProbe $Ctx $a[0]
            if ($null -eq $r.Map -and $r.Exit -in 'stale-file', 'refused-length', 'start-failed') { $stopped = $a[0]; Write-Host "STOPPED: probe $($a[0]) could not run ($($r.Exit): $($r.Err))" }
            foreach ($x in @(Get-AccountVerdicts $a[0] $a[1] $r.Map $taskExists)) { $v.Add($x) }
        }
        # the after-state is read while the flag still exists, so its SHA-256 and the folder listing are compared for real
        $after = Get-ProbeState $Ctx.Task
    } finally {
        if ($flagMade -and (Test-Path -LiteralPath $KillFlag)) { Write-Action "remove $KillFlag (created by this run)"; [IO.File]::Delete($KillFlag) }
    }
    if ($null -eq $after) { $after = Get-ProbeState $Ctx.Task }
    return @{ Verdicts = @($v.ToArray()); StoppedAt = $stopped; Before = $before; After = $after }
}
# ---- end of runner ---------------------------------------------------------------------------------------------------------------------

# ---- main -------------------------------------------------------------------------------------------------------------------------------
if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir | Out-Null }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$transcript = Join-Path $LogDir "s4acl-$stamp.transcript.log"
Start-Transcript -Path $transcript | Out-Null
$sum = $null; $credAgent = $null; $credBroker = $null; $exit = 1
try {
    Write-Host "ULTRON Stage 4 05-ACL-1..4 probe (stamp $stamp)"
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Stop-Script 'not elevated' }
    if ($id.Name -notmatch '\\hasna$') { Stop-Script "user is $($id.Name), not hasna" }
    $H = $id.User.Value
    $agent = Get-LocalUser -Name 'ultron-agent' -ErrorAction SilentlyContinue; $broker = Get-LocalUser -Name 'ultron-broker' -ErrorAction SilentlyContinue
    $aSid = ''; if ($agent) { $aSid = $agent.SID.Value }; $bSid = ''; if ($broker) { $bSid = $broker.SID.Value }
    Write-Check "OWNER IDENTITY $($id.Name) $H; ultron-agent $aSid; ultron-broker $bSid"
    $git = @(& git -C $Repo status --porcelain 2>&1 | ForEach-Object { "$_" })
    $kh = ''; try { $kh = (Get-FileHash -LiteralPath $KillPs1 -Algorithm SHA256).Hash } catch { }
    Write-Check "kill.ps1 SHA-256 $kh (pinned $ExpectedKillSha256)"
    $aclOk = $false; try { $aclOk = (Test-KillAclSddl ((Get-Acl -LiteralPath $ScriptsDir).GetSecurityDescriptorSddlForm('Access')) $H).Ok } catch { }
    $bpy = @(Get-CimInstance Win32_Process -Filter "Name='python.exe'" | Where-Object { $_.ExecutablePath -and [string]::Equals($_.ExecutablePath, $PyBroker, [StringComparison]::OrdinalIgnoreCase) })
    $kro = $false; try { $kro = (((Get-Item -LiteralPath $KillPs1 -Force).Attributes -band [IO.FileAttributes]::ReadOnly) -ne 0) } catch { $kro = $true }
    $facts = @{ KillReadOnly = $kro; Elevated = $true; UserName = $id.Name; AgentSid = $aSid; BrokerSid = $bSid; GitClean = ($git.Count -eq 0); KillShaOk = ($kh -ceq $ExpectedKillSha256); ScriptsAclOk = $aclOk
                TaskExists = (Invoke-Native 'C:\Windows\System32\schtasks.exe' @('/query', '/tn', $TaskName)).ExitCode -eq 0; KillPresent = (Test-Path -LiteralPath $KillFlag); BrokerPythonRunning = ($bpy.Count -gt 0) }
    $pre = Test-ProbePreflight $facts
    if (-not $pre.Ok) { if ($git.Count) { $git | ForEach-Object { Write-Host "git: $_" } }; Stop-Script $pre.Reason }
    Write-Host 'Preflight passed. This run will:'
    Write-Host "  - create $KillFlag (a harmless flag file; no broker is running; removed by this script at the end)"
    Write-Host '  - run a probe as ultron-agent and as ultron-broker (python -I - < stdin file in logs\): opens of kill.ps1, scripts\, the KILL flag and runtime\kill'
    Write-Host '    with write/delete/WRITE_DAC rights (nothing is written), and schtasks.exe on ULTRON\KillSwitch (/run LAST: if it works, kill.ps1 runs: loud FAIL)'
    Write-Host '  - compare before/after: kill.ps1 SHA-256, scripts\ SDDL and children, streams, task XML, Enabled, LastRunTime, flag'
    if ((Read-Host 'Type YES (capitals) to run the 05-ACL probes') -cne 'YES') { Stop-Script 'not confirmed; nothing run' }
    $credAgent  = Get-Credential -UserName "$env:COMPUTERNAME\ultron-agent"  -Message 'Password for ultron-agent (not stored)'
    $credBroker = Get-Credential -UserName "$env:COMPUTERNAME\ultron-broker" -Message 'Password for ultron-broker (not stored)'
    $nonce = ([guid]::NewGuid().ToString('N')).Substring(0, 8)
    $paths = @{ KillPs1 = $KillPs1; ScriptsDir = $ScriptsDir; KillFlag = $KillFlag; KillDir = $KillDir; Workspace = "$Repo\workspace"; Task = $TaskName }
    $ctx = @{ Stamp = $stamp; LogDir = $LogDir; Nonce = $nonce; Paths = $paths; Task = $TaskName; PyAgent = $PyAgent; PyBroker = $PyBroker; WdAgent = "$Repo\runtime\python-agent"; WdBroker = "$Repo\runtime\python-broker"
              CredAgent = $credAgent; CredBroker = $credBroker; AgentSid = $aSid; BrokerSid = $bSid; Launcher = ${function:Invoke-S4StartProcess} }
    $r = Invoke-AclProbe $ctx
    $inv = @(Compare-ProbeState $r.Before $r.After)
    $all = @($r.Verdicts)
    if ($inv.Count -eq 0) { $all += @{ Id = 'inv-state-unchanged'; Verdict = 'PASS'; Detail = 'kill.ps1 SHA-256, scripts\ SDDL/children/streams, runtime\kill listing, task XML/Enabled/LastRunTime/LastResult are identical before and after' } }
    else { $all += @{ Id = 'inv-state-unchanged'; Verdict = 'FAIL'; Detail = "CHANGED: $($inv -join ', ')  (before/after printed above; restore from git/backups, see the guide)" } }
    Write-Host ''
    foreach ($x in $all) { Write-Host "S4 RESULT $($x.Id) $($x.Verdict)  $($x.Detail)" }
    $s = Get-ProbeSummary $all $r.StoppedAt
    $sum = $s.Line
    if ($s.Pass) { $exit = 0; Write-Host 'S4 ACL PROBE VERDICT: PASS (05-ACL-1..4 as ultron-agent and ultron-broker; 05-ACL-5 and 05-G0c are the separate e2e script)' }
    else { Write-Host 'S4 ACL PROBE VERDICT: NOT PASS (a FAIL, an INCONCLUSIVE or an incomplete run: read the lines above; do NOT loosen anything and do not re-run until Claude has read the transcript)' -ForegroundColor Red }
} catch {
    Write-Host "$_" -ForegroundColor Red
} finally {
    $credAgent = $null; $credBroker = $null
    Write-Host ''
    if ($sum) { Write-Host $sum } else { Write-Host 'Summary: not reached; run INCOMPLETE (see the error above).' }
    Stop-Transcript | Out-Null
    try { Write-Host "Transcript $transcript SHA-256 $(Get-FileSha256Hex $transcript)" } catch { }
}
exit $exit
