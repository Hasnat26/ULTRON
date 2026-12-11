#Requires -Version 5.1
#Requires -PSEdition Desktop
<#
ULTRON Stage 4, 05-ACL-5 (kill end to end) and G0 case 05-G0c (running call stops). Owner-run, ELEVATED, real broker. Written 2026-12-11, NOT RUN.
Design: architect decision 2026-12-11, docs/decision-log.md DL-054 (05-G0c is defined as: an in-flight connection is ended by process termination).
Starts the REAL broker as ultron-broker (production bootstrap, as s5-ipc-verify.ps1), an idle python as ultron-agent (must die), a DECOY python of
the same image owned by hasna (must live), and a HUNG client as ultron-agent (header sent, body never completed: the broker is blocked inside that
call; its own body timeout is ~10 s, so an end within 5 s is the kill, not the timeout). Then the owner's side takes t0 and triggers the kill:
   -Mode Task    schtasks /run /tn ULTRON\KillSwitch (the real on-demand path; Task Scheduler latency counts)
   -Mode Direct  powershell -File scripts\kill.ps1 (elevated, as the task would run it)
Measured from t0 (Stopwatch): broker process gone, idle agent gone, hung client ended with 0 bytes (no reply), all <= 5000 ms. Then: kill-*.log written after
t0 (targets include the broker pid, survivors=0, no ERROR), KILL flag created (lines "killed <ISO>"), the decoy still alive, task LastRunTime/LastTaskResult
(Mode Task), tasks ULTRON\Broker / ULTRON\Engine disabled if they exist, firewall rule ULTRON-S3-broker-block-out Enabled+Block, and a RESTARTED broker answers
a call with deny E_KILLED. Finally the flag is removed ONLY after a check (regular file, our lines, after t0) and an exact YES; kill.ps1 never removes it.
Output: "S4 RESULT <id> PASS|FAIL|INFO|INCONCLUSIVE  <detail>", then "Summary: ...". INCONCLUSIVE never counts as a pass.
Needs: git clean, KILL absent, no pipe, no broker python, kill.ps1 = pinned hash, scripts\ ACL exact, task ULTRON\KillSwitch present and enabled, SID file present.
Run it up to 3 times (one run per start; each needs the flag removed first). Effects: permanent audit records (runtime\audit is append-only), logs\kill-*.log,
the KILL flag (removed at the end after YES); tasks ULTRON\Broker/Engine are disabled by kill.ps1 if they exist (re-enable commands are printed, never run).
How to run (owner only), from an unelevated prompt:
  Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-NoExit','-File','D:\ULTRON\scripts\s4-kill-e2e.ps1','-Mode','Task'
#>
param([ValidateSet('Task', 'Direct')][string]$Mode = 'Task')

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Repo       = 'D:\ULTRON'
$LogDir     = Join-Path $Repo 'logs'
$PyAgent    = "$Repo\runtime\python-agent\python.exe"
$PyBroker   = "$Repo\runtime\python-broker\python.exe"
$ScriptsDir = "$Repo\scripts"
$KillPs1    = "$Repo\scripts\kill.ps1"
$KillDir    = "$Repo\runtime\kill"
$KillFlag   = "$Repo\runtime\kill\KILL"
$SidFile    = "$Repo\runtime\config\broker-sids.txt"
$TaskName   = 'ULTRON\KillSwitch'
# Pinned SHA-256 of scripts\kill.ps1 (same value as stage4-kill-verify.ps1; test23 and test25 enforce it)
$ExpectedKillSha256 = 'B028940066B373C57DC6EB66E8111C47534DBCBB6FFE9F0CB4BEA47974E3E113'
$LimitMs = 5000

function Write-Action([string]$Text) { Write-Host "ACTION: $Text" -ForegroundColor Cyan }
function Write-Check([string]$Text)  { Write-Host "CHECK:  $Text" }
function Stop-Script([string]$Text)  { throw "STOPPED: $Text" }

# ---- copies unchanged from s5-ipc-verify.ps1 (test25 checks they are identical) ----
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
function Test-AsciiOnly([string]$Text) { return $Text -cmatch '^[\x00-\x7F]*$' }
function Write-PyStdinFile([string]$Path, [string]$Code) {
    if (-not (Test-AsciiOnly $Code)) { throw "non-ASCII character in the Python code for $Path; nothing written" }
    [IO.File]::WriteAllText($Path, $Code, (New-Object Text.UTF8Encoding($false)))
}
function Get-LaunchCommandLine([string]$File, [string[]]$ArgList) {
    return ('"' + $File + '" ' + (@($ArgList) -join ' ')).TrimEnd()
}
function Test-LaunchLength([string]$File, [string[]]$ArgList, [int]$Max = 500) {
    return (Get-LaunchCommandLine $File $ArgList).Length -le $Max
}
function Invoke-S4StartProcess([string]$File, [string[]]$ArgList, $Cred, [string]$Wd, [string]$Out, [string]$Err, [string]$In) {
    $sp = @{ FilePath = $File; ArgumentList = $ArgList; WorkingDirectory = $Wd; NoNewWindow = $true; Wait = $true; PassThru = $true
             RedirectStandardOutput = $Out; RedirectStandardError = $Err }
    if ($null -ne $Cred) { $sp['Credential'] = $Cred }
    if ($In) { $sp['RedirectStandardInput'] = $In }
    $proc = Start-Process @sp
    return $proc.ExitCode
}
function Get-BrokerBootstrap([string]$Mode, [string]$TestRoot, [string]$TestPipeLeaf) {
    if ($Mode -ceq 'production') {
        if ($TestRoot -or $TestPipeLeaf) { throw 'production bootstrap takes no test arguments' }
        return "import sys;sys.path.insert(0,r'D:\ULTRON\src');from ultron import broker_service as s;sys.exit(s.main([]))"
    }
    if ($Mode -ceq 'test') {
        if (-not $TestRoot -or $TestPipeLeaf -cnotmatch '^ultron-test-[0-9a-f]{16}\z') { throw 'test bootstrap needs a root and an ultron-test-<16 hex> pipe leaf' }
        return ("import sys,threading;sys.path.insert(0,r'D:\ULTRON\src');from ultron import broker_service as s;d=s.Deps(stdin=type('B',(),{'read':lambda self:threading.Event().wait()})());sys.exit(s.main(['--test-root',$(ConvertTo-PyStr $TestRoot),'--test-pipe','$TestPipeLeaf'],d))")
    }
    throw "unknown mode '$Mode'"
}
function Test-ReadyLine([string]$Line, [int]$ExpectedPid, [string]$Mode) {
    return ("$Line".Trim() -ceq "ULTRON-BROKER READY pid=$ExpectedPid mode=$Mode")
}
function Read-IpcFile([string]$Path) {
    try {
        $fs = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite, Delete')
        try { return (New-Object IO.StreamReader($fs)).ReadToEnd() } finally { $fs.Dispose() }
    } catch { return '' }
}
function Get-FileSha256Hex([string]$Path) {
    $fs = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite, Delete')
    try { return [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($fs)).Replace('-', '') } finally { $fs.Dispose() }
}
function Test-IpcProcAlive([int]$ProcId) { try { return [bool](Get-Process -Id $ProcId -ErrorAction Stop) } catch { return $false } }
function Test-PipePresent([string]$Leaf) {
    try { return ([IO.Directory]::GetFiles('\\.\pipe\') -contains "\\.\pipe\$Leaf") } catch { return $true }  # fail closed: if the pipe list cannot be read, treat the pipe as PRESENT (preflight stops, c7-pipe-gone and c2-neg FAIL)
}
function Start-IpcBackground([string]$File, [string[]]$ArgList, $Cred, [string]$Wd, [string]$Out, [string]$Err, [string]$In) {
    $sp = @{ FilePath = $File; ArgumentList = $ArgList; WorkingDirectory = $Wd; NoNewWindow = $true; PassThru = $true
             RedirectStandardOutput = $Out; RedirectStandardError = $Err; RedirectStandardInput = $In }
    if ($null -ne $Cred) { $sp['Credential'] = $Cred }
    return (Start-Process @sp)
}
function Get-IpcPipeClient {
    return @'

import ctypes
import time

_k = ctypes.WinDLL("kernel32", use_last_error=True)
HANDLE = ctypes.c_void_p
_BAD = ctypes.c_void_p(-1).value
_k.CreateFileW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p]
_k.CreateFileW.restype = HANDLE
_k.WaitNamedPipeW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32]
_k.WaitNamedPipeW.restype = ctypes.c_int
_k.ReadFile.argtypes = [HANDLE, ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32), ctypes.c_void_p]
_k.ReadFile.restype = ctypes.c_int
_k.WriteFile.argtypes = [HANDLE, ctypes.c_char_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32), ctypes.c_void_p]
_k.WriteFile.restype = ctypes.c_int
_k.CloseHandle.argtypes = [HANDLE]
_k.CloseHandle.restype = ctypes.c_int

AGENT_RIGHTS = 0x00100083
SQOS_IDENTIFICATION = 0x00100000 | 0x00010000
SQOS_ANONYMOUS = 0x00100000          # SECURITY_SQOS_PRESENT with SECURITY_ANONYMOUS (0)


def connect(name: str, flags: int = SQOS_IDENTIFICATION, wait: float = 5.0):
    end = time.monotonic() + wait
    while True:
        _k.WaitNamedPipeW(name, 200)
        h = _k.CreateFileW(name, AGENT_RIGHTS, 0, None, 3, flags, None)
        if h is not None and h != _BAD:
            return h
        e = ctypes.get_last_error()
        if e not in (231, 2) or time.monotonic() > end:   # PIPE_BUSY / FILE_NOT_FOUND (server not up yet): retry
            raise OSError(0, "CreateFileW pipe", None, e)
        time.sleep(0.05)


def try_open(name: str, rights: int = AGENT_RIGHTS, flags: int = SQOS_IDENTIFICATION):
    """One attempt; returns (handle or None, winerror)."""
    h = _k.CreateFileW(name, rights, 0, None, 3, flags, None)
    if h is not None and h != _BAD:
        return h, 0
    return None, ctypes.get_last_error()


def send(h, data: bytes) -> None:
    n = ctypes.c_uint32(0)
    if not _k.WriteFile(h, data, len(data), ctypes.byref(n), None) or n.value != len(data):
        raise OSError(0, "WriteFile", None, ctypes.get_last_error())


def recv_all(h, limit: int = 16 * 1024 * 1024) -> bytes:
    """Read until the server closes (broken pipe) or `limit`."""
    out = bytearray()
    buf = ctypes.create_string_buffer(65536)
    while len(out) < limit:
        n = ctypes.c_uint32(0)
        if not _k.ReadFile(h, buf, 65536, ctypes.byref(n), None) or n.value == 0:
            break
        out += buf.raw[:n.value]
    return bytes(out)


def recv_frame(h) -> bytes:
    """Read one length-prefixed frame (header + body) and return it whole; fewer bytes if the server closes early."""
    out = bytearray()
    buf = ctypes.create_string_buffer(65536)
    need = 4
    while len(out) < need:
        n = ctypes.c_uint32(0)
        if not _k.ReadFile(h, buf, min(65536, need - len(out)), ctypes.byref(n), None) or n.value == 0:
            break
        out += buf.raw[:n.value]
        if len(out) >= 4 and need == 4:
            need = 4 + int.from_bytes(out[:4], "big")
    return bytes(out)


def close(h) -> None:
    _k.CloseHandle(h)
'@
}
# ---- copies unchanged from stage4-kill-apply.ps1 / stage4-kill-task.ps1 / s4-acl-probe-verify.ps1 ----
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
function Invoke-Native([string]$Exe, [string[]]$ArgList) {
    $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try {
        $out = & $Exe @ArgList 2>&1 | ForEach-Object { "$_" } | Out-String
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $old }
    return @{ ExitCode = $code; Output = $out }
}
function Get-ProbeSummary($Verdicts, $StoppedAt) {
    $p = 0; $f = 0; $i = 0; $n = 0
    foreach ($x in @($Verdicts)) { switch ($x.Verdict) { 'PASS' { $p++ } 'FAIL' { $f++ } 'INFO' { $i++ } 'INCONCLUSIVE' { $n++ } } }
    $line = "Summary: $p passed, $f failed, $i info, $n inconclusive"
    if ($StoppedAt) { return @{ Line = "$line; run INCOMPLETE (stopped at $StoppedAt)."; Pass = $false } }
    return @{ Line = "$line."; Pass = ($p -gt 0 -and $f -eq 0 -and $n -eq 0) }
}
# ---- end of copies ----

# ---- pure functions (tests\scripts-offline\test25-s4e2e-offline.ps1) -------------------------------------------------------------------
# The Python client: Kind 'hung' (header declares 400 body bytes, sends ~25, then blocks reading until the server closes: prints the epoch ms and the bytes
# received) or 'call' (one fs.list request, prints the decision and reason code). Epoch ms come from time.time(), the same clock as the owner's t0.
function New-E2EClientCode([string]$Kind, [string]$PipeName, [string]$Workspace, [string]$Stamp) {
    if ($Kind -cnotmatch '^(hung|call)$') { throw "unknown kind '$Kind'" }
    if ($PipeName -cnotmatch '^\\\\\.\\pipe\\(ultron-broker|ultron-test-[0-9a-f]{16})\z') { throw "not an ultron pipe name: '$PipeName'" }
    if ($Stamp -cnotmatch '^\d{8}-\d{6}\z') { throw 'bad stamp' }
    $head = @'
import json, os, struct, sys, threading, time
'@
    $body = @'

NAME = @@NAME@@
KIND = '@@KIND@@'
WORKSPACE = @@WS@@
STAMP = '@@STAMP@@'
def say(s):
    print(s)
    sys.stdout.flush()
def ms():
    return int(time.time() * 1000)
def wd():
    time.sleep(75)
    say('RESULT watchdog OK:75')
    os._exit(9)
threading.Thread(target=wd, daemon=True).start()
try:
    if KIND == 'hung':
        h = connect(NAME)
        send(h, struct.pack('>I', 400) + b'{"call_id": "s4e2e-hung"')
        say('RESULT hung-connected OK:%d' % ms())
        d = recv_all(h)
        say('RESULT hung-ended OK:%d:%d' % (ms(), len(d)))
        close(h)
    else:
        r = {'call_id': 's4e2e-%s-call' % STAMP, 'task_id': 't.s4e2e.%s' % STAMP, 'tool': 'fs.list', 'origin': 'user', 'ts': '2026-12-11T00:00:00Z', 'args': {'path': WORKSPACE}}
        b = json.dumps(r).encode('ascii')
        h = connect(NAME)
        send(h, struct.pack('>I', len(b)) + b)
        d = recv_frame(h)
        close(h)
        if len(d) < 4:
            say('RESULT call ERROR:noreply')
        else:
            x = json.loads(d[4:].decode('utf-8'))
            say('RESULT call OK:%s:%s' % (x.get('decision'), x.get('reason_code')))
except Exception as e:
    say('RESULT %s ERROR:%s' % ('hung-ended' if KIND == 'hung' else 'call', type(e).__name__))
'@
    $body = $body.Replace('@@NAME@@', (ConvertTo-PyStr $PipeName)).Replace('@@KIND@@', $Kind).Replace('@@WS@@', (ConvertTo-PyStr $Workspace)).Replace('@@STAMP@@', $Stamp)
    return $head + (Get-IpcPipeClient) + $body
}
# kill-*.log text -> @{ Targets (pids); Survivors (int); Errors (lines); Flag; ElapsedMs }
function ConvertFrom-KillLog([string]$Text) {
    $t = @(); $err = @(); $surv = -1; $flag = ''; $el = -1
    foreach ($l in ("$Text" -split "`r?`n")) {
        if ($l -match '^\s+pid=(\d+) user=') { if ($l -notmatch 'SURVIVOR') { $t += [int]$Matches[1] } }
        elseif ($l -match '^survivors=(\d+)$') { $surv = [int]$Matches[1] }
        elseif ($l -match '^flag=(.*)$') { $flag = $Matches[1] }
        elseif ($l -match '^elapsed_ms=(\d+)$') { $el = [int]$Matches[1] }
        elseif ($l -match '^ERROR: ') { $err += $l }
    }
    return @{ Targets = $t; Survivors = $surv; Errors = $err; Flag = $flag; ElapsedMs = $el }
}
# May the owner script delete the KILL flag? Only a regular file that was ABSENT before this run, is no reparse point, and holds nothing but kill.ps1's own lines.
function Test-KillFlagRemovable($Info) {
    if (-not $Info.AbsentBefore) { return @{ Ok = $false; Reason = 'the flag existed before this run: not ours to remove' } }
    if (-not $Info.Exists) { return @{ Ok = $false; Reason = 'the flag does not exist (nothing to remove)' } }
    if (-not $Info.IsFile) { return @{ Ok = $false; Reason = 'the flag is not a regular file (folder?)' } }
    if ($Info.IsReparse) { return @{ Ok = $false; Reason = 'the flag is a reparse point' } }
    $lines = @($Info.Lines | Where-Object { "$_" -ne '' })
    if ($lines.Count -lt 1) { return @{ Ok = $false; Reason = 'the flag is empty' } }
    $minUtc = ([datetime]$Info.T0Utc).AddSeconds(-2)
    foreach ($l in $lines) {
        $m = [regex]::Match("$l", '^killed (\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z)$')
        if ($m.Success) {
            $when = [datetime]::Parse($m.Groups[1].Value, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal)
            if ($when -lt $minUtc) { return @{ Ok = $false; Reason = "line '$l' is older than this run" } }
        } elseif ("$l" -notmatch '^LOG WRITE FAILED \d{4}-') { return @{ Ok = $false; Reason = "foreign line in the flag: '$l'" } }
    }
    return @{ Ok = $true; Reason = "regular file, $($lines.Count) line(s) written by kill.ps1 after t0" }
}
# One check of the elapsed-ms kind
function Get-MsVerdict([string]$Id, $Ms, [int]$Limit, [string]$What) {
    if ($null -eq $Ms) { return @{ Id = $Id; Verdict = 'FAIL'; Detail = "${What}: NOT observed within the wait window (still running / no reply seen)" } }
    if ([int64]$Ms -lt 0) { return @{ Id = $Id; Verdict = 'FAIL'; Detail = "${What}: observed $Ms ms BEFORE the trigger (it ended on its own, not by the kill)" } }
    if ([int64]$Ms -le $Limit) { return @{ Id = $Id; Verdict = 'PASS'; Detail = "$What after $Ms ms (limit $Limit ms from the trigger)" } }
    return @{ Id = $Id; Verdict = 'FAIL'; Detail = "$What after $Ms ms: OVER the $Limit ms limit" }
}
# Verdicts from the measured timeline $T (hashtable). Missing evidence is INCONCLUSIVE; a bad state is FAIL.
function Get-E2EVerdicts($T) {
    $v = @(); $lim = [int]$T.LimitMs
    if ($T.TriggerRc -ne 0) { $v += @{ Id = '05-ACL-5-trigger'; Verdict = 'FAIL'; Detail = "trigger ($($T.Mode)) returned $($T.TriggerRc): $($T.TriggerNote)" } }
    else { $v += @{ Id = '05-ACL-5-trigger'; Verdict = 'PASS'; Detail = "trigger ($($T.Mode)) accepted: $($T.TriggerNote)" } }
    $v += Get-MsVerdict '05-ACL-5-broker-gone' $T.BrokerGoneMs $lim "broker pid $($T.BrokerPid) gone"
    $v += Get-MsVerdict '05-ACL-5-agent-gone' $T.AgentGoneMs $lim "idle ultron-agent process pid $($T.AgentPid) gone"
    if ($null -ne $T.HungBytes -and [int]$T.HungBytes -gt 0) { $v += @{ Id = '05-G0c-inflight-ended'; Verdict = 'FAIL'; Detail = "the in-flight connection got $($T.HungBytes) byte(s): the broker ANSWERED, so this was not a plain connection drop by a kill" } }
    elseif ($null -eq $T.HungEndedMs) { $v += @{ Id = '05-G0c-inflight-ended'; Verdict = 'FAIL'; Detail = 'the in-flight call was still blocked at the end of the wait window' } }
    else { $v += @{ Id = '05-G0c-inflight-ended'; Verdict = 'PASS'; Detail = 'the in-flight connection ended with 0 bytes (broken pipe, no reply)' } }
    $v += Get-MsVerdict '05-G0c-within-5s' $T.HungEndedMs $lim 'in-flight call ended'
    if ($T.FlagExists) { $v += @{ Id = '05-ACL-5-flag'; Verdict = 'PASS'; Detail = "KILL flag exists, lines: $(@($T.FlagLines) -join ' / ')" } } else { $v += @{ Id = '05-ACL-5-flag'; Verdict = 'FAIL'; Detail = 'the KILL flag was not created' } }
    if ($T.DecoyAlive -eq $true) { $v += @{ Id = '05-ACL-5-decoy-alive'; Verdict = 'PASS'; Detail = 'the hasna decoy python (same image as the broker) is still alive: the kill selected by ULTRON owner or exact ULTRON image only, never by hasna ownership' } }
    elseif ($T.DecoyAlive -eq $false) { $v += @{ Id = '05-ACL-5-decoy-alive'; Verdict = 'FAIL'; Detail = 'CRITICAL: the hasna decoy process was killed (selector bug)' } }
    else { $v += @{ Id = '05-ACL-5-decoy-alive'; Verdict = 'INCONCLUSIVE'; Detail = 'decoy state unknown' } }
    if (-not $T.ExpectLog) { $v += @{ Id = '05-ACL-5-log'; Verdict = 'INFO'; Detail = 'no kill log expected in this mode (offline test)' } }
    elseif (-not $T.LogFound) { $v += @{ Id = '05-ACL-5-log'; Verdict = 'FAIL'; Detail = 'no logs\kill-*.log written after t0 within the wait window' } }
    else {
        $k = $T.Log; $why = @()
        if (@($k.Targets) -notcontains [int]$T.BrokerPid) { $why += "broker pid $($T.BrokerPid) is not among the log targets ($(@($k.Targets) -join ','))" }
        if ($k.Survivors -ne 0) { $why += "survivors=$($k.Survivors)" }
        if (@($k.Errors).Count -gt 0) { $why += "errors: $(@($k.Errors) -join ' | ')" }
        if ($why.Count -eq 0) { $v += @{ Id = '05-ACL-5-log'; Verdict = 'PASS'; Detail = "log: flag=$($k.Flag), targets $(@($k.Targets) -join ','), survivors 0, no ERROR, elapsed_ms $($k.ElapsedMs)" } } else { $v += @{ Id = '05-ACL-5-log'; Verdict = 'FAIL'; Detail = $why -join '; ' } }
    }
    if ($T.Mode -ne 'Task' -or -not $T.ExpectLog) { $v += @{ Id = '05-ACL-5-task-result'; Verdict = 'INFO'; Detail = 'not applicable (not Task mode / offline test)' } }
    elseif ($null -eq $T.TaskLastRunUtc) { $v += @{ Id = '05-ACL-5-task-result'; Verdict = 'INCONCLUSIVE'; Detail = 'Task Scheduler LastRunTime could not be read' } }
    elseif (([datetime]$T.TaskLastRunUtc) -lt ([datetime]$T.T0Utc).AddSeconds(-2)) { $v += @{ Id = '05-ACL-5-task-result'; Verdict = 'INCONCLUSIVE'; Detail = "LastRunTime $($T.TaskLastRunUtc) is not after t0 (state may lag)" } }
    elseif ("$($T.TaskLastResult)" -ne '0') { $v += @{ Id = '05-ACL-5-task-result'; Verdict = 'FAIL'; Detail = "LastTaskResult $($T.TaskLastResult) (kill.ps1 exits 1 if any step failed)" } }
    else { $v += @{ Id = '05-ACL-5-task-result'; Verdict = 'PASS'; Detail = "task ran after t0 ($($T.TaskLastRunUtc)) with result 0" } }
    foreach ($n in @($T.TaskStates.Keys)) {
        $s = $T.TaskStates[$n]
        if ($s -ceq 'absent') { $v += @{ Id = "05-ACL-5-task-$($n -replace '\\','-')"; Verdict = 'INFO'; Detail = "task $n does not exist" } }
        elseif ($s -ceq 'disabled') { $v += @{ Id = "05-ACL-5-task-$($n -replace '\\','-')"; Verdict = 'PASS'; Detail = "task $n is disabled by the kill" } }
        else { $v += @{ Id = "05-ACL-5-task-$($n -replace '\\','-')"; Verdict = 'FAIL'; Detail = "task $n state '$s' (must be disabled after the kill)" } }
    }
    if ($T.Firewall -ceq 'ok') { $v += @{ Id = '05-ACL-5-firewall'; Verdict = 'PASS'; Detail = 'ULTRON-S3-broker-block-out is Enabled and Block' } } else { $v += @{ Id = '05-ACL-5-firewall'; Verdict = 'FAIL'; Detail = "firewall: $($T.Firewall)" } }
    if ("$($T.RestartDecision)" -ceq 'deny:E_KILLED') { $v += @{ Id = '05-ACL-5-restart-killed'; Verdict = 'PASS'; Detail = 'a broker started AFTER the kill answers the next call with deny E_KILLED' } }
    elseif (-not "$($T.RestartDecision)") { $v += @{ Id = '05-ACL-5-restart-killed'; Verdict = 'INCONCLUSIVE'; Detail = 'the restart check did not produce an answer' } }
    else { $v += @{ Id = '05-ACL-5-restart-killed'; Verdict = 'FAIL'; Detail = "restarted broker answered '$($T.RestartDecision)'" } }
    return $v
}
function Test-E2EPreflight($F) {
    if (-not $F.Elevated) { return @{ Ok = $false; Reason = 'not elevated' } }
    if ("$($F.UserName)" -notmatch '\\hasna$') { return @{ Ok = $false; Reason = "user is $($F.UserName), not hasna" } }
    if (-not "$($F.AgentSid)") { return @{ Ok = $false; Reason = 'ultron-agent does not exist' } }
    if (-not "$($F.BrokerSid)") { return @{ Ok = $false; Reason = 'ultron-broker does not exist' } }
    if (-not $F.GitClean) { return @{ Ok = $false; Reason = 'git working tree is not clean' } }
    if (-not $F.KillShaOk) { return @{ Ok = $false; Reason = 'scripts\kill.ps1 does not equal the pinned SHA-256' } }
    if (-not $F.ScriptsAclOk) { return @{ Ok = $false; Reason = 'scripts\ ACL is not the exact hasna/Administrators/SYSTEM set' } }
    if ($F.Mode -ceq 'Task' -and -not $F.TaskOk) { return @{ Ok = $false; Reason = 'task ULTRON\KillSwitch is missing or disabled' } }
    if (-not $F.SidFileOk) { return @{ Ok = $false; Reason = 'runtime\config\broker-sids.txt is missing (run s5-sidfile.ps1)' } }
    if ($F.EngineAclExit -ne 0) { return @{ Ok = $false; Reason = "check-engine-acls.ps1 exit $($F.EngineAclExit) (not CLEAN)" } }
    if ($F.KillPresent) { return @{ Ok = $false; Reason = 'a KILL file is present (runtime\kill\KILL): remove it first' } }
    if ($F.PipeExists) { return @{ Ok = $false; Reason = 'the pipe \\.\pipe\ultron-broker already exists' } }
    if ($F.BrokerPythonRunning) { return @{ Ok = $false; Reason = 'a runtime\python-broker process is already running' } }
    return @{ Ok = $true; Reason = '' }
}
# ---- end of pure functions ------------------------------------------------------------------------------------------------------------

# ---- runner ------------------------------------------------------------------------------------------------------------------------------
function Get-TaskState([string]$Name) {
    try {
        $p = $Name.Split('\'); $svc = New-Object -ComObject Schedule.Service; $svc.Connect()
        $tk = $svc.GetFolder('\' + $p[0]).GetTask($p[1])
        return @{ Exists = $true; Enabled = [bool]$tk.Enabled; LastRunUtc = $tk.LastRunTime.ToUniversalTime(); LastResult = "$($tk.LastTaskResult)" }
    } catch { return @{ Exists = $false; Enabled = $false; LastRunUtc = $null; LastResult = '' } }
}
function Start-E2EBroker($Ctx, [string]$Tag) {
    $boot = if ($Ctx.Mode -ceq 'production') { Get-BrokerBootstrap 'production' $null $null } else { Get-BrokerBootstrap 'test' $Ctx.Root $Ctx.PipeLeaf }
    $in = Join-Path $Ctx.LogDir "s4e2e-$($Ctx.Stamp)-$Tag.py"; $o = Join-Path $Ctx.LogDir "s4e2e-$($Ctx.Stamp)-$Tag.out"; $e = Join-Path $Ctx.LogDir "s4e2e-$($Ctx.Stamp)-$Tag.err"
    foreach ($f in $in, $o, $e) { if (Test-Path -LiteralPath $f) { throw "stale file $f" } }
    [IO.File]::WriteAllText($in, $boot, (New-Object Text.UTF8Encoding($false)))
    Write-Action "[$Tag as ultron-broker, background] $($Ctx.PyBroker) -I - < $in"
    Write-Host "        | $boot"
    $proc = & $Ctx.BgLauncher $Ctx.PyBroker @('-I', '-') $Ctx.CredBroker $Ctx.WdBroker $o $e $in
    $end = (Get-Date).AddSeconds(30); $ready = $false
    do { if ((Read-IpcFile $o) -match '(?m)^ULTRON-BROKER READY ') { $ready = $true; break }; if (-not (Test-IpcProcAlive $proc.Id)) { break }; Start-Sleep -Milliseconds 250 } while ((Get-Date) -lt $end)
    $line = @((Read-IpcFile $o) -split "`r?`n" | Where-Object { $_ -match '^ULTRON-BROKER READY ' })
    $ok = ($ready -and $line.Count -eq 1 -and (Test-ReadyLine $line[0] $proc.Id $Ctx.Mode))
    Write-Host "        broker stdout: $((Read-IpcFile $o).Trim()); stderr: $((Read-IpcFile $e).Trim())"
    return @{ Proc = $proc; Pid = $proc.Id; Ready = $ok }
}
# Stops only a process this run started, and only if its image is the expected one (never by name, never anything else).
function Stop-OwnProcess([int]$ProcId, [string]$ExpectedExe) {
    try {
        $live = Get-CimInstance Win32_Process -Filter "ProcessId=$ProcId" -ErrorAction SilentlyContinue
        if ($live -and $live.ExecutablePath -and [string]::Equals($live.ExecutablePath, $ExpectedExe, [StringComparison]::OrdinalIgnoreCase)) { Write-Action "cleanup: stop this run's process pid $ProcId"; Stop-Process -Id $ProcId -Force }
    } catch { Write-Host "        cleanup pid ${ProcId}: $($_.Exception.Message)" }
}
function Test-Gone($P) { try { $P.Refresh(); return [bool]$P.HasExited } catch { return $false } }
# The whole run. $Ctx.Trigger is a scriptblock returning @{ Rc; Note }. Returns @{ Verdicts; StoppedAt; Timeline; FlagInfo }.
function Invoke-E2E($Ctx) {
    $stopped = $null; $started = New-Object System.Collections.Generic.List[object]; $tl = @{ Mode = $Ctx.TriggerMode; LimitMs = $Ctx.LimitMs; ExpectLog = $Ctx.ExpectLog; TaskStates = [ordered]@{} }
    $flagInfo = @{ AbsentBefore = (-not (Test-Path -LiteralPath $Ctx.KillFlag)); Exists = $false; IsFile = $false; IsReparse = $false; Lines = @(); T0Utc = [datetime]::UtcNow }
    $brk = $null; $br2 = $null; $decoy = $null; $idle = $null; $hung = $null
    try {
        $brk = Start-E2EBroker $Ctx 'BRK'; $tl.BrokerPid = $brk.Pid
        if (-not $brk.Ready) { $stopped = 'BRK'; Write-Host "STOPPED: the broker did not report a valid READY line"; return @{ Verdicts = @(); StoppedAt = $stopped; Timeline = $tl; FlagInfo = $flagInfo } }
        $sleepCode = "import time`ntime.sleep(300)`n"
        $dIn = Join-Path $Ctx.LogDir "s4e2e-$($Ctx.Stamp)-DECOY.py"; [IO.File]::WriteAllText($dIn, $sleepCode)
        Write-Action "[DECOY as the owner (same image as the broker)] $($Ctx.PyBroker) -I - (sleeps 300 s)"
        $decoy = & $Ctx.BgLauncher $Ctx.PyBroker @('-I', '-') $null $Ctx.WdBroker (Join-Path $Ctx.LogDir "s4e2e-$($Ctx.Stamp)-DECOY.out") (Join-Path $Ctx.LogDir "s4e2e-$($Ctx.Stamp)-DECOY.err") $dIn
        $aIn = Join-Path $Ctx.LogDir "s4e2e-$($Ctx.Stamp)-IDLE.py"; [IO.File]::WriteAllText($aIn, $sleepCode)
        Write-Action "[IDLE as ultron-agent] $($Ctx.PyAgent) -I - (sleeps 300 s; the kill must end it)"
        $idle = & $Ctx.BgLauncher $Ctx.PyAgent @('-I', '-') $Ctx.CredAgent $Ctx.WdAgent (Join-Path $Ctx.LogDir "s4e2e-$($Ctx.Stamp)-IDLE.out") (Join-Path $Ctx.LogDir "s4e2e-$($Ctx.Stamp)-IDLE.err") $aIn
        $tl.AgentPid = $idle.Id
        $hIn = Join-Path $Ctx.LogDir "s4e2e-$($Ctx.Stamp)-HUNG.py"; $hOut = Join-Path $Ctx.LogDir "s4e2e-$($Ctx.Stamp)-HUNG.out"
        Write-PyStdinFile $hIn (New-E2EClientCode 'hung' $Ctx.PipeName $Ctx.Workspace $Ctx.Stamp)
        Write-Action "[HUNG client as ultron-agent, background] header + partial body, then waits for the broker"
        $hung = & $Ctx.BgLauncher $Ctx.PyAgent @('-I', '-') $Ctx.CredAgent $Ctx.WdAgent $hOut (Join-Path $Ctx.LogDir "s4e2e-$($Ctx.Stamp)-HUNG.err") $hIn
        $end = (Get-Date).AddSeconds(20); $conn = $false
        do { if ((Read-IpcFile $hOut) -match '(?m)^RESULT hung-connected OK:') { $conn = $true; break }; Start-Sleep -Milliseconds 200 } while ((Get-Date) -lt $end)
        if (-not $conn) { $stopped = 'HUNG'; Write-Host 'STOPPED: the hung client never connected'; return @{ Verdicts = @(); StoppedAt = $stopped; Timeline = $tl; FlagInfo = $flagInfo } }
        $tl.HungPid = $hung.Id
        Start-Sleep -Milliseconds 1500   # the broker is now blocked inside this call (single-threaded serve)
        if ((Read-IpcFile $hOut) -match '(?m)^RESULT hung-ended ') { $stopped = 'HUNG'; Write-Host 'STOPPED: the hung connection ended BEFORE the trigger (the broker dropped it); nothing was killed'; return @{ Verdicts = @(); StoppedAt = $stopped; Timeline = $tl; FlagInfo = $flagInfo } }
        $bp = Get-Process -Id $brk.Pid; $ap = Get-Process -Id $idle.Id
        $tl.DecoyPid = $decoy.Id
        # ---- t0 -------------------------------------------------------------------------------------------------------------
        $sw = [Diagnostics.Stopwatch]::StartNew(); $t0 = [datetime]::UtcNow; $t0ms = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds(); $tl.T0Utc = $t0; $flagInfo.T0Utc = $t0
        $Ctx.Pids = @{ Broker = $brk.Pid; Agent = $idle.Id }
        $trig = & $Ctx.Trigger $Ctx
        $tl.TriggerRc = $trig.Rc; $tl.TriggerNote = "$($trig.Note)"; $trigMs = $sw.ElapsedMilliseconds
        $winMs = 20000; $bGone = $null; $aGone = $null; $hEnd = $null; $hBytes = $null
        while ($sw.ElapsedMilliseconds -lt $winMs -and ($null -eq $bGone -or $null -eq $aGone -or $null -eq $hEnd)) {
            if ($null -eq $bGone -and (Test-Gone $bp)) { $bGone = $sw.ElapsedMilliseconds }
            if ($null -eq $aGone -and (Test-Gone $ap)) { $aGone = $sw.ElapsedMilliseconds }
            if ($null -eq $hEnd) { $m = [regex]::Match((Read-IpcFile $hOut), '(?m)^RESULT hung-ended OK:(\d+):(\d+)\s*$'); if ($m.Success) { $hEnd = [int64]$m.Groups[1].Value - $t0ms; $hBytes = [int]$m.Groups[2].Value } }
            Start-Sleep -Milliseconds 15
        }
        $tl.BrokerGoneMs = $bGone; $tl.AgentGoneMs = $aGone; $tl.HungEndedMs = $hEnd; $tl.HungBytes = $hBytes
        Write-Check "t0 = $($t0.ToString('o')); trigger returned after $trigMs ms (rc $($trig.Rc)); broker gone at $bGone ms; idle agent gone at $aGone ms; hung client ended at $hEnd ms ($hBytes bytes)"
        # ---- evidence after the kill ------------------------------------------------------------------------------------------
        $tl.FlagExists = (Test-Path -LiteralPath $Ctx.KillFlag -PathType Leaf)
        $flagInfo.Exists = $tl.FlagExists
        if ($tl.FlagExists) {
            $fi = Get-Item -LiteralPath $Ctx.KillFlag -Force
            $flagInfo.IsFile = (-not $fi.PSIsContainer); $flagInfo.IsReparse = (($fi.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)
            $flagInfo.Lines = @((Read-IpcFile $Ctx.KillFlag) -split "`r?`n" | Where-Object { $_ })
        }
        $tl.FlagLines = $flagInfo.Lines
        $tl.DecoyAlive = $(try { $decoy.Refresh(); -not $decoy.HasExited } catch { $null })
        $tl.LogFound = $false; $tl.Log = $null
        if ($Ctx.ExpectLog) {
            $end2 = (Get-Date).AddSeconds(30)
            do {
                $lf = @(Get-ChildItem -LiteralPath $Ctx.LogDir -Filter 'kill-*.log' -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTimeUtc -ge $t0.AddSeconds(-1) } | Sort-Object LastWriteTimeUtc -Descending)
                if ($lf.Count -gt 0) { $tl.LogFound = $true; $tl.LogFile = $lf[0].FullName; $tl.Log = ConvertFrom-KillLog (Read-IpcFile $lf[0].FullName); break }
                Start-Sleep -Milliseconds 300
            } while ((Get-Date) -lt $end2)
            if ($Ctx.TriggerMode -ceq 'Task') {
                $end3 = (Get-Date).AddSeconds(15); $tl.TaskLastRunUtc = $null
                do { $ts = Get-TaskState $Ctx.Task; if ($ts.Exists -and $ts.LastRunUtc -and $ts.LastRunUtc -ge $t0.AddSeconds(-2) -and $ts.LastResult -ne '267009') { break }; Start-Sleep -Milliseconds 500 } while ((Get-Date) -lt $end3)   # 267009 = still running
                if ($ts.Exists) { $tl.TaskLastRunUtc = $ts.LastRunUtc; $tl.TaskLastResult = $ts.LastResult }
            }
        }
        foreach ($tn in 'ULTRON\Broker', 'ULTRON\Engine') { $s = Get-TaskState $tn; $tl.TaskStates[$tn] = $(if (-not $s.Exists) { 'absent' } elseif (-not $s.Enabled) { 'disabled' } else { 'ENABLED' }) }
        $tl.Firewall = 'unreadable'
        try { $fw = @(Get-NetFirewallRule -DisplayName 'ULTRON-S3-broker-block-out' -ErrorAction Stop); $tl.Firewall = $(if ($fw.Count -ge 1 -and @($fw | Where-Object { "$($_.Enabled)" -ne 'True' -or "$($_.Action)" -ne 'Block' }).Count -eq 0) { 'ok' } else { 'rule missing, disabled or not Block' }) } catch { $tl.Firewall = "rule not readable: $($_.Exception.Message)" }
        # ---- a broker started AFTER the kill must answer E_KILLED ----------------------------------------------------------------
        $tl.RestartDecision = ''
        if ($tl.FlagExists) {
            $br2 = Start-E2EBroker $Ctx 'BRK2'; $tl.Br2Pid = $br2.Pid
            if ($br2.Ready) {
                $cIn = Join-Path $Ctx.LogDir "s4e2e-$($Ctx.Stamp)-CALL.py"; $cOut = Join-Path $Ctx.LogDir "s4e2e-$($Ctx.Stamp)-CALL.out"; $cErr = Join-Path $Ctx.LogDir "s4e2e-$($Ctx.Stamp)-CALL.err"
                Write-PyStdinFile $cIn (New-E2EClientCode 'call' $Ctx.PipeName $Ctx.Workspace $Ctx.Stamp)
                $ex = & $Ctx.Launcher $Ctx.PyAgent @('-I', '-') $Ctx.CredAgent $Ctx.WdAgent $cOut $cErr $cIn
                $m = [regex]::Match((Read-IpcFile $cOut), '(?m)^RESULT call OK:([^:\r\n]*):([^\r\n]*)\r?$'); if ($m.Success) { $tl.RestartDecision = "$($m.Groups[1].Value):$($m.Groups[2].Value)" }
                Write-Host "        call client exit $ex; stdout: $((Read-IpcFile $cOut).Trim()); stderr: $((Read-IpcFile $cErr).Trim())"
            } else { Write-Host 'restart check: the second broker did not become ready' }
        }
    } finally {
        # cleanup: only processes THIS run started, only if still alive and still the expected image
        foreach ($x in @(@($br2, $Ctx.PyBroker), @($brk, $Ctx.PyBroker))) { if ($x[0] -and $x[0].Pid) { Stop-OwnProcess ([int]$x[0].Pid) $x[1] } }
        if ($decoy) { Stop-OwnProcess ([int]$decoy.Id) $Ctx.PyBroker }
        if ($idle) { Stop-OwnProcess ([int]$idle.Id) $Ctx.PyAgent }
        if ($hung) { Stop-OwnProcess ([int]$hung.Id) $Ctx.PyAgent }
    }
    return @{ Verdicts = @(Get-E2EVerdicts $tl); StoppedAt = $stopped; Timeline = $tl; FlagInfo = $flagInfo }
}
# ---- end of runner -----------------------------------------------------------------------------------------------------------------------

# ---- main ---------------------------------------------------------------------------------------------------------------------------------
if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir | Out-Null }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$transcript = Join-Path $LogDir "s4e2e-$stamp.transcript.log"
Start-Transcript -Path $transcript | Out-Null
$sum = $null; $credAgent = $null; $credBroker = $null; $exit = 1
try {
    Write-Host "ULTRON Stage 4 kill end-to-end (stamp $stamp, mode $Mode)"
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Stop-Script 'not elevated' }
    if ($id.Name -notmatch '\\hasna$') { Stop-Script "user is $($id.Name), not hasna" }
    $H = $id.User.Value
    $agent = Get-LocalUser -Name 'ultron-agent' -ErrorAction SilentlyContinue; $broker = Get-LocalUser -Name 'ultron-broker' -ErrorAction SilentlyContinue
    $aSid = ''; if ($agent) { $aSid = $agent.SID.Value }; $bSid = ''; if ($broker) { $bSid = $broker.SID.Value }
    Write-Check "OWNER IDENTITY $($id.Name) $H; ultron-agent $aSid; ultron-broker $bSid"
    $git = @(& git -C $Repo status --porcelain 2>&1 | ForEach-Object { "$_" })
    $acl = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$Repo\scripts\check-engine-acls.ps1" 2>&1 | ForEach-Object { "$_" }; $aclExit = $LASTEXITCODE
    $kh = ''; try { $kh = (Get-FileHash -LiteralPath $KillPs1 -Algorithm SHA256).Hash } catch { }
    Write-Check "kill.ps1 SHA-256 $kh (pinned $ExpectedKillSha256)"
    $aclOk = $false; try { $aclOk = (Test-KillAclSddl ((Get-Acl -LiteralPath $ScriptsDir).GetSecurityDescriptorSddlForm('Access')) $H).Ok } catch { }
    $ts = Get-TaskState $TaskName
    $bpy = @(Get-CimInstance Win32_Process -Filter "Name='python.exe'" | Where-Object { $_.ExecutablePath -and [string]::Equals($_.ExecutablePath, $PyBroker, [StringComparison]::OrdinalIgnoreCase) })
    $facts = @{ Elevated = $true; UserName = $id.Name; AgentSid = $aSid; BrokerSid = $bSid; GitClean = ($git.Count -eq 0); KillShaOk = ($kh -ceq $ExpectedKillSha256); ScriptsAclOk = $aclOk; Mode = $Mode
                TaskOk = ($ts.Exists -and $ts.Enabled); SidFileOk = (Test-Path -LiteralPath $SidFile); EngineAclExit = $aclExit; KillPresent = (Test-Path -LiteralPath $KillFlag); PipeExists = (Test-PipePresent 'ultron-broker'); BrokerPythonRunning = ($bpy.Count -gt 0) }
    $pre = Test-E2EPreflight $facts
    if (-not $pre.Ok) { if ($git.Count) { $git | ForEach-Object { Write-Host "git: $_" } }; Stop-Script $pre.Reason }
    Write-Host 'Preflight passed. This run will:'
    Write-Host '  - start the REAL broker as ultron-broker, an idle python as ultron-agent, a DECOY python as you (hasna), and a hung client as ultron-agent'
    if ($Mode -ceq 'Task') { Write-Host "  - then run the REAL kill: schtasks /run /tn $TaskName (kill.ps1 writes $KillFlag, disables tasks ULTRON\Broker/Engine if they exist, stops every ultron-agent/ultron-broker process, checks the firewall)" }
    else { Write-Host "  - then run the REAL kill: powershell -File $KillPs1 (same effects as the task)" }
    Write-Host '  - restart a broker to check E_KILLED, then stop it; write PERMANENT audit records (runtime\audit is append-only)'
    Write-Host '  - at the end ask you to confirm (YES) before it removes the KILL flag it checked; it never re-enables any task'
    if ((Read-Host 'Type YES (capitals) to run the kill end-to-end test') -cne 'YES') { Stop-Script 'not confirmed; nothing run' }
    $credAgent  = Get-Credential -UserName "$env:COMPUTERNAME\ultron-agent"  -Message 'Password for ultron-agent (not stored)'
    $credBroker = Get-Credential -UserName "$env:COMPUTERNAME\ultron-broker" -Message 'Password for ultron-broker (not stored)'
    $trigger = {
        param($c)
        if ($c.TriggerMode -ceq 'Task') { $r = Invoke-Native 'C:\Windows\System32\schtasks.exe' @('/run', '/tn', $c.Task); return @{ Rc = $r.ExitCode; Note = $r.Output.Trim() } }
        $p = Start-Process -FilePath 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -ArgumentList @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $c.KillScript) -PassThru -WindowStyle Hidden
        return @{ Rc = 0; Note = "started kill.ps1 directly (pid $($p.Id))" }
    }
    $ctx = @{ Mode = 'production'; Root = $Repo; Stamp = $stamp; LogDir = $LogDir; PyAgent = $PyAgent; PyBroker = $PyBroker; WdAgent = "$Repo\runtime\python-agent"; WdBroker = "$Repo\runtime\python-broker"
              CredAgent = $credAgent; CredBroker = $credBroker; PipeName = '\\.\pipe\ultron-broker'; PipeLeaf = 'ultron-broker'; Workspace = "$Repo\workspace"; KillFlag = $KillFlag; KillScript = $KillPs1
              Task = $TaskName; TriggerMode = $Mode; Trigger = $trigger; ExpectLog = $true; LimitMs = $LimitMs; Launcher = ${function:Invoke-S4StartProcess}; BgLauncher = ${function:Start-IpcBackground} }
    $r = Invoke-E2E $ctx
    Write-Host ''
    foreach ($x in @($r.Verdicts)) { Write-Host "S4 RESULT $($x.Id) $($x.Verdict)  $($x.Detail)" }
    $s = Get-ProbeSummary @($r.Verdicts) $r.StoppedAt
    $sum = $s.Line
    if ($s.Pass) { $exit = 0; Write-Host 'S4 KILL E2E VERDICT: PASS (05-ACL-5 and 05-G0c as defined in DL-054; tool-execution interruption SEC-05 b-d stays open until G3)' }
    else { Write-Host 'S4 KILL E2E VERDICT: NOT PASS (a FAIL, an INCONCLUSIVE or an incomplete run: do NOT loosen the 5 s limit; tell Claude)' -ForegroundColor Red }
    # ---- the flag: remove it only after a check and an exact YES ----
    $chk = Test-KillFlagRemovable $r.FlagInfo
    Write-Check "KILL flag removable: $($chk.Ok) ($($chk.Reason))"
    if (Test-Path -LiteralPath $KillFlag) { Write-Host "KILL flag content:"; (Read-IpcFile $KillFlag) -split "`r?`n" | ForEach-Object { if ($_) { Write-Host "        $_" } } }
    $manual = "Remove-Item -LiteralPath $KillFlag"
    if ($chk.Ok) {
        if ((Read-Host "Type YES (capitals) to DELETE $KillFlag (only this file)") -ceq 'YES') {
            $fi2 = Get-Item -LiteralPath $KillFlag -Force; $l2 = @((Read-IpcFile $KillFlag) -split "`r?`n" | Where-Object { $_ })
            $info2 = @{ AbsentBefore = $r.FlagInfo.AbsentBefore; Exists = $true; IsFile = (-not $fi2.PSIsContainer); IsReparse = (($fi2.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0); Lines = $l2; T0Utc = $r.FlagInfo.T0Utc }
            $chk2 = Test-KillFlagRemovable $info2
            if ($chk2.Ok -and (($l2 -join '|') -ceq (@($r.FlagInfo.Lines) -join '|'))) { [IO.File]::Delete($KillFlag); Write-Host "deleted $KillFlag" } else { Write-Host "NOT removed: the flag changed since it was checked ($($chk2.Reason)). Inspect it first." }
        } else { Write-Host "NOT removed. Later, if you decide to: $manual" }
    } else { Write-Host "NOT removed ($($chk.Reason)). Inspect it, then if you decide to: $manual" }
    foreach ($tn in 'ULTRON\Broker', 'ULTRON\Engine') { if ($r.Timeline.TaskStates.Contains($tn) -and $r.Timeline.TaskStates[$tn] -ceq 'disabled') { Write-Host "Task $tn was disabled by the kill. To re-enable (only when you want it): schtasks /change /tn $tn /enable" } }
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
