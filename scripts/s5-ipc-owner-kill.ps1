#Requires -Version 5.1
#Requires -PSEdition Desktop
<#
ULTRON S5.5 companion: the OWNER'S kill of the real broker, run UNELEVATED as hasna (docs/architecture/broker-s55-design-v1.md C7;
SEC-05 and the unelevated half of 10-P3). REFUSES TO RUN ELEVATED. Rewritten 2026-12-12 (DL-081): NOT RUN since.
Does ONLY this (2026-12-12, DL-081: ends the whole broker, not one pid, and closes the restart gap):
   1. refuses if elevated; reads the pid file written by s5-ipc-verify / s56-batch-verify (logs\*.pid: "pid=<n> image=<path> stamp=<stamp>")
   2. lists its targets: that pid plus every process whose image is exactly D:\ULTRON\runtime\python-broker\python.exe (visible to an unelevated user; it cannot read process owners
      or open other accounts' processes, so a leftover cmd/powershell run as ultron-broker is NOT seen here: the elevated owner enumeration in s56-batch-verify V15b and kill.ps1 cover that)
   3. asks YES once, then FIRST disables the scheduled task \ULTRON\Broker (schtasks /change /disable, as kill.ps1 does), THEN for each target checks the image through its handle and calls
      TerminateProcess (OpenProcess(PROCESS_TERMINATE | QUERY_LIMITED | SYNCHRONIZE) as the unelevated owner, the rights the broker's hardened DACL grants hasna; a refusal is a finding:
      10-P3 hasna half FAIL), re-lists up to -WaitSec, prints "S5 KILL RESULT ..."
It never touches audit, secrets, ACLs or the workspace, never deletes or ends the task, never uses a password. Re-enable the task yourself later (schtasks /change /tn ULTRON\Broker /enable).
How to run (owner only), from a normal (unelevated) PowerShell, when s5-ipc-verify asks for it:
  powershell -NoProfile -ExecutionPolicy Bypass -File D:\ULTRON\scripts\s5-ipc-owner-kill.ps1
#>
param([string]$PidFile = '', [ValidateRange(1, 60)][int]$WaitSec = 10)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Repo      = 'D:\ULTRON'
$LogDir    = Join-Path $Repo 'logs'
$BrokerPy  = "$Repo\runtime\python-broker\python.exe"

function Write-Action([string]$Text) { Write-Host "ACTION: $Text" -ForegroundColor Cyan }
function Write-Check([string]$Text)  { Write-Host "CHECK:  $Text" }
function Stop-Script([string]$Text)  { throw "STOPPED: $Text" }

# ---- companion pure functions (offline-tested by test22) ---------------------------------------------------------------------
# Pure: the image must be exactly the broker's Python copy (case-insensitive).
function Test-BrokerImage([string]$Path) { return (-not [string]::IsNullOrEmpty($Path)) -and [string]::Equals($Path, 'D:\ULTRON\runtime\python-broker\python.exe', [StringComparison]::OrdinalIgnoreCase) }
# Pure: "pid=<n> image=<path> stamp=<yyyyMMdd-HHmmss>" -> @{ Pid; Image; Stamp }, or $null (junk, pid 0, or any image but the broker's).
function Read-PidFileLine([string]$Text) {
    $m = [regex]::Match("$Text".Trim(), '^pid=([0-9]{1,7}) image=(.+) stamp=([0-9]{8}-[0-9]{6})\z')
    if (-not $m.Success) { return $null }
    $p = [int]$m.Groups[1].Value
    if ($p -lt 1 -or -not (Test-BrokerImage $m.Groups[2].Value)) { return $null }
    return @{ Pid = $p; Image = $m.Groups[2].Value; Stamp = $m.Groups[3].Value }
}
# Pure (DL-081): the pids to end: the recorded pid plus every listed process whose image is exactly the broker python. $Procs: @{ Id; Path }.
function Select-BrokerTargets([int]$FilePid, [object[]]$Procs) {
    $ids = New-Object System.Collections.Generic.List[int]
    if ($FilePid -ge 1) { $ids.Add($FilePid) }
    foreach ($p in @($Procs)) { if ($null -ne $p -and (Test-BrokerImage "$($p.Path)") -and -not $ids.Contains([int]$p.Id)) { $ids.Add([int]$p.Id) } }
    return @($ids)
}
# Pure: the one schtasks command the companion runs on the task.
function Get-BrokerTaskDisableArgs { return @('/change', '/tn', 'ULTRON\Broker', '/disable') }
# Pure: the result line. $F: Task ('disabled' | 'absent' | 'FAIL: ...'), FileErr (0, 87 = already gone, -1 = image mismatch, else winerror), Ended (pids), Left (pids still running).
function Get-S5KillSummary($F) {
    $t = "$($F.Task)"; $ended = @($F.Ended); $left = @($F.Left); $fe = [int]$F.FileErr
    if ($t -like 'FAIL*') { return "S5 KILL RESULT: FAIL the task \ULTRON\Broker was not disabled ($t); a leftover broker could restart it; pids ended: $($ended -join ',')" }
    if ($fe -eq -1) { return 'S5 KILL RESULT: FAIL the recorded pid no longer has the broker image (PID reused?); not terminated' }
    if ($fe -ne 0 -and $fe -ne 87) { return "S5 KILL RESULT: FAIL OpenProcess/TerminateProcess on the recorded pid: winerror $fe (10-P3 hasna half; 87 = no such process)" }
    if ($left.Count -gt 0) { return "S5 KILL RESULT: FAIL process(es) with the broker image still running: pid $($left -join ',')" }
    $gone = ''; if ($fe -eq 87) { $gone = ' (the recorded pid was already gone)' }
    return "S5 KILL RESULT: PASS (task $t; ended pid(s) $($ended -join ',')$gone; no process with the broker image remains)"
}
# Pure (DL-085): one line per companion run for the .kill file, which is APPENDED to (a second run never overwrites the first): "<UTC yyyy-MM-ddTHH:mm:ssZ> <result line>\n".
function Format-S5KillLogLine([datetime]$UtcNow, [string]$Summary) { return ("{0} {1}`n" -f $UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture), $Summary) }
# ---- end of companion pure functions ---------------------------------------------------------------------------------------

Add-Type -TypeDefinition @'
using System;
using System.Text;
using System.Runtime.InteropServices;
public static class S5Kill {
    [DllImport("kernel32.dll", SetLastError = true)] public static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);
    [DllImport("kernel32.dll", SetLastError = true)] public static extern bool TerminateProcess(IntPtr h, uint code);
    [DllImport("kernel32.dll", SetLastError = true)] public static extern uint WaitForSingleObject(IntPtr h, uint ms);
    [DllImport("kernel32.dll", SetLastError = true)] public static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] public static extern bool QueryFullProcessImageNameW(IntPtr h, uint flags, StringBuilder name, ref uint size);
}
'@

# Image path through a handle (QUERY_LIMITED, which the hardened broker grants hasna); '' when it cannot be read.
function Get-ImagePathByHandle([int]$ProcId) {
    $h = [S5Kill]::OpenProcess(0x1000, $false, [uint32]$ProcId)
    if ($h -eq [IntPtr]::Zero) { return '' }
    try { $sb = New-Object Text.StringBuilder 1024; $sz = [uint32]1024; if ([S5Kill]::QueryFullProcessImageNameW($h, 0, $sb, [ref]$sz)) { return $sb.ToString() }; return '' } finally { [void][S5Kill]::CloseHandle($h) }
}
# Every python.exe the unelevated owner can list, with its image (CIM path, else through the handle).
function Get-BrokerImageProcs {
    $out = @()
    foreach ($c in @(Get-CimInstance -ClassName Win32_Process -Filter "Name='python.exe'" -ErrorAction SilentlyContinue)) {
        $path = "$($c.ExecutablePath)"; if (-not $path) { $path = Get-ImagePathByHandle ([int]$c.ProcessId) }
        $out += @{ Id = [int]$c.ProcessId; Path = $path }
    }
    return $out
}
# schtasks with a local Continue preference (a native error line must not stop the script); returns @{ Exit; Out }.
function Invoke-Schtasks([string[]]$ArgList) {
    $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try { $o = @(& 'C:\Windows\System32\schtasks.exe' @ArgList 2>&1 | ForEach-Object { "$_" }); return @{ Exit = [int]$LASTEXITCODE; Out = ($o -join ' ') } } finally { $ErrorActionPreference = $old }
}
# FIRST step of the kill (kill.ps1 does the same before it stops anything): 'disabled', 'absent' (no such task) or 'FAIL: ...'.
function Disable-BrokerTask {
    $q = Invoke-Schtasks @('/query', '/tn', 'ULTRON\Broker')
    if ($q.Exit -ne 0) { if ($q.Out -match '(?i)cannot find') { return 'absent' }; return "FAIL: schtasks /query exit $($q.Exit): $($q.Out)" }
    $c = Invoke-Schtasks (Get-BrokerTaskDisableArgs)
    if ($c.Exit -eq 0) { return 'disabled' }
    return "FAIL: schtasks /change /disable exit $($c.Exit): $($c.Out)"
}
# One target: image check through the handle (PID reuse guard), TerminateProcess, wait. Err: 0 none, -1 image is not the broker, -2 still running, else a winerror.
function Stop-BrokerPid([int]$ProcId) {
    $h = [S5Kill]::OpenProcess(0x101001, $false, [uint32]$ProcId)
    if ($h -eq [IntPtr]::Zero) { return @{ Ended = $false; Err = [Runtime.InteropServices.Marshal]::GetLastWin32Error() } }
    try {
        $sb = New-Object Text.StringBuilder 1024; $sz = [uint32]1024
        if (-not [S5Kill]::QueryFullProcessImageNameW($h, 0, $sb, [ref]$sz) -or -not (Test-BrokerImage $sb.ToString())) { return @{ Ended = $false; Err = -1 } }
        Write-Action "TerminateProcess pid $ProcId ($($sb.ToString()))"
        if (-not [S5Kill]::TerminateProcess($h, 1)) { return @{ Ended = $false; Err = [Runtime.InteropServices.Marshal]::GetLastWin32Error() } }
        $w = [S5Kill]::WaitForSingleObject($h, 5000)
        if ($w -eq 0) { return @{ Ended = $true; Err = 0 } }
        return @{ Ended = $false; Err = -2 }
    } finally { [void][S5Kill]::CloseHandle($h) }
}

if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir | Out-Null }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
Start-Transcript -Path (Join-Path $LogDir "s5-ipc-owner-kill-$stamp.transcript.log") | Out-Null
$summary = 'S5 KILL RESULT: not reached (see the error above).'
try {
    Write-Host 'ULTRON S5.5 companion: owner kill of the real broker (unelevated)'
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Stop-Script 'elevated: run this from a normal, unelevated PowerShell' }
    if ($id.Name -notmatch '\\hasna$') { Stop-Script "user is $($id.Name), not hasna" }
    if (-not $PidFile) {
        $newest = Get-ChildItem -LiteralPath $LogDir -Filter 's5-ipc-*.pid' -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
        if (-not $newest) { Stop-Script 'no logs\s5-ipc-*.pid file; nothing to kill' }
        $PidFile = $newest.FullName
    }
    if (-not (Test-Path -LiteralPath $PidFile)) { Stop-Script "pid file not found: $PidFile" }
    $rec = Read-PidFileLine ([IO.File]::ReadAllText($PidFile))
    if ($null -eq $rec) { Stop-Script "pid file does not parse (pid, broker image, stamp): $PidFile" }
    Write-Check "pid file $PidFile : pid $($rec.Pid), stamp $($rec.Stamp)"
    $targets = @(Select-BrokerTargets $rec.Pid @(Get-BrokerImageProcs))
    Write-Check "targets: pid(s) $($targets -join ', ') (the recorded pid plus every visible process whose image is exactly the broker python)"
    if ((Read-Host "Type YES (capitals) to disable the task \ULTRON\Broker and end process(es) $($targets -join ', ')") -cne 'YES') { Stop-Script 'not confirmed; nothing disabled, nothing ended' }
    $task = Disable-BrokerTask
    Write-Check "task \ULTRON\Broker: $task"
    $ended = New-Object System.Collections.Generic.List[int]; $fileErr = 0
    foreach ($tp in $targets) {
        $r = Stop-BrokerPid $tp
        if ($r.Ended) { $ended.Add($tp) } elseif ($tp -eq $rec.Pid) { $fileErr = $r.Err }
    }
    $deadline = (Get-Date).AddSeconds($WaitSec); $left = @()
    do {
        $left = @(Select-BrokerTargets 0 @(Get-BrokerImageProcs))
        foreach ($lp in $left) { $r = Stop-BrokerPid $lp; if ($r.Ended -and -not $ended.Contains($lp)) { $ended.Add($lp) } }
        if ($left.Count -gt 0) { Start-Sleep -Milliseconds 300 }
    } while ($left.Count -gt 0 -and (Get-Date) -lt $deadline)
    $left = @(Select-BrokerTargets 0 @(Get-BrokerImageProcs))
    $summary = Get-S5KillSummary @{ Task = $task; FileErr = $fileErr; Ended = @($ended); Left = $left }
} catch {
    Write-Host "$_" -ForegroundColor Red
} finally {
    Write-Host ''
    Write-Host $summary
    try { if ($PidFile -and $PidFile -like '*.pid') { [IO.File]::AppendAllText(($PidFile -replace '\.pid$', '.kill'), (Format-S5KillLogLine (Get-Date).ToUniversalTime() $summary)) } } catch { }
    Stop-Transcript | Out-Null
}
