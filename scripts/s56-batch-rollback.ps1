#Requires -Version 5.1
#Requires -PSEdition Desktop
<#
ULTRON S5.6 batch-logon task, ROLLBACK (docs/architecture/broker-s56-batch-design-v1.md). Owner-run, ELEVATED. Written 2026-12-11, NOT RUN.
Does ONLY this:
   1. pre-checks: elevated; user is hasna; reads whether \ULTRON\Broker exists and its state
   2. task absent: prints that and ends with PASS (nothing to do)
   3. task present: shows its XML and security descriptor, asks YES; if it is Running, Stop-ScheduledTask and waits up to -WaitSec for the broker pid of the newest logs\s56-batch-*.pid file to end;
      if that process is still alive it STOPS and tells the owner to run scripts\s5-ipc-owner-kill.ps1 -PidFile <file> from an unelevated prompt (this script calls no kill itself; Stop-ScheduledTask above makes Task Scheduler end the task process)
   4. removes exactly the task \ULTRON\Broker (Unregister-ScheduledTask) and reads back that it is gone
Stop-ScheduledTask makes Task Scheduler end the broker process, so this script is not process-free. It never touches the task folder \ULTRON or any other task, the audit folder, runtime\state, ACLs or user rights. No password.
INFO it prints: Task Scheduler may have granted ultron-broker the batch-logon right when the task was registered (UNVERIFIED); that right is NOT revoked here: check secpol.msc (Local Policies,
User Rights Assignment, Log on as a batch job) and decide yourself. Audit records written by verify runs are permanent (runtime\audit is append-only).
How to run (owner only), from an unelevated prompt:
  Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-NoExit','-File','D:\ULTRON\scripts\s56-batch-rollback.ps1'
#>
param([ValidateRange(1, 120)][int]$WaitSec = 15)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Repo      = 'D:\ULTRON'
$LogDir    = Join-Path $Repo 'logs'
$TaskName  = 'ULTRON\Broker'

function Write-Action([string]$Text) { Write-Host "ACTION: $Text" -ForegroundColor Cyan }
function Write-Check([string]$Text)  { Write-Host "CHECK:  $Text" }
function Stop-Script([string]$Text)  { throw "STOPPED: $Text" }

# ---- shared (test27 checks the copies are identical) -----------------------------------------------------------------------------------
function Invoke-Native([string]$Exe, [string[]]$ArgList) {
    $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try {
        $out = & $Exe @ArgList 2>&1 | ForEach-Object { "$_" } | Out-String
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $old }
    return @{ ExitCode = $code; Output = $out }
}
function Test-TaskExists([string]$Name) {
    $r = Invoke-Native 'C:\Windows\System32\schtasks.exe' @('/query', '/tn', $Name)
    return ($r.ExitCode -eq 0)
}
function Test-BrokerImage([string]$Path) { return (-not [string]::IsNullOrEmpty($Path)) -and [string]::Equals($Path, 'D:\ULTRON\runtime\python-broker\python.exe', [StringComparison]::OrdinalIgnoreCase) }
function Read-PidFileLine([string]$Text) {
    $m = [regex]::Match("$Text".Trim(), '^pid=([0-9]{1,7}) image=(.+) stamp=([0-9]{8}-[0-9]{6})\z')
    if (-not $m.Success) { return $null }
    $p = [int]$m.Groups[1].Value
    if ($p -lt 1 -or -not (Test-BrokerImage $m.Groups[2].Value)) { return $null }
    return @{ Pid = $p; Image = $m.Groups[2].Value; Stamp = $m.Groups[3].Value }
}
# ---- end of shared ---------------------------------------------------------------------------------------------------------------------

# ---- pure functions (tests\scripts-offline\test27-s56-batch-offline.ps1) ---------------------------------------------------------------
# Facts: TaskExists, State (the Task Scheduler state text, e.g. Ready or Running). Action none = nothing to do; delete; stop-then-delete = the task is running.
function Get-S56RollbackDecision($F) {
    if (-not $F.TaskExists) { return @{ Ok = $true; Action = 'none'; Reason = 'the task does not exist: nothing to remove' } }
    if ("$($F.State)" -ceq 'Running') { return @{ Ok = $true; Action = 'stop-then-delete'; Reason = 'the task is running: stop it first' } }
    return @{ Ok = $true; Action = 'delete'; Reason = 'the task exists and is not running' }
}
# ---- end of pure functions ----------------------------------------------------------------------------------------------------------------

# ---- main -----------------------------------------------------------------------------------------------------------------------------------
if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir | Out-Null }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$transcript = Join-Path $LogDir "s56-batch-rollback-$stamp.transcript.log"
Start-Transcript -Path $transcript | Out-Null
$summary = 'S56 ROLLBACK RESULT: not reached (see the error above).'; $exit = 1
try {
    Write-Host "ULTRON S5.6 batch-logon task rollback (stamp $stamp)"
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Stop-Script 'not elevated' }
    if ($id.Name -notmatch '\\hasna$') { Stop-Script "user is $($id.Name), not hasna" }
    $exists = Test-TaskExists $TaskName
    $state = ''; $xml = ''; $sd = ''
    if ($exists) {
        $svc = New-Object -ComObject Schedule.Service; $svc.Connect()
        $tk = $svc.GetFolder('\ULTRON').GetTask('Broker')
        $state = @('unknown', 'Disabled', 'Queued', 'Ready', 'Running')[[int]$tk.State]; $xml = [string]$tk.Xml
        try { $sd = [string]$tk.GetSecurityDescriptor(5) } catch { $sd = '' }
    }
    $dec = Get-S56RollbackDecision @{ TaskExists = $exists; State = $state }
    Write-Check "decision: $($dec.Action) ($($dec.Reason))"
    if ($dec.Action -ceq 'none') {
        $summary = 'S56 ROLLBACK RESULT: PASS (the task did not exist; nothing changed)'; $exit = 0
    } else {
        Write-Host $xml
        Write-Check "task state: $state; SD: $sd"
        if ((Read-Host 'Type YES (capitals) to remove the scheduled task \ULTRON\Broker') -cne 'YES') { Stop-Script 'not confirmed; nothing changed' }
        if ($dec.Action -ceq 'stop-then-delete') {
            $pf = @(Get-ChildItem -LiteralPath $LogDir -Filter 's56-batch-*.pid' -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime)
            $rp = $null; if ($pf.Count -gt 0) { $rp = Read-PidFileLine ([IO.File]::ReadAllText($pf[$pf.Count - 1].FullName)) }
            Write-Action 'Stop-ScheduledTask \ULTRON\Broker'
            Stop-ScheduledTask -TaskPath '\ULTRON\' -TaskName 'Broker'
            if ($null -ne $rp) {
                $end = (Get-Date).AddSeconds($WaitSec)
                while ((Get-Process -Id $rp.Pid -ErrorAction SilentlyContinue) -and (Get-Date) -lt $end) { Start-Sleep -Milliseconds 500 }
                if (Get-Process -Id $rp.Pid -ErrorAction SilentlyContinue) { Stop-Script "broker pid $($rp.Pid) is still alive after the task was stopped: from an UNELEVATED prompt run  powershell -NoProfile -ExecutionPolicy Bypass -File $Repo\scripts\s5-ipc-owner-kill.ps1 -PidFile $($pf[$pf.Count - 1].FullName)  then run this script again" }
            } else { Write-Host 'no readable logs\s56-batch-*.pid file: the pid of the broker is not known; check Get-Process python (image runtime\python-broker) yourself' }
        }
        Write-Action 'Unregister-ScheduledTask \ULTRON\Broker'
        Unregister-ScheduledTask -TaskPath '\ULTRON\' -TaskName 'Broker' -Confirm:$false
        $still = Test-TaskExists $TaskName
        Write-Check "task still exists after removal: $still"
        if ($still) { $summary = 'S56 ROLLBACK RESULT: FAIL (the task is still there; tell Claude)' } else { $summary = 'S56 ROLLBACK RESULT: PASS (task \ULTRON\Broker removed)'; $exit = 0 }
    }
    Write-Host 'INFO: the batch-logon right Task Scheduler may have granted ultron-broker is not revoked by this script (secpol.msc, Log on as a batch job: your decision).'
    Write-Host 'INFO: audit records written by verify runs are permanent (runtime\audit is append-only) and the task folder \ULTRON was left in place.'
} catch {
    Write-Host "$_" -ForegroundColor Red
} finally {
    Write-Host ''
    Write-Host $summary
    Stop-Transcript | Out-Null
    try { Write-Host "Transcript $transcript" } catch { }
}
exit $exit
