#Requires -Version 5.1
#Requires -PSEdition Desktop
<#
ULTRON kill-task probe (DL-087). Run UNELEVATED as hasna, after kill-task-harden.ps1. Written 2026-12-12, NOT RUN.
Proves that an unelevated hasna process can no longer modify the task ULTRON\KillSwitch: it runs the no-op  schtasks /change /tn ULTRON\KillSwitch /enable
(the task is already enabled, so on a weak SD it succeeds and changes nothing; on the hardened SD it must fail with access denied) and compares the task XML,
SD and state before and after. It refuses to run elevated (an elevated token would pass anyway) and aborts when the task is not enabled (it never changes state).
It does NOT run the task: the run right is not tested here, because running it would execute the kill switch. s4-kill-e2e.ps1 proves the run.
How to run (owner only), from an UNELEVATED prompt:
  powershell -NoProfile -ExecutionPolicy Bypass -File D:\ULTRON\scripts\kill-task-probe.ps1
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Repo = 'D:\ULTRON'
$LogDir = Join-Path $Repo 'logs'
$TaskName = 'ULTRON\KillSwitch'
$Schtasks = 'C:\Windows\System32\schtasks.exe'

# ---- shared functions: copies of stage4-kill-task.ps1 (test30 checks they are identical) ----------------------------------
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

function Get-KillTaskProbeVerdict([hashtable]$F) {
    if ($null -eq $F.Exit) { return @{ Verdict = 'INCONCLUSIVE'; Detail = 'the /change probe did not run' } }
    if ($F.Exit -eq 0) { return @{ Verdict = 'FAIL'; Detail = 'CRITICAL: schtasks /change SUCCEEDED unelevated: hasna can still modify the kill task (the SD is not hardened)' } }
    if (-not ($F.XmlSame -and $F.SdSame -and $F.StateSame)) { return @{ Verdict = 'FAIL'; Detail = "the task changed although /change failed (xml same $($F.XmlSame), sd same $($F.SdSame), state same $($F.StateSame))" } }
    if ("$($F.Output)" -match '(?i)access is denied') { return @{ Verdict = 'PASS'; Detail = 'schtasks /change was refused with access denied and the task is unchanged; the run right is not tested here (running it would execute the kill switch)' } }
    return @{ Verdict = 'INCONCLUSIVE'; Detail = "/change failed but not with access denied: $($F.Output)" }
}
function Read-KillTaskState {
    $qx = Invoke-Native $Schtasks @('/query', '/tn', $TaskName, '/xml')
    $svc = New-Object -ComObject Schedule.Service; $svc.Connect()
    $t = $svc.GetFolder('\ULTRON').GetTask('KillSwitch')
    return @{ Xml = $qx.Output; Sd = [string]$t.GetSecurityDescriptor(5); State = "$($t.State)/$($t.Enabled)"; Enabled = [bool]$t.Enabled }
}

# ---- main -----------------------------------------------------------------------------------------------------------------
if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir | Out-Null }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
Start-Transcript -Path (Join-Path $LogDir "kill-task-probe-$stamp.transcript.log") | Out-Null
$summary = 'S4 KILLTASK PROBE RESULT: not reached (see the error above).'; $exit = 1
try {
    Write-Host "ULTRON kill-task probe (stamp $stamp)"
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    if ($id.Name -notmatch '\\hasna$') { throw "STOPPED: user is $($id.Name), not hasna" }
    if (([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'STOPPED: this token is elevated: run the probe from an UNELEVATED prompt' }
    if (-not (Test-TaskExists $TaskName)) { throw "STOPPED: $TaskName not readable here (absent, or the SD gives hasna no read)" }
    $b = Read-KillTaskState
    if (-not $b.Enabled) { $summary = 'S4 KILLTASK PROBE RESULT: INCONCLUSIVE (the task is not enabled: the probe would change state, so it did not run)'; return }
    $r = Invoke-Native $Schtasks @('/change', '/tn', $TaskName, '/enable')
    Write-Host "schtasks /change /enable: exit $($r.ExitCode): $($r.Output)"
    $a = Read-KillTaskState
    $v = Get-KillTaskProbeVerdict @{ Exit = $r.ExitCode; Output = $r.Output; XmlSame = ($a.Xml -ceq $b.Xml); SdSame = ($a.Sd -ceq $b.Sd); StateSame = ($a.State -ceq $b.State) }
    Write-Host "SD now: $($a.Sd)"
    $summary = "S4 KILLTASK PROBE RESULT: $($v.Verdict) ($($v.Detail))"
    if ($v.Verdict -eq 'PASS') { $exit = 0 }
} catch {
    Write-Host "$_" -ForegroundColor Red
} finally {
    Write-Host ''
    Write-Host $summary
    Stop-Transcript | Out-Null
}
exit $exit
