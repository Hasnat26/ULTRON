#Requires -Version 5.1
#Requires -PSEdition Desktop
<#
ULTRON kill-task probe (DL-087, fixed 2026-12-17). Run UNELEVATED as hasna, after kill-task-harden.ps1.
Proves that an unelevated hasna process can no longer modify the task ULTRON\KillSwitch: it runs  schtasks /change /tn ULTRON\KillSwitch /disable
(a real write; /enable on an enabled task is a no-op that exits 0 even on the hardened SD, which gave a false FAIL on 2026-12-12) and compares the task XML,
SD and Enabled flag before and after.
PASS = non-zero exit code AND XML, SD and Enabled all unchanged. The message text (language/version dependent) is printed as extra info only.
FAIL = exit 0 (hasna can modify the task), or anything changed. If /disable did take effect, the probe re-enables the task in finally and says so.
Known limit: a non-zero exit for a non-permission reason (service stopped, bad args) also passes, because PASS does not read the message text.
It refuses to run elevated (an elevated token would pass anyway) and aborts when the task is not enabled.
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
    if ($F.Exit -eq 0) { return @{ Verdict = 'FAIL'; Detail = 'CRITICAL: schtasks /change /disable SUCCEEDED unelevated: hasna can still modify the kill task (the SD is not hardened)' } }
    if (-not ($F.XmlSame -and $F.SdSame -and $F.EnabledSame)) { return @{ Verdict = 'FAIL'; Detail = "the task changed although /change failed (xml same $($F.XmlSame), sd same $($F.SdSame), enabled same $($F.EnabledSame))" } }
    return @{ Verdict = 'PASS'; Detail = "schtasks /change /disable failed (exit $($F.Exit)) and XML, SD and Enabled are unchanged; message (info only): $("$($F.Output)".Trim()); the run right is not tested here (running it would execute the kill switch)" }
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
$summary = 'S4 KILLTASK PROBE RESULT: not reached (see the error above).'; $exit = 1; $disableRan = $false
try {
    Write-Host "ULTRON kill-task probe (stamp $stamp)"
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    if ($id.Name -notmatch '\\hasna$') { throw "STOPPED: user is $($id.Name), not hasna" }
    if (([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'STOPPED: this token is elevated: run the probe from an UNELEVATED prompt' }
    if (-not (Test-TaskExists $TaskName)) { throw "STOPPED: $TaskName not readable here (absent, or the SD gives hasna no read)" }
    $b = Read-KillTaskState
    if (-not $b.Enabled) { $summary = 'S4 KILLTASK PROBE RESULT: INCONCLUSIVE (the task is not enabled: the probe would change state, so it did not run)'; return }
    $disableRan = $true
    $r = Invoke-Native $Schtasks @('/change', '/tn', $TaskName, '/disable')
    Write-Host "schtasks /change /disable: exit $($r.ExitCode): $($r.Output)"
    $a = Read-KillTaskState
    $v = Get-KillTaskProbeVerdict @{ Exit = $r.ExitCode; Output = $r.Output; XmlSame = ($a.Xml -ceq $b.Xml); SdSame = ($a.Sd -ceq $b.Sd); EnabledSame = ($a.Enabled -eq $b.Enabled) }
    Write-Host "SD now: $($a.Sd)"
    $summary = "S4 KILLTASK PROBE RESULT: $($v.Verdict) ($($v.Detail))"
    if ($v.Verdict -eq 'PASS') { $exit = 0 }
} catch {
    Write-Host "$_" -ForegroundColor Red
} finally {
    if ($disableRan) {
        # restore: only if /disable took effect; the kill task must never stay disabled
        try {
            if (-not (Read-KillTaskState).Enabled) {
                $e = Invoke-Native $Schtasks @('/change', '/tn', $TaskName, '/enable')
                $summary += " RESTORE: the task was DISABLED by the probe; /enable exit $($e.ExitCode), enabled now: $((Read-KillTaskState).Enabled)"; $exit = 1
            }
        } catch { $summary += " RESTORE CHECK FAILED ($_): verify the task is enabled by hand"; $exit = 1 }
    }
    Write-Host ''
    Write-Host $summary
    Stop-Transcript | Out-Null
}
exit $exit
