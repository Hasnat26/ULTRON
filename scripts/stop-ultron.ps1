#Requires -Version 5.1
#Requires -PSEdition Desktop
<#
Stops what scripts\run-ultron.ps1 started (run from a normal, NOT admin, PowerShell):
    powershell -NoProfile -ExecutionPolicy Bypass -File D:\ULTRON\scripts\stop-ultron.ps1 [-RunFile <logs\ultron-run-*.json>]
1. engine: POST /stop with the run token (the engine ends itself; no admin needed).
2. broker: TerminateProcess on its pid, only if that pid's image is exactly D:\ULTRON\runtime\python-broker\python.exe (the broker's
   hardened process DACL lets you, hasna, do this: proven in S5.5). It never stops any other process.
Then it deletes the run record and the bootstrap files (they hold the token). It does NOT remove the KILL flag and does not touch audit, ACLs or the workspace.
If something refuses to stop: the kill switch is  schtasks /run /tn ULTRON\KillSwitch .
#>
param([string]$RunFile = '')
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$Repo = 'D:\ULTRON'
$BrokerPy = "$Repo\runtime\python-broker\python.exe"

if (-not $RunFile) {
    $f = Get-ChildItem -LiteralPath "$Repo\logs" -Filter 'ultron-run-*.json' -ErrorAction SilentlyContinue | Sort-Object Name | Select-Object -Last 1
    if ($null -eq $f) { Write-Host 'No run record found in logs\ (nothing started by run-ultron.ps1, or already stopped).'; return }
    $RunFile = $f.FullName
}
if ($RunFile -notlike "$Repo\logs\ultron-run-*.json") { throw 'STOPPED: the run record must be D:\ULTRON\logs\ultron-run-*.json' }
$run = Get-Content -LiteralPath $RunFile -Raw | ConvertFrom-Json

Add-Type -TypeDefinition @'
using System;
using System.Text;
using System.Runtime.InteropServices;
public static class UltronStop {
    [DllImport("kernel32.dll", SetLastError = true)] public static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);
    [DllImport("kernel32.dll", SetLastError = true)] public static extern bool TerminateProcess(IntPtr h, uint code);
    [DllImport("kernel32.dll", SetLastError = true)] public static extern uint WaitForSingleObject(IntPtr h, uint ms);
    [DllImport("kernel32.dll", SetLastError = true)] public static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] public static extern bool QueryFullProcessImageNameW(IntPtr h, uint flags, StringBuilder name, ref uint size);
}
'@

if ([int]$run.port -gt 0) {
    try {
        $r = Invoke-WebRequest -Uri "http://127.0.0.1:$($run.port)/stop" -Method Post -Headers @{ 'X-Ultron-Token' = $run.token } -UseBasicParsing -TimeoutSec 5
        Write-Host "Engine: asked to stop (HTTP $($r.StatusCode))."
    } catch { Write-Host "Engine: not reachable (already stopped?): $($_.Exception.Message)" }
}
$bpid = [int]$run.brokerPid
if ($bpid -gt 0) {
    # PROCESS_TERMINATE 0x1 | PROCESS_QUERY_LIMITED_INFORMATION 0x1000 | SYNCHRONIZE 0x100000
    $h = [UltronStop]::OpenProcess(0x101001, $false, [uint32]$bpid)
    if ($h -eq [IntPtr]::Zero) {
        $e = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
        if ($e -eq 87) { Write-Host "Broker: pid $bpid is not running." } else { Write-Host "Broker: cannot open pid $bpid (winerror $e). Use the kill switch: schtasks /run /tn ULTRON\KillSwitch" }
    } else {
        try {
            $sb = New-Object Text.StringBuilder 520; $n = [uint32]520
            [void][UltronStop]::QueryFullProcessImageNameW($h, 0, $sb, [ref]$n)
            if (-not [string]::Equals($sb.ToString(), $BrokerPy, [StringComparison]::OrdinalIgnoreCase)) {
                Write-Host "Broker: pid $bpid is now another program ($($sb.ToString())); NOT touched."
            } else {
                if ([UltronStop]::TerminateProcess($h, 1)) { [void][UltronStop]::WaitForSingleObject($h, 5000); Write-Host "Broker: stopped (pid $bpid)." }
                else { Write-Host 'Broker: TerminateProcess refused. Use the kill switch: schtasks /run /tn ULTRON\KillSwitch' }
            }
        } finally { [void][UltronStop]::CloseHandle($h) }
    }
}
# STT service (runs as you, DL-088): stopped only if the pid's image is exactly the STT venv python; its child (the base python) goes with it (taskkill /T)
$SttPy = "$Repo\runtime\python-stt\Scripts\python.exe"
$spid = 0; if ($run.PSObject.Properties.Name -contains 'sttPid') { $spid = [int]$run.sttPid }
if ($spid -gt 0) {
    $h = [UltronStop]::OpenProcess(0x101001, $false, [uint32]$spid)
    if ($h -eq [IntPtr]::Zero) { Write-Host "STT: pid $spid is not running." }
    else {
        try {
            $sb = New-Object Text.StringBuilder 520; $n = [uint32]520
            [void][UltronStop]::QueryFullProcessImageNameW($h, 0, $sb, [ref]$n)
            if (-not [string]::Equals($sb.ToString(), $SttPy, [StringComparison]::OrdinalIgnoreCase)) { Write-Host "STT: pid $spid is now another program ($($sb.ToString())); NOT touched." }
            else { [void](& taskkill.exe /PID $spid /T /F 2>&1); [void][UltronStop]::WaitForSingleObject($h, 5000); Write-Host "STT: stopped (pid $spid)." }
        } finally { [void][UltronStop]::CloseHandle($h) }
    }
}
# M4: close the Explorer windows folder.open opened (windows only, no process is ended); a failure here never blocks the stop
try {
    $roots = @((Get-Content -LiteralPath "$Repo\policy\computer.json" -Raw | ConvertFrom-Json).folders)
    if ($roots.Count) { & "$Repo\scripts\close-folder-windows.ps1" -Roots $roots }
} catch { Write-Host "Explorer: not closed ($($_.Exception.Message))" }
# the bootstrap files (they hold the token) can only be deleted once the processes have ended
for ($i = 0; $i -lt 20; $i++) {
    $left = @(Get-ChildItem -LiteralPath "$Repo\logs" -Filter "ultron-run-$($run.stamp).*.in" -ErrorAction SilentlyContinue)
    foreach ($f in $left) { try { Remove-Item -LiteralPath $f.FullName -ErrorAction Stop } catch { } }
    if (@(Get-ChildItem -LiteralPath "$Repo\logs" -Filter "ultron-run-$($run.stamp).*.in" -ErrorAction SilentlyContinue).Count -eq 0) { break }
    Start-Sleep -Milliseconds 300
}
$epid = 0; if ($run.PSObject.Properties.Name -contains 'enginePid') { $epid = [int]$run.enginePid }
$engineAlive = $false
if ($epid -gt 0) {
    for ($i = 0; $i -lt 12; $i++) { $engineAlive = [bool](Get-Process -Id $epid -ErrorAction SilentlyContinue); if (-not $engineAlive) { break }; Start-Sleep -Milliseconds 250 }
}
if ($engineAlive) {
    Write-Host "Engine: pid $epid is STILL RUNNING. The run record is kept (scripts\stop-ultron.ps1 can be run again). If it will not stop: schtasks /run /tn ULTRON\KillSwitch"
    exit 1
}
Remove-Item -LiteralPath $RunFile
Write-Host 'Run record deleted. Done.'
