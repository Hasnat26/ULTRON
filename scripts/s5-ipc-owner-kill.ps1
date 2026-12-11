#Requires -Version 5.1
#Requires -PSEdition Desktop
<#
ULTRON S5.5 companion: the OWNER'S kill of the real broker, run UNELEVATED as hasna (docs/architecture/broker-s55-design-v1.md C7;
SEC-05 and the unelevated half of 10-P3). NOT RUN YET. REFUSES TO RUN ELEVATED.
Does ONLY this:
   1. refuses if elevated; reads the pid file written by s5-ipc-verify (logs\s5-ipc-<stamp>.pid: "pid=<n> image=<path> stamp=<stamp>")
   2. OpenProcess(PROCESS_TERMINATE | QUERY_LIMITED_INFORMATION | SYNCHRONIZE) on that PID as the unelevated owner (the rights the
      broker's hardened process DACL grants hasna; a refusal here is a finding: 10-P3 hasna half FAIL)
   3. checks the process image is exactly D:\ULTRON\runtime\python-broker\python.exe, asks YES, calls TerminateProcess on that
      one PID, waits up to -WaitSec for it to end, prints "S5 KILL RESULT ..."
It never stops any other process, never touches audit, secrets, ACLs or the workspace. No password.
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
    $h = [S5Kill]::OpenProcess(0x101001, $false, [uint32]$rec.Pid)
    if ($h -eq [IntPtr]::Zero) {
        $e = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
        $summary = "S5 KILL RESULT: FAIL OpenProcess(TERMINATE|QUERY_LIMITED|SYNCHRONIZE) by unelevated hasna: winerror $e (10-P3 hasna half; 87 = no such process)"
        return
    }
    try {
        $sb = New-Object Text.StringBuilder 1024; $sz = [uint32]1024
        if (-not [S5Kill]::QueryFullProcessImageNameW($h, 0, $sb, [ref]$sz)) { Stop-Script 'cannot read the process image name; not terminating' }
        Write-Check "process image: $($sb.ToString())"
        if (-not (Test-BrokerImage $sb.ToString())) { Stop-Script 'the process is not the broker Python copy (PID reused?); not terminating' }
        if ((Read-Host "Type YES (capitals) to end process $($rec.Pid) (the broker started by s5-ipc-verify)") -cne 'YES') { Stop-Script 'not confirmed; nothing ended' }
        Write-Action "TerminateProcess pid $($rec.Pid)"
        if (-not [S5Kill]::TerminateProcess($h, 1)) { $summary = "S5 KILL RESULT: FAIL TerminateProcess winerror $([Runtime.InteropServices.Marshal]::GetLastWin32Error())"; return }
        $w = [S5Kill]::WaitForSingleObject($h, [uint32]($WaitSec * 1000))
        if ($w -eq 0) { $summary = "S5 KILL RESULT: PASS (pid $($rec.Pid) ended)" } else { $summary = "S5 KILL RESULT: FAIL (pid $($rec.Pid) still running after $WaitSec s, wait result $w)" }
    } finally { [void][S5Kill]::CloseHandle($h) }
} catch {
    Write-Host "$_" -ForegroundColor Red
} finally {
    Write-Host ''
    Write-Host $summary
    try { if ($PidFile -and $PidFile -like '*.pid') { [IO.File]::WriteAllText(($PidFile -replace '\.pid$', '.kill'), "$summary`n") } } catch { }
    Stop-Transcript | Out-Null
}
