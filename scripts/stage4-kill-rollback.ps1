#Requires -Version 5.1
#Requires -PSEdition Desktop
<#
ULTRON Stage 4 rollback (docs/architecture/stage4-kill-design-v1.md). Elevated, owner only. Written 2026-12-11, NOT RUN.
Does ONLY this:
   1. pre-checks: elevated; user is hasna; backups\stage4-<Stamp>-scripts.acl exists
   2. asks YES, then restores the saved ACL of scripts\ (icacls D:\ULTRON /restore <file> /c) and deletes the scheduled task
      ULTRON\KillSwitch if it exists (schtasks /delete /f, that one name only)
Never deletes kill.ps1 or runtime\kill\KILL, never touches firewall, accounts or any other folder. Never asks for a password.
How to run (owner only), from an unelevated prompt (stamp = the one stage4-kill-apply.ps1 printed):
  Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-NoExit','-File','D:\ULTRON\scripts\stage4-kill-rollback.ps1','-Stamp','<yyyyMMdd-HHmmss>'
#>
param([ValidatePattern('^(\d{8}-\d{6})?$')][string]$Stamp = '')

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Repo      = 'D:\ULTRON'
$LogDir    = Join-Path $Repo 'logs'
$BackupDir = Join-Path $Repo 'backups'
$TaskName  = 'ULTRON\KillSwitch'
$Schtasks  = 'C:\Windows\System32\schtasks.exe'

function Write-Action([string]$Text) { Write-Host "ACTION: $Text" -ForegroundColor Cyan }
function Write-Check([string]$Text)  { Write-Host "CHECK:  $Text" }
function Stop-Script([string]$Text)  { throw "STOPPED: $Text" }

# ---- main -----------------------------------------------------------------------------------------------------------------
if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir | Out-Null }
$rstamp = Get-Date -Format 'yyyyMMdd-HHmmss'
Start-Transcript -Path (Join-Path $LogDir "stage4-kill-rollback-$rstamp.transcript.log") | Out-Null
$summary = 'S4 KILL ROLLBACK RESULT: not reached (see the error above).'; $exit = 1
try {
    Write-Host "ULTRON Stage 4 rollback (backup stamp '$Stamp')"
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Stop-Script 'not elevated' }
    if ($id.Name -notmatch '\\hasna$') { Stop-Script "user is $($id.Name), not hasna" }
    if ($Stamp -eq '') { Stop-Script 'give -Stamp <yyyyMMdd-HHmmss> (the stamp printed by stage4-kill-apply.ps1)' }
    $acl = Join-Path $BackupDir "stage4-$Stamp-scripts.acl"
    if (-not (Test-Path -LiteralPath $acl -PathType Leaf)) { Stop-Script "backup not found: $acl" }
    $lines = @([IO.File]::ReadAllText($acl) -split "`r?`n" | Where-Object { $_.Trim() -ne '' })
    $badL = @($lines | Where-Object { -not ($_.Trim().TrimStart([char]0xFEFF) -match '^(scripts(\\|$)|D:)') })
    if ($lines.Count -lt 2 -or $badL.Count -gt 0) { Stop-Script "backup file content is not a scripts\ ACL save ($($badL.Count) foreign lines); nothing changed" }
    & $Schtasks /query /tn $TaskName *> $null
    $hasTask = ($LASTEXITCODE -eq 0)
    Write-Host "Plan: restore the saved ACL of scripts\ from $acl; delete task $TaskName (exists now: $hasTask). kill.ps1 and KILL are not touched."
    if ((Read-Host 'Type YES (capitals) to roll back') -cne 'YES') { Stop-Script 'not confirmed; nothing changed' }
    Write-Action "icacls $Repo /restore $acl /c"
    & icacls.exe $Repo /restore $acl /c | Out-Host
    $restoreOk = ($LASTEXITCODE -eq 0)
    $taskOk = $true
    if ($hasTask) {
        Write-Action "schtasks /delete /tn $TaskName /f"
        & $Schtasks /delete /tn $TaskName /f | Out-Host
        $taskOk = ($LASTEXITCODE -eq 0)
    }
    Write-Check "scripts\ DACL now: $((Get-Acl -LiteralPath "$Repo\scripts").GetSecurityDescriptorSddlForm('Access'))"
    if ($restoreOk -and $taskOk) { $summary = 'S4 KILL ROLLBACK RESULT: PASS (compare the DACL above with the one before apply)'; $exit = 0 } else { $summary = "S4 KILL ROLLBACK RESULT: FAIL (restore ok: $restoreOk, task ok: $taskOk)" }
} catch {
    Write-Host "$_" -ForegroundColor Red
} finally {
    Write-Host ''
    Write-Host $summary
    Stop-Transcript | Out-Null
}
exit $exit
