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

# ---- shared with stage4-kill-rollback.ps1 (test23 checks the copies are identical) ---------------------------------------
# icacls /save writes UTF-16LE (first owner run 2026-12-11: ReadAllText decoded it as UTF-8 and the format check wrongly stopped).
function Get-AclSaveText([string]$Path) {
    $b = [IO.File]::ReadAllBytes($Path)
    if ($b.Length -eq 0) { return '' }
    if ($b.Length -ge 2 -and $b[0] -eq 0xFF -and $b[1] -eq 0xFE) { $t = [Text.Encoding]::Unicode.GetString($b, 2, $b.Length - 2) }
    elseif ($b.Length -ge 3 -and $b[0] -eq 0xEF -and $b[1] -eq 0xBB -and $b[2] -eq 0xBF) { $t = [Text.Encoding]::UTF8.GetString($b, 3, $b.Length - 3) }
    else {
        $nul = 0
        for ($i = 1; $i -lt $b.Length; $i += 2) { if ($b[$i] -eq 0) { $nul++ } }
        if ($b.Length -ge 2 -and ($nul * 2) -ge ($b.Length / 2)) { $t = [Text.Encoding]::Unicode.GetString($b) } else { $t = [Text.Encoding]::UTF8.GetString($b) }
    }
    return $t.Replace([string][char]0, '').TrimStart([char]0xFEFF)
}
function Test-AclSaveFile([string]$Path) {
    if (-not [IO.File]::Exists($Path)) { return @{ Ok = $false; Reason = 'file not found'; FirstLine = '' } }
    try { $t = Get-AclSaveText $Path } catch { return @{ Ok = $false; Reason = "cannot read: $($_.Exception.Message)"; FirstLine = '' } }
    $lines = @($t -split "`r?`n" | Where-Object { $_.Trim() -ne '' })
    $first = ''
    if ($lines.Count -gt 0) { $first = $lines[0].Trim() }
    if ($lines.Count -lt 2) { return @{ Ok = $false; Reason = "only $($lines.Count) non-empty line(s)"; FirstLine = $first } }
    if ($first -cne 'scripts') { return @{ Ok = $false; Reason = 'first line is not "scripts"'; FirstLine = $first } }
    $bad = @($lines | Where-Object { $_.Trim() -notmatch '^(scripts(\\|$)|D:)' })
    if ($bad.Count -gt 0) { return @{ Ok = $false; Reason = "$($bad.Count) foreign line(s), e.g. '$($bad[0].Trim())'"; FirstLine = $first } }
    return @{ Ok = $true; Reason = "$($lines.Count) lines"; FirstLine = $first }
}
# ---- end of shared functions -------------------------------------------------------------------------------------------

# ---- shared with stage4-kill-task/-rollback/-verify (test23 checks the copies are identical) ----------------------------
# Windows PowerShell 5.1: a native command whose stderr is redirected (2>&1, *> $null) throws under $ErrorActionPreference='Stop'
# (verify run 112733, 2026-12-11: schtasks /query of a missing task). Native calls go through this wrapper: EAP Continue only
# around the call, the exit code is returned, nothing else is swallowed.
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
# ---- end of shared functions -------------------------------------------------------------------------------------------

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
    $chk = Test-AclSaveFile $acl
    if (-not $chk.Ok) { Stop-Script "backup file content is not a scripts\ ACL save ($($chk.Reason)); nothing changed" }
    $hasTask = Test-TaskExists $TaskName
    Write-Host "Plan: restore the saved ACL of scripts\ from $acl; delete task $TaskName (exists now: $hasTask). kill.ps1 and KILL are not touched."
    if ((Read-Host 'Type YES (capitals) to roll back') -cne 'YES') { Stop-Script 'not confirmed; nothing changed' }
    Write-Action "icacls $Repo /restore $acl /c"
    & icacls.exe $Repo /restore $acl /c | Out-Host
    $restoreOk = ($LASTEXITCODE -eq 0)
    $taskOk = $true
    if ($hasTask) {
        Write-Action "schtasks /delete /tn $TaskName /f"
        $dl = Invoke-Native $Schtasks @('/delete', '/tn', $TaskName, '/f')
        Write-Host $dl.Output
        $taskOk = ($dl.ExitCode -eq 0)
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
