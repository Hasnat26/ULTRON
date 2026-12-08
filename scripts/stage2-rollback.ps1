#Requires -Version 5.1
#Requires -PSEdition Desktop
<#
ULTRON isolation, stage 2 rollback (docs/architecture/isolation-options-v1.md, section 6.7).
NOT RUN YET. Run this BEFORE scripts\stage1-rollback.ps1 (it needs the account SIDs).

Does ONLY this:
  1. pre-checks (elevated); account SIDs from the live accounts, or from the newest
     backups\stage2-*-sids.txt if the accounts were already removed
  2. remove the explicit grants for both accounts from the stage 2 folders
  3. D:\ULTRON: remove the agent deny, turn inheritance back on (Authenticated Users and Users
     come back by inheritance from D:\)
  4. remove the agent deny from D:\ (root), D:\$RECYCLE.BIN, C:\ProgramData\Claude, ...\Logs
  5. read-only check that no ACE for either SID remains on those paths
Prints every command, requires YES, stops on the first error.
Deletes no files or folders (runtime\audit, approvals, kill, policy stay). No firewall, no tasks.

Leftovers by design: the explicit owner F entry and the copied Administrators/SYSTEM entries on
D:\ULTRON stay (harmless duplicates). A full restore from the stage 2 backup is printed at the end
as an alternative but NOT run.

UNVERIFIED: that /remove:d on D:\ removes the inherited copies from all children; that
/inheritance:e restores exactly the pre-stage-2 effective rights on D:\ULTRON; icacls /restore
behaviour on the drive root.
How to run (owner only): Windows PowerShell 5.1, "Run as administrator":
  powershell -NoProfile -ExecutionPolicy Bypass -File D:\ULTRON\scripts\stage2-rollback.ps1
#>

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Repo      = 'D:\ULTRON'
$LogDir    = Join-Path $Repo 'logs'
$BackupDir = Join-Path $Repo 'backups'
$Recycle   = 'D:\$RECYCLE.BIN'
$ClaudePD  = 'C:\ProgramData\Claude'
$ClaudeLog = 'C:\ProgramData\Claude\Logs'
$TolerableFailurePaths = @('D:\System Volume Information')
$GrantPaths = @("$Repo\src", "$Repo\runtime\python-agent", "$Repo\runtime\python-broker", "$Repo\workspace",
                "$Repo\runtime\audit", "$Repo\runtime\approvals", "$Repo\runtime\kill", "$Repo\policy")

function Write-Action([string]$Text) { Write-Host "ACTION: $Text" -ForegroundColor Cyan }
function Write-Check([string]$Text)  { Write-Host "CHECK:  $Text" }
function Stop-Script([string]$Text)  { throw "STOPPED: $Text" }

function Get-IcaclsVerdict([string[]]$Out, [int]$Code, [bool]$TolerateKnown, [string[]]$Tolerated) {
    # Pure function: classifies icacls output; returns @{ Stop = <message or $null>; Check = <message or $null> }.
    # With /c, icacls exits 0 even when files fail (FACT, tested 2026-12-08), so the summary line
    # "Failed processing N files" is checked too. No summary line = result unknown = stop (fail closed).
    $summary = @($Out | Where-Object { $_ -match 'Failed processing \d+ files' })
    if ($summary.Count -eq 0) { return @{ Stop = "icacls printed no 'Failed processing N files' summary (exit code $Code); result unknown"; Check = $null } }
    $failed = 0
    foreach ($s in $summary) { if ($s -match 'Failed processing (\d+) files') { $failed += [int]$Matches[1] } }
    if ($Code -eq 0 -and $failed -eq 0) { return @{ Stop = $null; Check = $null } }
    if (-not $TolerateKnown) { return @{ Stop = "icacls exit code $Code, failed files $failed"; Check = $null } }
    # Failure lines: not "processed file:" (icacls /t per-file lines; file names may contain "failed"),
    # not the "Successfully processed" summary, and containing an icacls error text.
    $failLines = @($Out | ForEach-Object { "$_".Trim() } | Where-Object {
        $_ -notmatch '^processed file:' -and $_ -notmatch '^Successfully processed' -and
        $_ -match 'Access is denied|The system cannot find|The process cannot access|cannot' })
    # Every failure line must name a tolerated path, and every failed file needs such a line.
    $unexpected = @($failLines | Where-Object { $l = $_; -not ($Tolerated | Where-Object { $l.StartsWith($_, [StringComparison]::OrdinalIgnoreCase) }) })
    if ($unexpected.Count -gt 0 -or $failLines.Count -eq 0 -or $failLines.Count -lt $failed) {
        return @{ Stop = "icacls exit code $Code, failed files $failed, failure lines $($failLines.Count): unexpected failures: $($unexpected -join ' | ')"; Check = $null }
    }
    return @{ Stop = $null; Check = "icacls exit code $Code, failed files $failed; only tolerated paths failed: $($failLines -join ' | ')" }
}
function Invoke-Icacls([string[]]$IcaclsArgs, [switch]$TolerateKnown) {
    $shown = ($IcaclsArgs | ForEach-Object { if ($_ -match '\s') { "`"$_`"" } else { $_ } }) -join ' '
    Write-Action "icacls $shown"
    # Windows PowerShell 5.1: under ErrorActionPreference=Stop each stderr line of a native command
    # redirected with 2>&1 becomes a terminating NativeCommandError. Use Continue only around the call.
    $prevEap = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $out = & icacls.exe @IcaclsArgs 2>&1 | ForEach-Object { "$_" }
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevEap
    }
    # The per-file "processed file:" lines of /t (often 100 000+) are counted, not echoed.
    $perFile = @($out | Where-Object { "$_".Trim() -match '^processed file:' }).Count
    $out | Where-Object { "$_".Trim() -notmatch '^processed file:' } | ForEach-Object { Write-Host "        $_" }
    if ($perFile -gt 0) { Write-Host "        ($perFile 'processed file:' lines not shown)" }
    $v = Get-IcaclsVerdict -Out $out -Code $code -TolerateKnown ([bool]$TolerateKnown) -Tolerated $TolerableFailurePaths
    if ($v.Stop)  { Stop-Script $v.Stop }
    if ($v.Check) { Write-Check $v.Check }
}
if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir | Out-Null }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
Start-Transcript -Path (Join-Path $LogDir "stage2-rollback-$stamp.transcript.log") | Out-Null

try {
    Write-Host 'ULTRON stage 2 rollback - remove ULTRON ACL entries'

    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Stop-Script 'not elevated. Open Windows PowerShell with "Run as administrator".'
    }
    Write-Check "running elevated as $($id.Name)"

    $agent  = Get-LocalUser -Name 'ultron-agent'  -ErrorAction SilentlyContinue
    $broker = Get-LocalUser -Name 'ultron-broker' -ErrorAction SilentlyContinue
    $sidFile = Get-ChildItem -LiteralPath $BackupDir -Filter 'stage2-*-sids.txt' -ErrorAction SilentlyContinue | Sort-Object Name | Select-Object -Last 1
    if ($agent -and $broker) {
        $AgentSid = $agent.SID.Value; $BrokerSid = $broker.SID.Value
        Write-Check 'SIDs taken from the live accounts'
    } elseif ($sidFile) {
        $map = @{}
        Get-Content -LiteralPath $sidFile.FullName | ForEach-Object { $k, $v = $_ -split '=', 2; $map[$k] = $v }
        $AgentSid = $map['ultron-agent']; $BrokerSid = $map['ultron-broker']
        Write-Check "SIDs taken from $($sidFile.FullName)"
    } else {
        Stop-Script 'cannot determine the account SIDs (accounts missing and no backups\stage2-*-sids.txt)'
    }
    if (-not $AgentSid -or -not $BrokerSid) { Stop-Script 'SID values are empty' }
    Write-Check "ultron-agent $AgentSid, ultron-broker $BrokerSid"

    Write-Host ''
    Write-Host 'Planned changes:'
    Write-Host '  remove grants for both accounts from:'; $GrantPaths | ForEach-Object { Write-Host "    $_" }
    Write-Host "  $Repo   remove agent deny; inheritance back on"
    Write-Host "  D:\, $Recycle, $ClaudePD, $ClaudeLog   remove agent deny"
    Write-Host 'Deletes no files or folders.'
    $answer = Read-Host 'Type YES (capitals) to continue, anything else to stop'
    if ($answer -cne 'YES') { Stop-Script 'not confirmed; no changes made' }

    foreach ($p in $GrantPaths) {
        if (Test-Path -LiteralPath $p) { Invoke-Icacls @($p, '/remove:g', "*$AgentSid", "*$BrokerSid") }
    }
    Invoke-Icacls @($Repo, '/remove:d', "*$AgentSid")
    Invoke-Icacls @($Repo, '/inheritance:e')
    Invoke-Icacls @('D:\', '/remove:d', "*$AgentSid", '/c') -TolerateKnown
    foreach ($p in $Recycle, $ClaudePD, $ClaudeLog) { Invoke-Icacls @($p, '/remove:d', "*$AgentSid") }

    # --- Read-only check -------------------------------------------------------------
    $left = @()
    foreach ($p in @('D:\', $Repo, "$Repo\src", $Recycle, $ClaudePD, $ClaudeLog) + $GrantPaths) {
        if (-not (Test-Path -LiteralPath $p)) { continue }
        $acl = Get-Acl -LiteralPath $p
        $hits = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object { $_.IdentityReference.Value -in @($AgentSid, $BrokerSid) })
        if ($hits.Count) { $left += "$p : $($hits.Count) ACE(s)" }
    }
    if ($left.Count) { $left | ForEach-Object { Write-Host "  REMAINING $_" -ForegroundColor Yellow }; Stop-Script 'ULTRON ACEs remain; review manually' }
    Write-Check 'no ACE for ultron-agent or ultron-broker remains on the checked paths'
    if ((Get-Acl -LiteralPath $Repo).AreAccessRulesProtected) { Stop-Script "$Repo inheritance is still off" }
    Write-Check "$Repo inheritance is on again"

    $latest = Get-ChildItem -LiteralPath $BackupDir -Filter 'stage2-*-D-tree.acl' -ErrorAction SilentlyContinue | Sort-Object Name | Select-Object -Last 1
    Write-Host ''
    Write-Host 'Alternative full restore from the stage 2 backup (NOT run; UNVERIFIED on a drive root):'
    if ($latest) { Write-Host "  icacls D:\ /restore `"$($latest.FullName)`" /c" } else { Write-Host '  (no D-tree backup found)' }
    Write-Host 'Next, if removing the accounts too: scripts\stage1-rollback.ps1'
}
catch {
    Write-Host $_.Exception.Message -ForegroundColor Red
    Write-Host 'Stopped on first error. See the transcript.'
    throw
}
finally {
    Stop-Transcript | Out-Null
}
