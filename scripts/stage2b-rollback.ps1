#Requires -Version 5.1
#Requires -PSEdition Desktop
<#
ULTRON isolation, stage 2b rollback (docs/architecture/isolation-options-v1.md, section 6.13). Elevated, owner only.
NOT RUN YET. Run this BEFORE scripts\stage2-rollback.ps1 (that one removes only agent entries and stops if
broker ACEs remain).

Does ONLY this:
  1. pre-checks (elevated; owner is hasna); broker SID from the live account, or from the newest
     backups\stage2b-*-sids.txt if the account was already removed
  2. remove the broker deny ACEs (icacls /remove:d) from D:\ (root; inherited copies go with it),
     D:\$RECYCLE.BIN, C:\ProgramData\Claude, C:\ProgramData\Claude\Logs
  3. read-only check: no broker deny left on those paths; the stage 2 agent denies on D:\, D:\$RECYCLE.BIN,
     C:\ProgramData\Claude, ...\Logs are still present
Prints every command, requires YES, stops on the first error. Deletes nothing. Changes nothing in D:\ULTRON.
UNVERIFIED: that /remove:d on D:\ removes the inherited copies from all children (same as stage2-rollback).
How to run (owner only): Windows PowerShell 5.1, "Run as administrator":
  powershell -NoProfile -ExecutionPolicy Bypass -File D:\ULTRON\scripts\stage2b-rollback.ps1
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
$DenyPaths = @('D:\', $Recycle, $ClaudePD, $ClaudeLog)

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
# Pure function: number of Deny ACEs for $Sid in the DACL of $Sddl (any flags, inherited or explicit).
function Get-DenyCountSddl([string]$Sddl, [string]$Sid) {
    $sd = New-Object Security.AccessControl.RawSecurityDescriptor($Sddl)
    if (-not $sd.DiscretionaryAcl) { return 0 }
    @($sd.DiscretionaryAcl | Where-Object {
        $_ -is [Security.AccessControl.CommonAce] -and
        $_.AceQualifier -eq [Security.AccessControl.AceQualifier]::AccessDenied -and $_.SecurityIdentifier.Value -eq $Sid }).Count
}

if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir | Out-Null }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
Start-Transcript -Path (Join-Path $LogDir "stage2b-rollback-$stamp.transcript.log") | Out-Null

try {
    Write-Host 'ULTRON stage 2b rollback - remove the ultron-broker denies'
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Stop-Script 'not elevated. Open Windows PowerShell with "Run as administrator".'
    }
    Write-Check "running elevated as $($id.Name)"
    Write-Host "OWNER IDENTITY: $($id.Name.ToUpperInvariant())" -ForegroundColor Yellow
    if (-not $id.Name.EndsWith('\hasna', [StringComparison]::OrdinalIgnoreCase)) { Stop-Script 'elevated as a different account; stop' }

    $agent  = Get-LocalUser -Name 'ultron-agent'  -ErrorAction SilentlyContinue
    $broker = Get-LocalUser -Name 'ultron-broker' -ErrorAction SilentlyContinue
    $sidFile = Get-ChildItem -LiteralPath $BackupDir -Filter 'stage2b-*-sids.txt' -ErrorAction SilentlyContinue | Sort-Object Name | Select-Object -Last 1
    if ($agent -and $broker) {
        $AgentSid = $agent.SID.Value; $BrokerSid = $broker.SID.Value
        Write-Check 'SIDs taken from the live accounts'
    } elseif ($sidFile) {
        $map = @{}
        Get-Content -LiteralPath $sidFile.FullName | ForEach-Object { $k, $v = $_ -split '=', 2; $map[$k] = $v }
        $AgentSid = $map['ultron-agent']; $BrokerSid = $map['ultron-broker']
        Write-Check "SIDs taken from $($sidFile.FullName)"
    } else {
        Stop-Script 'cannot determine the account SIDs (accounts missing and no backups\stage2b-*-sids.txt)'
    }
    if (-not $AgentSid -or -not $BrokerSid) { Stop-Script 'SID values are empty' }
    Write-Check "ultron-agent $AgentSid, ultron-broker $BrokerSid"
    foreach ($p in $DenyPaths) { if (-not (Test-Path -LiteralPath $p)) { Stop-Script "required path missing: $p" } }

    Write-Host ''
    Write-Host 'Planned changes:'
    foreach ($p in $DenyPaths) { Write-Host "  icacls `"$p`" /remove:d *$BrokerSid$(if ($p -eq 'D:\') { ' /c' })" }
    Write-Host 'Agent denies stay. Nothing in D:\ULTRON is changed. Deletes nothing.'
    $answer = Read-Host 'Type YES (capitals) to continue, anything else to stop'
    if ($answer -cne 'YES') { Stop-Script 'not confirmed; no changes made' }

    Invoke-Icacls @('D:\', '/remove:d', "*$BrokerSid", '/c') -TolerateKnown
    foreach ($p in $Recycle, $ClaudePD, $ClaudeLog) { Invoke-Icacls @($p, '/remove:d', "*$BrokerSid") }

    # --- Read-only check -------------------------------------------------------------
    $problems = @()
    foreach ($p in $DenyPaths) {
        $sddl = (Get-Acl -LiteralPath $p).Sddl
        $nb = Get-DenyCountSddl $sddl $BrokerSid
        $na = Get-DenyCountSddl $sddl $AgentSid
        Write-Check "$p : broker deny ACEs $nb, agent deny ACEs $na"
        if ($nb -ne 0) { $problems += "$p still has $nb broker deny ACE(s)" }
        if ($na -lt 1) { $problems += "$p lost the stage 2 agent deny" }
    }
    if ($problems.Count) { $problems | ForEach-Object { Write-Host "  PROBLEM $_" -ForegroundColor Yellow }; Stop-Script 'rollback check failed; review manually' }
    Write-Check 'no broker deny left on D:\, $RECYCLE.BIN, ProgramData\Claude(+Logs); agent denies present'
    Write-Host 'Stage 2b rolled back. Stage 2 state remains. Re-run scripts\stage2-verify.ps1 (stage 2b checks will FAIL by design).'
}
catch {
    Write-Host $_.Exception.Message -ForegroundColor Red
    Write-Host 'Stopped on first error. See the transcript. Nothing was deleted.'
    throw
}
finally {
    Stop-Transcript | Out-Null
}
