#Requires -Version 5.1
#Requires -PSEdition Desktop
<#
ULTRON S5 state folder, rollback (docs/architecture/s5-state-acl-plan-v1.md). Owner-run, ELEVATED. Written 2026-12-11, NOT RUN.
Does ONLY this: removes the folder D:\ULTRON\runtime\state, and only while it is EMPTY (non-recursive delete of that one folder).
Refuses (nothing changed) when the folder is missing, is a reparse point, or holds ANY entry. In particular it never deletes audit-chain.json, audit-chain.lock
or any other chain file: after a chained broker start, removing them would reset the chain (verifier: CHAIN_RESET / UNCHAINED); that is an owner decision (new DL entry), not a script step.
Never touches the audit, the anchor (logs\audit-anchor.json), ACLs, accounts, tasks or the firewall. Never asks for a password.
How to run (owner only), from an unelevated prompt:
  Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-NoExit','-File','D:\ULTRON\scripts\s5-state-rollback.ps1'
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Repo     = 'D:\ULTRON'
$LogDir   = Join-Path $Repo 'logs'
$StateDir = Join-Path $Repo 'runtime\state'

function Write-Action([string]$Text) { Write-Host "ACTION: $Text" -ForegroundColor Cyan }
function Write-Check([string]$Text)  { Write-Host "CHECK:  $Text" }
function Stop-Script([string]$Text)  { throw "STOPPED: $Text" }

# ---- pure functions (tests\scripts-offline\test26-s5-state-offline.ps1) ----------------------------------------------------------------
# $Info = @{ Exists; IsReparse; Names }: the folder may be removed only if it exists, is a plain folder and has no entry at all.
function Get-StateRollbackDecision($Info) {
    if (-not $Info.Exists) { return @{ Ok = $false; Reason = 'runtime\state does not exist (nothing to remove)' } }
    if ($Info.IsReparse) { return @{ Ok = $false; Reason = 'runtime\state is a reparse point' } }
    $n = @($Info.Names)
    if ($n.Count -gt 0) { return @{ Ok = $false; Reason = "runtime\state is NOT empty ($($n -join ', ')): chain files must never be removed by this script (that would reset the chain; owner decision with a DL entry)" } }
    return @{ Ok = $true; Reason = 'the folder exists and is empty' }
}
# ---- end of pure functions ----------------------------------------------------------------------------------------------------------------

# ---- main -----------------------------------------------------------------------------------------------------------------------------------
if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir | Out-Null }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$transcript = Join-Path $LogDir "s5state-rollback-$stamp.transcript.log"
Start-Transcript -Path $transcript | Out-Null
$summary = 'S5 STATE ROLLBACK RESULT: not reached (see the error above).'; $exit = 1
try {
    Write-Host "ULTRON S5 state folder rollback (stamp $stamp)"
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Stop-Script 'not elevated' }
    if ($id.Name -notmatch '\\hasna$') { Stop-Script "user is $($id.Name), not hasna" }
    $exists = Test-Path -LiteralPath $StateDir -PathType Container
    $reparse = $false; $names = @()
    if ($exists) {
        $reparse = (((Get-Item -LiteralPath $StateDir -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)
        $names = @([IO.Directory]::GetFileSystemEntries($StateDir) | ForEach-Object { [IO.Path]::GetFileName($_) })
    }
    $dec = Get-StateRollbackDecision @{ Exists = $exists; IsReparse = $reparse; Names = $names }
    Write-Check "decision: $($dec.Ok) ($($dec.Reason))"
    if (-not $dec.Ok) { Stop-Script "$($dec.Reason); nothing changed" }
    Write-Host "Plan: remove the EMPTY folder $StateDir (non-recursive). Nothing else is touched."
    if ((Read-Host 'Type YES (capitals) to remove runtime\state') -cne 'YES') { Stop-Script 'not confirmed; nothing changed' }
    Write-Action "remove the empty folder $StateDir"
    [IO.Directory]::Delete($StateDir, $false)
    if (-not (Test-Path -LiteralPath $StateDir)) { $summary = 'S5 STATE ROLLBACK RESULT: PASS (runtime\state is gone; the next broker start runs unchained and says so)'; $exit = 0 }
    else { $summary = 'S5 STATE ROLLBACK RESULT: FAIL (the folder is still there)' }
} catch {
    Write-Host "$_" -ForegroundColor Red
} finally {
    Write-Host ''
    Write-Host $summary
    Stop-Transcript | Out-Null
}
exit $exit
