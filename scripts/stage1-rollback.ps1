#Requires -Version 5.1
#Requires -PSEdition Desktop
<#
ULTRON isolation, stage 1 rollback (docs/architecture/isolation-options-v1.md, section 6.7).

Does ONLY this:
  1. stop if any process is running as ultron-agent or ultron-broker
  2. remove the local users ultron-agent and ultron-broker (if they exist)
  3. print, but NOT run, the commands to delete the runtime copies and the users' profile
     folders; the owner deletes those by hand after checking them

Changes NO ACLs and NO firewall rules. Deletes no files or folders.
If stage 2 has already run, roll back stage 2 FIRST (its ACL entries reference these accounts).

How to run (owner only): Windows PowerShell 5.1, "Run as administrator":
  powershell -NoProfile -ExecutionPolicy Bypass -File D:\ULTRON\scripts\stage1-rollback.ps1
#>

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$RepoRoot = 'D:\ULTRON'
$LogDir   = Join-Path $RepoRoot 'logs'
$Names    = @('ultron-agent', 'ultron-broker')
$Runtimes = @((Join-Path $RepoRoot 'runtime\python-agent'), (Join-Path $RepoRoot 'runtime\python-broker'))

function Write-Action([string]$Text) { Write-Host "ACTION: $Text" -ForegroundColor Cyan }
function Write-Check([string]$Text)  { Write-Host "CHECK:  $Text" }
function Stop-Script([string]$Text)  { throw "STOPPED: $Text" }

if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir | Out-Null }
$stamp      = Get-Date -Format 'yyyyMMdd-HHmmss'
$Transcript = Join-Path $LogDir "stage1-rollback-$stamp.transcript.log"
Start-Transcript -Path $Transcript | Out-Null

try {
    Write-Host 'ULTRON stage 1 rollback - remove accounts'
    Write-Host "Transcript: $Transcript"

    $principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Stop-Script 'not elevated. Open Windows PowerShell with "Run as administrator".'
    }
    Write-Check 'running elevated'

    $existing = @($Names | Where-Object { Get-LocalUser -Name $_ -ErrorAction SilentlyContinue })
    if ($existing.Count -eq 0) { Write-Check 'neither account exists; nothing to remove' }

    $procs = @(Get-Process -IncludeUserName | Where-Object { $_.UserName -and ($Names -contains ($_.UserName -split '\\')[-1]) })
    if ($procs.Count -gt 0) {
        $procs | Select-Object Id, ProcessName, UserName | Format-Table -AutoSize | Out-String | Write-Host
        Stop-Script 'processes are running as an ULTRON account; stop them (or use the kill switch) first'
    }
    Write-Check 'no process is running as ultron-agent or ultron-broker'

    $sids = @{}
    foreach ($n in $existing) { $sids[$n] = (Get-LocalUser -Name $n).SID.Value }

    if ($existing.Count -gt 0) {
        Write-Host ''
        Write-Host 'This script will remove these local users:'
        $existing | ForEach-Object { Write-Host "  - $_ (SID $($sids[$_]))" }
        Write-Host 'It deletes no files or folders and changes no ACLs or firewall rules.'
        $answer = Read-Host 'Type YES (capitals) to continue, anything else to stop'
        if ($answer -cne 'YES') { Stop-Script 'not confirmed; no changes made' }

        foreach ($n in $existing) {
            Write-Action "Remove-LocalUser -Name $n"
            Remove-LocalUser -Name $n
        }
    }

    Write-Host ''
    Write-Host 'Accounts removed. Remaining items are NOT deleted by this script. Check, then delete by hand if wanted:'
    foreach ($r in $Runtimes) {
        if (Test-Path $r) { Write-Host "  Remove-Item -LiteralPath '$r' -Recurse   # runtime copy" }
    }
    foreach ($n in $sids.Keys) {
        Write-Host "  Get-CimInstance Win32_UserProfile | Where-Object SID -eq '$($sids[$n])' | Remove-CimInstance   # profile folder of $n, if one was created"
    }
    Write-Host 'Verify:'
    Write-Host '  Get-LocalUser | Where-Object Name -like "ultron*"   # must be empty'
}
catch {
    Write-Host $_.Exception.Message -ForegroundColor Red
    Write-Host 'Stopped on first error. See the transcript.'
    throw
}
finally {
    Stop-Transcript | Out-Null
}
