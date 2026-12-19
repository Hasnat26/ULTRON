#Requires -Version 5.1
#Requires -PSEdition Desktop
<#
ULTRON M-E memory folders: rollback of memory-acl-apply.ps1 (charter v1.3, slice 3). Owner-run, ELEVATED. Written 2026-12-19, NOT RUN.
Removes D:\ULTRON\runtime\approvals\memory and D:\ULTRON\runtime\memory, each ONLY while it is empty (no file is ever deleted). Asks YES first. Changes nothing else.
How to run (owner only), from an unelevated prompt:
  Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-NoExit','-File','D:\ULTRON\scripts\memory-acl-rollback.ps1'
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$Dirs = @('D:\ULTRON\runtime\approvals\memory', 'D:\ULTRON\runtime\memory')
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'STOPPED: not elevated' }
if ($id.Name -notmatch '\\hasna$') { throw "STOPPED: user is $($id.Name), not hasna" }
foreach ($d in $Dirs) {
    if (-not (Test-Path -LiteralPath $d)) { Write-Host "skip (missing): $d"; continue }
    $n = @(Get-ChildItem -LiteralPath $d -Force).Count
    if ($n -gt 0) { Write-Host "KEEP (not empty, $n entries): $d. Nothing deleted." -ForegroundColor Yellow; continue }
    if ((Read-Host "Type YES (capitals) to remove the empty folder $d") -cne 'YES') { Write-Host "not confirmed; kept $d"; continue }
    Write-Host "ACTION: remove empty folder $d" -ForegroundColor Cyan
    [IO.Directory]::Delete($d, $false)
}
Write-Host 'MEMORY ACL ROLLBACK done.'
