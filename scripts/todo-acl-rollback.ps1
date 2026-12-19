#Requires -Version 5.1
#Requires -PSEdition Desktop
<#
ULTRON Stage 1 todo folder: rollback of todo-acl-apply.ps1 (charter v1.5, slice S2). Owner-run, ELEVATED. Written 2026-12-19, NOT RUN.
Removes D:\ULTRON\runtime\todo ONLY while it is empty (no file is ever deleted). Asks YES first. Changes nothing else.
How to run (owner only), from an unelevated prompt:
  Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-NoExit','-File','D:\ULTRON\scripts\todo-acl-rollback.ps1'
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$d = 'D:\ULTRON\runtime\todo'
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'STOPPED: not elevated' }
if ($id.Name -notmatch '\\hasna$') { throw "STOPPED: user is $($id.Name), not hasna" }
if (-not (Test-Path -LiteralPath $d)) { Write-Host "skip (missing): $d" }
else {
    $n = @(Get-ChildItem -LiteralPath $d -Force).Count
    if ($n -gt 0) { Write-Host "KEEP (not empty, $n entries): $d. Nothing deleted." -ForegroundColor Yellow }
    elseif ((Read-Host "Type YES (capitals) to remove the empty folder $d") -cne 'YES') { Write-Host "not confirmed; kept $d" }
    else { Write-Host "ACTION: remove empty folder $d" -ForegroundColor Cyan; [IO.Directory]::Delete($d, $false) }
}
Write-Host 'TODO ACL ROLLBACK done.'
