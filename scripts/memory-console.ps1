#Requires -Version 5.1
#Requires -PSEdition Desktop
<#
ULTRON memory console (charter v1.3, M-E). Run it as YOU (hasna), NOT elevated, in a normal PowerShell window. Written 2026-12-19, NOT RUN.
This is the ONLY place where a note is approved or a saved note is deleted. The chat page cannot do either, because the chat server runs as the agent account.
It shows each waiting note with its length and SHA-256 (recomputed here, from the exact text), asks YES, and then writes ONE small file into runtime\approvals\memory:
   <id>.approve or <id>.delete, containing "<sha256 of the note> <random nonce>". The broker (the only writer of runtime\memory) checks the file, applies it once, and logs it.
It never writes runtime\memory, never edits a note, never deletes a note file, never asks for a password, and refuses to run as ultron-agent or ultron-broker.
Run:   powershell.exe -NoProfile -ExecutionPolicy Bypass -File D:\ULTRON\scripts\memory-console.ps1
After you approve, the broker applies it on its next memory call (any chat turn, or opening the Memory panel).
#>
param([string]$MemDir = 'D:\ULTRON\runtime\memory', [string]$ApprDir = 'D:\ULTRON\runtime\approvals\memory')
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ---- pure functions (tests\security\test_me_console.py dot-sources them) -------------------------------------------------------------------
function Get-TextSha256([string]$Text) {
    $b = [Text.Encoding]::UTF8.GetBytes($Text)
    return ([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($b)).Replace('-', '')).ToLowerInvariant()
}
function New-Nonce {
    $b = New-Object byte[] 16
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
    return ([BitConverter]::ToString($b).Replace('-', '')).ToLowerInvariant()
}
# Waiting notes. Ok = the stored sha256 and id match the text as it is NOW (False = the file was edited after the broker staged it: do not approve).
function Get-PendingNotes([string]$Dir) {
    $out = @()
    $p = Join-Path $Dir 'pending'
    if (Test-Path -LiteralPath $p -PathType Container) {
        foreach ($f in (Get-ChildItem -LiteralPath $p -Filter '*.json' -File | Sort-Object Name)) {
            try {
                $r = [IO.File]::ReadAllText($f.FullName, [Text.Encoding]::UTF8) | ConvertFrom-Json
                $t = [string]$r.text; $sha = Get-TextSha256 $t
                $ok = ($sha -ceq [string]$r.sha256) -and ($sha.Substring(0, 12) -ceq [string]$r.id) -and ($f.BaseName -ceq [string]$r.id)
                $out += [pscustomobject]@{ Id = $sha.Substring(0, 12); Text = $t; Sha256 = $sha; Length = $t.Length; Ok = $ok }
            } catch { $out += [pscustomobject]@{ Id = $f.BaseName; Text = '(unreadable)'; Sha256 = ''; Length = 0; Ok = $false } }
        }
    }
    return , $out
}
function Get-SavedNotes([string]$Dir) {
    $out = @()
    $f = Join-Path $Dir 'saved.txt'
    if (Test-Path -LiteralPath $f -PathType Leaf) {
        foreach ($line in ([IO.File]::ReadAllText($f, [Text.Encoding]::UTF8) -split "`n")) {
            $t = $line.Trim()
            if ($t) { $sha = Get-TextSha256 $t; $out += [pscustomobject]@{ Id = $sha.Substring(0, 12); Text = $t; Sha256 = $sha; Length = $t.Length; Ok = $true } }
        }
    }
    return , $out
}
function New-ApprovalFile([string]$Dir, [string]$Id, [string]$Kind, [string]$Digest) {
    if ($Id -cnotmatch '^[0-9a-f]{12}$') { throw "bad id '$Id'" }
    if ($Kind -cne 'approve' -and $Kind -cne 'delete') { throw "bad kind '$Kind'" }
    if ($Digest -cnotmatch '^[0-9a-f]{64}$' -or $Digest.Substring(0, 12) -cne $Id) { throw 'the digest does not belong to this id' }
    $path = Join-Path $Dir "$Id.$Kind"
    [IO.File]::WriteAllText($path, "$Digest $(New-Nonce)", (New-Object Text.ASCIIEncoding))
    return $path
}
# Files the broker has already used (their nonce is in consumed.txt) go to done\ so old files never pile up. Unused files stay. Returns the count.
function Move-ConsumedApprovals([string]$Dir, [string]$Mem) {
    $c = Join-Path $Mem 'consumed.txt'
    if (-not (Test-Path -LiteralPath $c)) { return 0 }
    $used = @([IO.File]::ReadAllText($c) -split '\s+' | Where-Object { $_ })
    $n = 0
    foreach ($f in (Get-ChildItem -LiteralPath $Dir -File | Where-Object { $_.Name -cmatch '^[0-9a-f]{12}\.(approve|delete)$' })) {
        $parts = ([IO.File]::ReadAllText($f.FullName) -split ' ')
        if ($parts.Count -eq 2 -and $used -contains $parts[1].Trim()) {
            $done = Join-Path $Dir 'done'
            if (-not (Test-Path -LiteralPath $done)) { $null = New-Item -ItemType Directory -Path $done }
            Move-Item -LiteralPath $f.FullName -Destination (Join-Path $done ("{0}-{1}" -f (Get-Date -Format 'yyyyMMddHHmmss'), $f.Name)) -Force
            $n++
        }
    }
    return $n
}
# ---- end of pure functions ----------------------------------------------------------------------------------------------------------------

if ($MyInvocation.InvocationName -eq '.') { return }   # dot-sourced by the offline test: functions only
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if ($id.Name -match '\\(ultron-agent|ultron-broker)$') { throw 'STOPPED: run this as yourself (hasna), never as an ULTRON service account' }
if (([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Write-Host 'Note: you are elevated; this script does not need that.' -ForegroundColor Yellow }
foreach ($d in $MemDir, $ApprDir) { if (-not (Test-Path -LiteralPath $d -PathType Container)) { throw "STOPPED: $d does not exist (run scripts\memory-acl-apply.ps1 first)" } }
Write-Host 'ULTRON memory console. You are the only one who can approve or delete a note.'
$wrote = 0
$pend = Get-PendingNotes $MemDir
Write-Host ''; Write-Host "Waiting for your approval: $($pend.Count)"
foreach ($n in $pend) {
    Write-Host '------------------------------------------------------------'
    Write-Host "id $($n.Id)   length $($n.Length)   sha256 $($n.Sha256)"
    Write-Host "TEXT: $($n.Text)"
    if (-not $n.Ok) { Write-Host 'This file does not match its own hash (edited after staging?). NOT offered for approval. Reject it in the chat page.' -ForegroundColor Red; continue }
    if ((Read-Host 'Type YES (capitals) to APPROVE this note, anything else skips') -ceq 'YES') {
        $p = New-ApprovalFile $ApprDir $n.Id 'approve' $n.Sha256; Write-Host "written $p"; $wrote++
    }
}
$saved = Get-SavedNotes $MemDir
Write-Host ''; Write-Host "Remembered notes: $($saved.Count)"
for ($i = 0; $i -lt $saved.Count; $i++) { Write-Host ("{0}. {1}   (id {2})" -f ($i + 1), $saved[$i].Text, $saved[$i].Id) }
if ($saved.Count -gt 0) {
    $pick = Read-Host 'Number of a note to DELETE (Enter to skip)'
    if ($pick -match '^\d+$' -and [int]$pick -ge 1 -and [int]$pick -le $saved.Count) {
        $s = $saved[[int]$pick - 1]
        Write-Host "TEXT: $($s.Text)"
        if ((Read-Host 'Type YES (capitals) to DELETE this note') -ceq 'YES') { $p = New-ApprovalFile $ApprDir $s.Id 'delete' $s.Sha256; Write-Host "written $p"; $wrote++ }
    }
}
$moved = Move-ConsumedApprovals $ApprDir $MemDir
Write-Host ''
Write-Host "Done. $wrote file(s) written, $moved used file(s) tidied into done\. The broker applies new files on its next memory call (send any chat message or open the Memory panel)."
