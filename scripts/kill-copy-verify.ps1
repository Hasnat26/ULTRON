#Requires -Version 5.1
#Requires -PSEdition Desktop
<#
ULTRON kill copy verify (pairs with kill-copy-apply.ps1). READ-ONLY, owner only, runs elevated or unelevated. Written 2026-12-11, NOT RUN.
Checks (changes nothing, no password, no ULTRON process):
   K1 -Dest has the allowed shape, exists, is a folder and not a reparse point
   K2 folder SDDL exact: owner Administrators, protected, Administrators + SYSTEM full, hasna read/execute only (Test-KillCopySddl)
   K3 kill.ps1 exists, is not a reparse point, file SDDL exact
   K4 folder contains only kill.ps1 and kill.ps1.prev-<stamp> (anything else, e.g. a leftover kill.ps1.staging-*, is FAIL)
   K5 kill.ps1 SHA-256 equals the pin (FAIL otherwise); equals the repo scripts\kill.ps1 (INFO "update pending" if the repo copy changed)
   K6 only the default :$DATA stream; hard-link count 1 (INFO when fsutil needs elevation)
   K7 scheduled task ULTRON\KillSwitch: INFO "DL-053 i OPEN" while it runs the repo copy; PASS once it runs the copy; FAIL at G3 with -RequireTaskRepoint
Access for ultron-agent / ultron-broker is by ABSENCE (SDDL read-back); NO live probe as those accounts is made here.
How to run: powershell -NoProfile -ExecutionPolicy Bypass -File D:\ULTRON\scripts\kill-copy-verify.ps1 [-Dest <path>] [-RequireTaskRepoint]
#>
param([string]$Dest = 'C:\Program Files\ULTRON', [switch]$RequireTaskRepoint)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Repo       = 'D:\ULTRON'
$LogDir     = Join-Path $Repo 'logs'
$KillScript = "$Repo\scripts\kill.ps1"
$TaskName   = 'ULTRON\KillSwitch'
# Pinned SHA-256 of scripts\kill.ps1 (DL-053 i). Same value as in kill-copy-apply.ps1 and stage4-kill-verify.ps1 (test28 enforces it).
$ExpectedKillSha256 = 'B028940066B373C57DC6EB66E8111C47534DBCBB6FFE9F0CB4BEA47974E3E113'
$script:pass = 0; $script:fail = 0; $script:info = 0

function Write-Result([string]$Kind, [string]$Id, [string]$Text) {
    if ($Kind -eq 'PASS') { $script:pass++ } elseif ($Kind -eq 'FAIL') { $script:fail++ } else { $script:info++ }
    Write-Host "KILLCOPY RESULT $Id $Kind  $Text"
}
function Stop-Script([string]$Text)  { throw "STOPPED: $Text" }

# ---- shared with kill-copy-apply.ps1 / kill-copy-rollback.ps1 (test28 checks the copies are identical) ------------------
function Get-BytesSha256Hex([byte[]]$Bytes) {
    $h = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($h.ComputeHash($Bytes))).Replace('-', '') } finally { $h.Dispose() }
}
function Test-KillCopyDest([string]$Dest, [string]$Repo) {
    if ([string]::IsNullOrEmpty($Dest)) { return @{ Ok = $false; Reason = 'empty' } }
    if ($Dest -notmatch '^[A-Za-z]:\\[^\\/:*?"<>|]*[^\\/:*?"<>|. ]\\[^\\/:*?"<>|]*[^\\/:*?"<>|. ]$') { return @{ Ok = $false; Reason = 'must be exactly <drive>:\<folder>\<folder> (no wildcard, colon, trailing slash or deeper path)' } }
    if ($Dest -match '(^|\\)\.+(\\|$)') { return @{ Ok = $false; Reason = 'dot segment' } }
    $r = $Repo.TrimEnd('\')
    if ($Dest.Equals($r, [StringComparison]::OrdinalIgnoreCase) -or $Dest.StartsWith($r + '\', [StringComparison]::OrdinalIgnoreCase)) { return @{ Ok = $false; Reason = 'inside the repo (the copy must be outside it)' } }
    return @{ Ok = $true; Reason = 'ok' }
}
function Test-KillCopySddl([string]$Sddl, [string]$HasnaSid, [string]$Kind) {
    # Kind 'Folder' or 'File'. Exact: owner Administrators, protected, Administrators + SYSTEM full, hasna read/execute (0x1200a9), nothing else.
    try { $sd = New-Object Security.AccessControl.RawSecurityDescriptor($Sddl) } catch { return @{ Ok = $false; Reason = 'SDDL does not parse' } }
    if ($null -eq $sd.Owner) { return @{ Ok = $false; Reason = 'no owner in the descriptor' } }
    if ($sd.Owner.Value -ne 'S-1-5-32-544') { return @{ Ok = $false; Reason = "owner is $($sd.Owner.Value), must be Administrators" } }
    if ($null -eq $sd.DiscretionaryAcl) { return @{ Ok = $false; Reason = 'no DACL' } }
    if (([int]$sd.ControlFlags -band [int][Security.AccessControl.ControlFlags]::DiscretionaryAclProtected) -eq 0) { return @{ Ok = $false; Reason = 'DACL is not protected (inheritance on)' } }
    if ($Kind -ne 'Folder' -and $Kind -ne 'File') { return @{ Ok = $false; Reason = "unknown kind $Kind" } }
    $fl = 0; if ($Kind -eq 'Folder') { $fl = 3 }
    $want = @("S-1-5-32-544|2032127|$fl", "S-1-5-18|2032127|$fl", "$HasnaSid|1179817|$fl")
    $got = @()
    foreach ($ace in $sd.DiscretionaryAcl) {
        if (-not ($ace -is [Security.AccessControl.CommonAce])) { return @{ Ok = $false; Reason = 'non-standard ACE' } }
        if ("$($ace.AceQualifier)" -ne 'AccessAllowed') { return @{ Ok = $false; Reason = "ACE is not an allow: $($ace.AceQualifier) $($ace.SecurityIdentifier.Value)" } }
        if ("$($ace.AceType)" -ne 'AccessAllowed') { return @{ Ok = $false; Reason = "ACE type is $($ace.AceType) (callback/object ACEs are refused)" } }
        $got += "$($ace.SecurityIdentifier.Value)|$([int]$ace.AccessMask)|$([int]$ace.AceFlags)"
    }
    $extra = @($got | Where-Object { $want -notcontains $_ }); $lack = @($want | Where-Object { $got -notcontains $_ })
    if ($extra.Count -gt 0) { return @{ Ok = $false; Reason = "unexpected ACE(s): $($extra -join ', ')" } }
    if ($lack.Count -gt 0) { return @{ Ok = $false; Reason = "missing ACE(s): $($lack -join ', ')" } }
    if ($got.Count -ne $want.Count) { return @{ Ok = $false; Reason = 'duplicate ACE' } }
    return @{ Ok = $true; Reason = 'exact' }
}
# ---- end of shared functions -------------------------------------------------------------------------------------------

# ---- shared with stage4-kill-task/-rollback/-verify (test28 checks the copy is identical) ----------------------------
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
# ---- end of shared functions -------------------------------------------------------------------------------------------

function Get-KillCopyTaskState([string]$TaskXml, [string]$Dest) {
    # Which kill.ps1 does the task run? 'repo', 'copy', 'other' or 'unreadable'.
    try { $x = [xml]$TaskXml } catch { return 'unreadable' }
    $a = @($x.SelectNodes("//*[local-name()='Arguments']"))
    if ($a.Count -ne 1) { return 'unreadable' }
    $t = $a[0].InnerText
    if ($t.IndexOf('D:\ULTRON\scripts\kill.ps1', [StringComparison]::OrdinalIgnoreCase) -ge 0) { return 'repo' }
    if ($t.IndexOf((Join-Path $Dest 'kill.ps1'), [StringComparison]::OrdinalIgnoreCase) -ge 0) { return 'copy' }
    return 'other'
}

# ---- main -----------------------------------------------------------------------------------------------------------------
if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir | Out-Null }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
Start-Transcript -Path (Join-Path $LogDir "kill-copy-verify-$stamp.transcript.log") | Out-Null
try {
    Write-Host "ULTRON kill copy verify (stamp $stamp), destination $Dest, read-only"
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $H = $id.User.Value
    Write-Host "running as $($id.Name), elevated: $(([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator))"
    $dv = Test-KillCopyDest $Dest $Repo
    if (-not $dv.Ok) { Write-Result 'FAIL' 'K1-dest' "-Dest refused: $($dv.Reason)" }
    elseif (-not [IO.Directory]::Exists($Dest)) { Write-Result 'FAIL' 'K1-dest' "$Dest does not exist (apply not run?)" }
    elseif (([IO.File]::GetAttributes($Dest) -band [IO.FileAttributes]::ReparsePoint) -ne 0) { Write-Result 'FAIL' 'K1-dest' "$Dest is a reparse point" }
    else {
        Write-Result 'PASS' 'K1-dest' "$Dest is a plain folder"
        $final = Join-Path $Dest 'kill.ps1'
        try { $fs = (Get-Acl -LiteralPath $Dest).GetSecurityDescriptorSddlForm('Access, Owner') } catch { $fs = '' }
        if ($fs -eq '') { Write-Result 'FAIL' 'K2-folder-acl' 'cannot read the folder security descriptor' }
        else { $t = Test-KillCopySddl $fs $H 'Folder'; Write-Host "folder SDDL: $fs"; Write-Result $(if ($t.Ok) { 'PASS' } else { 'FAIL' }) 'K2-folder-acl' $t.Reason }
        if (-not [IO.File]::Exists($final)) { Write-Result 'FAIL' 'K3-file' "$final missing" }
        elseif (([IO.File]::GetAttributes($final) -band [IO.FileAttributes]::ReparsePoint) -ne 0) { Write-Result 'FAIL' 'K3-file' "$final is a reparse point" }
        else {
            try { $ff = (Get-Acl -LiteralPath $final).GetSecurityDescriptorSddlForm('Access, Owner') } catch { $ff = '' }
            if ($ff -eq '') { Write-Result 'FAIL' 'K3-file-acl' 'cannot read the file security descriptor' }
            else { $t = Test-KillCopySddl $ff $H 'File'; Write-Host "file SDDL: $ff"; Write-Result $(if ($t.Ok) { 'PASS' } else { 'FAIL' }) 'K3-file-acl' $t.Reason }
            try {
                $h1 = Get-BytesSha256Hex ([IO.File]::ReadAllBytes($final))
                Write-Result $(if ($h1 -ceq $ExpectedKillSha256) { 'PASS' } else { 'FAIL' }) 'K5-hash-pin' "copy $h1, pin $ExpectedKillSha256"
                $h2 = Get-BytesSha256Hex ([IO.File]::ReadAllBytes($KillScript))
                if ($h2 -ceq $h1) { Write-Result 'PASS' 'K5-hash-repo' 'copy equals the repo scripts\kill.ps1' } else { Write-Result 'INFO' 'K5-hash-repo' "repo kill.ps1 is ${h2}: an update is pending (review, re-pin, rerun apply)" }
            } catch { Write-Result 'FAIL' 'K5-hash-pin' "cannot read the copy: $($_.Exception.Message)" }
            $streams = @(Get-Item -LiteralPath $final -Stream * -ErrorAction SilentlyContinue | ForEach-Object { $_.Stream })
            Write-Result $(if ($streams.Count -eq 1 -and $streams[0] -eq ':$DATA') { 'PASS' } else { 'FAIL' }) 'K6-streams' "streams: $($streams -join ',')"
            $hl = Invoke-Native 'C:\Windows\System32\fsutil.exe' @('hardlink', 'list', $final)
            if ($hl.ExitCode -ne 0) { Write-Result 'INFO' 'K6-hardlinks' 'fsutil needs elevation here: link count not checked' }
            else { $n = @($hl.Output -split "`n" | Where-Object { $_.Trim() -ne '' }).Count; Write-Result $(if ($n -eq 1) { 'PASS' } else { 'FAIL' }) 'K6-hardlinks' "$n name(s) for kill.ps1" }
        }
        $names = @([IO.Directory]::GetFileSystemEntries($Dest) | ForEach-Object { [IO.Path]::GetFileName($_) })
        $bad = @($names | Where-Object { $_ -cne 'kill.ps1' -and $_ -cnotmatch '^kill\.ps1\.prev-\d{8}-\d{6}$' })
        Write-Result $(if ($bad.Count -eq 0) { 'PASS' } else { 'FAIL' }) 'K4-contents' "entries: $($names -join ', ')"
    }
    $q = Invoke-Native 'C:\Windows\System32\schtasks.exe' @('/query', '/tn', $TaskName, '/xml')
    if ($q.ExitCode -ne 0) { Write-Result 'INFO' 'K7-task' "task $TaskName not readable here (absent or no rights)" }
    else {
        $st = Get-KillCopyTaskState $q.Output $Dest
        if ($st -eq 'copy') { Write-Result 'PASS' 'K7-task' 'task runs the admin-only copy' }
        elseif ($RequireTaskRepoint) { Write-Result 'FAIL' 'K7-task' "task runs: $st (G3 needs it to run the copy)" }
        else { Write-Result 'INFO' 'K7-task' "task runs: $st. DL-053 i stays OPEN until the task runs $Dest\kill.ps1" }
    }
} catch {
    Write-Host "$_" -ForegroundColor Red
    $script:fail++
} finally {
    Write-Host ''
    Write-Host "Summary: $($script:pass) passed, $($script:fail) failed, $($script:info) info."
    Stop-Transcript | Out-Null
}
if ($script:fail -gt 0) { exit 1 }
exit 0
