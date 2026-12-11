#Requires -Version 5.1
#Requires -PSEdition Desktop
<#
ULTRON kill copy rollback (pairs with kill-copy-apply.ps1). Elevated, owner only. Written 2026-12-11, NOT RUN.
Reads backups\killcopy-<Stamp>.txt (written by apply) and does ONLY this, in the destination recorded there (-Dest must equal it):
   1. refuses when the installed kill.ps1 is not byte-identical to the bytes apply installed (someone changed it: stop, delete nothing)
   2. [IO.File]::Delete of that kill.ps1 and of kill.ps1.staging-<stamp> (named files only); if apply kept a previous copy, moves kill.ps1.prev-<stamp> back to kill.ps1
   3. removes the folder with a non-recursive [IO.Directory]::Delete ONLY if apply created it and it is now empty; otherwise restores the saved ACL
      (icacls <parent> /restore backups\killcopy-<stamp>.acl)
No Remove-Item, no recursive delete, never touches the repo kill.ps1, the task, the firewall or any other folder. Never asks for a password.
How to run (owner only), from an unelevated prompt (stamp = the one apply printed):
  Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-NoExit','-File','D:\ULTRON\scripts\kill-copy-rollback.ps1','-Stamp','<yyyyMMdd-HHmmss>'
#>
param([string]$Dest = 'C:\Program Files\ULTRON', [ValidatePattern('^(\d{8}-\d{6})?$')][string]$Stamp = '')

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Repo      = 'D:\ULTRON'
$LogDir    = Join-Path $Repo 'logs'
$BackupDir = Join-Path $Repo 'backups'
$Icacls    = 'C:\Windows\System32\icacls.exe'
# Pinned SHA-256 of scripts\kill.ps1 (DL-053 i). Same value as in kill-copy-apply.ps1 (test28 enforces it). The record's sha256 must equal it.
$ExpectedKillSha256 = 'B028940066B373C57DC6EB66E8111C47534DBCBB6FFE9F0CB4BEA47974E3E113'

function Write-Action([string]$Text) { Write-Host "ACTION: $Text" -ForegroundColor Cyan }
function Write-Check([string]$Text)  { Write-Host "CHECK:  $Text" }
function Stop-Script([string]$Text)  { throw "STOPPED: $Text" }

# ---- shared with kill-copy-apply.ps1 / kill-copy-verify.ps1 (test28 checks the copies are identical) ------------------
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
# ---- end of shared functions -------------------------------------------------------------------------------------------

# ---- shared with stage4-kill-task/-rollback/-verify (test28 checks the copy is identical) ----------------------------
function Invoke-Native([string]$Exe, [string[]]$ArgList) {
    $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try {
        $out = & $Exe @ArgList 2>&1 | ForEach-Object { "$_" } | Out-String
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $old }
    return @{ ExitCode = $code; Output = $out }
}
# ---- end of shared functions -------------------------------------------------------------------------------------------

# ---- shared with stage4-kill-apply.ps1 / stage4-kill-rollback.ps1 (test28 checks the copy is identical) ---------------------
# icacls /save writes UTF-16LE.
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
# ---- end of shared functions -------------------------------------------------------------------------------------------
# The saved ACL file is restored with icacls /restore: only entries for the destination leaf and its kill.ps1* files (plus the D: descriptor lines) are accepted.
function Test-KillCopyAclSave([string]$Text, [string]$Leaf) {
    $lines = @($Text -split "`r?`n" | Where-Object { $_.Trim() -ne '' })
    if ($lines.Count -lt 2) { return @{ Ok = $false; Reason = "only $($lines.Count) non-empty line(s)" } }
    if ($lines[0].Trim() -cne $Leaf) { return @{ Ok = $false; Reason = "first line is not '$Leaf'" } }
    $re = '^(' + [regex]::Escape($Leaf) + '(\\kill\.ps1[^\\]*)?|D:.*)$'
    $bad = @($lines | Where-Object { $_.Trim() -cnotmatch $re })
    if ($bad.Count -gt 0) { return @{ Ok = $false; Reason = "$($bad.Count) foreign line(s), e.g. '$($bad[0].Trim())'" } }
    return @{ Ok = $true; Reason = "$($lines.Count) lines" }
}
function ConvertFrom-KillCopyRecord([string]$Text, [string]$Repo) {
    $keys = 'stamp', 'dest', 'created', 'fileexisted', 'prev', 'staging', 'sha256', 'aclbackup'
    $kv = @{}
    foreach ($line in @($Text -split "`n" | Where-Object { $_ -ne '' })) {
        $i = $line.IndexOf('=')
        if ($i -lt 1) { return @{ Ok = $false; Reason = "bad line: $line"; Rec = $null } }
        $k = $line.Substring(0, $i)
        if ($keys -cnotcontains $k) { return @{ Ok = $false; Reason = "unknown key: $k"; Rec = $null } }
        if ($kv.ContainsKey($k)) { return @{ Ok = $false; Reason = "duplicate key: $k"; Rec = $null } }
        $kv[$k] = $line.Substring($i + 1)
    }
    foreach ($k in $keys) { if (-not $kv.ContainsKey($k)) { return @{ Ok = $false; Reason = "missing key: $k"; Rec = $null } } }
    if ($kv.stamp -cnotmatch '^\d{8}-\d{6}$') { return @{ Ok = $false; Reason = 'bad stamp'; Rec = $null } }
    $dv = Test-KillCopyDest $kv.dest $Repo
    if (-not $dv.Ok) { return @{ Ok = $false; Reason = "dest refused: $($dv.Reason)"; Rec = $null } }
    if ($kv.created -cnotmatch '^[01]$' -or $kv.fileexisted -cnotmatch '^[01]$') { return @{ Ok = $false; Reason = 'created/fileexisted must be 0 or 1'; Rec = $null } }
    if ($kv.prev -ne '' -and $kv.prev -cnotmatch '^kill\.ps1\.prev-\d{8}-\d{6}$') { return @{ Ok = $false; Reason = 'bad prev name'; Rec = $null } }
    if ($kv.staging -cnotmatch '^kill\.ps1\.staging-\d{8}-\d{6}$') { return @{ Ok = $false; Reason = 'bad staging name'; Rec = $null } }
    if ($kv.sha256 -cnotmatch '^[0-9A-F]{64}$') { return @{ Ok = $false; Reason = 'bad sha256'; Rec = $null } }
    if ($kv.sha256 -cne $script:ExpectedKillSha256) { return @{ Ok = $false; Reason = 'record sha256 differs from the pin in this script (a different kill.ps1 was installed; use the rollback script version of that commit)'; Rec = $null } }
    if ($kv.aclbackup -ne '' -and $kv.aclbackup -cnotmatch '^killcopy-\d{8}-\d{6}\.acl$') { return @{ Ok = $false; Reason = 'bad aclbackup name'; Rec = $null } }
    $rec = @{ Stamp = $kv.stamp; Dest = $kv.dest; Created = $kv.created; FileExisted = $kv.fileexisted; Prev = $kv.prev; Staging = $kv.staging; Sha256 = $kv.sha256; AclBackup = $kv.aclbackup }
    return @{ Ok = $true; Reason = 'ok'; Rec = $rec }
}
function Format-KillCopyRecord([hashtable]$R) {
    $l = @("stamp=$($R.Stamp)", "dest=$($R.Dest)", "created=$($R.Created)", "fileexisted=$($R.FileExisted)", "prev=$($R.Prev)", "staging=$($R.Staging)", "sha256=$($R.Sha256)", "aclbackup=$($R.AclBackup)")
    return ($l -join "`n") + "`n"
}
# Facts: FileHash ('' when kill.ps1 is absent), PrevExists, StagingExists.
function Get-KillCopyRollbackPlan([hashtable]$Rec, [hashtable]$Facts) {
    $p = @{ Ok = $true; Reason = 'ok'; DeleteFile = $false; RestorePrev = $false; DeleteStaging = [bool]$Facts.StagingExists }
    if ($Rec.Prev -ne '' -and -not $Facts.PrevExists) { $p.Ok = $false; $p.Reason = "record says $($Rec.Prev) was kept but it is gone"; $p.DeleteStaging = $false; return $p }
    if ($Facts.StagingExists -and $Facts.StagingHash -cne $Rec.Sha256) { $p.Ok = $false; $p.Reason = 'the staging file is not the bytes apply wrote (changed); nothing deleted'; $p.DeleteStaging = $false; return $p }
    if ($Facts.FileHash -ne '' -and $Facts.FileHash -cne $Rec.Sha256) { $p.Ok = $false; $p.Reason = 'kill.ps1 is not the file apply installed (changed since); nothing deleted'; $p.DeleteStaging = $false; return $p }
    if ($Facts.FileHash -ne '' -and -not ($Rec.FileExisted -eq '1' -and $Rec.Prev -eq '')) { $p.DeleteFile = $true }
    if ($Rec.Prev -ne '') { $p.RestorePrev = $true }
    return $p
}
function Test-KillCopyFolderRemovable([hashtable]$Rec, [int]$ChildCount) {
    return ($Rec.Created -ceq '1' -and $ChildCount -eq 0)
}

# ---- main -----------------------------------------------------------------------------------------------------------------
if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir | Out-Null }
$rstamp = Get-Date -Format 'yyyyMMdd-HHmmss'
Start-Transcript -Path (Join-Path $LogDir "kill-copy-rollback-$rstamp.transcript.log") | Out-Null
$summary = 'KILLCOPY ROLLBACK RESULT: not reached (see the error above).'; $exit = 1
try {
    Write-Host "ULTRON kill copy rollback (stamp '$Stamp', destination $Dest)"
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Stop-Script 'not elevated' }
    if ($id.Name -notmatch '\\hasna$') { Stop-Script "user is $($id.Name), not hasna" }
    if ($Stamp -eq '') { Stop-Script 'give -Stamp <yyyyMMdd-HHmmss> (the stamp printed by kill-copy-apply.ps1)' }
    $recPath = Join-Path $BackupDir "killcopy-$Stamp.txt"
    if (-not [IO.File]::Exists($recPath)) { Stop-Script "record not found: $recPath" }
    $cv = ConvertFrom-KillCopyRecord ([IO.File]::ReadAllText($recPath)) $Repo
    if (-not $cv.Ok) { Stop-Script "record refused: $($cv.Reason)" }
    $rec = $cv.Rec
    if ($rec.Dest -ine $Dest) { Stop-Script "-Dest $Dest does not equal the recorded destination $($rec.Dest); nothing changed" }
    $final = Join-Path $Dest 'kill.ps1'; $staging = Join-Path $Dest $rec.Staging
    $prevPath = ''; if ($rec.Prev -ne '') { $prevPath = Join-Path $Dest $rec.Prev }
    $fh = ''; if ([IO.File]::Exists($final)) { $fh = Get-BytesSha256Hex ([IO.File]::ReadAllBytes($final)) }
    $plan = Get-KillCopyRollbackPlan $rec @{ FileHash = $fh; PrevExists = ($prevPath -ne '' -and [IO.File]::Exists($prevPath)); StagingExists = [IO.File]::Exists($staging); StagingHash = $(if ([IO.File]::Exists($staging)) { Get-BytesSha256Hex ([IO.File]::ReadAllBytes($staging)) } else { '' }) }
    if (-not $plan.Ok) { Stop-Script $plan.Reason }
    if ($rec.AclBackup -ne '') {
        $aclPre = Join-Path $BackupDir $rec.AclBackup
        if (-not [IO.File]::Exists($aclPre)) { Stop-Script "ACL backup missing: $aclPre; nothing changed" }
        $sc0 = Test-KillCopyAclSave (Get-AclSaveText $aclPre) ([IO.Path]::GetFileName($Dest))
        if (-not $sc0.Ok) { Stop-Script "ACL backup refused ($($sc0.Reason)); nothing changed" }
    }
    Write-Host "Plan: delete kill.ps1: $($plan.DeleteFile); restore $($rec.Prev): $($plan.RestorePrev); delete staging: $($plan.DeleteStaging); folder created by apply: $($rec.Created)."
    if ((Read-Host 'Type YES (capitals) to roll back') -cne 'YES') { Stop-Script 'not confirmed; nothing changed' }
    if ($plan.DeleteStaging) { Write-Action "delete $staging"; [IO.File]::Delete($staging) }
    if ($plan.DeleteFile) { Write-Action "delete $final"; [IO.File]::Delete($final) }
    if ($plan.RestorePrev) { Write-Action "move $prevPath back to $final"; [IO.File]::Move($prevPath, $final) }
    $count = @([IO.Directory]::GetFileSystemEntries($Dest)).Count
    $aclOk = $true
    if (Test-KillCopyFolderRemovable $rec $count) {
        Write-Action "remove the empty folder $Dest (non-recursive)"
        [IO.Directory]::Delete($Dest)
    } elseif ($rec.AclBackup -ne '') {
        $aclPath = Join-Path $BackupDir $rec.AclBackup
        if (-not [IO.File]::Exists($aclPath)) { Stop-Script "ACL backup missing: $aclPath (file operations already done; restore the ACL by hand with the owner)" }
        $sc = Test-KillCopyAclSave (Get-AclSaveText $aclPath) ([IO.Path]::GetFileName($Dest))
        if (-not $sc.Ok) { Stop-Script "ACL backup refused ($($sc.Reason)); the file steps are done, the ACL was NOT restored" }
        Write-Action "icacls $([IO.Path]::GetDirectoryName($Dest)) /restore $aclPath /c"
        $r = Invoke-Native $Icacls @([IO.Path]::GetDirectoryName($Dest), '/restore', $aclPath, '/c'); Write-Host $r.Output
        $aclOk = ($r.ExitCode -eq 0)
    } else {
        Write-Check "folder $Dest left in place with its present ACL (apply created it but it is not empty, or no ACL backup exists)"
    }
    if ($aclOk) { $summary = 'KILLCOPY ROLLBACK RESULT: PASS'; $exit = 0 } else { $summary = 'KILLCOPY ROLLBACK RESULT: FAIL (ACL restore failed)' }
} catch {
    Write-Host "$_" -ForegroundColor Red
} finally {
    Write-Host ''
    Write-Host $summary
    Stop-Transcript | Out-Null
}
exit $exit
