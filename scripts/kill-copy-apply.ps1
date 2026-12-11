#Requires -Version 5.1
#Requires -PSEdition Desktop
<#
ULTRON admin-only copy of the kill switch (DL-053 i, mandatory before G3). Elevated, owner only. Written 2026-12-11, NOT RUN.
Design: C:\Users\hasna\AppData\Local\Claude-Data\...\kill-copy-notes.md (architect proposal; the path is a parameter so the owner can veto it).
Does ONLY this, outside the repo, in -Dest (default C:\Program Files\ULTRON, which non-admins cannot create folders in):
   1. pre-checks: elevated; user is hasna; -Dest has the shape <drive>:\<folder>\<folder> and is not inside D:\ULTRON; scripts\kill.ps1 hashes to the pinned SHA-256
   2. a pre-existing -Dest must be owned by Administrators/SYSTEM/TrustedInstaller; its ACL is saved first (backups\killcopy-<stamp>.acl)
   3. folder: owner Administrators, protected DACL = Administrators full + SYSTEM full + hasna read/execute (no write, no WRITE_DAC, no DELETE)
   4. the pinned bytes are written to kill.ps1.staging-<stamp> (CreateNew), given the same kind of file DACL, re-hashed, then moved to kill.ps1
      (an older different kill.ps1 is KEPT as kill.ps1.prev-<stamp>; nothing is deleted)
   5. read-back: folder and file SDDL exact, file SHA-256 = pin
ultron-agent, ultron-broker and every other account get NOTHING (access by absence). Does NOT repoint the scheduled task (stage4-kill-task.ps1, later step).
kill.ps1 still writes D:\ULTRON\runtime\kill and logs\. A record of this run goes to backups\killcopy-<stamp>.txt for kill-copy-rollback.ps1.
Never asks for a password. How to run (owner only), from an unelevated prompt:
  Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-NoExit','-File','D:\ULTRON\scripts\kill-copy-apply.ps1'
#>
param([string]$Dest = 'C:\Program Files\ULTRON')

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Repo       = 'D:\ULTRON'
$LogDir     = Join-Path $Repo 'logs'
$BackupDir  = Join-Path $Repo 'backups'
$KillScript = "$Repo\scripts\kill.ps1"
$Icacls     = 'C:\Windows\System32\icacls.exe'
# Pinned SHA-256 of scripts\kill.ps1 (DL-053 i). Same value as in kill-copy-verify.ps1 and stage4-kill-verify.ps1 (test28 enforces it).
$ExpectedKillSha256 = 'B028940066B373C57DC6EB66E8111C47534DBCBB6FFE9F0CB4BEA47974E3E113'

function Write-Action([string]$Text) { Write-Host "ACTION: $Text" -ForegroundColor Cyan }
function Write-Check([string]$Text)  { Write-Host "CHECK:  $Text" }
function Stop-Script([string]$Text)  { throw "STOPPED: $Text" }

# ---- shared with kill-copy-verify.ps1 / kill-copy-rollback.ps1 (test28 checks the copies are identical) ------------------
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

# Returns '' when the destination state is acceptable, else the reason. Checks a pre-existing folder (not a file/reparse point, owned by an administrator),
# its contents (only kill.ps1 and kill.ps1.prev-*), and kill.ps1 (not a reparse point, only the :$DATA stream, one hard link).
function Get-KillCopyDestProblem([string]$Dest) {
    if ([IO.File]::Exists($Dest)) { return "$Dest is a file" }
    if (-not [IO.Directory]::Exists($Dest)) { return '' }
    if (([IO.File]::GetAttributes($Dest) -band [IO.FileAttributes]::ReparsePoint) -ne 0) { return "$Dest is a reparse point" }
    $own = (Get-Acl -LiteralPath $Dest).GetOwner([Security.Principal.SecurityIdentifier]).Value
    if (@('S-1-5-32-544', 'S-1-5-18', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464') -notcontains $own) { return "existing $Dest is owned by $own (not an administrator): an unprivileged account may have created it; do not use it" }
    $names = @([IO.Directory]::GetFileSystemEntries($Dest) | ForEach-Object { [IO.Path]::GetFileName($_) })
    $bad = @($names | Where-Object { $_ -cne 'kill.ps1' -and $_ -cnotmatch '^kill\.ps1\.prev-\d{8}-\d{6}$' })
    if ($bad.Count -gt 0) { return "unexpected entries in ${Dest}: $($bad -join ', ')" }
    $final = Join-Path $Dest 'kill.ps1'
    if ([IO.File]::Exists($final)) {
        if (([IO.File]::GetAttributes($final) -band [IO.FileAttributes]::ReparsePoint) -ne 0) { return "$final is a reparse point" }
        $streams = @(Get-Item -LiteralPath $final -Stream * -ErrorAction SilentlyContinue | ForEach-Object { $_.Stream })
        if ($streams.Count -ne 1 -or $streams[0] -ne ':$DATA') { return "$final has extra data streams: $($streams -join ',')" }
        $hl = Invoke-Native 'C:\Windows\System32\fsutil.exe' @('hardlink', 'list', $final)
        if ($hl.ExitCode -ne 0) { return "cannot count hard links of ${final}: $($hl.Output)" }
        if (@($hl.Output -split "`n" | Where-Object { $_.Trim() -ne '' }).Count -ne 1) { return "$final has more than one hard link" }
    }
    return ''
}
function Get-KillCopyPlan([bool]$DestExists, [bool]$FileExists, [string]$FileHash, [string]$Pin) {
    if (-not $DestExists) { return 'create-install' }
    if (-not $FileExists) { return 'install' }
    if ($FileHash -ceq $Pin) { return 'same' }
    return 'update'
}
function Write-KillCopyFile([byte[]]$Bytes, [string]$Path) {
    $fs = New-Object IO.FileStream($Path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try { $fs.Write($Bytes, 0, $Bytes.Length); $fs.Flush() } finally { $fs.Dispose() }
}
# Moves the staged file to Dest\kill.ps1. An existing kill.ps1 is renamed to kill.ps1.prev-<Stamp> first (kept, never deleted). Returns the prev name or ''.
function Move-KillCopyInstall([string]$Dest, [string]$Staging, [string]$Stamp) {
    if (-not [IO.File]::Exists($Staging)) { throw "staging file missing: $Staging" }
    $final = Join-Path $Dest 'kill.ps1'; $prevName = ''
    if ([IO.File]::Exists($final)) {
        $prevName = "kill.ps1.prev-$Stamp"; $prev = Join-Path $Dest $prevName
        if ([IO.File]::Exists($prev)) { throw "previous copy already exists: $prev" }
        [IO.File]::Move($final, $prev)
    }
    try { [IO.File]::Move($Staging, $final) } catch {
        if ($prevName -ne '') { [IO.File]::Move((Join-Path $Dest $prevName), $final) }
        throw
    }
    return $prevName
}
function Format-KillCopyRecord([hashtable]$R) {
    $l = @("stamp=$($R.Stamp)", "dest=$($R.Dest)", "created=$($R.Created)", "fileexisted=$($R.FileExisted)", "prev=$($R.Prev)", "staging=$($R.Staging)", "sha256=$($R.Sha256)", "aclbackup=$($R.AclBackup)")
    return ($l -join "`n") + "`n"
}

# ---- main -----------------------------------------------------------------------------------------------------------------
if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir | Out-Null }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
Start-Transcript -Path (Join-Path $LogDir "kill-copy-apply-$stamp.transcript.log") | Out-Null
$summary = 'KILLCOPY APPLY RESULT: not reached (see the error above).'; $exit = 1
try {
    Write-Host "ULTRON kill copy apply (stamp $stamp), destination $Dest"
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Stop-Script 'not elevated' }
    if ($id.Name -notmatch '\\hasna$') { Stop-Script "user is $($id.Name), not hasna" }
    $H = $id.User.Value
    $dv = Test-KillCopyDest $Dest $Repo
    if (-not $dv.Ok) { Stop-Script "-Dest refused: $($dv.Reason)" }
    $parent = [IO.Path]::GetDirectoryName($Dest)
    if (-not [IO.Directory]::Exists($parent)) { Stop-Script "parent folder missing: $parent" }
    if (-not (Test-Path -LiteralPath $KillScript -PathType Leaf)) { Stop-Script "kill.ps1 missing: $KillScript" }
    $bytes = [IO.File]::ReadAllBytes($KillScript)
    $repoHash = Get-BytesSha256Hex $bytes
    Write-Check "repo kill.ps1 SHA-256 $repoHash (pin $ExpectedKillSha256)"
    if ($repoHash -cne $ExpectedKillSha256) { Stop-Script 'scripts\kill.ps1 differs from the pinned SHA-256; review the change, update the pins (apply, verify, stage4-kill-verify) in one commit, then rerun; nothing changed' }
    $destExists = [IO.Directory]::Exists($Dest)
    $final = Join-Path $Dest 'kill.ps1'
    $problem = Get-KillCopyDestProblem $Dest
    if ($problem -ne '') { Stop-Script "$problem; nothing changed" }
    $fileExists = $false; $fileHash = ''
    if ($destExists) {
        $fileExists = [IO.File]::Exists($final)
        if ($fileExists) { $fileHash = Get-BytesSha256Hex ([IO.File]::ReadAllBytes($final)) }
    }
    $plan = Get-KillCopyPlan $destExists $fileExists $fileHash $ExpectedKillSha256
    $prevName = ''; if ($plan -eq 'update') { $prevName = "kill.ps1.prev-$stamp" }
    $stagingName = "kill.ps1.staging-$stamp"; $staging = Join-Path $Dest $stagingName
    Write-Host "Plan: $plan. Folder ${Dest}: owner Administrators, Administrators + SYSTEM full, hasna read/execute only, inheritance off. Nobody else."
    if ($plan -eq 'update') { Write-Host "The existing different kill.ps1 (SHA-256 $fileHash) is kept as $prevName." }
    Write-Host 'The scheduled task is NOT repointed by this script (it keeps running the repo copy until stage4-kill-task.ps1 is changed in a later step).'
    if ((Read-Host 'Type YES (capitals) to apply') -cne 'YES') { Stop-Script 'not confirmed; nothing changed' }
    # TOCTOU: everything is checked again after the confirmation and nothing may have changed since the plan
    if ([IO.Directory]::Exists($Dest) -ne $destExists) { Stop-Script 'the destination appeared or vanished since the plan; nothing changed' }
    $problem = Get-KillCopyDestProblem $Dest
    if ($problem -ne '') { Stop-Script "$problem (second check); nothing changed" }
    if ($fileExists -and (Get-BytesSha256Hex ([IO.File]::ReadAllBytes($final))) -cne $fileHash) { Stop-Script 'kill.ps1 changed since the plan; nothing changed' }
    if (-not (Test-Path $BackupDir)) { New-Item -ItemType Directory -Path $BackupDir | Out-Null }
    $aclName = ''
    if ($destExists) {
        $aclName = "killcopy-$stamp.acl"; $aclPath = Join-Path $BackupDir $aclName
        Write-Action "icacls $Dest /save $aclPath /t /c"
        $sv = Invoke-Native $Icacls @($Dest, '/save', $aclPath, '/t', '/c'); Write-Host $sv.Output
        if ($sv.ExitCode -ne 0 -or -not [IO.File]::Exists($aclPath)) { Stop-Script 'ACL backup failed; nothing changed' }
    }
    $rec = @{ Stamp = $stamp; Dest = $Dest; Created = $(if ($destExists) { '0' } else { '1' }); FileExisted = $(if ($fileExists) { '1' } else { '0' }); Prev = $prevName; Staging = $stagingName; Sha256 = $ExpectedKillSha256; AclBackup = $aclName }
    $recPath = Join-Path $BackupDir "killcopy-$stamp.txt"
    [IO.File]::WriteAllText($recPath, (Format-KillCopyRecord $rec))
    Write-Host "Rollback record: $recPath (rollback: kill-copy-rollback.ps1 -Stamp $stamp)"
    $fail = $false
    if (-not $destExists) {
        Write-Action "create folder $Dest"; [void][IO.Directory]::CreateDirectory($Dest)
        $problem = Get-KillCopyDestProblem $Dest
        if ($problem -ne '') { Stop-Script "$problem (after create); roll back with kill-copy-rollback.ps1 -Stamp $stamp" }
    }
    $steps = @(
        @{ P = $Dest;  A = @('/setowner', '*S-1-5-32-544') },
        @{ P = $Dest;  A = @('/inheritance:r', '/grant:r', '*S-1-5-32-544:(OI)(CI)F', '*S-1-5-18:(OI)(CI)F', "*${H}:(OI)(CI)RX") })
    foreach ($s in $steps) {
        Write-Action "icacls $($s.P) $($s.A -join ' ')"
        $r = Invoke-Native $Icacls (@($s.P) + $s.A); Write-Host $r.Output
        if ($r.ExitCode -ne 0) { Stop-Script "icacls failed on $($s.P); restore with kill-copy-rollback.ps1 -Stamp $stamp" }
    }
    if ($plan -ne 'same') {
        Write-Action "stage $stagingName"
        Write-KillCopyFile $bytes $staging
        foreach ($a in @(@('/setowner', '*S-1-5-32-544'), @('/inheritance:r', '/grant:r', '*S-1-5-32-544:F', '*S-1-5-18:F', "*${H}:RX"))) {
            Write-Action "icacls $staging $($a -join ' ')"
            $r = Invoke-Native $Icacls (@($staging) + $a); Write-Host $r.Output
            if ($r.ExitCode -ne 0) { Stop-Script "icacls failed on the staging file; restore with kill-copy-rollback.ps1 -Stamp $stamp" }
        }
        $sh = Get-BytesSha256Hex ([IO.File]::ReadAllBytes($staging))
        if ($sh -cne $ExpectedKillSha256) { Stop-Script "staged file hash $sh differs from the pin; nothing moved; rollback -Stamp $stamp" }
        Write-Action "move $stagingName to kill.ps1"
        $mv = Move-KillCopyInstall $Dest $staging $stamp
        Write-Host "installed; previous copy kept as: '$mv'"
    } else {
        Write-Action 'kill.ps1 already equals the pin: only the ACLs are (re)applied'
        foreach ($a in @(@('/setowner', '*S-1-5-32-544'), @('/inheritance:r', '/grant:r', '*S-1-5-32-544:F', '*S-1-5-18:F', "*${H}:RX"))) {
            $r = Invoke-Native $Icacls (@($final) + $a); Write-Host $r.Output
            if ($r.ExitCode -ne 0) { Stop-Script "icacls failed on kill.ps1; rollback -Stamp $stamp" }
        }
    }
    $fs = (Get-Acl -LiteralPath $Dest).GetSecurityDescriptorSddlForm('Access, Owner')
    $ff = (Get-Acl -LiteralPath $final).GetSecurityDescriptorSddlForm('Access, Owner')
    $t1 = Test-KillCopySddl $fs $H 'Folder'; $t2 = Test-KillCopySddl $ff $H 'File'
    Write-Check "folder SDDL: $fs"; Write-Check "folder exact: $($t1.Ok) ($($t1.Reason))"
    Write-Check "file SDDL: $ff"; Write-Check "file exact: $($t2.Ok) ($($t2.Reason))"
    $finalHash = Get-BytesSha256Hex ([IO.File]::ReadAllBytes($final))
    Write-Check "installed kill.ps1 SHA-256 $finalHash equals pin: $($finalHash -ceq $ExpectedKillSha256)"
    $names = @([IO.Directory]::GetFileSystemEntries($Dest) | ForEach-Object { [IO.Path]::GetFileName($_) })
    Write-Check "folder contents: $($names -join ', ')"
    $badNames = @($names | Where-Object { $_ -cne 'kill.ps1' -and $_ -cnotmatch '^kill\.ps1\.prev-\d{8}-\d{6}$' })
    if ($t1.Ok -and $t2.Ok -and $finalHash -ceq $ExpectedKillSha256 -and $badNames.Count -eq 0) { $summary = "KILLCOPY APPLY RESULT: PASS (stamp $stamp)"; $exit = 0 } else { $summary = "KILLCOPY APPLY RESULT: FAIL (stamp $stamp; unexpected files: $($badNames -join ', '); roll back with kill-copy-rollback.ps1 -Stamp $stamp)" }
} catch {
    Write-Host "$_" -ForegroundColor Red
} finally {
    Write-Host ''
    Write-Host $summary
    Stop-Transcript | Out-Null
}
exit $exit
