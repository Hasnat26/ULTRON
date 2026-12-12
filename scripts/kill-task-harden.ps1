#Requires -Version 5.1
#Requires -PSEdition Desktop
<#
ULTRON kill-task harden (DL-087). Elevated, owner only. Written 2026-12-12, NOT RUN.
Why: an unelevated hasna process could rewrite the task ULTRON\KillSwitch (schtasks /change succeeded unelevated, 2026-12-12) and so run any program elevated
with no UAC prompt. Repointing the action alone would not close that. This script does both, for the KillSwitch task ONLY:
   1. action: powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "C:\Program Files\ULTRON\kill.ps1" (the admin-only copy, DL-053 i)
   2. task security descriptor: Administrators and SYSTEM full control; hasna read + execute only (can still run the kill switch, cannot change, delete or re-ACL it)
Pre-checks (it STOPS and changes nothing otherwise): elevated, user hasna, the task exists with a known action shape, the copy exists with the pinned SHA-256
and the exact folder / file ACLs (kill-copy-verify rules). Idempotent: when the task is already hardened it reports PASS and changes nothing.
Backs up the old XML and SD to D:\ULTRON\backups, shows the new XML and SD, asks YES, then schtasks /create /f and sets the SD, then reads both back.
It never runs, ends, disables or deletes any task, never touches the Broker or Engine tasks, asks for no password. kill.ps1 itself is not changed.
How to run (owner only), from an unelevated prompt:
  Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-NoExit','-File','D:\ULTRON\scripts\kill-task-harden.ps1'
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Repo = 'D:\ULTRON'
$LogDir = Join-Path $Repo 'logs'
$BackupDir = Join-Path $Repo 'backups'
$CopyDir = 'C:\Program Files\ULTRON'
$CopyFile = Join-Path $CopyDir 'kill.ps1'
$TaskName = 'ULTRON\KillSwitch'
$Schtasks = 'C:\Windows\System32\schtasks.exe'
# Same pin as kill-copy-apply.ps1, kill-copy-verify.ps1 and stage4-kill-verify.ps1.
$ExpectedKillSha256 = 'B028940066B373C57DC6EB66E8111C47534DBCBB6FFE9F0CB4BEA47974E3E113'

function Write-Action([string]$Text) { Write-Host "ACTION: $Text" -ForegroundColor Cyan }
function Write-Check([string]$Text)  { Write-Host "CHECK:  $Text" }
function Stop-Script([string]$Text)  { throw "STOPPED: $Text" }

# ---- shared functions: copies of stage4-kill-task.ps1 / kill-copy-verify.ps1 (test30 checks they are identical) ---------
function Invoke-Native([string]$Exe, [string[]]$ArgList) {
    $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try {
        $out = & $Exe @ArgList 2>&1 | ForEach-Object { "$_" } | Out-String
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $old }
    return @{ ExitCode = $code; Output = $out }
}

function Test-TaskExists([string]$Name) {
    $r = Invoke-Native 'C:\Windows\System32\schtasks.exe' @('/query', '/tn', $Name)
    return ($r.ExitCode -eq 0)
}

function Test-KillTaskXml([string]$Xml, [string]$Sid) {
    try { $x = [xml]$Xml } catch { return @{ Ok = $false; Reason = 'XML does not parse' } }
    $n = { param($name) @($x.SelectNodes("//*[local-name()='$name']")) }
    # Task Scheduler normalises 'no trigger' to an EMPTY <Triggers />; only a Triggers element with a trigger inside is a failure
    foreach ($tr in @(& $n 'Triggers')) { if ($tr.HasChildNodes) { return @{ Ok = $false; Reason = 'task has a trigger' } } }
    $ex = @(& $n 'Exec'); if ($ex.Count -ne 1) { return @{ Ok = $false; Reason = "Exec count is $($ex.Count), not 1" } }
    $cmd = @(& $n 'Command'); $arg = @(& $n 'Arguments')
    if ($cmd.Count -ne 1 -or $cmd[0].InnerText -cne 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe') { return @{ Ok = $false; Reason = 'command is not the absolute powershell.exe' } }
    if ($arg.Count -ne 1 -or $arg[0].InnerText -cne '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File D:\ULTRON\scripts\kill.ps1') { return @{ Ok = $false; Reason = 'arguments differ from the expected kill.ps1 line' } }
    $u = @(& $n 'UserId'); if ($u.Count -ne 1 -or $u[0].InnerText -cne $Sid) { return @{ Ok = $false; Reason = 'UserId is not the expected SID' } }
    $l = @(& $n 'LogonType'); if ($l.Count -ne 1 -or $l[0].InnerText -cne 'InteractiveToken') { return @{ Ok = $false; Reason = 'LogonType is not InteractiveToken' } }
    $r = @(& $n 'RunLevel'); if ($r.Count -ne 1 -or $r[0].InnerText -cne 'HighestAvailable') { return @{ Ok = $false; Reason = 'RunLevel is not HighestAvailable' } }
    $t = @(& $n 'ExecutionTimeLimit'); if ($t.Count -ne 1 -or $t[0].InnerText -cne 'PT1M') { return @{ Ok = $false; Reason = 'ExecutionTimeLimit is not PT1M' } }
    return @{ Ok = $true; Reason = 'exact' }
}

function Get-BytesSha256Hex([byte[]]$Bytes) {
    $h = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($h.ComputeHash($Bytes))).Replace('-', '') } finally { $h.Dispose() }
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

function New-KillSwitchXml([string]$Sid) {
    $e = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
    $a = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "C:\Program Files\ULTRON\kill.ps1"'
    return @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>ULTRON kill switch (on demand only; runs the admin-only copy in Program Files)</Description></RegistrationInfo>
  <Principals><Principal id="Author"><UserId>$Sid</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><AllowHardTerminate>true</AllowHardTerminate><StartWhenAvailable>false</StartWhenAvailable><Enabled>true</Enabled><ExecutionTimeLimit>PT1M</ExecutionTimeLimit></Settings>
  <Actions Context="Author"><Exec><Command>$e</Command><Arguments>$a</Arguments></Exec></Actions>
</Task>
"@
}

function Test-KillSwitchXml([string]$Xml, [string]$Sid) {
    try { $x = [xml]$Xml } catch { return @{ Ok = $false; Reason = 'XML does not parse' } }
    $n = { param($name) @($x.SelectNodes("//*[local-name()='$name']")) }
    # Task Scheduler normalises 'no trigger' to an EMPTY <Triggers />; only a Triggers element with a trigger inside is a failure
    foreach ($tr in @(& $n 'Triggers')) { if ($tr.HasChildNodes) { return @{ Ok = $false; Reason = 'task has a trigger' } } }
    $ex = @(& $n 'Exec'); if ($ex.Count -ne 1) { return @{ Ok = $false; Reason = "Exec count is $($ex.Count), not 1" } }
    $cmd = @(& $n 'Command'); $arg = @(& $n 'Arguments')
    if ($cmd.Count -ne 1 -or $cmd[0].InnerText -cne 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe') { return @{ Ok = $false; Reason = 'command is not the absolute powershell.exe' } }
    if ($arg.Count -ne 1 -or $arg[0].InnerText -cne '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "C:\Program Files\ULTRON\kill.ps1"') { return @{ Ok = $false; Reason = 'arguments differ from the expected admin-only kill.ps1 line' } }
    $u = @(& $n 'UserId'); if ($u.Count -ne 1 -or $u[0].InnerText -cne $Sid) { return @{ Ok = $false; Reason = 'UserId is not the expected SID' } }
    $l = @(& $n 'LogonType'); if ($l.Count -ne 1 -or $l[0].InnerText -cne 'InteractiveToken') { return @{ Ok = $false; Reason = 'LogonType is not InteractiveToken' } }
    $r = @(& $n 'RunLevel'); if ($r.Count -ne 1 -or $r[0].InnerText -cne 'HighestAvailable') { return @{ Ok = $false; Reason = 'RunLevel is not HighestAvailable' } }
    $t = @(& $n 'ExecutionTimeLimit'); if ($t.Count -ne 1 -or $t[0].InnerText -cne 'PT1M') { return @{ Ok = $false; Reason = 'ExecutionTimeLimit is not PT1M' } }
    return @{ Ok = $true; Reason = 'exact' }
}

function New-KillSwitchSddl([string]$HasnaSid) {
    # Administrators and SYSTEM full control; hasna read + execute only (0x1200a9 = READ_CONTROL | SYNCHRONIZE | FILE_READ_DATA/EA/ATTR | FILE_EXECUTE): no write, no delete, no WRITE_DAC, no WRITE_OWNER
    return "D:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;0x1200a9;;;$HasnaSid)"
}
function Test-KillSwitchSddl([string]$Sddl, [string]$HasnaSid) {
    # Accepted: allow ACEs (no flags) for Administrators and SYSTEM with full control, and for hasna with ONLY bits inside 0x1200a9 whose union is exactly read + execute
    # (Task Scheduler adds a second READ ACE for the principal). Rejected: any other principal, any deny / callback / object ACE, any flag, any hasna write-type bit.
    try { $sd = New-Object Security.AccessControl.RawSecurityDescriptor($Sddl) } catch { return @{ Ok = $false; Reason = 'SDDL does not parse' } }
    if ($null -eq $sd.DiscretionaryAcl) { return @{ Ok = $false; Reason = 'no DACL' } }
    $allowed = @($HasnaSid, 'S-1-5-32-544', 'S-1-5-18'); $haveFull = @(); $hasnaMask = 0
    foreach ($a in $sd.DiscretionaryAcl) {
        if (-not ($a -is [Security.AccessControl.CommonAce])) { return @{ Ok = $false; Reason = 'non-standard ACE' } }
        $sid = $a.SecurityIdentifier.Value; $m = [int]$a.AccessMask
        if ("$($a.AceQualifier)" -ne 'AccessAllowed') { return @{ Ok = $false; Reason = "ACE is not an allow: $($a.AceQualifier) $sid" } }
        if ("$($a.AceType)" -ne 'AccessAllowed') { return @{ Ok = $false; Reason = "ACE type is $($a.AceType) (callback/object ACEs are refused): $sid" } }
        if ([int]$a.AceFlags -ne 0) { return @{ Ok = $false; Reason = "ACE has flags $([int]$a.AceFlags) (inherit-only/inherit flags are refused): $sid" } }
        if ($allowed -notcontains $sid) { return @{ Ok = $false; Reason = "unexpected principal: $sid (mask $m)" } }
        if ($sid -ceq $HasnaSid) {
            if (($m -band (-bnot 0x1200a9)) -ne 0) { return @{ Ok = $false; Reason = "hasna has more than read + execute: mask $m (0x$($m.ToString('x')))" } }
            $hasnaMask = $hasnaMask -bor $m
        } elseif ($m -eq 2032127) { $haveFull += $sid }
    }
    if (($hasnaMask -band 0x1200a9) -ne 0x1200a9) { return @{ Ok = $false; Reason = "hasna lacks read + execute (union mask $hasnaMask)" } }
    $lack = @(@('S-1-5-32-544', 'S-1-5-18') | Where-Object { $haveFull -notcontains $_ })
    if ($lack.Count -gt 0) { return @{ Ok = $false; Reason = "no full-control ACE for: $($lack -join ', ')" } }
    return @{ Ok = $true; Reason = 'hasna read + execute only; Administrators and SYSTEM full control' }
}
function Test-KillSwitchOwner([string]$Sddl, [string]$HasnaSid) {
    # the OWNER keeps implicit WRITE_DAC: it must be Administrators or SYSTEM. hasna as owner would undo the hardening.
    try { $sd = New-Object Security.AccessControl.RawSecurityDescriptor($Sddl) } catch { return @{ Ok = $false; Reason = 'SDDL does not parse' } }
    if ($null -eq $sd.Owner) { return @{ Ok = $false; Reason = 'no owner in the descriptor (was it read with OWNER information?)' } }
    $o = $sd.Owner.Value
    if (@('S-1-5-32-544', 'S-1-5-18') -contains $o) { return @{ Ok = $true; Reason = "owner $o" } }
    return @{ Ok = $false; Reason = "task owner is $o (must be Administrators or SYSTEM; hasna as owner would keep WRITE_DAC)" }
}
function Get-KillHardenDecision([hashtable]$F) {
    if (-not $F.TaskExists) { return @{ Action = 'stop'; Reason = 'task ULTRON\KillSwitch does not exist: run stage4-kill-task.ps1 first' } }
    if (-not $F.CopyOk) { return @{ Action = 'stop'; Reason = "admin-only copy not safe: $($F.CopyReason) (run kill-copy-apply.ps1 and kill-copy-verify.ps1 first)" } }
    if ($F.XmlKind -ne 'repo' -and $F.XmlKind -ne 'copy') { return @{ Action = 'stop'; Reason = "task action is '$($F.XmlKind)', not a known shape: nothing changed, tell Claude" } }
    if ($F.XmlKind -eq 'copy' -and $F.SdOk) { return @{ Action = 'none'; Reason = 'task already runs the admin-only copy with the hardened SD' } }
    return @{ Action = 'change'; Reason = "task action '$($F.XmlKind)', SD hardened: $($F.SdOk)" }
}

# ---- main -----------------------------------------------------------------------------------------------------------------
function Get-KillTaskSdText { $svc = New-Object -ComObject Schedule.Service; $svc.Connect(); return [string]$svc.GetFolder('\ULTRON').GetTask('KillSwitch').GetSecurityDescriptor(5) }
function Get-KillCopyCheck([string]$H) {
    try {
        if (-not [IO.File]::Exists($CopyFile)) { return @{ Ok = $false; Reason = "$CopyFile missing" } }
        $h1 = Get-BytesSha256Hex ([IO.File]::ReadAllBytes($CopyFile))
        if ($h1 -cne $ExpectedKillSha256) { return @{ Ok = $false; Reason = "copy SHA-256 $h1 differs from the pin" } }
        $fs = Test-KillCopySddl ((Get-Acl -LiteralPath $CopyDir).GetSecurityDescriptorSddlForm('Access, Owner')) $H 'Folder'
        if (-not $fs.Ok) { return @{ Ok = $false; Reason = "folder ACL: $($fs.Reason)" } }
        $ff = Test-KillCopySddl ((Get-Acl -LiteralPath $CopyFile).GetSecurityDescriptorSddlForm('Access, Owner')) $H 'File'
        if (-not $ff.Ok) { return @{ Ok = $false; Reason = "file ACL: $($ff.Reason)" } }
        return @{ Ok = $true; Reason = 'pinned hash, exact folder and file ACLs' }
    } catch { return @{ Ok = $false; Reason = "cannot check the copy: $($_.Exception.Message)" } }
}
if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir | Out-Null }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
Start-Transcript -Path (Join-Path $LogDir "kill-task-harden-$stamp.transcript.log") | Out-Null
$summary = 'S4 KILLTASK HARDEN RESULT: not reached (see the error above).'; $exit = 1
try {
    Write-Host "ULTRON kill-task harden (stamp $stamp)"
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Stop-Script 'not elevated' }
    if ($id.Name -notmatch '\\hasna$') { Stop-Script "user is $($id.Name), not hasna" }
    $H = $id.User.Value
    $exists = Test-TaskExists $TaskName
    $kind = 'missing'; $sdText = ''; $sdOk = $false
    if ($exists) {
        $qx = Invoke-Native $Schtasks @('/query', '/tn', $TaskName, '/xml')
        if ($qx.ExitCode -ne 0) { Stop-Script "cannot read the task: $($qx.Output)" }
        if ((Test-KillSwitchXml $qx.Output $H).Ok) { $kind = 'copy' } elseif ((Test-KillTaskXml $qx.Output $H).Ok) { $kind = 'repo' } else { $kind = 'other' }
        $sdText = Get-KillTaskSdText
        $sdOk = ((Test-KillSwitchSddl $sdText $H).Ok -and (Test-KillSwitchOwner $sdText $H).Ok)
        Write-Check "task action shape: $kind; SD hardened: $sdOk"
        Write-Check "task SD now: $sdText"
    }
    $cc = Get-KillCopyCheck $H
    Write-Check "admin-only copy: $($cc.Ok) ($($cc.Reason))"
    $d = Get-KillHardenDecision @{ TaskExists = $exists; XmlKind = $kind; SdOk = $sdOk; CopyOk = $cc.Ok; CopyReason = $cc.Reason }
    Write-Check "decision: $($d.Action) ($($d.Reason))"
    if ($d.Action -eq 'stop') { $summary = "S4 KILLTASK HARDEN RESULT: FAIL (nothing changed): $($d.Reason)"; return }
    if ($d.Action -eq 'none') { $summary = 'S4 KILLTASK HARDEN RESULT: PASS (already hardened; nothing changed)'; $exit = 0; return }
    $xml = New-KillSwitchXml $H
    $t = Test-KillSwitchXml $xml $H
    if (-not $t.Ok) { Stop-Script "built XML fails its own check: $($t.Reason)" }
    $newSd = New-KillSwitchSddl $H
    Write-Host $xml
    Write-Host "new task SD: $newSd"
    if (-not (Test-Path $BackupDir)) { New-Item -ItemType Directory -Path $BackupDir | Out-Null }
    $bx = Join-Path $BackupDir "kill-task-before-harden-$stamp.xml"; $bs = Join-Path $BackupDir "kill-task-before-harden-$stamp.sddl.txt"
    [IO.File]::WriteAllText($bx, $qx.Output, [Text.Encoding]::Unicode); [IO.File]::WriteAllText($bs, $sdText)
    Write-Check "backup written: $bx and $bs"
    Write-Host "RESTORE (elevated): schtasks /create /tn $TaskName /xml `"$bx`" /f   then set the old SD from $bs"
    if ((Read-Host "Type YES (capitals) to re-register $TaskName with the admin-only copy and the hardened SD (it will NOT be run)") -cne 'YES') { Stop-Script 'not confirmed; nothing changed' }
    $file = Join-Path $LogDir "kill-task-harden-$stamp.xml"
    [IO.File]::WriteAllText($file, $xml, [Text.Encoding]::Unicode)
    Write-Action "schtasks /create /tn $TaskName /xml $file /f"
    $cr = Invoke-Native $Schtasks @('/create', '/tn', $TaskName, '/xml', $file, '/f')
    Write-Host $cr.Output
    if ($cr.ExitCode -ne 0) { Stop-Script "schtasks /create failed (the old task is unchanged unless it printed otherwise): $($cr.Output)" }
    Write-Action 'set the task security descriptor: Administrators and SYSTEM full control, hasna read + execute'
    $svc = New-Object -ComObject Schedule.Service; $svc.Connect()
    $svc.GetFolder('\ULTRON').GetTask('KillSwitch').SetSecurityDescriptor($newSd, 0)
    $qb = Invoke-Native $Schtasks @('/query', '/tn', $TaskName, '/xml')
    $xc = Test-KillSwitchXml $qb.Output $H
    $sdBack = Get-KillTaskSdText
    $sc = Test-KillSwitchSddl $sdBack $H; $oc = Test-KillSwitchOwner $sdBack $H
    Write-Check "task SD read-back: $sdBack"
    Write-Check "xml: $($xc.Ok) ($($xc.Reason)); sd: $($sc.Ok) ($($sc.Reason)); owner: $($oc.Ok) ($($oc.Reason))"
    if ($xc.Ok -and $sc.Ok -and $oc.Ok) { $summary = 'S4 KILLTASK HARDEN RESULT: PASS (re-registered, SD set, read back; the task was not run)'; $exit = 0 }
    else { $summary = "S4 KILLTASK HARDEN RESULT: FAIL read-back (xml $($xc.Reason); sd $($sc.Reason); owner $($oc.Reason)); restore from $bx" }
} catch {
    Write-Host "$_" -ForegroundColor Red
} finally {
    Write-Host ''
    Write-Host $summary
    Stop-Transcript | Out-Null
}
exit $exit
