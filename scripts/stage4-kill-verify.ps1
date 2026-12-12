#Requires -Version 5.1
#Requires -PSEdition Desktop
<#
ULTRON Stage 4 verify, PART A (docs/architecture/stage4-kill-design-v1.md). Elevated, owner only, READ-ONLY. Written 2026-12-11, NOT RUN.
Checks (no password, no ULTRON process, nothing changed):
   V1 scripts\ DACL is exactly hasna + Administrators + SYSTEM full control, protected (Test-KillAclSddl)
   V2 every child of scripts\ lists only those three SIDs; prints the SHA-256 of kill.ps1
   V3 D:\ULTRON and D:\: ultron-agent and ultron-broker have no allow ACE that grants DELETE or DELETE_CHILD, and both still have a deny ACE on D:\
   V4 runtime\kill: report only (ultron-agent must have no allow ACE; the broker must not have write bits)
   V5 task ULTRON\KillSwitch: exists or not (INFO), if it exists: reports and checks the key fields
NOT BUILT yet (printed as NOT RUN, so a PASS here is not the full Stage 4 proof):
   05-ACL-1..3 as ultron-agent / ultron-broker (write, rename, delete, ADS, WRITE_DAC on kill.ps1 and scripts\),
   05-ACL-4 task modify/delete/run by those accounts, 05-ACL-5 kill end to end with a real broker (needs -Credential launches).
How to run (owner only), from an unelevated prompt:
  Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-NoExit','-File','D:\ULTRON\scripts\stage4-kill-verify.ps1'
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Repo       = 'D:\ULTRON'
$LogDir     = Join-Path $Repo 'logs'
$ScriptsDir = "$Repo\scripts"
$KillDir    = "$Repo\runtime\kill"
$Schtasks   = 'C:\Windows\System32\schtasks.exe'
# Pinned SHA-256 of scripts\kill.ps1 (DL-053 i). Change kill.ps1 => this line must be changed in the same commit (test23 enforces it).
$ExpectedKillSha256 = 'B028940066B373C57DC6EB66E8111C47534DBCBB6FFE9F0CB4BEA47974E3E113'
$script:pass = 0; $script:fail = 0; $script:info = 0

function Write-Result([string]$Kind, [string]$Id, [string]$Text) {
    if ($Kind -eq 'PASS') { $script:pass++ } elseif ($Kind -eq 'FAIL') { $script:fail++ } else { $script:info++ }
    Write-Host "S4 RESULT $Id $Kind  $Text"
}
function Stop-Script([string]$Text) { throw "STOPPED: $Text" }

# ---- shared with stage4-kill-apply.ps1 (test23 checks the copies are identical) ---------------------------------------
function New-KillAclSddl([string]$HasnaSid, [string]$BrokerSid = '') {
    $s = "D:PAI(A;OICI;FA;;;$HasnaSid)(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)"
    if ($BrokerSid) { $s += "(A;OICI;FR;;;$BrokerSid)" }
    return $s
}
function Test-KillAclSddl([string]$Sddl, [string]$HasnaSid, [string]$BrokerSid = '') {
    try { $sd = New-Object Security.AccessControl.RawSecurityDescriptor($Sddl) } catch { return @{ Ok = $false; Reason = 'SDDL does not parse' } }
    if ($null -eq $sd.DiscretionaryAcl) { return @{ Ok = $false; Reason = 'no DACL' } }
    if (([int]$sd.ControlFlags -band [int][Security.AccessControl.ControlFlags]::DiscretionaryAclProtected) -eq 0) { return @{ Ok = $false; Reason = 'DACL is not protected (inheritance on)' } }
    $want = @("$HasnaSid|2032127|3", 'S-1-5-32-544|2032127|3', 'S-1-5-18|2032127|3')
    if ($BrokerSid) { $want += "$BrokerSid|1179785|3" }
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

# ---- copy of Test-KillTaskXml from stage4-kill-task.ps1 (test23 checks the copy is identical) ----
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
# ---- end of copy ----

# ---- copies of New-KillTaskSddl / Test-KillTaskSddl from stage4-kill-task.ps1 (test23 checks they are identical) ----
function New-KillTaskSddl([string]$HasnaSid) {
    return "D:P(A;;FA;;;$HasnaSid)(A;;FA;;;BA)(A;;FA;;;SY)"
}
function Test-KillTaskSddl([string]$Sddl, [string]$HasnaSid) {
    # Task Scheduler adds extra ALLOW ACEs for the principals that already have full control (real read-back 2026-12-11: a second
    # READ ACE for hasna). Accepted: allow ACEs for hasna, Administrators, SYSTEM only, each with a full-control ACE. Rejected: any
    # other principal (agent, broker, Users, Everyone ...), any deny or non-standard ACE.
    try { $sd = New-Object Security.AccessControl.RawSecurityDescriptor($Sddl) } catch { return @{ Ok = $false; Reason = 'SDDL does not parse' } }
    if ($null -eq $sd.DiscretionaryAcl) { return @{ Ok = $false; Reason = 'no DACL' } }
    $allowed = @($HasnaSid, 'S-1-5-32-544', 'S-1-5-18'); $haveFull = @()
    foreach ($a in $sd.DiscretionaryAcl) {
        if (-not ($a -is [Security.AccessControl.CommonAce])) { return @{ Ok = $false; Reason = 'non-standard ACE' } }
        $sid = $a.SecurityIdentifier.Value
        if ("$($a.AceQualifier)" -ne 'AccessAllowed') { return @{ Ok = $false; Reason = "ACE is not an allow: $($a.AceQualifier) $sid" } }
        if ("$($a.AceType)" -ne 'AccessAllowed') { return @{ Ok = $false; Reason = "ACE type is $($a.AceType) (callback/object ACEs are refused): $sid" } }
        if ([int]$a.AceFlags -ne 0) { return @{ Ok = $false; Reason = "ACE has flags $([int]$a.AceFlags) (inherit-only/inherit flags are refused): $sid" } }
        if ($allowed -notcontains $sid) { return @{ Ok = $false; Reason = "unexpected principal: $sid (mask $([int]$a.AccessMask))" } }
        if ([int]$a.AccessMask -eq 2032127 -and [int]$a.AceFlags -eq 0) { $haveFull += $sid }
    }
    $lack = @($allowed | Where-Object { $haveFull -notcontains $_ })
    if ($lack.Count -gt 0) { return @{ Ok = $false; Reason = "no full-control ACE for: $($lack -join ', ')" } }
    return @{ Ok = $true; Reason = 'only hasna, Administrators, SYSTEM' }
}
function Test-KillTaskOwner([string]$Sddl, [string]$HasnaSid) {
    # the OWNER of an object keeps implicit WRITE_DAC: the task must be owned by hasna, Administrators or SYSTEM, never by an ULTRON account
    try { $sd = New-Object Security.AccessControl.RawSecurityDescriptor($Sddl) } catch { return @{ Ok = $false; Reason = 'SDDL does not parse' } }
    if ($null -eq $sd.Owner) { return @{ Ok = $false; Reason = 'no owner in the descriptor (was it read with OWNER information?)' } }
    $o = $sd.Owner.Value
    if (@($HasnaSid, 'S-1-5-32-544', 'S-1-5-18') -contains $o) { return @{ Ok = $true; Reason = "owner $o" } }
    return @{ Ok = $false; Reason = "task owner is $o (must be hasna, Administrators or SYSTEM)" }
}
# ---- copies of Test-KillSwitchXml / Test-KillSwitchSddl / Test-KillSwitchOwner from kill-task-harden.ps1 (test30 checks they are identical) ----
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
# ---- end of shared functions -------------------------------------------------------------------------------------------

function Format-VerifySummary { return "Summary: $($script:pass) passed, $($script:fail) failed, $($script:info) info." }

function Write-TaskAndNotRunResults([string]$H, [string]$TaskName = 'ULTRON\KillSwitch') {
    $parts = $TaskName.Split('\')
    if (Test-TaskExists $TaskName) {
        $qx = Invoke-Native 'C:\Windows\System32\schtasks.exe' @('/query', '/tn', $TaskName, '/xml')
        $xc = Test-KillSwitchXml $qx.Output $H
        $tsd = ''
        try { $svc = New-Object -ComObject Schedule.Service; $svc.Connect(); $tsd = [string]$svc.GetFolder('\' + $parts[0]).GetTask($parts[1]).GetSecurityDescriptor(5) } catch { $tsd = '' }
        $sdc = Test-KillSwitchSddl $tsd $H; $ownc = Test-KillSwitchOwner $tsd $H; $hint = ' (fix: owner runs scripts\kill-task-harden.ps1, DL-087)'
        if ($sdc.Ok) { Write-Result 'PASS' 'v5-task-sd' "task SD: $($sdc.Reason) (ultron-agent and ultron-broker cannot read or run it; unelevated hasna cannot change it)" } else { Write-Result 'FAIL' 'v5-task-sd' "task SD: $($sdc.Reason) [$tsd]$hint" }
        if ($ownc.Ok) { Write-Result 'PASS' 'v5-task-owner' "task $($ownc.Reason) (an ULTRON account would keep implicit WRITE_DAC)" } else { Write-Result 'FAIL' 'v5-task-owner' "$($ownc.Reason) [$tsd]$hint" }
        if ($xc.Ok) { Write-Result 'PASS' 'v5-task' 'task exists and matches the hardened design exactly (no trigger, one action running the admin-only copy, HighestAvailable, InteractiveToken, hasna SID, PT1M)' } else { Write-Result 'FAIL' 'v5-task' "$($xc.Reason)$hint" }
    } else { Write-Result 'INFO' 'v5-task' "task $TaskName does not exist yet (created by stage4-kill-task.ps1)" }
    foreach ($c2 in '05-ACL-1', '05-ACL-2', '05-ACL-3', '05-ACL-4', '05-ACL-5') { Write-Result 'INFO' "$c2" 'NOT RUN: owner-run part with -Credential launches / real broker is not built yet' }
}

function Get-AceList([string]$Path) {
    $sd = New-Object Security.AccessControl.RawSecurityDescriptor((Get-Acl -LiteralPath $Path).GetSecurityDescriptorSddlForm('Access'))
    $o = @()
    if ($null -ne $sd.DiscretionaryAcl) {
        foreach ($a in $sd.DiscretionaryAcl) { if ($a -is [Security.AccessControl.CommonAce]) { $o += [pscustomobject]@{ Sid = $a.SecurityIdentifier.Value; Type = "$($a.AceQualifier)"; Mask = [int64][BitConverter]::ToUInt32([BitConverter]::GetBytes([int32]$a.AccessMask), 0) } } }
    }
    return $o
}

# ---- main -----------------------------------------------------------------------------------------------------------------
if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir | Out-Null }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
Start-Transcript -Path (Join-Path $LogDir "stage4-kill-verify-$stamp.transcript.log") | Out-Null
$exit = 1; $reached = $false
try {
    Write-Host "ULTRON Stage 4 verify, part A (stamp $stamp)"
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Stop-Script 'not elevated' }
    if ($id.Name -notmatch '\\hasna$') { Stop-Script "user is $($id.Name), not hasna" }
    $H = $id.User.Value
    $A = (New-Object Security.Principal.NTAccount("$env:COMPUTERNAME\ultron-agent")).Translate([Security.Principal.SecurityIdentifier]).Value
    $B = (New-Object Security.Principal.NTAccount("$env:COMPUTERNAME\ultron-broker")).Translate([Security.Principal.SecurityIdentifier]).Value
    if ((Read-Host 'Type YES (capitals) to run the READ-ONLY checks') -cne 'YES') { Stop-Script 'not confirmed' }

    $t = Test-KillAclSddl ((Get-Acl -LiteralPath $ScriptsDir).GetSecurityDescriptorSddlForm('Access')) $H
    if ($t.Ok) { Write-Result 'PASS' 'v1-scripts-acl' 'scripts\ DACL is exactly hasna, Administrators, SYSTEM (protected)' } else { Write-Result 'FAIL' 'v1-scripts-acl' $t.Reason }

    $badKids = @()
    $okOwn = @($H, 'S-1-5-32-544', 'S-1-5-18')
    $os = (Get-Acl -LiteralPath $ScriptsDir).GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($okOwn -notcontains $os) { $badKids += "OWNER of scripts\ is $os" }
    foreach ($f in Get-ChildItem -LiteralPath $ScriptsDir -Recurse -Force) {
        $x = @(Get-AceList $f.FullName | Where-Object { @($H, 'S-1-5-32-544', 'S-1-5-18') -notcontains $_.Sid })
        if ($x.Count -gt 0) { $badKids += $f.FullName }
        $oc = (Get-Acl -LiteralPath $f.FullName).GetOwner([Security.Principal.SecurityIdentifier]).Value
        if ($okOwn -notcontains $oc) { $badKids += "OWNER of $($f.FullName) is $oc" }
    }
    if ($badKids.Count -eq 0) { Write-Result 'PASS' 'v2-children-acl' 'scripts\ and every child: only hasna, Administrators, SYSTEM in the DACL, and owned by one of them' } else { Write-Result 'FAIL' 'v2-children-acl' ($badKids -join '; ') }
    $kp = "$ScriptsDir\kill.ps1"
    if (Test-Path -LiteralPath $kp) {
        $kh = (Get-FileHash -LiteralPath $kp -Algorithm SHA256).Hash
        if ($kh -ceq $ExpectedKillSha256) { Write-Result 'PASS' 'v2-kill-sha256' "kill.ps1 equals the pinned hash $kh" } else { Write-Result 'FAIL' 'v2-kill-sha256' "kill.ps1 hash $kh differs from the pinned $ExpectedKillSha256 (was it edited? do not create the task)" }
    } else { Write-Result 'FAIL' 'v2-kill-sha256' 'kill.ps1 missing' }

    $delBits = 0x10000 -bor 0x40
    foreach ($p in 'D:\ULTRON', 'D:\') {
        $aces = @(Get-AceList $p)
        $bad = @($aces | Where-Object { @($A, $B) -contains $_.Sid -and $_.Type -eq 'AccessAllowed' -and (($_.Mask -band $delBits) -ne 0 -or ($_.Mask -band 0x10000000) -ne 0) })
        if ($bad.Count -eq 0) { Write-Result 'PASS' "v3-no-delete-$p" "agent/broker have no allow ACE with DELETE, DELETE_CHILD or GENERIC_ALL on $p" } else { Write-Result 'FAIL' "v3-no-delete-$p" "$($bad.Count) offending ACE(s)" }
    }
    $dacl = @(Get-AceList 'D:\')
    foreach ($pair in @(@('agent', $A), @('broker', $B))) {
        $d = @($dacl | Where-Object { $_.Sid -eq $pair[1] -and $_.Type -eq 'AccessDenied' })
        if ($d.Count -gt 0) { Write-Result 'PASS' "v3-deny-$($pair[0])" "deny ACE for $($pair[0]) on D:\ present" } else { Write-Result 'FAIL' "v3-deny-$($pair[0])" "no deny ACE for $($pair[0]) on D:\" }
    }

    $k = @(Get-AceList $KillDir)
    $ka = @($k | Where-Object { $_.Sid -eq $A -and $_.Type -eq 'AccessAllowed' })
    if ($ka.Count -eq 0) { Write-Result 'PASS' 'v4-kill-agent' 'runtime\kill: no allow ACE for ultron-agent' } else { Write-Result 'FAIL' 'v4-kill-agent' 'agent has an allow ACE on runtime\kill' }
    $writeBits = 0x000D0156 -bor 0x50000000
    $kb = @($k | Where-Object { $_.Sid -eq $B -and $_.Type -eq 'AccessAllowed' -and ($_.Mask -band $writeBits) -ne 0 })
    if ($kb.Count -eq 0) { Write-Result 'PASS' 'v4-kill-broker' 'runtime\kill: broker has no write bits' } else { Write-Result 'FAIL' 'v4-kill-broker' 'broker can write on runtime\kill' }
    Write-Result 'INFO' 'v4-kill-dacl' ((Get-Acl -LiteralPath $KillDir).GetSecurityDescriptorSddlForm('Access'))

    Write-TaskAndNotRunResults $H
    $reached = $true
    if ($reached -and $script:fail -eq 0) { $exit = 0 }
} catch {
    Write-Host "$_" -ForegroundColor Red
} finally {
    Write-Host ''
    Write-Host "S4 KILL VERIFY PART A: $(if (-not $reached) { 'INCOMPLETE: the run stopped early (see the error above), this is NOT a pass' } elseif ($script:fail -eq 0) { 'no failures' } else { 'FAILURES' }). THIS IS NOT THE STAGE 4 PASS: 05-ACL-1..5 NOT RUN."
    Write-Host "$(Format-VerifySummary) (Part A only: 05-ACL-1..5 NOT RUN)"
    Stop-Transcript | Out-Null
}
exit $exit
