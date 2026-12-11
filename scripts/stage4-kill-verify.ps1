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
        $got += "$($ace.SecurityIdentifier.Value)|$([int]$ace.AccessMask)|$([int]$ace.AceFlags)"
    }
    $extra = @($got | Where-Object { $want -notcontains $_ }); $lack = @($want | Where-Object { $got -notcontains $_ })
    if ($extra.Count -gt 0) { return @{ Ok = $false; Reason = "unexpected ACE(s): $($extra -join ', ')" } }
    if ($lack.Count -gt 0) { return @{ Ok = $false; Reason = "missing ACE(s): $($lack -join ', ')" } }
    if ($got.Count -ne $want.Count) { return @{ Ok = $false; Reason = 'duplicate ACE' } }
    return @{ Ok = $true; Reason = 'exact' }
}
# ---- end of shared functions -------------------------------------------------------------------------------------------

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
$exit = 1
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
    foreach ($f in Get-ChildItem -LiteralPath $ScriptsDir -Recurse -Force) {
        $x = @(Get-AceList $f.FullName | Where-Object { @($H, 'S-1-5-32-544', 'S-1-5-18') -notcontains $_.Sid })
        if ($x.Count -gt 0) { $badKids += $f.FullName }
    }
    if ($badKids.Count -eq 0) { Write-Result 'PASS' 'v2-children-acl' 'every child of scripts\ lists only hasna, Administrators, SYSTEM' } else { Write-Result 'FAIL' 'v2-children-acl' ($badKids -join '; ') }
    $kp = "$ScriptsDir\kill.ps1"
    if (Test-Path -LiteralPath $kp) { Write-Result 'INFO' 'v2-kill-sha256' "$((Get-FileHash -LiteralPath $kp -Algorithm SHA256).Hash)" } else { Write-Result 'FAIL' 'v2-kill-sha256' 'kill.ps1 missing' }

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

    & $Schtasks /query /tn 'ULTRON\KillSwitch' *> $null
    if ($LASTEXITCODE -eq 0) {
        $q = (& $Schtasks /query /tn 'ULTRON\KillSwitch' /xml | Out-String)
        $ok = ($q -notmatch '<Triggers' -and $q -match 'HighestAvailable' -and $q.Contains('D:\ULTRON\scripts\kill.ps1'))
        if ($ok) { Write-Result 'PASS' 'v5-task' 'task exists: no trigger, HighestAvailable, runs scripts\kill.ps1' } else { Write-Result 'FAIL' 'v5-task' 'task exists but differs from the design' }
    } else { Write-Result 'INFO' 'v5-task' 'task ULTRON\KillSwitch does not exist yet (created by stage4-kill-task.ps1)' }

    foreach ($c in '05-ACL-1', '05-ACL-2', '05-ACL-3', '05-ACL-4', '05-ACL-5') { Write-Result 'INFO' "$c" 'NOT RUN: owner-run part with -Credential launches / real broker is not built yet' }
    if ($script:fail -eq 0) { $exit = 0 }
} catch {
    Write-Host "$_" -ForegroundColor Red
} finally {
    Write-Host ''
    Write-Host "Summary: $($script:pass) passed, $($script:fail) failed, $($script:info) info. (Part A only: 05-ACL-1..5 NOT RUN)"
    Stop-Transcript | Out-Null
}
exit $exit
