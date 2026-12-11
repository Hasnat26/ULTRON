#Requires -Version 5.1
#Requires -PSEdition Desktop
<#
ULTRON S5 state folder, apply (docs/architecture/s5-state-acl-plan-v1.md; DL-061/DL-062/DL-063). Owner-run, ELEVATED. Written 2026-12-11, NOT RUN.
Does ONLY this:
   1. pre-checks: elevated; user is hasna; ultron-agent and ultron-broker exist; D:\ULTRON\runtime exists; D:\ULTRON\runtime\state does NOT exist yet
   2. asks YES, creates the folder D:\ULTRON\runtime\state and sets its ACL right after (two calls; the empty folder briefly inherits the runtime ACL; inheritance off afterwards):
        deny   ultron-agent   full control (inherits to files and folders)
        allow  hasna, Administrators, SYSTEM   full control (inherits)
        allow  ultron-broker  Modify 0x1301bf (inherits; has DELETE, no WRITE_DAC, no WRITE_OWNER, no DELETE_CHILD)
        allow  OWNER RIGHTS (S-1-3-4)  0x1301bf, inherit-only (stops the broker getting implicit WRITE_DAC on files it creates)
   3. reads the ACL and the owner back and checks them against the exact expectation (owner hasna or Administrators)
Changes nothing else: no file inside the folder, no other folder, no account, no task, no firewall rule. Never asks for a password.
Undo: scripts\s5-state-rollback.ps1 (removes the folder only while it is empty).
SEC-06 stays OPEN until s5-state-verify.ps1 has passed (real broker start with audit_chain on, probes as both accounts, verifier PASS).
How to run (owner only), from an unelevated prompt:
  Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-NoExit','-File','D:\ULTRON\scripts\s5-state-apply.ps1'
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Repo       = 'D:\ULTRON'
$LogDir     = Join-Path $Repo 'logs'
$RuntimeDir = Join-Path $Repo 'runtime'
$StateDir   = Join-Path $Repo 'runtime\state'

function Write-Action([string]$Text) { Write-Host "ACTION: $Text" -ForegroundColor Cyan }
function Write-Check([string]$Text)  { Write-Host "CHECK:  $Text" }
function Stop-Script([string]$Text)  { throw "STOPPED: $Text" }

# ---- shared with s5-state-verify.ps1 (test26 checks the copies are identical) ----------------------------------------------------------
# FA = 0x1f01ff. Modify = 0x1301bf (SYNCHRONIZE, READ_CONTROL, DELETE, read/write/append data and attributes; no WRITE_DAC, WRITE_OWNER, DELETE_CHILD).
function Get-StateSddl([string]$HasnaSid, [string]$AgentSid, [string]$BrokerSid) {
    return "D:PAI(D;OICI;0x1f01ff;;;$AgentSid)(A;OICI;0x1f01ff;;;$HasnaSid)(A;OICI;0x1f01ff;;;S-1-5-32-544)(A;OICI;0x1f01ff;;;S-1-5-18)(A;OICI;0x1301bf;;;$BrokerSid)(A;OIIO;0x1301bf;;;S-1-3-4)"
}
function Test-StateAclSddl([string]$Sddl, [string]$HasnaSid, [string]$AgentSid, [string]$BrokerSid) {
    try { $sd = New-Object Security.AccessControl.RawSecurityDescriptor($Sddl) } catch { return @{ Ok = $false; Reason = 'SDDL does not parse' } }
    if ($null -eq $sd.DiscretionaryAcl) { return @{ Ok = $false; Reason = 'no DACL' } }
    if (([int]$sd.ControlFlags -band [int][Security.AccessControl.ControlFlags]::DiscretionaryAclProtected) -eq 0) { return @{ Ok = $false; Reason = 'DACL is not protected (inheritance on)' } }
    $want = @("D|$AgentSid|2032127|3", "A|$HasnaSid|2032127|3", 'A|S-1-5-32-544|2032127|3', 'A|S-1-5-18|2032127|3', "A|$BrokerSid|1245631|3", 'A|S-1-3-4|1245631|9')
    $got = @(); $seenAllow = $false
    foreach ($ace in $sd.DiscretionaryAcl) {
        if (-not ($ace -is [Security.AccessControl.CommonAce])) { return @{ Ok = $false; Reason = 'non-standard ACE' } }
        $t = "$($ace.AceType)"
        if ($t -ceq 'AccessDenied') { $q = 'D'; if ($seenAllow) { return @{ Ok = $false; Reason = 'a deny ACE comes after an allow ACE (non-canonical order)' } } }
        elseif ($t -ceq 'AccessAllowed') { $q = 'A'; $seenAllow = $true }
        else { return @{ Ok = $false; Reason = "ACE type is $t (callback/object ACEs are refused)" } }
        $got += "$q|$($ace.SecurityIdentifier.Value)|$([int]$ace.AccessMask)|$([int]$ace.AceFlags)"
    }
    $extra = @($got | Where-Object { $want -notcontains $_ }); $lack = @($want | Where-Object { $got -notcontains $_ })
    if ($extra.Count -gt 0) { return @{ Ok = $false; Reason = "unexpected ACE(s): $($extra -join ', ')" } }
    if ($lack.Count -gt 0) { return @{ Ok = $false; Reason = "missing ACE(s): $($lack -join ', ')" } }
    if ($got.Count -ne $want.Count) { return @{ Ok = $false; Reason = 'duplicate ACE' } }
    return @{ Ok = $true; Reason = 'exact' }
}
function Test-StateOwner([string]$OwnerSid, [string]$HasnaSid) {
    if (-not $OwnerSid) { return @{ Ok = $false; Reason = 'owner could not be read' } }
    if ($OwnerSid -ceq $HasnaSid -or $OwnerSid -ceq 'S-1-5-32-544') { return @{ Ok = $true; Reason = "owner $OwnerSid (hasna or Administrators)" } }
    return @{ Ok = $false; Reason = "owner is $OwnerSid, not hasna or Administrators" }
}
# ---- end of shared functions -------------------------------------------------------------------------------------------------------------

# ---- pure functions (tests\scripts-offline\test26-s5-state-offline.ps1) ----------------------------------------------------------------
function Test-ApplyPreflight($F) {
    if (-not $F.Elevated) { return @{ Ok = $false; Reason = 'not elevated' } }
    if ("$($F.UserName)" -notmatch '\\hasna$') { return @{ Ok = $false; Reason = "user is $($F.UserName), not hasna" } }
    if (-not "$($F.AgentSid)") { return @{ Ok = $false; Reason = 'ultron-agent does not exist' } }
    if (-not "$($F.BrokerSid)") { return @{ Ok = $false; Reason = 'ultron-broker does not exist' } }
    if (-not $F.RuntimeExists) { return @{ Ok = $false; Reason = 'D:\ULTRON\runtime does not exist' } }
    if ($F.StateExists) { return @{ Ok = $false; Reason = 'D:\ULTRON\runtime\state already exists: nothing was changed. Use s5-state-verify.ps1 to check it or s5-state-rollback.ps1 to remove an empty one' } }
    return @{ Ok = $true; Reason = '' }
}
# ---- end of pure functions ----------------------------------------------------------------------------------------------------------------

# ---- main -----------------------------------------------------------------------------------------------------------------------------------
if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir | Out-Null }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$transcript = Join-Path $LogDir "s5state-apply-$stamp.transcript.log"
Start-Transcript -Path $transcript | Out-Null
$summary = 'S5 STATE APPLY RESULT: not reached (see the error above).'; $exit = 1
try {
    Write-Host "ULTRON S5 state folder apply (stamp $stamp)"
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Stop-Script 'not elevated' }
    if ($id.Name -notmatch '\\hasna$') { Stop-Script "user is $($id.Name), not hasna" }
    $H = $id.User.Value
    $agent = Get-LocalUser -Name 'ultron-agent' -ErrorAction SilentlyContinue; $broker = Get-LocalUser -Name 'ultron-broker' -ErrorAction SilentlyContinue
    $aSid = ''; if ($agent) { $aSid = $agent.SID.Value }; $bSid = ''; if ($broker) { $bSid = $broker.SID.Value }
    Write-Check "OWNER IDENTITY $($id.Name) $H; ultron-agent $aSid; ultron-broker $bSid"
    $facts = @{ Elevated = $true; UserName = $id.Name; AgentSid = $aSid; BrokerSid = $bSid; RuntimeExists = (Test-Path -LiteralPath $RuntimeDir -PathType Container); StateExists = (Test-Path -LiteralPath $StateDir) }
    $pre = Test-ApplyPreflight $facts
    if (-not $pre.Ok) { Stop-Script $pre.Reason }
    $sddl = Get-StateSddl $H $aSid $bSid
    Write-Host 'Plan: create the folder below and set exactly this ACL (inheritance off). Nothing else is changed.'
    Write-Host "  folder: $StateDir"
    Write-Host "  SDDL:   $sddl"
    Write-Host '  deny ultron-agent full control; allow hasna, Administrators, SYSTEM full control; allow ultron-broker Modify (no WRITE_DAC/WRITE_OWNER/DELETE_CHILD); OWNER RIGHTS Modify, inherit-only'
    if ((Read-Host 'Type YES (capitals) to create runtime\state and set its ACL') -cne 'YES') { Stop-Script 'not confirmed; nothing changed' }
    Write-Action "create $StateDir"
    $null = [IO.Directory]::CreateDirectory($StateDir)
    Write-Action "set the ACL of $StateDir (protected DACL)"
    $ds = New-Object Security.AccessControl.DirectorySecurity
    $ds.SetSecurityDescriptorSddlForm($sddl, 'Access')
    (New-Object IO.DirectoryInfo($StateDir)).SetAccessControl($ds)
    $acl = Get-Acl -LiteralPath $StateDir
    $now = $acl.GetSecurityDescriptorSddlForm('Access')
    $own = ''; try { $own = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value } catch { }
    Write-Check "read-back DACL: $now"
    Write-Check "read-back owner: $own"
    $chk = Test-StateAclSddl $now $H $aSid $bSid
    $oc = Test-StateOwner $own $H
    Write-Check "ACL check: $($chk.Ok) ($($chk.Reason)); owner check: $($oc.Ok) ($($oc.Reason))"
    if ($chk.Ok -and $oc.Ok) { $summary = 'S5 STATE APPLY RESULT: PASS (runtime\state exists with the planned ACL; SEC-06 stays OPEN until s5-state-verify.ps1 passes)'; $exit = 0 }
    else { $summary = 'S5 STATE APPLY RESULT: FAIL (the read-back does not match; the folder is empty: run s5-state-rollback.ps1, then tell Claude)' }
} catch {
    Write-Host "$_" -ForegroundColor Red
} finally {
    Write-Host ''
    Write-Host $summary
    Stop-Transcript | Out-Null
    try { Write-Host "Transcript $transcript" } catch { }
}
exit $exit
