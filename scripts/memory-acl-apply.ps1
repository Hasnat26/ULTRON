#Requires -Version 5.1
#Requires -PSEdition Desktop
<#
ULTRON M-E memory folders: ACL apply and verify (charter v1.3, memory slice 3; modelled on s5-state-apply.ps1). Owner-run, ELEVATED. Written 2026-12-19, NOT RUN.
Does ONLY this (without -VerifyOnly):
   1. pre-checks: elevated; user is hasna; ultron-agent and ultron-broker exist; D:\ULTRON\runtime and D:\ULTRON\runtime\approvals exist;
      D:\ULTRON\runtime\memory and D:\ULTRON\runtime\approvals\memory do NOT exist yet (if either exists: nothing is changed)
   2. asks YES, then creates the two folders and sets a PROTECTED ACL on each (inheritance off):
      runtime\memory            (the broker writes it, the agent can only read it)
         allow hasna, Administrators, SYSTEM   full control (inherits)
         allow ultron-broker                   Modify 0x1301bf (inherits; has DELETE, no WRITE_DAC, no WRITE_OWNER, no DELETE_CHILD)
         allow ultron-agent                    read and execute 0x1200a9 (inherits): read-only, cannot create, write, delete or change anything
         allow OWNER RIGHTS (S-1-3-4)          0x1301bf, inherit-only, to files AND subfolders such as pending\ (stops the broker getting implicit WRITE_DAC on files it creates)
      runtime\approvals\memory  (only the OWNER writes it: this is the approval channel the broker trusts)
         deny  ultron-agent                    full control (inherits): no read, no write, no listing
         allow hasna, Administrators, SYSTEM   full control (inherits)
         allow ultron-broker                   read and execute 0x1200a9 (inherits): the broker can READ approvals, never write or delete them
   3. reads both ACLs and owners back and checks them against the exact expectation (owner hasna or Administrators)
With -VerifyOnly: steps 1 (partly) and 3 only; changes nothing.
Changes nothing else: no file inside the folders, no other folder, no account, no task, no firewall rule. Never asks for a password.
Undo: scripts\memory-acl-rollback.ps1 (removes each folder only while it is empty).
Not proven by this script: that the live accounts are really refused (a probe as ultron-agent needs its password; use the s5-state-verify.ps1 pattern if wanted).
The exact SDDL read-back is the evidence here.
How to run (owner only), from an unelevated prompt:
  Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-NoExit','-File','D:\ULTRON\scripts\memory-acl-apply.ps1'
  (add ,'-VerifyOnly' after the file name to only check)
#>
param([switch]$VerifyOnly)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Repo       = 'D:\ULTRON'
$LogDir     = Join-Path $Repo 'logs'
$MemDir     = Join-Path $Repo 'runtime\memory'
$ApprDir    = Join-Path $Repo 'runtime\approvals\memory'

function Write-Action([string]$Text) { Write-Host "ACTION: $Text" -ForegroundColor Cyan }
function Write-Check([string]$Text)  { Write-Host "CHECK:  $Text" }
function Stop-Script([string]$Text)  { throw "STOPPED: $Text" }

# ---- pure functions -------------------------------------------------------------------------------------------------------------------
# FA = 0x1f01ff. Modify = 0x1301bf. Read+execute = 0x1200a9.
function Get-MemorySddl([string]$HasnaSid, [string]$AgentSid, [string]$BrokerSid) {
    return "D:PAI(A;OICI;0x1f01ff;;;$HasnaSid)(A;OICI;0x1f01ff;;;S-1-5-32-544)(A;OICI;0x1f01ff;;;S-1-5-18)(A;OICI;0x1301bf;;;$BrokerSid)(A;OICI;0x1200a9;;;$AgentSid)(A;OICIIO;0x1301bf;;;S-1-3-4)"
}
function Get-ApprovalsSddl([string]$HasnaSid, [string]$AgentSid, [string]$BrokerSid) {
    return "D:PAI(D;OICI;0x1f01ff;;;$AgentSid)(A;OICI;0x1f01ff;;;$HasnaSid)(A;OICI;0x1f01ff;;;S-1-5-32-544)(A;OICI;0x1f01ff;;;S-1-5-18)(A;OICI;0x1200a9;;;$BrokerSid)"
}
# Exact comparison: protected DACL, only standard allow/deny ACEs, exactly the wanted (type|sid|mask|flags) list, deny ACEs first.
function Test-AclSddlExact([string]$Sddl, [string[]]$Want) {
    try { $sd = New-Object Security.AccessControl.RawSecurityDescriptor($Sddl) } catch { return @{ Ok = $false; Reason = 'SDDL does not parse' } }
    if ($null -eq $sd.DiscretionaryAcl) { return @{ Ok = $false; Reason = 'no DACL' } }
    if (([int]$sd.ControlFlags -band [int][Security.AccessControl.ControlFlags]::DiscretionaryAclProtected) -eq 0) { return @{ Ok = $false; Reason = 'DACL is not protected (inheritance on)' } }
    $got = @(); $seenAllow = $false
    foreach ($ace in $sd.DiscretionaryAcl) {
        if (-not ($ace -is [Security.AccessControl.CommonAce])) { return @{ Ok = $false; Reason = 'non-standard ACE' } }
        $t = "$($ace.AceType)"
        if ($t -ceq 'AccessDenied') { $q = 'D'; if ($seenAllow) { return @{ Ok = $false; Reason = 'a deny ACE comes after an allow ACE (non-canonical order)' } } }
        elseif ($t -ceq 'AccessAllowed') { $q = 'A'; $seenAllow = $true }
        else { return @{ Ok = $false; Reason = "ACE type is $t (callback/object ACEs are refused)" } }
        $got += "$q|$($ace.SecurityIdentifier.Value)|$([int]$ace.AccessMask)|$([int]$ace.AceFlags)"
    }
    $extra = @($got | Where-Object { $Want -notcontains $_ }); $lack = @($Want | Where-Object { $got -notcontains $_ })
    if ($extra.Count -gt 0) { return @{ Ok = $false; Reason = "unexpected ACE(s): $($extra -join ', ')" } }
    if ($lack.Count -gt 0) { return @{ Ok = $false; Reason = "missing ACE(s): $($lack -join ', ')" } }
    if ($got.Count -ne $Want.Count) { return @{ Ok = $false; Reason = 'duplicate ACE' } }
    return @{ Ok = $true; Reason = 'exact' }
}
function Get-MemoryWant([string]$H, [string]$A, [string]$B) {
    return @("A|$H|2032127|3", 'A|S-1-5-32-544|2032127|3', 'A|S-1-5-18|2032127|3', "A|$B|1245631|3", "A|$A|1179817|3", 'A|S-1-3-4|1245631|11')
}
function Get-ApprovalsWant([string]$H, [string]$A, [string]$B) {
    return @("D|$A|2032127|3", "A|$H|2032127|3", 'A|S-1-5-32-544|2032127|3', 'A|S-1-5-18|2032127|3', "A|$B|1179817|3")
}
function Test-Owner([string]$OwnerSid, [string]$HasnaSid) {
    if (-not $OwnerSid) { return @{ Ok = $false; Reason = 'owner could not be read' } }
    if ($OwnerSid -ceq $HasnaSid -or $OwnerSid -ceq 'S-1-5-32-544') { return @{ Ok = $true; Reason = "owner $OwnerSid (hasna or Administrators)" } }
    return @{ Ok = $false; Reason = "owner is $OwnerSid, not hasna or Administrators" }
}
function Test-ApplyPreflight($F) {
    if (-not $F.Elevated) { return @{ Ok = $false; Reason = 'not elevated' } }
    if ("$($F.UserName)" -notmatch '\\hasna$') { return @{ Ok = $false; Reason = "user is $($F.UserName), not hasna" } }
    if (-not "$($F.AgentSid)") { return @{ Ok = $false; Reason = 'ultron-agent does not exist' } }
    if (-not "$($F.BrokerSid)") { return @{ Ok = $false; Reason = 'ultron-broker does not exist' } }
    if (-not $F.ApprovalsParentExists) { return @{ Ok = $false; Reason = 'D:\ULTRON\runtime\approvals does not exist' } }
    if ($F.MemExists -or $F.ApprExists) { return @{ Ok = $false; Reason = 'runtime\memory or runtime\approvals\memory already exists: nothing was changed. Use -VerifyOnly to check them or memory-acl-rollback.ps1 to remove empty ones' } }
    return @{ Ok = $true; Reason = '' }
}
function Test-VerifyPreflight($F) {
    if (-not $F.Elevated) { return @{ Ok = $false; Reason = 'not elevated' } }
    if ("$($F.UserName)" -notmatch '\\hasna$') { return @{ Ok = $false; Reason = "user is $($F.UserName), not hasna" } }
    if (-not "$($F.AgentSid)" -or -not "$($F.BrokerSid)") { return @{ Ok = $false; Reason = 'ultron-agent or ultron-broker does not exist' } }
    if (-not $F.MemExists -or -not $F.ApprExists) { return @{ Ok = $false; Reason = 'a memory folder does not exist (run without -VerifyOnly first)' } }
    return @{ Ok = $true; Reason = '' }
}
function Set-FolderAcl([string]$Path, [string]$Sddl) {
    $ds = New-Object Security.AccessControl.DirectorySecurity
    $ds.SetSecurityDescriptorSddlForm($Sddl, 'Access')
    (New-Object IO.DirectoryInfo($Path)).SetAccessControl($ds)
}
function Read-FolderAcl([string]$Path) {
    $acl = Get-Acl -LiteralPath $Path
    $own = ''; try { $own = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value } catch { }
    return @{ Sddl = $acl.GetSecurityDescriptorSddlForm('Access'); Owner = $own }
}
# ---- end of pure functions ------------------------------------------------------------------------------------------------------------------

if ($MyInvocation.InvocationName -eq '.') { return }   # dot-sourced by an offline test: functions only
if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir | Out-Null }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$transcript = Join-Path $LogDir "memory-acl-$stamp.transcript.log"
Start-Transcript -Path $transcript | Out-Null
$summary = 'MEMORY ACL RESULT: not reached (see the error above).'; $exit = 1
try {
    Write-Host "ULTRON memory folders ACL (stamp $stamp)$(if ($VerifyOnly) { ' VERIFY ONLY' })"
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $H = $id.User.Value
    $agent = Get-LocalUser -Name 'ultron-agent' -ErrorAction SilentlyContinue; $broker = Get-LocalUser -Name 'ultron-broker' -ErrorAction SilentlyContinue
    $A = ''; if ($agent) { $A = $agent.SID.Value }; $B = ''; if ($broker) { $B = $broker.SID.Value }
    Write-Check "OWNER IDENTITY $($id.Name) $H; ultron-agent $A; ultron-broker $B"
    $facts = @{ Elevated = ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator); UserName = $id.Name; AgentSid = $A; BrokerSid = $B
                ApprovalsParentExists = (Test-Path -LiteralPath (Join-Path $Repo 'runtime\approvals') -PathType Container)
                MemExists = (Test-Path -LiteralPath $MemDir); ApprExists = (Test-Path -LiteralPath $ApprDir) }
    $memSddl = Get-MemorySddl $H $A $B; $apprSddl = Get-ApprovalsSddl $H $A $B
    if (-not $VerifyOnly) {
        $pre = Test-ApplyPreflight $facts
        if (-not $pre.Ok) { Stop-Script $pre.Reason }
        Write-Host 'Plan: create the two folders below and set exactly these protected ACLs. Nothing else is changed.'
        Write-Host "  $MemDir"; Write-Host "    SDDL: $memSddl"
        Write-Host '    allow hasna/Administrators/SYSTEM full; allow ultron-broker Modify; allow ultron-agent READ ONLY; OWNER RIGHTS Modify inherit-only'
        Write-Host "  $ApprDir"; Write-Host "    SDDL: $apprSddl"
        Write-Host '    deny ultron-agent everything; allow hasna/Administrators/SYSTEM full; allow ultron-broker READ ONLY (it can never write or delete an approval)'
        if ((Read-Host 'Type YES (capitals) to create both folders and set their ACLs') -cne 'YES') { Stop-Script 'not confirmed; nothing changed' }
        Write-Action "create $MemDir and set its ACL";  $null = [IO.Directory]::CreateDirectory($MemDir);  Set-FolderAcl $MemDir $memSddl
        Write-Action "create $ApprDir and set its ACL"; $null = [IO.Directory]::CreateDirectory($ApprDir); Set-FolderAcl $ApprDir $apprSddl
    } else {
        $pre = Test-VerifyPreflight $facts
        if (-not $pre.Ok) { Stop-Script $pre.Reason }
    }
    $ok = $true
    foreach ($t in @(@{ N = 'runtime\memory'; P = $MemDir; W = (Get-MemoryWant $H $A $B) }, @{ N = 'runtime\approvals\memory'; P = $ApprDir; W = (Get-ApprovalsWant $H $A $B) })) {
        $r = Read-FolderAcl $t.P
        Write-Check "$($t.N) read-back DACL: $($r.Sddl)"; Write-Check "$($t.N) read-back owner: $($r.Owner)"
        $chk = Test-AclSddlExact $r.Sddl $t.W; $oc = Test-Owner $r.Owner $H
        Write-Check "$($t.N) ACL check: $($chk.Ok) ($($chk.Reason)); owner check: $($oc.Ok) ($($oc.Reason))"
        if (-not ($chk.Ok -and $oc.Ok)) { $ok = $false }
    }
    if ($ok) { $summary = 'MEMORY ACL RESULT: PASS (both folders have exactly the planned ACL). Not proven: live-account refusals (see the header).'; $exit = 0 }
    else { $summary = 'MEMORY ACL RESULT: FAIL (a read-back does not match: run memory-acl-rollback.ps1 if the folders are empty, then tell Claude)' }
} catch {
    Write-Host "$_" -ForegroundColor Red
} finally {
    Write-Host ''
    Write-Host $summary
    Stop-Transcript | Out-Null
    try { Write-Host "Transcript $transcript" } catch { }
}
exit $exit
