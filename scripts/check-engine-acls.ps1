#Requires -Version 5.1
<#
ULTRON engine ACL check (docs/architecture/isolation-options-v1.md, section 6.12 d/e). READ-ONLY.
No elevation, no passwords, no ACL change. Run as hasna:
  powershell -NoProfile -ExecutionPolicy Bypass -File D:\ULTRON\scripts\check-engine-acls.ps1

For every folder and file under (root included):
  D:\ULTRON\src                    -> ultron-agent AND ultron-broker
  D:\ULTRON\runtime\python-agent   -> ultron-agent
  D:\ULTRON\runtime\python-broker  -> ultron-broker
the DACL must contain an Allow ACE for the account that covers read+execute (0x1200A9), and no Deny ACE
for that account may come before it (the agent has an inherited Deny from the D:\ / D:\ULTRON deny; the
broker has none). Inherit-only ACEs are ignored (they do not apply to the object itself). A NULL DACL is
a failure. Any path whose ACL cannot be read, and any enumeration error, is a failure (fail closed).
Prints each failing path with its SDDL and the counts. Exit code 0 if clean, 1 otherwise.
Why: a file MOVED into these folders keeps its old ACL (stage 2 verify A16b, limitation L1).
#>
param([string]$Repo = 'D:\ULTRON')
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Pure function: classify one SDDL for one account SID. Returns @{ Ok = bool; Reason = string }.
function Test-EngineAclSddl([string]$Sddl, [string]$Sid) {
    $RX = [int64]0x1200A9
    $sd = New-Object Security.AccessControl.RawSecurityDescriptor($Sddl)
    if (-not $sd.DiscretionaryAcl) { return @{ Ok = $false; Reason = 'NULL DACL' } }
    $allowIdx = -1; $denyIdx = -1; $i = 0
    foreach ($ace in $sd.DiscretionaryAcl) {
        $i++
        if (-not ($ace -is [Security.AccessControl.CommonAce])) { continue }
        if (([int]$ace.AceFlags) -band ([int][Security.AccessControl.AceFlags]::InheritOnly)) { continue }
        if ($ace.SecurityIdentifier.Value -ne $Sid) { continue }
        $m = [int64][BitConverter]::ToUInt32([BitConverter]::GetBytes([int32]$ace.AccessMask), 0)
        # Map generic rights to file-specific rights.
        if ($m -band 0x10000000) { $m = $m -bor 0x1F01FF }   # GENERIC_ALL
        if ($m -band 0x80000000) { $m = $m -bor 0x120089 }   # GENERIC_READ
        if ($m -band 0x20000000) { $m = $m -bor 0x1200A0 }   # GENERIC_EXECUTE
        if ($ace.AceQualifier -eq [Security.AccessControl.AceQualifier]::AccessAllowed -and $allowIdx -lt 0 -and (($m -band $RX) -eq $RX)) { $allowIdx = $i }
        if ($ace.AceQualifier -eq [Security.AccessControl.AceQualifier]::AccessDenied -and $denyIdx -lt 0) { $denyIdx = $i }
    }
    if ($allowIdx -lt 0) { return @{ Ok = $false; Reason = 'no Allow covering read+execute' } }
    if ($denyIdx -ge 0 -and $denyIdx -lt $allowIdx) { return @{ Ok = $false; Reason = "Deny (ACE $denyIdx) before Allow (ACE $allowIdx)" } }
    return @{ Ok = $true; Reason = '' }
}

$agent  = Get-LocalUser -Name 'ultron-agent'  -ErrorAction SilentlyContinue
$broker = Get-LocalUser -Name 'ultron-broker' -ErrorAction SilentlyContinue
if (-not ($agent -and $broker)) { Write-Host 'FAIL: ultron-agent and/or ultron-broker do not exist'; exit 1 }
$roles = @(
    @{ Root = "$Repo\src";                   Accounts = @(@('ultron-agent', $agent.SID.Value), @('ultron-broker', $broker.SID.Value)) },
    @{ Root = "$Repo\runtime\python-agent";  Accounts = @(, @('ultron-agent', $agent.SID.Value)) },
    @{ Root = "$Repo\runtime\python-broker"; Accounts = @(, @('ultron-broker', $broker.SID.Value)) }
)
$bad = 0; $total = 0
Write-Host "ULTRON engine ACL check (read-only) $(Get-Date -Format s)"
foreach ($r in $roles) {
    $checked = 0; $failed = 0
    if (-not (Test-Path -LiteralPath $r.Root)) { Write-Host "FAIL: $($r.Root) does not exist"; $bad++; continue }
    $enumErr = $null
    $items = @(Get-Item -LiteralPath $r.Root -Force) + @(Get-ChildItem -LiteralPath $r.Root -Recurse -Force -ErrorAction SilentlyContinue -ErrorVariable enumErr)
    foreach ($e in @($enumErr)) { if ($e) { Write-Host "FAIL: enumeration error: $($e.TargetObject) :: $($e.Exception.Message)"; $failed++ } }
    foreach ($it in $items) {
        $checked++
        try { $sddl = (Get-Acl -LiteralPath $it.FullName).Sddl }
        catch { Write-Host "FAIL: $($it.FullName) :: ACL not readable: $($_.Exception.Message)"; $failed++; continue }
        foreach ($a in $r.Accounts) {
            $v = Test-EngineAclSddl $sddl $a[1]
            if (-not $v.Ok) { Write-Host "FAIL: $($it.FullName) [$($a[0])] $($v.Reason)"; Write-Host "      SDDL: $sddl"; $failed++ }
        }
    }
    Write-Host ("{0}: {1} items checked, {2} failures (accounts: {3})" -f $r.Root, $checked, $failed, (($r.Accounts | ForEach-Object { $_[0] }) -join ', '))
    $bad += $failed; $total += $checked
}
Write-Host "TOTAL: $total items checked, $bad failures"
if ($bad -gt 0) { Write-Host 'RESULT: NOT CLEAN (exit 1)'; exit 1 }
Write-Host 'RESULT: CLEAN (exit 0)'
exit 0
