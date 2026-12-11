#Requires -Version 5.1
#Requires -PSEdition Desktop
<#
ULTRON Stage 4 apply (docs/architecture/stage4-kill-design-v1.md). Elevated, owner only. Written 2026-12-11, NOT RUN.
Does ONLY this to D:\ULTRON\scripts:
   1. pre-checks: elevated; user is hasna; ultron-agent and ultron-broker exist; scripts\ and scripts\kill.ps1 exist
   2. saves the current ACL of scripts\ (and children): backups\stage4-<stamp>-scripts.acl (icacls /save /t /c)
   3. scripts\: protected DACL, hasna + Administrators + SYSTEM full control, nothing else (icacls /inheritance:r /grant:r),
      then resets the CHILDREN to inherit that (icacls scripts\* /reset /t /c); never resets scripts\ itself
   4. read-back: Test-KillAclSddl on scripts\; every child lists only those three SIDs
Does NOT create the task (stage4-kill-task.ps1), does not touch runtime\kill, firewall, accounts, any other folder. Never asks for a password.
Rollback: scripts\stage4-kill-rollback.ps1 -Stamp <the stamp printed here>.
How to run (owner only), from an unelevated prompt:
  Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-NoExit','-File','D:\ULTRON\scripts\stage4-kill-apply.ps1'
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Repo       = 'D:\ULTRON'
$LogDir     = Join-Path $Repo 'logs'
$BackupDir  = Join-Path $Repo 'backups'
$ScriptsDir = "$Repo\scripts"
$KillScript = "$ScriptsDir\kill.ps1"

function Write-Action([string]$Text) { Write-Host "ACTION: $Text" -ForegroundColor Cyan }
function Write-Check([string]$Text)  { Write-Host "CHECK:  $Text" }
function Stop-Script([string]$Text)  { throw "STOPPED: $Text" }

# ---- shared with stage4-kill-verify.ps1 (test23 checks the copies are identical) ---------------------------------------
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

# ---- shared with stage4-kill-rollback.ps1 (test23 checks the copies are identical) ---------------------------------------
# icacls /save writes UTF-16LE (first owner run 2026-12-11: ReadAllText decoded it as UTF-8 and the format check wrongly stopped).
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
function Test-AclSaveFile([string]$Path) {
    if (-not [IO.File]::Exists($Path)) { return @{ Ok = $false; Reason = 'file not found'; FirstLine = '' } }
    try { $t = Get-AclSaveText $Path } catch { return @{ Ok = $false; Reason = "cannot read: $($_.Exception.Message)"; FirstLine = '' } }
    $lines = @($t -split "`r?`n" | Where-Object { $_.Trim() -ne '' })
    $first = ''
    if ($lines.Count -gt 0) { $first = $lines[0].Trim() }
    if ($lines.Count -lt 2) { return @{ Ok = $false; Reason = "only $($lines.Count) non-empty line(s)"; FirstLine = $first } }
    if ($first -cne 'scripts') { return @{ Ok = $false; Reason = 'first line is not "scripts"'; FirstLine = $first } }
    $bad = @($lines | Where-Object { $_.Trim() -notmatch '^(scripts(\\|$)|D:)' })
    if ($bad.Count -gt 0) { return @{ Ok = $false; Reason = "$($bad.Count) foreign line(s), e.g. '$($bad[0].Trim())'"; FirstLine = $first } }
    return @{ Ok = $true; Reason = "$($lines.Count) lines"; FirstLine = $first }
}
# ---- end of shared functions -------------------------------------------------------------------------------------------

# ---- main -----------------------------------------------------------------------------------------------------------------
if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir | Out-Null }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
Start-Transcript -Path (Join-Path $LogDir "stage4-kill-apply-$stamp.transcript.log") | Out-Null
$summary = 'S4 KILL APPLY RESULT: not reached (see the error above).'; $exit = 1
try {
    Write-Host "ULTRON Stage 4 apply (stamp $stamp)"
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Stop-Script 'not elevated' }
    if ($id.Name -notmatch '\\hasna$') { Stop-Script "user is $($id.Name), not hasna" }
    $H = $id.User.Value
    foreach ($a in 'ultron-agent', 'ultron-broker') { if (-not (Get-LocalUser -Name $a -ErrorAction SilentlyContinue)) { Stop-Script "account $a missing" } }
    if (-not (Test-Path -LiteralPath $KillScript -PathType Leaf)) { Stop-Script "kill.ps1 missing: $KillScript" }
    Write-Host "Will do: save the ACL of $ScriptsDir, then make it hasna + Administrators + SYSTEM only (protected), reset children to inherit."
    Write-Host "Claude Code, git and the editor keep working (they run as hasna). The ULTRON accounts get nothing here."
    Write-Host "Current kill.ps1 SHA-256: $((Get-FileHash -LiteralPath $KillScript -Algorithm SHA256).Hash)"
    if ((Read-Host 'Type YES (capitals) to apply') -cne 'YES') { Stop-Script 'not confirmed; nothing changed' }
    if (-not (Test-Path $BackupDir)) { New-Item -ItemType Directory -Path $BackupDir | Out-Null }
    $acl = Join-Path $BackupDir "stage4-$stamp-scripts.acl"
    Write-Action "icacls $ScriptsDir /save $acl /t /c"
    & icacls.exe $ScriptsDir /save $acl /t /c | Out-Host
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $acl)) { Stop-Script 'ACL backup failed; nothing changed' }
    $chk = Test-AclSaveFile $acl
    if (-not $chk.Ok) { Stop-Script "backup file is not in the expected format ($($chk.Reason); first line '$($chk.FirstLine)'); nothing changed" }
    Write-Action "icacls $ScriptsDir /inheritance:r /grant:r hasna, Administrators, SYSTEM (full)"
    & icacls.exe $ScriptsDir /inheritance:r /grant:r "*${H}:(OI)(CI)F" '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' | Out-Host
    if ($LASTEXITCODE -ne 0) { Stop-Script "icacls grant failed; restore with stage4-kill-rollback.ps1 -Stamp $stamp" }
    Write-Action "icacls $ScriptsDir\* /reset /t /c (children only)"
    & icacls.exe "$ScriptsDir\*" /reset /t /c | Out-Host
    if ($LASTEXITCODE -ne 0) { Stop-Script "icacls reset of children failed; restore with stage4-kill-rollback.ps1 -Stamp $stamp" }
    $sddl = (Get-Acl -LiteralPath $ScriptsDir).GetSecurityDescriptorSddlForm('Access')
    $t = Test-KillAclSddl $sddl $H
    Write-Check "read-back scripts\ DACL: $sddl"
    Write-Check "exact expected DACL: $($t.Ok) ($($t.Reason))"
    $okKids = $true
    $ownSids = @($H, 'S-1-5-32-544', 'S-1-5-18')
    $oSelf = (Get-Acl -LiteralPath $ScriptsDir).GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($ownSids -notcontains $oSelf) { $okKids = $false; Write-Check "scripts\ OWNER is $oSelf (not hasna/Administrators/SYSTEM)" }
    foreach ($f in Get-ChildItem -LiteralPath $ScriptsDir -Recurse -Force) {
        $sids = @((Get-Acl -LiteralPath $f.FullName).Access | ForEach-Object { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } | Sort-Object -Unique)
        $bad = @($sids | Where-Object { $ownSids -notcontains $_ })
        $o = (Get-Acl -LiteralPath $f.FullName).GetOwner([Security.Principal.SecurityIdentifier]).Value
        if ($ownSids -notcontains $o) { $okKids = $false; Write-Check "CHILD $($f.FullName) OWNER is $o" }
        if ($bad.Count -gt 0) { $okKids = $false; Write-Check "CHILD $($f.FullName) has extra SIDs: $($bad -join ',')" }
    }
    Write-Check "every child lists only hasna, Administrators, SYSTEM: $okKids"
    Write-Host "Backup for rollback: $acl   (rollback command stamp: $stamp)"
    if ($t.Ok -and $okKids) { $summary = "S4 KILL APPLY RESULT: PASS (stamp $stamp)"; $exit = 0 } else { $summary = "S4 KILL APPLY RESULT: FAIL (stamp $stamp; roll back with stage4-kill-rollback.ps1 -Stamp $stamp)" }
} catch {
    Write-Host "$_" -ForegroundColor Red
} finally {
    Write-Host ''
    Write-Host $summary
    Stop-Transcript | Out-Null
}
exit $exit
