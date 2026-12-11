#Requires -Version 5.1
#Requires -PSEdition Desktop
<#
ULTRON S5.6 logon diagnostic (why does s56-batch-apply.ps1 fail: -LogonType Password 0x8007052E, -LogonType S4U 0x80070005). Owner-run, ELEVATED. Written 2026-12-11, NOT RUN.
CHANGES NOTHING: no account, password, right, policy, registry value or task is changed; no task is created. It only
   1. reads facts (before the YES): ultron-broker flags (Get-LocalUser, net user), lockout threshold and the bad-password count (ADSI WinNT provider, UNVERIFIED on build 26300),
      user rights exported with `secedit /export /areas USER_RIGHTS` to logs\s56-diag-<stamp>-rights.inf (no secrets in it): SeBatchLogonRight, SeDenyBatchLogonRight,
      SeInteractiveLogonRight, SeDenyInteractiveLogonRight, SeDenyNetworkLogonRight; the policy HKLM\SYSTEM\CurrentControlSet\Control\Lsa\LimitBlankPasswordUse
   2. after YES and Get-Credential (type the ultron-broker password; the same one that works for Start-Process -Credential): calls advapi32 LogonUserW ONCE per logon type, in this order:
      INTERACTIVE (2); only if that succeeds BATCH (4) and NETWORK (3). A failed INTERACTIVE stops the run (one wrong password costs ONE bad attempt, not three).
      Lockout guard: no call is made if the account is locked, if the threshold or the bad-password count cannot be read (pass -BadCountOverride <n> if ADSI cannot read it), or if fewer than 4 attempts are left.
      Only the Win32 error number and its name are printed: never the password, the token or the user/password pair. The password never becomes a managed string; the token handle is closed.
   3. prints a verdict and what you should change yourself. The verdict never advises relaxing a policy, adding to Administrators or removing a deny entry.
Output: "S56 DIAG ..." lines, then "S56 DIAG VERDICT: <code> - <text>" and "OWNER ACTION: ...". Transcript in logs\ (whether Get-Credential input stays out of a transcript is UNVERIFIED: read it before sharing).
How to run (owner only), from an unelevated prompt:
  Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-NoExit','-File','D:\ULTRON\scripts\s56-logon-diag.ps1'
#>
param([int]$BadCountOverride = -1)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Repo   = 'D:\ULTRON'
$LogDir = Join-Path $Repo 'logs'

function Write-Check([string]$Text) { Write-Host "CHECK:  $Text" }
function Stop-Script([string]$Text) { throw "STOPPED: $Text" }

# ---- the only P/Invoke: a constant C# source, two externs (test29 checks this) -------------------------------------------------------------
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Security;
public static class S56Logon {
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool LogonUserW(string user, string domain, IntPtr password, int logonType, int provider, out IntPtr token);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool CloseHandle(IntPtr h);
    public static int Try(string user, string domain, SecureString pw, int logonType) {
        IntPtr pwPtr = IntPtr.Zero; IntPtr tok = IntPtr.Zero; int err = 0;
        try {
            try {
                pwPtr = Marshal.SecureStringToGlobalAllocUnicode(pw);
                if (!LogonUserW(user, domain, pwPtr, logonType, 0, out tok)) { err = Marshal.GetLastWin32Error(); }
            } finally {
                if (pwPtr != IntPtr.Zero) { Marshal.ZeroFreeGlobalAllocUnicode(pwPtr); }
            }
        } finally {
            if (tok != IntPtr.Zero) { CloseHandle(tok); }
        }
        return err;
    }
}
'@

# ---- pure functions (tests\scripts-offline\test29-s56-logondiag-offline.ps1) ----------------------------------------------------------------
function Invoke-Native([string]$Exe, [string[]]$ArgList) {
    $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try {
        $out = & $Exe @ArgList 2>&1 | ForEach-Object { "$_" } | Out-String
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $old }
    return @{ ExitCode = $code; Output = $out }
}
function ConvertFrom-SeceditRights([string]$Text) {
    # secedit /export text: only the [Privilege Rights] section; "SeX = *S-1-5-32-544,Name" -> entries @{ Sid; Name }
    $h = @{}; $in = $false
    foreach ($line in ("$Text" -split "`r?`n")) {
        $l = $line.Trim()
        if ($l -match '^\[(.+)\]$') { $in = ($Matches[1] -ceq 'Privilege Rights'); continue }
        if (-not $in) { continue }
        if ($l -match '^(Se[A-Za-z]+)\s*=\s*(.*)$') {
            $items = @()
            foreach ($p in ($Matches[2] -split ',')) {
                $q = $p.Trim(); if ($q.Length -eq 0) { continue }
                if ($q.StartsWith('*')) { $items += @{ Sid = $q.Substring(1); Name = '' } } else { $items += @{ Sid = ''; Name = $q } }
            }
            $h[$Matches[1]] = @($items)
        }
    }
    return $h
}
function Test-RightHolds($Entries, [string[]]$SidSet, [string]$Name) {
    foreach ($e in @($Entries)) {
        if ($null -eq $e) { continue }
        if ("$($e.Sid)" -ne '' -and (@($SidSet) -contains "$($e.Sid)")) { return $true }
        $n = "$($e.Name)"; if ($n.Contains('\')) { $n = $n.Substring($n.LastIndexOf('\') + 1) }
        if ($n -ne '' -and $n -ieq $Name) { return $true }
    }
    return $false
}
function Get-RightSidSet([string]$Right, [string[]]$Base) {
    # the token SIDs a logon of that type carries besides the account itself: a deny entry for any of them covers the account
    $x = @{ SeBatchLogonRight = @('S-1-5-3'); SeDenyBatchLogonRight = @('S-1-5-3'); SeInteractiveLogonRight = @('S-1-5-4', 'S-1-2-0'); SeDenyInteractiveLogonRight = @('S-1-5-4', 'S-1-2-0'); SeDenyNetworkLogonRight = @('S-1-5-2') }
    $e = @(); if ($x.ContainsKey($Right)) { $e = $x[$Right] }
    return @(@($Base) + @($e) | Select-Object -Unique)
}
function Test-LockoutHeadroom($Threshold, $BadCount) {
    # fail closed; threshold 0 = no lockout; otherwise at least 4 attempts must be left (the run needs at most 3 and keeps one spare)
    if ($null -eq $Threshold -or $null -eq $BadCount) { return @{ Ok = $false; Reason = 'lockout threshold or bad-password count could not be read' } }
    if ([int]$Threshold -eq 0) { return @{ Ok = $true; Reason = 'no lockout threshold' } }
    $left = [int]$Threshold - [int]$BadCount
    if ($left -ge 4) { return @{ Ok = $true; Reason = "$left attempts left before lockout" } }
    return @{ Ok = $false; Reason = "only $left attempts left before lockout (need 4 or more)" }
}
function Get-LogonVerdict($F) {
    $v = { param($c, $t, $a) return @{ Code = $c; Text = $t; Action = $a } }
    if ($F.Locked) { return (& $v 'LOCKED' 'ultron-broker is locked out; no logon was attempted.' 'Wait for the lockout window to pass (or unlock it yourself in lusrmgr.msc), then run this script again.') }
    if (-not $F.Tried) { return (& $v 'NOT_TESTED' 'No logon was attempted (lockout guard).' 'Wait for the bad-password counter to reset, or pass -BadCountOverride with the number you know, then run again.') }
    $i = $F.Interactive
    if ($null -eq $i) { return (& $v 'UNKNOWN' 'The interactive logon gave no result.' 'Give Claude the transcript; change nothing.') }
    if ($i -eq 1326) { return (& $v 'PASSWORD_WRONG' 'Windows rejects the typed password for ultron-broker (error 1326).' 'The password you typed is not the account password (typo or keyboard layout). Choose a new strong password for ultron-broker in lusrmgr.msc, write it down, and re-test it with this script before running s56-batch-apply.ps1 -LogonType Password.') }
    if ($i -eq 1327) {
        if ($F.LimitBlank -eq 1 -and $F.PwBlank) { return (& $v 'BLANK_PASSWORD' 'The account has a blank password and the policy limits blank passwords to console logon (error 1327).' 'Give ultron-broker a real password in lusrmgr.msc (do not relax the blank-password policy), then run this script again.') }
        return (& $v 'ACCOUNT_RESTRICTED' 'Windows refuses the logon for an account restriction (error 1327): logon hours, workstation list or a blank password.' 'Look at the account in lusrmgr.msc (logon hours, allowed workstations); give Claude the transcript before changing anything.')
    }
    if ($i -eq 1331) { return (& $v 'DISABLED' 'ultron-broker is disabled (error 1331).' 'Enabling the account is your decision; tell Claude before you do.') }
    if ($i -eq 1909) { return (& $v 'LOCKED' 'ultron-broker is locked out (error 1909).' 'Wait for the lockout window to pass, then run this script again.') }
    if ($i -eq 1330 -or $i -eq 1907) { return (& $v 'PASSWORD_EXPIRED' 'The ultron-broker password is expired or must be changed (error 1330/1907).' 'Change the password in lusrmgr.msc to a new strong one and run this script again.') }
    if ($i -eq 1385 -and $null -eq $F.Batch) { return (& $v 'INTERACTIVE_RIGHT' 'ultron-broker lacks the interactive logon right (error 1385), yet Start-Process -Credential worked earlier: something changed.' 'Give Claude the transcript and the rights export; change nothing.') }
    if ($i -ne 0 -and $i -ne 1385) { return (& $v 'UNKNOWN' "The interactive logon failed with error $i, which this script does not classify." 'Give Claude the transcript; change nothing.') }
    $b = $F.Batch
    if ($b -eq 0) { return (& $v 'CREDENTIALS_OK' 'The password is right and a batch logon works for ultron-broker. The earlier Task Scheduler failures are not about the password or the batch right.' 'Run s56-batch-apply.ps1 -LogonType Password again and type exactly the same password. If the task registration still fails, give Claude the transcript: the next suspect is the elevated token (Administrator protection on this build, UNVERIFIED).') }
    if ($b -eq 1385) {
        if ($F.DenyBatch) { return (& $v 'DENY_BATCH' 'ultron-broker is covered by SeDenyBatchLogonRight: the batch logon is denied by a deny entry (error 1385).' 'This is a security decision for you: find which entry in Deny log on as a batch job (secpol.msc) covers ultron-broker and tell Claude before you change it. The deny entry may be there on purpose.') }
        if (-not $F.HoldsBatch) { return (& $v 'BATCH_RIGHT_MISSING' 'ultron-broker does not hold SeBatchLogonRight (error 1385).' 'Grant SeBatchLogonRight to ultron-broker only (secpol.msc > Local Policies > User Rights Assignment > Log on as a batch job > add ultron-broker), nothing broader, then run this script again.') }
        return (& $v 'UNKNOWN' 'The batch logon was refused (error 1385) although ultron-broker holds SeBatchLogonRight and no deny entry matches.' 'Give Claude the transcript and the rights export; change nothing.')
    }
    if ($b -eq 1327 -and $F.LimitBlank -eq 1 -and $F.PwBlank) { return (& $v 'BATCH_BLANK_RESTRICTED' 'The password is right but the batch logon is refused for a blank-password restriction (error 1327).' 'Give ultron-broker a real password in lusrmgr.msc (do not relax the blank-password policy), then run this script again.') }
    return (& $v 'UNKNOWN' "The password is right; the batch logon gave error $b, which this script does not classify." 'Give Claude the transcript; change nothing.')
}
# ---- end of pure functions ------------------------------------------------------------------------------------------------------------------

# ---- main -----------------------------------------------------------------------------------------------------------------------------------
[void][IO.Directory]::CreateDirectory($LogDir)
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$transcript = Join-Path $LogDir "s56-logon-diag-$stamp.transcript.log"
Start-Transcript -Path $transcript | Out-Null
$summary = 'S56 DIAG VERDICT: not reached (see the error above).'; $exit = 1; $credBroker = $null; $pw = $null
try {
    Write-Host "ULTRON S5.6 logon diagnostic (stamp $stamp); changes nothing"
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Stop-Script 'not elevated' }
    if ($id.Name -notmatch '\\hasna$') { Stop-Script "user is $($id.Name), not hasna" }
    Write-Check "OWNER IDENTITY $($id.Name) $($id.User.Value)"
    $lu = Get-LocalUser -Name 'ultron-broker' -ErrorAction SilentlyContinue
    if ($null -eq $lu) { Stop-Script 'ultron-broker does not exist' }
    $bSid = $lu.SID.Value
    Write-Check "ultron-broker SID $bSid; Enabled=$($lu.Enabled); PasswordRequired=$($lu.PasswordRequired); PasswordLastSet=$($lu.PasswordLastSet); PasswordExpires=$($lu.PasswordExpires); AccountExpires=$($lu.AccountExpires)"
    $nu = Invoke-Native 'C:\Windows\System32\net.exe' @('user', 'ultron-broker')
    foreach ($l in ($nu.Output -split "`r?`n")) { if ($l -match '^(Account active|Account expires|Password last set|Password expires|Password required|User may change|Workstations allowed|Logon hours|Local Group Memberships)') { Write-Check "net user: $($l.Trim())" } }
    $na = Invoke-Native 'C:\Windows\System32\net.exe' @('accounts')
    $thr = $null; $m = [regex]::Match($na.Output, '(?m)^Lockout threshold:\s*(\S+)'); if ($m.Success) { if ($m.Groups[1].Value -ceq 'Never') { $thr = 0 } else { $thr = [int]$m.Groups[1].Value } }
    $bad = $null; $locked = $null; $pwBlank = $false   # $locked stays $null (= unknown, no attempt) unless ADSI reads it
    try {
        $adsi = [ADSI]"WinNT://$env:COMPUTERNAME/ultron-broker,user"
        $bad = [int]$adsi.InvokeGet('BadPasswordAttempts'); $locked = [bool]$adsi.InvokeGet('IsAccountLocked')
        $mx = [int]$adsi.InvokeGet('MaxBadPasswordsAllowed'); if ($mx -ge 0) { $thr = $mx }
    } catch { Write-Check "ADSI could not read the bad-password count or lock state: $($_.Exception.Message)" }
    if ($null -eq $bad -and $BadCountOverride -ge 0) { $bad = $BadCountOverride; if ($null -eq $locked) { $locked = $false }; Write-Check "bad-password count taken from -BadCountOverride: $bad (you assert the account is not locked)" }
    Write-Check "lockout threshold=$thr; bad password attempts=$bad; locked=$locked"
    $lim = $null; try { $lim = [int](Get-ItemPropertyValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name 'LimitBlankPasswordUse') } catch { Write-Check 'LimitBlankPasswordUse not readable' }
    Write-Check "LimitBlankPasswordUse=$lim (1 = blank-password accounts may only log on at the console)"
    $tam = $null; try { $tam = [int](Get-ItemPropertyValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name 'TypeOfAdminApprovalMode') } catch { Write-Check 'TypeOfAdminApprovalMode not set or not readable' }
    Write-Check "TypeOfAdminApprovalMode=$tam (2 = Administrator protection, UNVERIFIED)"
    $inf = Join-Path $LogDir "s56-diag-$stamp-rights.inf"; $infLog = Join-Path $LogDir "s56-diag-$stamp-secedit.log"
    $se = Invoke-Native 'C:\Windows\System32\secedit.exe' @('/export', '/cfg', $inf, '/areas', 'USER_RIGHTS', '/log', $infLog)
    Write-Check "secedit /export exit code $($se.ExitCode) -> $inf"
    $rights = @{}; if (Test-Path -LiteralPath $inf -PathType Leaf) { $rights = ConvertFrom-SeceditRights ([IO.File]::ReadAllText($inf, [Text.Encoding]::Unicode)) }
    $sidSet = @($bSid, 'S-1-1-0', 'S-1-5-11', 'S-1-5-113')   # Everyone, Authenticated Users, Local account; local groups are added from the membership scan below
    foreach ($g in @(Get-LocalGroup -ErrorAction SilentlyContinue)) {
        try { if (@(Get-LocalGroupMember -Group $g.Name -ErrorAction Stop | Where-Object { $_.SID.Value -eq $bSid }).Count -gt 0) { $sidSet += $g.SID.Value; Write-Check "ultron-broker is a member of local group $($g.Name) $($g.SID.Value)" } } catch { }
    }
    foreach ($k in @($rights.Keys)) {   # names without a SID: translate when possible
        foreach ($e in @($rights[$k])) { if ($e.Name -ne '' -and $e.Sid -eq '') { try { $e.Sid = ([Security.Principal.NTAccount]$e.Name).Translate([Security.Principal.SecurityIdentifier]).Value } catch { } } }
    }
    $holds = @{}
    foreach ($r in 'SeBatchLogonRight', 'SeDenyBatchLogonRight', 'SeInteractiveLogonRight', 'SeDenyInteractiveLogonRight', 'SeDenyNetworkLogonRight') {
        $ent = $null; if ($rights.ContainsKey($r)) { $ent = $rights[$r] }
        $holds[$r] = (Test-RightHolds $ent (Get-RightSidSet $r $sidSet) 'ultron-broker')
        Write-Check "$r covers ultron-broker (directly or via a group listed above): $($holds[$r]); entries: $(@($ent).Count)"
    }
    Write-Host ''
    Write-Host 'Plan: at most ONE LogonUser call per logon type (INTERACTIVE, then BATCH, then NETWORK; BATCH and NETWORK only if INTERACTIVE gave 0 or 1385). Only Win32 error numbers are printed. Nothing is changed.'
    if ((Read-Host 'Type YES (capitals) to type the ultron-broker password and run the logon tests') -cne 'YES') { Stop-Script 'not confirmed; nothing attempted' }
    $res = @{ Interactive = $null; Batch = $null; Network = $null }; $tried = $false
    $hr = Test-LockoutHeadroom $thr $bad
    Write-Check "lockout guard: $($hr.Ok) ($($hr.Reason))"
    if ($hr.Ok -and $locked -eq $false) {
        $credBroker = Get-Credential -UserName 'ultron-broker' -Message 'Password for ultron-broker (used for the logon tests only; never printed or stored)'
        if ($null -eq $credBroker -or "$($credBroker.UserName)" -notmatch '(^|\\)ultron-broker$') { Stop-Script 'the credential is not for ultron-broker; nothing attempted' }
        $pw = $credBroker | Select-Object -ExpandProperty Password
        $tried = $true; $pwBlank = ($pw.Length -eq 0)
        $res.Interactive = [S56Logon]::Try('ultron-broker', $env:COMPUTERNAME, $pw, 2)
        Write-Host "S56 DIAG LogonUser INTERACTIVE (2): Win32 error $($res.Interactive)"
        if ($res.Interactive -eq 0 -or $res.Interactive -eq 1385) {   # 1385 comes after the password check (ASSUMPTION): batch can still be diagnosed
            $res.Batch = [S56Logon]::Try('ultron-broker', $env:COMPUTERNAME, $pw, 4)
            Write-Host "S56 DIAG LogonUser BATCH (4): Win32 error $($res.Batch)"
            $res.Network = [S56Logon]::Try('ultron-broker', $env:COMPUTERNAME, $pw, 3)
            Write-Host "S56 DIAG LogonUser NETWORK (3): Win32 error $($res.Network)"
        }
    }
    $F = @{ Locked = $locked; Threshold = $thr; BadCount = $bad; LimitBlank = $lim; Interactive = $res.Interactive; Batch = $res.Batch; Network = $res.Network; Tried = $tried; PwBlank = $pwBlank
            HoldsBatch = $holds['SeBatchLogonRight']; DenyBatch = $holds['SeDenyBatchLogonRight']; HoldsInteractive = $holds['SeInteractiveLogonRight']; DenyInteractive = $holds['SeDenyInteractiveLogonRight']; DenyNetwork = $holds['SeDenyNetworkLogonRight'] }
    $vd = Get-LogonVerdict $F
    $summary = "S56 DIAG VERDICT: $($vd.Code) - $($vd.Text)"
    Write-Host "OWNER ACTION: $($vd.Action)"
    $exit = 0
} catch {
    Write-Host "$_" -ForegroundColor Red
} finally {
    $credBroker = $null; $pw = $null
    Write-Host ''
    Write-Host $summary
    Stop-Transcript | Out-Null
    try { Write-Host "Transcript $transcript" } catch { }
}
exit $exit
