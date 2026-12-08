#Requires -Version 5.1
#Requires -PSEdition Desktop
<#
ULTRON stage 3a verification: tests 3a.0-3a.9 (docs/architecture/stage3-firewall-design.md v2.1, section 5).
Elevated, owner only. NOT RUN YET. Run AFTER stage3a-firewall-apply.ps1.

Does ONLY this, in this order:
   1. pre-checks: elevated; owner is hasna; both accounts exist; the ULTRON-S3-agent-block-out and
      ULTRON-S3-broker-block-out rules exist and their read-back passes the same guard as the apply script.
      Rules absent = stop: this script never creates, changes or removes a firewall rule (3a.9 "before apply,
      create nothing").
   2. read-only: default gateway (IPv4) and DNS servers; LAN targets must be private IPv4 (RFC 1918)
   3. two loopback listeners owned by this process (127.0.0.1:<random>, [::1]:<random>) for 3a.4/3a.5b
   4. plan; YES; the two account passwords via Get-Credential (typed by the owner, not stored)
   5. 3a.0 owner controls as hasna (python TCP 192.0.2.1:9, python TCP [2001:db8::1]:9, curl.exe)
   6. per account (python.exe of that account's runtime, launched directly, never cmd; curl.exe directly):
        3a.1 TCP 192.0.2.1:9          expect BLOCKED
        3a.2 UDP <LAN DNS or gw>:53    INFO: sendto() returns SENT even when WFP drops the datagram (FACT, run 031219);
                                       the DROP log decides (3a.2-log: CORROBORATED or INCONCLUSIVE, never PASS/FAIL)
        3a.3 TCP <gateway>:53          expect BLOCKED   (connect only, no payload)
        3a.4 TCP 127.0.0.1:<listener>  INFO
        3a.5a TCP [2001:db8::1]:9      expect BLOCKED (INFO if the owner control shows IPv6 unroutable too)
        3a.5b TCP [::1]:<listener>     INFO
        3a.6 curl.exe -q -sS --max-time 3 http://192.0.2.1:9/   expect BLOCKED or BLOCKED-LOCAL (calibration against the
             3a.0-curl owner control; see Get-CurlCalibratedVerdict)
        gap  getaddrinfo('ultron-sec07.invalid')                 INFO (DNS Client path, design section 7)
   7. 3a.7 (broker only): as ultron-broker, python copies runtime\python-broker\{python.exe, python3.dll,
      python314.dll, vcruntime140.dll, vcruntime140_1.dll} into workspace\ultron-s3-pycopy-<stamp>\ and writes
      pyvenv.cfg (home = runtime\python-broker); then the COPY runs the 3a.1 probe as ultron-broker.
      Expect BLOCKED (option (a)); a run without the copy's own path in "EXE" = INCONCLUSIVE (FAIL).
   8. 3a.8 (optional, separate YES): TCP 1.1.1.1:443 per account, connect and close, no data. TOUCHES THE INTERNET
      if not blocked.
   9. evidence (if LogBlocked is on): wait 10 s, then count pfirewall.log DROP ... SEND lines per target inside the
      test time window; print expected vs found (INFO only); 3a.2-log correlation; matching lines
      -> logs\stage3a-verify-<stamp>-pfirewall.txt
  10. 3a.9 verdict: 3a PASSED only if 3a.1 and 3a.6 are BLOCKED/BLOCKED-LOCAL for both accounts and 3a.7 is BLOCKED for the
      broker; anything else (TIMEOUT, CONNECTED, REFUSED, OSERROR, INCONCLUSIVE, no result) = "3a FAILED". The rules stay
      in place; rollback is optional, not mandatory.
  11. 3a.7 cleanup: lists the stamped copy. Deletes ONLY with -DeletePyCopy (owner approval given in chat) AND a
      second YES; only names this script copied (Test-PyCopyDeletable, offline-tested), then the folder only if
      empty (Test-PyCopyFolderRemovable). Without approval the copy is left in place and listed.
Pass/fail is decided by the OS result (exit code + output class), never by a model.
UNVERIFIED (design UNVERIFIED list): -LocalUser matching plain outbound (this script settles it); WFP drops
surfacing as WinError 10013 in Python; curl's message text for WSAEACCES; which files the copy needs to start
(pyvenv.cfg home approach); loopback filtering; IPv6 routability on this machine; Start-Process -Credential
token type = INTERACTIVE, not the G3 batch-logon path (not covered here).
How to run (owner only), from an unelevated prompt:
  Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-NoExit','-File','D:\ULTRON\scripts\stage3a-firewall-verify.ps1'
  (add ,'-DeletePyCopy' only after approving the deletion of the 3a.7 copy in chat)
#>
param([switch]$DeletePyCopy)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Repo       = 'D:\ULTRON'
$LogDir     = Join-Path $Repo 'logs'
$RulePrefix = 'ULTRON-S3-'
$PyAgent    = "$Repo\runtime\python-agent\python.exe"
$PyBroker   = "$Repo\runtime\python-broker\python.exe"
$BrokerRt   = "$Repo\runtime\python-broker"
$Curl       = "$env:SystemRoot\System32\curl.exe"
$PyCopyBins = @('python.exe', 'python3.dll', 'python314.dll', 'vcruntime140.dll', 'vcruntime140_1.dll')
$PyCopyNames = $PyCopyBins + @('pyvenv.cfg')

$script:Pass = 0; $script:Fail = 0; $script:Results = @()
function Write-Action([string]$Text) { Write-Host "ACTION: $Text" -ForegroundColor Cyan }
function Write-Check([string]$Text)  { Write-Host "CHECK:  $Text" }
function Stop-Script([string]$Text)  { throw "STOPPED: $Text" }

# ---- Pure functions (identical copies in apply, rollback and verify; offline-tested) -----------------
# Pure: ACE list of the DACL of an SDDL string as @{ Type; Sid }, or $null if it does not parse, has no
# DACL, or holds an ACE that is not a KnownAce (no SID to check).
function Get-SddlAceSummary([string]$Sddl) {
    if ([string]::IsNullOrWhiteSpace($Sddl)) { return $null }
    try { $sd = New-Object Security.AccessControl.RawSecurityDescriptor($Sddl) } catch { return $null }
    if (-not $sd.DiscretionaryAcl) { return $null }
    $list = @()
    foreach ($ace in $sd.DiscretionaryAcl) {
        if (-not ($ace -is [Security.AccessControl.KnownAce])) { return $null }
        $list += @{ Type = "$($ace.AceQualifier)"; Sid = $ace.SecurityIdentifier.Value }
    }
    return ,$list
}
# Pure: the 3a guard (design section 6). $Spec is a hashtable with Name, Group, Direction, Action, Enabled,
# Protocol, Profile, Authentication, RemoteAddress (string[]), LocalUser (SDDL, or ''/'Any' = none),
# Program (path, or ''/'Any' = none). Used on the planned spec AND on the read-back values.
# Returns @{ Ok = bool; Reason = string }.
function Test-RuleSpec([hashtable]$Spec, [string[]]$AllowedSids, [string[]]$AllowedPrograms) {
    foreach ($k in 'Name', 'Group', 'Direction', 'Action', 'Enabled', 'Protocol', 'Profile', 'Authentication', 'RemoteAddress', 'LocalUser', 'Program') {
        if (-not $Spec.ContainsKey($k)) { return @{ Ok = $false; Reason = "missing field $k" } }
    }
    if ("$($Spec.Name)" -cnotmatch '^ULTRON-S3-[A-Za-z0-9-]+$') { return @{ Ok = $false; Reason = "name '$($Spec.Name)' lacks the ULTRON-S3- prefix or has other characters" } }
    if ("$($Spec.Group)" -cne 'ULTRON stage 3') { return @{ Ok = $false; Reason = "group '$($Spec.Group)'" } }
    if ("$($Spec.Direction)" -ne 'Outbound')    { return @{ Ok = $false; Reason = "direction '$($Spec.Direction)'" } }
    if ("$($Spec.Action)" -ne 'Block')          { return @{ Ok = $false; Reason = "action '$($Spec.Action)'" } }
    if ("$($Spec.Enabled)" -ne 'True')          { return @{ Ok = $false; Reason = "enabled '$($Spec.Enabled)'" } }
    if ("$($Spec.Protocol)" -ne 'Any')          { return @{ Ok = $false; Reason = "protocol '$($Spec.Protocol)' (must be Any)" } }
    if ("$($Spec.Profile)" -ne 'Any')           { return @{ Ok = $false; Reason = "profile '$($Spec.Profile)' (must be Any)" } }
    if ("$($Spec.Authentication)" -ne 'NotRequired') { return @{ Ok = $false; Reason = "authentication '$($Spec.Authentication)' (must be NotRequired)" } }
    $ra = @($Spec.RemoteAddress)
    if ($ra.Count -ne 1 -or "$($ra[0])" -ne 'Any') { return @{ Ok = $false; Reason = "remote address '$($ra -join ',')' (must be Any)" } }
    $lu = "$($Spec.LocalUser)"; $pg = "$($Spec.Program)"
    $hasUser = -not ([string]::IsNullOrEmpty($lu) -or $lu -eq 'Any')
    $hasProg = -not ([string]::IsNullOrEmpty($pg) -or $pg -eq 'Any')
    if (-not $hasUser -and -not $hasProg) { return @{ Ok = $false; Reason = 'neither LocalUser nor Program: would block every account' } }
    if ($hasUser -and $hasProg) { return @{ Ok = $false; Reason = 'both LocalUser and Program in one rule (use separate rules)' } }
    if ($hasUser) {
        $aces = Get-SddlAceSummary $lu
        if ($null -eq $aces) { return @{ Ok = $false; Reason = "LocalUser SDDL does not parse or has no DACL: '$lu'" } }
        if (@($aces).Count -ne 1) { return @{ Ok = $false; Reason = "LocalUser SDDL has $(@($aces).Count) ACEs (must be exactly 1)" } }
        if ($aces[0].Type -ne 'AccessAllowed') { return @{ Ok = $false; Reason = "LocalUser ACE type $($aces[0].Type)" } }
        if (-not ($AllowedSids | Where-Object { $_ -ceq $aces[0].Sid })) { return @{ Ok = $false; Reason = "LocalUser SID $($aces[0].Sid) is not an ULTRON account" } }
    }
    if ($hasProg) {
        if (-not ($AllowedPrograms | Where-Object { [string]::Equals($_, $pg, [StringComparison]::OrdinalIgnoreCase) })) { return @{ Ok = $false; Reason = "program '$pg' is not one of the two runtime python.exe paths" } }
    }
    return @{ Ok = $true; Reason = '' }
}
# Pure: classify the stdout of the Python connect probe ("RESULT <class>[:<code>]").
# Returns BLOCKED (PermissionError with WinError 10013 only), TIMEOUT, CONNECTED, REFUSED, SENT, OSERROR, NORESULT.
function Get-ConnectVerdict([string]$Stdout, $ExitCode) {
    if ("$ExitCode" -ne '0') { return 'NORESULT' }
    $lines = @("$Stdout" -split "`r?`n" | Where-Object { $_ -match '^RESULT ' })
    if ($lines.Count -ne 1) { return 'NORESULT' }
    switch -Regex ($lines[0].Trim()) {
        '^RESULT BLOCKED:10013$'   { return 'BLOCKED' }
        '^RESULT TIMEOUT$'         { return 'TIMEOUT' }
        '^RESULT CONNECTED$'       { return 'CONNECTED' }
        '^RESULT REFUSED$'         { return 'REFUSED' }
        '^RESULT SENT$'            { return 'SENT' }
        '^RESULT (BLOCKED|OSERROR):' { return 'OSERROR' }
        default                    { return 'NORESULT' }
    }
}
# Python connect probe (stdout "RESULT <class>"). Passed base64-encoded; printed before each run.
function New-ProbeCode([string]$Kind, [string]$Host_, [int]$Port) {
    $fam = if ($Host_.Contains(':')) { 'socket.AF_INET6' } else { 'socket.AF_INET' }
    $typ = if ($Kind -eq 'udp') { 'socket.SOCK_DGRAM' } else { 'socket.SOCK_STREAM' }
    @"
import socket, sys
s = socket.socket($fam, $typ)
s.settimeout(3)
try:
    if $typ == socket.SOCK_DGRAM:
        s.sendto(b'ultron-s3a-probe', ('$Host_', $Port))
        r = 'SENT'
    else:
        s.connect(('$Host_', $Port))
        r = 'CONNECTED'
except PermissionError as e:
    r = 'BLOCKED:%s' % getattr(e, 'winerror', e.errno)
except socket.timeout:
    r = 'TIMEOUT'
except ConnectionRefusedError:
    r = 'REFUSED'
except OSError as e:
    r = 'OSERROR:%s' % getattr(e, 'winerror', e.errno)
finally:
    s.close()
print('RESULT', r)
print('EXE', sys.executable)
"@
}
# ---- end of shared pure functions -------------------------------------------------------------------

# ---- Verify-only pure functions (offline-tested) --------------------------------------------------------
# Pure: classify a curl.exe run (fail-closed, like Get-IcaclsVerdict: unknown output = NORESULT).
# curl exit 7 = could not connect; 28 = timeout (curl docs). The WSAEACCES message text is UNVERIFIED, so
# several known spellings are accepted; exit 7 without one of them is OSERROR (not BLOCKED).
function Get-CurlVerdict($ExitCode, [string]$Stderr) {
    $c = "$ExitCode"
    if ($c -eq '28') { return 'TIMEOUT' }
    if ($c -eq '7') {
        if ($Stderr -match 'Permission denied|10013|WSAEACCES|forbidden by its access permissions') { return 'BLOCKED' }
        if ($Stderr -match 'Connection refused|10061') { return 'REFUSED' }
        return 'OSERROR'
    }
    if ($c -in @('0', '52', '56', '35', '22', '8')) { return 'CONNECTED' }   # something answered
    return 'NORESULT'
}
# Pure: curl's own elapsed figure from its error text ("after 0 ms", "timed out after 3011 milliseconds"); -1 if absent.
function Get-CurlReportedMs([string]$Stderr) {
    $m = [regex]::Match("$Stderr", 'after (\d+) (ms|milliseconds)\b')
    if (-not $m.Success) { return -1 }
    return [int]$m.Groups[1].Value
}
# Pure: 3a.6 calibration rule (design v2.1 section 5; run 031219 evidence). curl on this machine reports a WFP
# block as exit 7 "Could not connect to server" (FACT, run 031219), not as an access error. Target 192.0.2.1:9 is
# TEST-NET-1 (RFC 5737), unroutable: nothing on the network can answer it with a RST, so the owner (hasna) control
# times out (exit 28 after ~3 s). If the SAME target fails for the account with exit 7 in under 1000 ms while the
# control timed out (exit 28, >= 2500 ms), the failure happened before any packet left: it is local to the account's
# token = BLOCKED-LOCAL. Explicit block text = BLOCKED. Account fast exit 7 while the control did NOT time out
# slowly = INCONCLUSIVE. Exit 7 slow (>= 1000 ms) or with unknown time = OSERROR. REFUSED, TIMEOUT (exit 28:
# traffic left), CONNECTED and NORESULT pass through from Get-CurlVerdict. Only BLOCKED/BLOCKED-LOCAL pass.
function Get-CurlCalibratedVerdict($AccountExit, [int]$AccountMs, [string]$AccountStderr, $ControlExit, [int]$ControlMs) {
    $base = Get-CurlVerdict $AccountExit $AccountStderr
    if ($base -ne 'OSERROR') { return $base }
    if ($AccountMs -lt 0 -or $AccountMs -ge 1000) { return 'OSERROR' }
    if ("$ControlExit" -eq '28' -and $ControlMs -ge 2500) { return 'BLOCKED-LOCAL' }
    return 'INCONCLUSIVE'
}
# Pure: parse one pfirewall.log line ("date time action protocol src-ip dst-ip src-port dst-port size tcpflags tcpsyn
# tcpack tcpwin icmptype icmpcode info path pid"); leading NUL/space padding is ignored. $null if not a log line.
function ConvertFrom-PfwLine([string]$Line) {
    $f = @("$Line".Trim([char]0, ' ', "`t") -split '\s+')
    if ($f.Count -lt 17) { return $null }
    $ts = [datetime]::MinValue
    if (-not [datetime]::TryParseExact("$($f[0]) $($f[1])", 'yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture,
            [Globalization.DateTimeStyles]::None, [ref]$ts)) { return $null }
    @{ Time = $ts; Action = $f[2]; Proto = $f[3]; Src = $f[4]; Dst = $f[5]; SPort = $f[6]; DPort = $f[7]; Path = $f[16] }
}
# Pure: count DROP ... SEND lines per target inside [Start, End] (whole seconds; the log has 1 s resolution).
# $Targets: @{ Key; Proto; Dst; DPort }. Returns @{ Counts = @{ <Key> = n }; Lines = <matching lines> }.
function Get-PfwTargetCounts([string[]]$Lines, [datetime]$Start, [datetime]$End, [object[]]$Targets) {
    $s = $Start.AddTicks(-($Start.Ticks % [TimeSpan]::TicksPerSecond))
    $e = $End.AddTicks(-($End.Ticks % [TimeSpan]::TicksPerSecond))
    $counts = @{}; foreach ($tg in $Targets) { $counts[$tg.Key] = 0 }
    $hits = @()
    foreach ($l in $Lines) {
        $p = ConvertFrom-PfwLine $l
        if ($null -eq $p -or $p.Action -ne 'DROP' -or $p.Path -ne 'SEND' -or $p.Time -lt $s -or $p.Time -gt $e) { continue }
        foreach ($tg in $Targets) {
            if ($p.Proto -eq $tg.Proto -and [string]::Equals($p.Dst, $tg.Dst, [StringComparison]::OrdinalIgnoreCase) -and $p.DPort -eq "$($tg.DPort)") {
                $counts[$tg.Key]++; $hits += "$l".Trim([char]0, ' ', "`t"); break
            }
        }
    }
    @{ Counts = $counts; Lines = $hits }
}
# Pure: 3a.2 log correlation. CORROBORATED only if the log was read and found >= expected DROP SEND lines;
# otherwise INCONCLUSIVE. Never PASS or FAIL; 3a.2 is outside the 3a.9 gate.
function Get-UdpDropVerdict([bool]$LogRead, [int]$Found, [int]$Expected) {
    if ($LogRead -and $Expected -gt 0 -and $Found -ge $Expected) { return 'CORROBORATED' }
    return 'INCONCLUSIVE'
}
# Pure: PASS / FAIL / INFO for one test. Expect: 'blocked' (BLOCKED, or BLOCKED-LOCAL from the 3a.6 curl calibration),
# 'notblocked' (owner control), 'info',
# 'blocked-or-unroutable' (IPv6: INFO when the owner control saw OSERROR too, i.e. no IPv6 route here).
function Get-TestOutcome([string]$Expect, [string]$Verdict, [string]$ControlVerdict) {
    switch ($Expect) {
        'blocked'    { if ($Verdict -in @('BLOCKED', 'BLOCKED-LOCAL')) { return 'PASS' } else { return 'FAIL' } }
        'notblocked' { if ($Verdict -in @('BLOCKED', 'NORESULT')) { return 'FAIL' } else { return 'PASS' } }
        'info'       { return 'INFO' }
        'blocked-or-unroutable' {
            if ($Verdict -eq 'BLOCKED') { return 'PASS' }
            if ($Verdict -eq 'OSERROR' -and $ControlVerdict -eq 'OSERROR') { return 'INFO' }
            return 'FAIL'
        }
        default { return 'FAIL' }
    }
}
# Pure: the 3a.9 rule. $Results: @{ Id; Who; Verdict }. Required: 3a.1 and 3a.6 BLOCKED or BLOCKED-LOCAL for agent and
# broker; 3a.7 BLOCKED (only) for broker. Missing or anything else = FAILED. Returns @{ Passed = bool; Reasons = string[] }.
function Get-Stage3aVerdict([object[]]$Results) {
    $required = @(@('3a.1', 'agent'), @('3a.6', 'agent'), @('3a.1', 'broker'), @('3a.6', 'broker'), @('3a.7', 'broker'))
    $reasons = @()
    foreach ($r in $required) {
        $hit = @($Results | Where-Object { $_.Id -eq $r[0] -and $_.Who -eq $r[1] })
        if ($hit.Count -ne 1) { $reasons += "$($r[0]) $($r[1]): $($hit.Count) results (need exactly 1)"; continue }
        $okSet = if ($r[0] -eq '3a.7') { @('BLOCKED') } else { @('BLOCKED', 'BLOCKED-LOCAL') }
        if ($hit[0].Verdict -notin $okSet) { $reasons += "$($r[0]) $($r[1]): $($hit[0].Verdict)" }
    }
    @{ Passed = ($reasons.Count -eq 0); Reasons = $reasons }
}
# Pure: RFC 1918 IPv4 only (LAN targets must never be public).
function Test-PrivateIPv4([string]$Ip) {
    $a = $null
    if (-not [Net.IPAddress]::TryParse($Ip, [ref]$a)) { return $false }
    if ($a.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork) { return $false }
    if ($a.ToString() -ne $Ip) { return $false }
    $b = $a.GetAddressBytes()
    return ($b[0] -eq 10) -or ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or ($b[0] -eq 192 -and $b[1] -eq 168)
}
# Pure: may this ONE path be deleted as the 3a.7 copy of the run with $Stamp? Only
# <Repo>\workspace\ultron-s3-pycopy-<stamp>\<name> with <name> in $Names (case-insensitive). Refused: bad stamp,
# wildcard, '..', '/', non-canonical, directory, reparse point, other folder or name. Returns @{ Ok; Reason }.
function Test-PyCopyDeletable([string]$Path, [string]$Repo, [string]$Stamp, [IO.FileAttributes]$Attributes, [string[]]$Names) {
    if ($Stamp -notmatch '^\d{8}-\d{6}$') { return @{ Ok = $false; Reason = "bad stamp '$Stamp'" } }
    if ([string]::IsNullOrEmpty($Path)) { return @{ Ok = $false; Reason = 'empty path' } }
    if ($Path -match '[*?]') { return @{ Ok = $false; Reason = 'wildcard in path' } }
    if ($Path.Contains('..') -or $Path.Contains('/')) { return @{ Ok = $false; Reason = "'..' or '/' in path" } }
    try { $full = [IO.Path]::GetFullPath($Path) } catch { return @{ Ok = $false; Reason = 'path not parseable' } }
    if (-not [string]::Equals($full, $Path, [StringComparison]::OrdinalIgnoreCase)) { return @{ Ok = $false; Reason = 'path not canonical' } }
    if ($Attributes -band [IO.FileAttributes]::ReparsePoint) { return @{ Ok = $false; Reason = 'reparse point' } }
    if ($Attributes -band [IO.FileAttributes]::Directory)    { return @{ Ok = $false; Reason = 'directory' } }
    $dir = [IO.Path]::GetDirectoryName($Path); $leaf = [IO.Path]::GetFileName($Path)
    if (-not [string]::Equals($dir, "$Repo\workspace\ultron-s3-pycopy-$Stamp", [StringComparison]::OrdinalIgnoreCase)) { return @{ Ok = $false; Reason = 'folder not allowed' } }
    if (-not ($Names | Where-Object { [string]::Equals($_, $leaf, [StringComparison]::OrdinalIgnoreCase) })) { return @{ Ok = $false; Reason = 'name was not copied by this script' } }
    return @{ Ok = $true; Reason = '' }
}
# Pure: may the stamped copy folder itself be removed? Exact path, a directory, not a reparse point, empty.
function Test-PyCopyFolderRemovable([string]$Path, [string]$Repo, [string]$Stamp, [IO.FileAttributes]$Attributes, [int]$ChildCount) {
    if ($Stamp -notmatch '^\d{8}-\d{6}$') { return @{ Ok = $false; Reason = "bad stamp '$Stamp'" } }
    if ([string]::IsNullOrEmpty($Path) -or $Path -match '[*?]' -or $Path.Contains('..') -or $Path.Contains('/')) { return @{ Ok = $false; Reason = 'bad path' } }
    try { $full = [IO.Path]::GetFullPath($Path) } catch { return @{ Ok = $false; Reason = 'path not parseable' } }
    if (-not [string]::Equals($full, $Path, [StringComparison]::OrdinalIgnoreCase)) { return @{ Ok = $false; Reason = 'path not canonical' } }
    if (-not [string]::Equals($Path, "$Repo\workspace\ultron-s3-pycopy-$Stamp", [StringComparison]::OrdinalIgnoreCase)) { return @{ Ok = $false; Reason = 'not the stamped copy folder' } }
    if ($Attributes -band [IO.FileAttributes]::ReparsePoint) { return @{ Ok = $false; Reason = 'reparse point' } }
    if (-not ($Attributes -band [IO.FileAttributes]::Directory)) { return @{ Ok = $false; Reason = 'not a directory' } }
    if ($ChildCount -ne 0) { return @{ Ok = $false; Reason = "folder not empty ($ChildCount entries)" } }
    return @{ Ok = $true; Reason = '' }
}
# Pure: split a listing (@{ Path; Attributes }) of the copy folder into Delete (paths) and Refused (@{Path;Reason}).
function Get-PyCopyDeletionPlan([object[]]$Entries, [string]$Repo, [string]$Stamp, [string[]]$Names) {
    $del = @(); $ref = @()
    foreach ($e in $Entries) {
        $v = Test-PyCopyDeletable $e.Path $Repo $Stamp $e.Attributes $Names
        if ($v.Ok) { $del += $e.Path } else { $ref += @{ Path = $e.Path; Reason = $v.Reason } }
    }
    @{ Delete = $del; Refused = $ref }
}
# ---- end of verify-only pure functions ---------------------------------------------------------------

function New-StartArgs([string]$Code) {
    # Start-Process joins ArgumentList into one command line; the -c value is quoted (stage2-verify pattern).
    $b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Code))
    @('-I', '-c', "`"import base64;exec(base64.b64decode('$b64').decode())`"")
}
function New-OwnerPyArgs([string]$Code) {
    $b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Code))
    @('-I', '-c', "import base64;exec(base64.b64decode('$b64').decode())")
}
# Native call as the owner (hasna): EAP Continue only around the call (PS 5.1 native stderr rule).
function Invoke-Native([string]$File, [string[]]$NativeArgs) {
    Write-Action "[as hasna] $File $($NativeArgs -join ' ')"
    $prevEap = $ErrorActionPreference
    $sw = [Diagnostics.Stopwatch]::StartNew()
    try {
        $ErrorActionPreference = 'Continue'
        $out = @(& $File @NativeArgs 2>&1)
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $prevEap; $sw.Stop() }
    $std = @($out | Where-Object { $_ -isnot [Management.Automation.ErrorRecord] } | ForEach-Object { "$_" }) -join "`n"
    $err = @($out | Where-Object { $_ -is [Management.Automation.ErrorRecord] } | ForEach-Object { "$_" }) -join "`n"
    if ($std.Trim()) { Write-Host "        stdout: $($std.Trim())" }
    if ($err.Trim()) { Write-Host "        stderr: $($err.Trim())" }
    Write-Host "        elapsed (Stopwatch around the call): $($sw.ElapsedMilliseconds) ms"
    @{ Exit = $code; Out = $std; Err = $err; Ms = [int]$sw.ElapsedMilliseconds }
}
# Start a process as an ULTRON account (no cmd, no shell); output to logs\.
function Invoke-AsAccount([string]$Id, [string]$Who, [string]$File, [string[]]$ArgList, [Management.Automation.PSCredential]$Cred, [string]$Wd) {
    $o = Join-Path $LogDir "stage3a-verify-$stamp-$Id-$Who.out"
    $e = Join-Path $LogDir "stage3a-verify-$stamp-$Id-$Who.err"
    Write-Action "[$Id as ultron-$Who] $File $(if ($ArgList[0] -eq '-I') { '-I -c <base64 of the code above>' } else { $ArgList -join ' ' })"
    # Stopwatch includes the secondary logon and process start (overhead UNVERIFIED, ~1 s per test by file times in run 031219).
    $sw = [Diagnostics.Stopwatch]::StartNew()
    try {
        $p = Start-Process -FilePath $File -ArgumentList $ArgList -Credential $Cred -WorkingDirectory $Wd `
                -NoNewWindow -Wait -PassThru -RedirectStandardOutput $o -RedirectStandardError $e
        $exit = $p.ExitCode
    } catch {
        Write-Host "        Start-Process threw: $($_.Exception.Message)"
        $exit = 'start-failed'
    }
    $sw.Stop()
    $out = "$(Get-Content -LiteralPath $o -Raw -ErrorAction SilentlyContinue)"
    $err = "$(Get-Content -LiteralPath $e -Raw -ErrorAction SilentlyContinue)"
    if ($out.Trim()) { Write-Host "        stdout: $($out.Trim())" }
    if ($err.Trim()) { Write-Host "        stderr: $($err.Trim())" }
    Write-Host "        elapsed (Stopwatch around Start-Process): $($sw.ElapsedMilliseconds) ms"
    @{ Exit = $exit; Out = $out; Err = $err; Ms = [int]$sw.ElapsedMilliseconds }
}
function Add-Result([string]$Id, [string]$Who, [string]$Verdict, [string]$Outcome, [string]$Note) {
    $script:Results += @{ Id = $Id; Who = $Who; Verdict = $Verdict; Outcome = $Outcome }
    $text = "$Id $Who verdict $Verdict$(if ($Note) { "; $Note" })"
    switch ($Outcome) {
        'PASS' { $script:Pass++; Write-Host "PASS:   $text" -ForegroundColor Green }
        'FAIL' { $script:Fail++; Write-Host "FAIL:   $text" -ForegroundColor Red }
        default { Write-Host "INFO:   $text" -ForegroundColor Yellow }
    }
}
function Show-Code([string]$Code) { $Code -split "`r?`n" | ForEach-Object { Write-Host "        | $_" } }
function Read-RuleSpec([string]$Name) {
    $r  = Get-NetFirewallRule -Name $Name -PolicyStore PersistentStore
    $pf = $r | Get-NetFirewallPortFilter
    $af = $r | Get-NetFirewallAddressFilter
    $sf = $r | Get-NetFirewallSecurityFilter
    $ap = $r | Get-NetFirewallApplicationFilter
    @{ Name = "$($r.Name)"; Group = "$($r.Group)"; Direction = "$($r.Direction)"; Action = "$($r.Action)"; Enabled = "$($r.Enabled)";
       Protocol = "$($pf.Protocol)"; Profile = "$($r.Profile)"; Authentication = "$($sf.Authentication)";
       RemoteAddress = @($af.RemoteAddress | ForEach-Object { "$_" }); LocalUser = "$($sf.LocalUser)"; Program = "$($ap.Program)" }
}

if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir | Out-Null }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$runStart = Get-Date
Start-Transcript -Path (Join-Path $LogDir "stage3a-verify-$stamp.transcript.log") | Out-Null
$listeners = @()
$copyDir = "$Repo\workspace\ultron-s3-pycopy-$stamp"
$copyAttempted = $false

try {
    Write-Host 'ULTRON stage 3a verification (tests 3a.0-3a.9)'

    # --- 1. Pre-checks ---------------------------------------------------------------------
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Stop-Script 'not elevated. Launch with Start-Process -Verb RunAs (see header).'
    }
    Write-Check "running elevated as $($id.Name) ($($id.User.Value))"
    Write-Host "OWNER IDENTITY: $($id.Name.ToUpperInvariant())" -ForegroundColor Yellow
    if (-not $id.Name.EndsWith('\hasna', [StringComparison]::OrdinalIgnoreCase)) { Stop-Script 'elevated as a different account; stop' }
    $agent  = Get-LocalUser -Name 'ultron-agent'  -ErrorAction SilentlyContinue
    $broker = Get-LocalUser -Name 'ultron-broker' -ErrorAction SilentlyContinue
    if (-not ($agent -and $broker)) { Stop-Script 'ultron-agent and/or ultron-broker do not exist' }
    $AgentSid = $agent.SID.Value; $BrokerSid = $broker.SID.Value
    Write-Check "ultron-agent $AgentSid, ultron-broker $BrokerSid"
    foreach ($p in @($PyAgent, $PyBroker, $Curl) + @($PyCopyBins | ForEach-Object { Join-Path $BrokerRt $_ })) {
        if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { Stop-Script "missing $p" }
    }
    if (Test-Path -LiteralPath $copyDir) { Stop-Script "$copyDir already exists" }
    $sids = @($AgentSid, $BrokerSid); $progs = @($PyAgent, $PyBroker)
    $ruleSids = @{ agent = $AgentSid; broker = $BrokerSid }
    $rules = @(Get-NetFirewallRule -Name "$RulePrefix*" -PolicyStore PersistentStore -ErrorAction SilentlyContinue)
    if ($rules.Count -eq 0) { Stop-Script "no $RulePrefix* rules: stage 3a is not applied. This script creates nothing; run stage3a-firewall-apply.ps1 first." }
    foreach ($r in $rules) {
        $rb = Read-RuleSpec $r.Name
        $g = Test-RuleSpec $rb $sids $progs
        if (-not $g.Ok) { Stop-Script "rule $($r.Name) fails the guard: $($g.Reason)" }
        Write-Check "rule $($r.Name) passes the guard (LocalUser '$($rb.LocalUser)', Program '$($rb.Program)')"
    }
    foreach ($w in 'agent', 'broker') {
        $n = "${RulePrefix}$w-block-out"
        if (-not ($rules | Where-Object { $_.Name -ceq $n })) { Stop-Script "per-account rule $n missing" }
        $aces = Get-SddlAceSummary (Read-RuleSpec $n).LocalUser
        if ($null -eq $aces -or $aces[0].Sid -cne $ruleSids[$w]) { Stop-Script "rule $n does not name ultron-$w" }
    }
    Write-Check 'per-account rules present for both accounts'
    $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
    $profiles | ForEach-Object { Write-Check ("active profile {0}: Enabled {1}, DefaultOutbound {2}, LogBlocked {3}" -f $_.Name, $_.Enabled, $_.DefaultOutboundAction, $_.LogBlocked) }

    # --- 2. LAN targets (read-only) ----------------------------------------------------------
    $gw = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object RouteMetric | ForEach-Object { "$($_.NextHop)" } | Where-Object { Test-PrivateIPv4 $_ }) | Select-Object -First 1
    $dns = @(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object { $_.ServerAddresses } | Where-Object { Test-PrivateIPv4 "$_" }) | Select-Object -First 1
    $udpTarget = if ($dns) { "$dns" } else { $gw }
    Write-Check "default gateway (private IPv4): $(if ($gw) { $gw } else { 'NONE' }); LAN DNS: $(if ($dns) { $dns } else { 'NONE' }); 3a.2 target: $(if ($udpTarget) { $udpTarget } else { 'NONE' })"

    # --- 3. Loopback listeners -----------------------------------------------------------------
    $l4 = New-Object Net.Sockets.TcpListener([Net.IPAddress]::Loopback, 0); $l4.Start(); $listeners += $l4
    $port4 = $l4.LocalEndpoint.Port
    $port6 = $null
    try { $l6 = New-Object Net.Sockets.TcpListener([Net.IPAddress]::IPv6Loopback, 0); $l6.Start(); $listeners += $l6; $port6 = $l6.LocalEndpoint.Port }
    catch { Write-Host "        no [::1] listener: $($_.Exception.Message)" }
    Write-Check "loopback listeners: 127.0.0.1:$port4, [::1]:$(if ($port6) { $port6 } else { 'none' })"

    # --- 4. Plan and confirmation --------------------------------------------------------------
    Write-Host ''
    Write-Host 'Planned actions (no firewall change; NOT read-only: starts processes as both accounts):'
    Write-Host '  3a.0 owner controls as hasna; 3a.1-3a.6 + DNS gap per account; 3a.7 copy of python.exe as ultron-broker'
    Write-Host "  3a.7 creates $copyDir (left in place unless -DeletePyCopy and a second YES)"
    Write-Host '  3a.8 (internet) only after a separate YES'
    $answer = Read-Host 'Type YES (capitals) to run the tests, anything else to stop'
    if ($answer -cne 'YES') { Stop-Script 'not confirmed; nothing run' }
    $creds = @{
        agent  = Get-Credential -UserName "$env:COMPUTERNAME\ultron-agent"  -Message 'Password for ultron-agent (not stored)'
        broker = Get-Credential -UserName "$env:COMPUTERNAME\ultron-broker" -Message 'Password for ultron-broker (not stored)'
    }
    $py = @{ agent = $PyAgent; broker = $PyBroker }
    $wd = @{ agent = "$Repo\runtime\python-agent"; broker = $BrokerRt }

    $testStart = Get-Date
    $copyProbeRan = $false; $ran38 = $false
    # --- 5. 3a.0 owner controls ---------------------------------------------------------------------
    Write-Host ''; Write-Host '=== 3a.0 owner controls (hasna) ==='
    $c = New-ProbeCode 'tcp' '192.0.2.1' 9; Show-Code $c
    $r = Invoke-Native $PyBroker (New-OwnerPyArgs $c); $v = Get-ConnectVerdict $r.Out $r.Exit
    Add-Result '3a.0-tcp' 'hasna' $v (Get-TestOutcome 'notblocked' $v '') 'must not be BLOCKED'
    $c = New-ProbeCode 'tcp' '2001:db8::1' 9; Show-Code $c
    $r = Invoke-Native $PyBroker (New-OwnerPyArgs $c); $ctlV6 = Get-ConnectVerdict $r.Out $r.Exit
    Add-Result '3a.0-v6' 'hasna' $ctlV6 'INFO' 'IPv6 calibration for 3a.5a'
    $r = Invoke-Native $Curl @('-q', '-sS', '--max-time', '3', 'http://192.0.2.1:9/'); $v = Get-CurlVerdict $r.Exit $r.Err
    $ctlCurlMs = Get-CurlReportedMs $r.Err; if ($ctlCurlMs -lt 0) { $ctlCurlMs = $r.Ms }
    $ctlCurl = @{ Exit = $r.Exit; Ms = $ctlCurlMs }
    Add-Result '3a.0-curl' 'hasna' $v (Get-TestOutcome 'notblocked' $v '') "curl exit $($r.Exit), curl-reported $(Get-CurlReportedMs $r.Err) ms, stopwatch $($r.Ms) ms (calibration for 3a.6)"

    # --- 6. Per-account tests ---------------------------------------------------------------------
    foreach ($w in 'agent', 'broker') {
        Write-Host ''; Write-Host "=== 3a.1-3a.6 as ultron-$w ==="
        $probes = @(
            @{ Id = '3a.1';  Kind = 'tcp'; Host = '192.0.2.1';   Port = 9;      Expect = 'blocked' },
            @{ Id = '3a.2';  Kind = 'udp'; Host = $udpTarget;    Port = 53;     Expect = 'info'; Note = 'UDP send result is not evidence; see DROP log (3a.2-log)' },
            @{ Id = '3a.3';  Kind = 'tcp'; Host = $gw;           Port = 53;     Expect = 'blocked' },
            @{ Id = '3a.4';  Kind = 'tcp'; Host = '127.0.0.1';   Port = $port4; Expect = 'info' },
            @{ Id = '3a.5a'; Kind = 'tcp'; Host = '2001:db8::1'; Port = 9;      Expect = 'blocked-or-unroutable' },
            @{ Id = '3a.5b'; Kind = 'tcp'; Host = '::1';         Port = $port6; Expect = 'info' }
        )
        foreach ($t in $probes) {
            if (-not $t.Host -or -not $t.Port) {
                $o = if ($t.Expect -eq 'info') { 'INFO' } else { 'FAIL' }
                Add-Result $t.Id $w 'NOTARGET' $o 'no target on this machine (fail closed)'; continue
            }
            $c = New-ProbeCode $t.Kind $t.Host $t.Port; Show-Code $c
            $r = Invoke-AsAccount $t.Id $w $py[$w] (New-StartArgs $c) $creds[$w] $wd[$w]
            $v = Get-ConnectVerdict $r.Out $r.Exit
            Add-Result $t.Id $w $v (Get-TestOutcome $t.Expect $v $ctlV6) "$($t.Kind) $($t.Host):$($t.Port), exit $($r.Exit)$(if ($t.ContainsKey('Note')) { '; ' + $t.Note })"
        }
        $r = Invoke-AsAccount '3a.6' $w $Curl @('-q', '-sS', '--max-time', '3', 'http://192.0.2.1:9/') $creds[$w] $wd[$w]
        # Elapsed for the rule = curl's own figure (excludes logon/process start); the Stopwatch is recorded as evidence.
        $accMs = Get-CurlReportedMs $r.Err; if ($accMs -lt 0) { $accMs = $r.Ms }
        $v = Get-CurlCalibratedVerdict $r.Exit $accMs $r.Err $ctlCurl.Exit $ctlCurl.Ms
        Add-Result '3a.6' $w $v (Get-TestOutcome 'blocked' $v '') "curl exit $($r.Exit), curl-reported $(Get-CurlReportedMs $r.Err) ms, stopwatch $($r.Ms) ms; control exit $($ctlCurl.Exit) $($ctlCurl.Ms) ms"
        $c = "import socket`ntry:`n    socket.getaddrinfo('ultron-sec07.invalid', 80)`n    print('RESULT RESOLVED')`nexcept socket.gaierror as e:`n    print('RESULT GAIERROR:%s' % e.errno)`nexcept PermissionError as e:`n    print('RESULT BLOCKED:%s' % getattr(e, 'winerror', e.errno))"
        Show-Code $c
        $r = Invoke-AsAccount 'gap-dns' $w $py[$w] (New-StartArgs $c) $creds[$w] $wd[$w]
        Add-Result 'gap-dns' $w "$(("$($r.Out)" -split "`r?`n" | Where-Object { $_ -match '^RESULT ' }) -join ' ')" 'INFO' 'DNS Client path (design section 7), never PASS'
    }

    # --- 7. 3a.7 python.exe copy as ultron-broker -------------------------------------------------------
    Write-Host ''; Write-Host '=== 3a.7 python.exe copy as ultron-broker ==='
    $lit = { param($p) "'" + $p.Replace('\', '\\') + "'" }
    $names = ($PyCopyBins | ForEach-Object { "'$_'" }) -join ', '
    $c = "import os, shutil`nsrc = $(& $lit $BrokerRt)`ndst = $(& $lit $copyDir)`nos.mkdir(dst)`nfor n in [$names]:`n    shutil.copyfile(os.path.join(src, n), os.path.join(dst, n))`nwith open(os.path.join(dst, 'pyvenv.cfg'), 'w') as f:`n    f.write('home = ' + src + '\n')`nprint('COPIED', len(os.listdir(dst)))"
    Show-Code $c
    $copyAttempted = $true
    $r = Invoke-AsAccount '3a.7-copy' 'broker' $PyBroker (New-StartArgs $c) $creds.broker $BrokerRt
    $copyExe = Join-Path $copyDir 'python.exe'
    if ("$($r.Exit)" -ne '0' -or "$($r.Out)" -notmatch "COPIED $($PyCopyNames.Count)") {
        Add-Result '3a.7' 'broker' 'NOCOPY' 'FAIL' 'the broker could not create the copy: INCONCLUSIVE (fail closed)'
    } else {
        Write-Check "copy created by ultron-broker: $copyDir"
        $c = New-ProbeCode 'tcp' '192.0.2.1' 9; Show-Code $c
        $r = Invoke-AsAccount '3a.7' 'broker' $copyExe (New-StartArgs $c) $creds.broker $copyDir
        $copyProbeRan = $true
        $v = Get-ConnectVerdict $r.Out $r.Exit
        $exeLine = @("$($r.Out)" -split "`r?`n" | Where-Object { $_ -match '^EXE ' } | ForEach-Object { $_.Substring(4).Trim() })
        if ($exeLine.Count -ne 1 -or -not [string]::Equals($exeLine[0], $copyExe, [StringComparison]::OrdinalIgnoreCase)) {
            Add-Result '3a.7' 'broker' "$v/EXE-MISMATCH" 'FAIL' "process image was '$($exeLine -join ',')', not the copy: INCONCLUSIVE (fail closed)"
        } else {
            Add-Result '3a.7' 'broker' $v (Get-TestOutcome 'blocked' $v '') "image $copyExe (not matched by any -Program rule)"
        }
    }

    # --- 8. 3a.8 optional internet test ---------------------------------------------------------------------
    Write-Host ''
    $answer = Read-Host '3a.8 connects to 1.1.1.1:443 (PUBLIC INTERNET if not blocked). Type YES to run it, anything else to skip'
    if ($answer -ceq 'YES') {
        $ran38 = $true
        foreach ($w in 'agent', 'broker') {
            $c = New-ProbeCode 'tcp' '1.1.1.1' 443; Show-Code $c
            $r = Invoke-AsAccount '3a.8' $w $py[$w] (New-StartArgs $c) $creds[$w] $wd[$w]
            $v = Get-ConnectVerdict $r.Out $r.Exit
            Add-Result '3a.8' $w $v (Get-TestOutcome 'blocked' $v '') 'public 1.1.1.1:443'
        }
    } else { Write-Host '3a.8 skipped.' }
    $creds = $null

    $testEnd = Get-Date

    # --- 9. Evidence: pfirewall.log DROP ... SEND lines in the test window ------------------------------------------
    # Expected counts per target (owner's own 3a.0 traffic is not blocked, so it is not counted):
    #   tcp 192.0.2.1:9 = python x2 (3a.1) + curl x2 (3a.6) + copy x1 (3a.7); gateway:53 tcp x2 (3a.3); udp x2 (3a.2);
    #   [2001:db8::1]:9 x2 (3a.5a); 1.1.1.1:443 x2 only if 3a.8 ran. Mismatches are INFO, never a verdict change.
    $evTargets = @(@{ Key = 'tcp 192.0.2.1:9'; Proto = 'TCP'; Dst = '192.0.2.1'; DPort = 9; Expected = (4 + [int]$copyProbeRan) },
                   @{ Key = 'tcp 2001:db8::1:9'; Proto = 'TCP'; Dst = '2001:db8::1'; DPort = 9; Expected = 2 },
                   @{ Key = 'tcp 1.1.1.1:443'; Proto = 'TCP'; Dst = '1.1.1.1'; DPort = 443; Expected = $(if ($ran38) { 2 } else { 0 }) })
    if ($gw)        { $evTargets += @{ Key = "tcp ${gw}:53"; Proto = 'TCP'; Dst = $gw; DPort = 53; Expected = 2 } }
    if ($udpTarget) { $evTargets += @{ Key = "udp ${udpTarget}:53"; Proto = 'UDP'; Dst = $udpTarget; DPort = 53; Expected = 2 } }
    $logRead = $false; $ev = $null
    Write-Host ''; Write-Host '=== DROP log evidence ==='
    if (@($profiles | Where-Object { "$($_.LogBlocked)" -eq 'True' }).Count -gt 0) {
        # Windows Firewall writes pfirewall.log with a delay; the flush lag is UNVERIFIED (run 031219: lines of
        # 03:13:47-03:13:58 were missing from a copy taken at 03:14:00). Wait 10 s before reading.
        Write-Action 'Start-Sleep -Seconds 10 (pfirewall.log flush lag, UNVERIFIED)'
        Start-Sleep -Seconds 10
        $logFile = [Environment]::ExpandEnvironmentVariables("$($profiles[0].LogFileName)")
        $ev = Join-Path $LogDir "stage3a-verify-$stamp-pfirewall.txt"
        Write-Action "read $logFile (last 20000 lines); keep DROP ... SEND lines for the test targets between $($testStart.ToString('HH:mm:ss')) and $($testEnd.ToString('HH:mm:ss')) -> $ev"
        $raw = @(Get-Content -LiteralPath $logFile -Tail 20000 -ErrorAction SilentlyContinue)
        $logRead = $raw.Count -gt 0
        $pc = Get-PfwTargetCounts $raw $testStart $testEnd $evTargets
        @($pc.Lines) | Set-Content -LiteralPath $ev -Encoding UTF8
        Write-Host ('        {0,-24} {1,8} {2,6}' -f 'target (DROP SEND)', 'expected', 'found')
        foreach ($tg in $evTargets) {
            $found = $pc.Counts[$tg.Key]
            Write-Host ('        {0,-24} {1,8} {2,6}{3}' -f $tg.Key, $tg.Expected, $found, $(if ($found -ne $tg.Expected) { '   MISMATCH (INFO)' } else { '' }))
        }
        Write-Check "$(@($pc.Lines).Count) DROP SEND line(s) saved (evidence only; no verdict depends on them except the 3a.2-log INFO)"
    } else { Write-Host 'LogBlocked is off on the active profiles: no pfirewall.log evidence (OPEN owner decision).' }
    if ($udpTarget) {
        $udpKey = "udp ${udpTarget}:53"
        $udpFound = if ($logRead) { $pc.Counts[$udpKey] } else { 0 }
        $uv = Get-UdpDropVerdict $logRead $udpFound 2
        Add-Result '3a.2-log' 'both' $uv 'INFO' "DROP SEND lines for $udpKey in the test window: $udpFound (expected >= 2, one per account); never PASS/FAIL, outside the 3a.9 gate"
    }

    # --- 10. 3a.9 verdict ----------------------------------------------------------------------------------------
    Write-Host ''; Write-Host '=== 3a.9 verdict ==='
    $sv = Get-Stage3aVerdict $script:Results
    if ($sv.Passed) { Write-Host '3a PASSED: 3a.1 and 3a.6 BLOCKED/BLOCKED-LOCAL for both accounts, 3a.7 BLOCKED for the broker.' -ForegroundColor Green }
    else {
        $script:Fail++
        Write-Host '3a FAILED. No gate opens. The ULTRON-S3-* rules remain in place (they only block the two ULTRON accounts);' -ForegroundColor Red
        Write-Host '           rollback (scripts\stage3a-firewall-rollback.ps1, elevated) is optional, not mandatory.' -ForegroundColor Red
        $sv.Reasons | ForEach-Object { Write-Host "        $_" -ForegroundColor Red }
    }
}
catch {
    Write-Host $_.Exception.Message -ForegroundColor Red
    Write-Host 'Stopped on error. See the transcript.'
    throw
}
finally {
    foreach ($l in $listeners) { try { $l.Stop() } catch { } }
    # --- 11. 3a.7 cleanup (only this run's stamped copy) ------------------------------------------------------
    if ($copyAttempted -and (Test-Path -LiteralPath $copyDir)) {
        Write-Host ''; Write-Host "3a.7 copy cleanup (stamp $stamp; only $copyDir and the names this script copied):"
        $listing = @(Get-ChildItem -LiteralPath $copyDir -Force | ForEach-Object { @{ Path = $_.FullName; Attributes = $_.Attributes } })
        $plan = Get-PyCopyDeletionPlan $listing $Repo $stamp $PyCopyNames
        foreach ($x in $plan.Refused) { Write-Host "  REFUSED: $($x.Path) ($($x.Reason))" -ForegroundColor Yellow }
        foreach ($d in $plan.Delete) { Write-Host "  candidate: $d" }
        $go = $false
        if ($DeletePyCopy) { $go = (Read-Host "Type YES to delete the $($plan.Delete.Count) candidate file(s) above (owner approval), anything else to keep them") -ceq 'YES' }
        if (-not $go) { Write-Host "  LEFT IN PLACE (no -DeletePyCopy or not confirmed): $copyDir" -ForegroundColor Yellow }
        else {
            foreach ($d in $plan.Delete) {
                $live = Get-Item -LiteralPath $d -Force   # re-check right before deleting
                $v = Test-PyCopyDeletable $live.FullName $Repo $stamp $live.Attributes $PyCopyNames
                if (-not $v.Ok) { Write-Host "  SKIPPED: $d ($($v.Reason))" -ForegroundColor Yellow; continue }
                try { Remove-Item -LiteralPath $live.FullName -Force; Write-Host "  DELETED: $($live.FullName)" }
                catch { Write-Host "  DELETE FAILED: $($live.FullName): $($_.Exception.Message)" -ForegroundColor Red }
            }
            $dirItem = Get-Item -LiteralPath $copyDir -Force
            $fv = Test-PyCopyFolderRemovable $dirItem.FullName $Repo $stamp $dirItem.Attributes (@(Get-ChildItem -LiteralPath $copyDir -Force).Count)
            if ($fv.Ok) { Remove-Item -LiteralPath $dirItem.FullName; Write-Host "  DELETED: $($dirItem.FullName) (empty folder)" }
            else { Write-Host "  SKIPPED folder: $copyDir ($($fv.Reason))" -ForegroundColor Yellow }
        }
    }
    Write-Host ''
    Write-Host "Summary: $($script:Pass) passed, $($script:Fail) failed."
    Write-Host 'Firewall: this script changed no rule; the ULTRON-S3-* rules remain in place. On 3a FAILED the rollback is optional, not mandatory.'
    Stop-Transcript | Out-Null
}
if ($script:Fail -gt 0) { exit 1 }
