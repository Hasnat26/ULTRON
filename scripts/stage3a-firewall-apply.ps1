#Requires -Version 5.1
#Requires -PSEdition Desktop
<#
ULTRON stage 3a: block ALL outbound traffic of ultron-agent and ultron-broker with Windows Firewall
(docs/architecture/stage3-firewall-design.md v2.1, sections 4 and 6). Elevated, owner only. NOT RUN YET.

Does ONLY this, in this order:
   1. pre-checks: elevated; owner is hasna; both accounts exist; no rule named ULTRON-S3-* exists yet
   2. snapshot: rule count, SHA-256 of the sorted Name|Direction|Action|Enabled|Profile list, profile values
   3. owner control (hasna, before): python TCP connect to 192.0.2.1:9 (TEST-NET-1) must NOT be BLOCKED
   4. guard on the planned rule specs (Test-RuleSpec); any refusal = stop before any change
   5. print plan; YES
   6. backups\stage3a-<stamp>-*: SIDs, rule list before, profile values (JSON)
   7. optional (-LogBlocked): Set-NetFirewallProfile -All -LogBlocked True (old values saved in step 6)
   8. per rule: New-NetFirewallRule, then read back (rule, port, address, security, application filters) and
      run the SAME guard on the read-back values; mismatch = remove THAT rule (by exact name) and stop
   9. after: rules except ULTRON-S3-* hash-identical to the snapshot; profile values unchanged (except
      LogBlocked if -LogBlocked); owner control again: still NOT BLOCKED
Rules created (group "ULTRON stage 3"; Outbound; Block; Protocol Any; Profile Any; Authentication NotRequired;
no RemoteAddress):
   ULTRON-S3-agent-block-out   -LocalUser "D:(A;;CC;;;<ultron-agent SID>)"
   ULTRON-S3-broker-block-out  -LocalUser "D:(A;;CC;;;<ultron-broker SID>)"
   with -WithProgramRules also (option (b), defence in depth, never instead of the two above):
   ULTRON-S3-agent-pyexe-block-out   -Program D:\ULTRON\runtime\python-agent\python.exe
   ULTRON-S3-broker-pyexe-block-out  -Program D:\ULTRON\runtime\python-broker\python.exe
The default outbound action is never changed. No inbound rule. Nothing is deleted except a rule this run
just created whose read-back fails the guard. Stops on the first error (no retry).
Next: scripts\stage3a-firewall-verify.ps1 (tests 3a.0-3a.9). Undo: scripts\stage3a-firewall-rollback.ps1.

UNVERIFIED (design section 3 and UNVERIFIED list):
  - that -LocalUser matches plain (non-IPsec) outbound traffic (only the verify script's 3a.9 settles it)
  - that New-NetFirewallRule accepts -LocalUser together with -Action Block and -Authentication NotRequired
    (if it refuses, this script stops; that is a design finding, not something to work around)
  - the exact read-back strings (Profile 'Any', Protocol 'Any', RemoteAddress 'Any', Authentication
    'NotRequired', LocalUser as SDDL, Program 'Any'); a different form makes the guard refuse = fail closed
  - that a WFP drop surfaces in Python as WinError 10013 (owner control only needs "not BLOCKED")
How to run (owner only), from an unelevated prompt:
  Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-NoExit','-File','D:\ULTRON\scripts\stage3a-firewall-apply.ps1'
  (add ,'-WithProgramRules' and/or ,'-LogBlocked' to the list if decided)
#>
param([switch]$WithProgramRules, [switch]$LogBlocked)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Repo       = 'D:\ULTRON'
$LogDir     = Join-Path $Repo 'logs'
$BackupDir  = Join-Path $Repo 'backups'
$RulePrefix = 'ULTRON-S3-'
$RuleGroup  = 'ULTRON stage 3'
$PyAgent    = "$Repo\runtime\python-agent\python.exe"
$PyBroker   = "$Repo\runtime\python-broker\python.exe"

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
# Pure: SHA-256 (hex) of the ordinal-sorted rows, skipping rows whose first field starts with $ExcludePrefix.
function Get-RowsHash([string[]]$Rows, [string]$ExcludePrefix) {
    $keep = @($Rows | Where-Object { -not ($ExcludePrefix -and "$_".StartsWith($ExcludePrefix, [StringComparison]::Ordinal)) })
    [Array]::Sort($keep, [StringComparer]::Ordinal)
    $bytes = [Text.Encoding]::UTF8.GetBytes(($keep -join "`n"))
    $sha = [Security.Cryptography.SHA256]::Create()
    try { -join ($sha.ComputeHash($bytes) | ForEach-Object { $_.ToString('X2') }) } finally { $sha.Dispose() }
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
# ---- end of shared pure functions -------------------------------------------------------------------

# Pure (apply only): does the read-back rule target the same account/program as the planned one?
# Both specs must already have passed Test-RuleSpec. Returns @{ Ok; Reason }.
function Test-SameTarget([hashtable]$Planned, [hashtable]$ReadBack) {
    $pu = "$($Planned.LocalUser)"; $ru = "$($ReadBack.LocalUser)"
    if ($pu -and $pu -ne 'Any') {
        $want = (Get-SddlAceSummary $pu)[0].Sid
        $aces = Get-SddlAceSummary $ru
        if ($null -eq $aces -or @($aces).Count -ne 1) { return @{ Ok = $false; Reason = "read-back LocalUser '$ru' unusable" } }
        if ($aces[0].Sid -cne $want) { return @{ Ok = $false; Reason = "read-back LocalUser SID $($aces[0].Sid), planned $want" } }
        return @{ Ok = $true; Reason = '' }
    }
    if (-not [string]::Equals("$($Planned.Program)", "$($ReadBack.Program)", [StringComparison]::OrdinalIgnoreCase)) {
        return @{ Ok = $false; Reason = "read-back Program '$($ReadBack.Program)', planned '$($Planned.Program)'" }
    }
    if ($ru -and $ru -ne 'Any') { return @{ Ok = $false; Reason = "read-back has LocalUser '$ru' on a Program rule" } }
    return @{ Ok = $true; Reason = '' }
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
function New-PyArgs([string]$Code) {
    $b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Code))
    @('-I', '-c', "import base64;exec(base64.b64decode('$b64').decode())")
}
# Native call as the owner (hasna): EAP Continue only around the call (PS 5.1 native stderr rule).
function Invoke-Native([string]$File, [string[]]$NativeArgs) {
    Write-Action "$File $($NativeArgs -join ' ')"
    $prevEap = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $out = & $File @NativeArgs 2>&1 | ForEach-Object { "$_" }
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $prevEap }
    $out | ForEach-Object { Write-Host "        $_" }
    @{ Out = ($out -join "`n"); Code = $code }
}
function Invoke-OwnerControl([string]$Label) {
    $code = New-ProbeCode 'tcp' '192.0.2.1' 9
    Write-Host "        (owner control $Label, probe code:)"; $code -split "`r?`n" | ForEach-Object { Write-Host "        | $_" }
    $r = Invoke-Native $PyBroker (New-PyArgs $code)
    $v = Get-ConnectVerdict $r.Out $r.Code
    Write-Check "owner control $Label (hasna -> 192.0.2.1:9): $v"
    if ($v -eq 'BLOCKED' -or $v -eq 'NORESULT') { Stop-Script "owner control $Label is $v (must not be BLOCKED; NORESULT = probe did not run)" }
    return $v
}
function Get-RuleRows {
    @(Get-NetFirewallRule -PolicyStore PersistentStore | ForEach-Object { "$($_.Name)|$($_.Direction)|$($_.Action)|$($_.Enabled)|$($_.Profile)" })
}
function Get-ProfileValues {
    @(Get-NetFirewallProfile -PolicyStore PersistentStore | Sort-Object Name | ForEach-Object {
        [ordered]@{ Name = "$($_.Name)"; Enabled = "$($_.Enabled)"; DefaultInboundAction = "$($_.DefaultInboundAction)";
                    DefaultOutboundAction = "$($_.DefaultOutboundAction)"; LogBlocked = "$($_.LogBlocked)"; LogAllowed = "$($_.LogAllowed)";
                    LogFileName = "$($_.LogFileName)" } })
}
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
function Show-Spec([hashtable]$S) {
    foreach ($k in 'Name', 'Group', 'Direction', 'Action', 'Enabled', 'Protocol', 'Profile', 'Authentication', 'RemoteAddress', 'LocalUser', 'Program') {
        Write-Host ("          {0,-15} {1}" -f $k, (@($S[$k]) -join ','))
    }
}

if (-not (Test-Path $LogDir))    { New-Item -ItemType Directory -Path $LogDir | Out-Null }
if (-not (Test-Path $BackupDir)) { New-Item -ItemType Directory -Path $BackupDir | Out-Null }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
Start-Transcript -Path (Join-Path $LogDir "stage3a-apply-$stamp.transcript.log") | Out-Null

try {
    Write-Host 'ULTRON stage 3a - block all outbound traffic of ultron-agent and ultron-broker'

    # --- 1. Pre-checks -------------------------------------------------------------------
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Stop-Script 'not elevated. Launch with Start-Process -Verb RunAs (see header).'
    }
    $OwnerSid = $id.User.Value
    Write-Check "running elevated as $($id.Name) ($OwnerSid)"
    Write-Host "OWNER IDENTITY: $($id.Name.ToUpperInvariant())" -ForegroundColor Yellow
    if (-not $id.Name.EndsWith('\hasna', [StringComparison]::OrdinalIgnoreCase)) { Stop-Script 'elevated as a different account; stop' }
    $agent  = Get-LocalUser -Name 'ultron-agent'  -ErrorAction SilentlyContinue
    $broker = Get-LocalUser -Name 'ultron-broker' -ErrorAction SilentlyContinue
    if (-not ($agent -and $broker)) { Stop-Script 'ultron-agent and/or ultron-broker do not exist' }
    $AgentSid = $agent.SID.Value; $BrokerSid = $broker.SID.Value
    Write-Check "ultron-agent $AgentSid, ultron-broker $BrokerSid"
    foreach ($p in $PyAgent, $PyBroker) { if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { Stop-Script "missing $p" } }
    $existing = @(Get-NetFirewallRule -Name "$RulePrefix*" -PolicyStore PersistentStore -ErrorAction SilentlyContinue)
    if ($existing.Count) { Stop-Script "rules $RulePrefix* already exist ($($existing.Name -join ', ')); stage 3a may have run. Run the rollback first or check manually." }
    Write-Check "no $RulePrefix* rule exists"

    # --- 2. Snapshot -------------------------------------------------------------------------
    $rowsBefore = Get-RuleRows
    $hashBefore = Get-RowsHash $rowsBefore ''
    $profBefore = Get-ProfileValues
    Write-Check "before: $($rowsBefore.Count) rules, list hash $hashBefore"
    $profBefore | ForEach-Object { Write-Check ("profile {0}: Enabled {1}, DefaultOutbound {2}, LogBlocked {3}" -f $_.Name, $_.Enabled, $_.DefaultOutboundAction, $_.LogBlocked) }

    # --- 3. Owner control (before) -----------------------------------------------------------
    $ctlBefore = Invoke-OwnerControl 'BEFORE'

    # --- 4. Planned specs + guard -------------------------------------------------------------
    $sids = @($AgentSid, $BrokerSid); $progs = @($PyAgent, $PyBroker)
    function New-Spec([string]$Name, [string]$LocalUser, [string]$Program) {
        @{ Name = $Name; Group = $RuleGroup; Direction = 'Outbound'; Action = 'Block'; Enabled = 'True'; Protocol = 'Any'; Profile = 'Any';
           Authentication = 'NotRequired'; RemoteAddress = @('Any'); LocalUser = $LocalUser; Program = $Program }
    }
    $specs = @(
        (New-Spec "${RulePrefix}agent-block-out"  "D:(A;;CC;;;$AgentSid)"  ''),
        (New-Spec "${RulePrefix}broker-block-out" "D:(A;;CC;;;$BrokerSid)" '')
    )
    if ($WithProgramRules) {
        $specs += (New-Spec "${RulePrefix}agent-pyexe-block-out"  '' $PyAgent)
        $specs += (New-Spec "${RulePrefix}broker-pyexe-block-out" '' $PyBroker)
    }
    foreach ($s in $specs) {
        $g = Test-RuleSpec $s $sids $progs
        if (-not $g.Ok) { Stop-Script "guard refused planned rule $($s.Name): $($g.Reason). No changes made." }
    }
    Write-Check "guard accepted $($specs.Count) planned rule(s)"

    # --- 5. Plan and confirmation -------------------------------------------------------------
    Write-Host ''
    Write-Host 'Planned changes (in this order):'
    Write-Host "  backups: SIDs, rule list, profile values -> $BackupDir\stage3a-$stamp-*"
    if ($LogBlocked) { Write-Host '  Set-NetFirewallProfile -All -LogBlocked True   (global; old values in the backup; rollback -ProfileBackup restores)' }
    foreach ($s in $specs) {
        $cond = if ($s.LocalUser) { "-LocalUser `"$($s.LocalUser)`"" } else { "-Program `"$($s.Program)`"" }
        Write-Host "  New-NetFirewallRule -Name $($s.Name) -Group `"$RuleGroup`" -Direction Outbound -Action Block -Protocol Any -Profile Any -Authentication NotRequired $cond"
    }
    Write-Host '  default outbound action NOT changed; no inbound rule; no RemoteAddress; nothing deleted'
    $answer = Read-Host 'Type YES (capitals) to continue, anything else to stop'
    if ($answer -cne 'YES') { Stop-Script 'not confirmed; no changes made' }

    # --- 6. Backups -------------------------------------------------------------------------
    $base = Join-Path $BackupDir "stage3a-$stamp"
    Write-Action "write $base-sids.txt, $base-rules-before.txt, $base-profiles-before.json"
    "ultron-agent=$AgentSid`r`nultron-broker=$BrokerSid`r`nowner=$OwnerSid" | Set-Content -LiteralPath "$base-sids.txt" -Encoding ASCII
    $rowsBefore | Set-Content -LiteralPath "$base-rules-before.txt" -Encoding UTF8
    ($profBefore | ConvertTo-Json) | Set-Content -LiteralPath "$base-profiles-before.json" -Encoding UTF8

    # --- 7. Optional LogBlocked ---------------------------------------------------------------
    if ($LogBlocked) {
        Write-Action 'Set-NetFirewallProfile -All -LogBlocked True'
        Set-NetFirewallProfile -All -LogBlocked True
    }

    # --- 8. Create, read back, guard again ----------------------------------------------------
    foreach ($s in $specs) {
        $p = @{ Name = $s.Name; DisplayName = $s.Name; Group = $RuleGroup; Description = 'ULTRON stage 3a (design v2.1)';
                Direction = 'Outbound'; Action = 'Block'; Enabled = 'True'; Protocol = 'Any'; Profile = 'Any'; Authentication = 'NotRequired' }
        if ($s.LocalUser) { $p.LocalUser = $s.LocalUser } else { $p.Program = $s.Program }
        Write-Action "New-NetFirewallRule $(($p.GetEnumerator() | Sort-Object Name | ForEach-Object { "-$($_.Name) '$($_.Value)'" }) -join ' ')"
        New-NetFirewallRule @p | Out-Null
        $rb = Read-RuleSpec $s.Name
        Write-Host '        read back:'; Show-Spec $rb
        $g = Test-RuleSpec $rb $sids $progs
        if ($g.Ok) { $g = Test-SameTarget $s $rb }
        if (-not $g.Ok) {
            Write-Action "Remove-NetFirewallRule -Name $($s.Name)   (read-back failed the guard)"
            Remove-NetFirewallRule -Name $s.Name -PolicyStore PersistentStore
            Stop-Script "read-back of $($s.Name) failed: $($g.Reason). That rule was removed; earlier rules of this run remain (blocking only)."
        }
        Write-Check "read-back of $($s.Name) passes the guard"
    }

    # --- 9. After checks ------------------------------------------------------------------------
    $rowsAfter = Get-RuleRows
    $hashOthers = Get-RowsHash $rowsAfter $RulePrefix
    $ours = @($rowsAfter | Where-Object { $_.StartsWith($RulePrefix, [StringComparison]::Ordinal) })
    Write-Check "after: $($rowsAfter.Count) rules; $($ours.Count) $RulePrefix* rules; hash of all others $hashOthers"
    if ($hashOthers -ne $hashBefore) { Stop-Script 'rules other than ULTRON-S3-* changed during the run (hash differs from the snapshot); review manually' }
    if ($ours.Count -ne $specs.Count) { Stop-Script "expected $($specs.Count) $RulePrefix* rules, found $($ours.Count)" }
    Write-Check 'all other rules hash-identical to the snapshot'
    $profAfter = Get-ProfileValues
    foreach ($i in 0..($profBefore.Count - 1)) {
        foreach ($k in 'Name', 'Enabled', 'DefaultInboundAction', 'DefaultOutboundAction', 'LogAllowed', 'LogFileName') {
            if ($profAfter[$i][$k] -ne $profBefore[$i][$k]) { Stop-Script "profile $($profBefore[$i].Name) $k changed: '$($profBefore[$i][$k])' -> '$($profAfter[$i][$k])'" }
        }
        if (-not $LogBlocked -and $profAfter[$i].LogBlocked -ne $profBefore[$i].LogBlocked) { Stop-Script "profile $($profBefore[$i].Name) LogBlocked changed unexpectedly" }
    }
    Write-Check 'profile values unchanged (default actions untouched)'
    $ctlAfter = Invoke-OwnerControl 'AFTER'
    if ($ctlAfter -ne $ctlBefore) { Write-Host "NOTE:   owner control differs before/after ($ctlBefore -> $ctlAfter); not BLOCKED, so no lockout; inspect." -ForegroundColor Yellow }

    Write-Host ''
    Write-Host 'Stage 3a rules applied. NOT yet proven: run scripts\stage3a-firewall-verify.ps1 (3a.9 decides PASS/FAIL).'
    Write-Host "Backups: $base-*"
}
catch {
    Write-Host $_.Exception.Message -ForegroundColor Red
    Write-Host 'Stopped on first error. Rules created before this point remain (they only block the ULTRON accounts); see the transcript. Undo: scripts\stage3a-firewall-rollback.ps1'
    throw
}
finally {
    Stop-Transcript | Out-Null
}
