#Requires -Version 5.1
#Requires -PSEdition Desktop
<#
ULTRON isolation, stage 2 verification (docs/architecture/isolation-options-v1.md, sections 6.2 and 6.7).
NOT RUN YET. Run after scripts\stage2-acls.ps1. Changes no ACL, no account, no firewall rule, no task.

Part A (always, read-only): ACL checks with Get-Acl
  - D:\ has an explicit agent deny; D:\ULTRON has inheritance off, an explicit agent deny, explicit
    owner Full control and no Allow for Users / Authenticated Users
  - explicit agent denies on D:\$RECYCLE.BIN, C:\ProgramData\Claude, C:\ProgramData\Claude\Logs
  - the expected grants on src, runtime\python-*, workspace, runtime\audit, runtime\approvals,
    runtime\kill, policy; the broker has no write-type Allow on src, policy, runtime\kill,
    runtime\approvals, scripts
  - section 6.2 item 2: every folder on D: with protected ACLs (inheritance off) that has no agent deny
    AND allows agent / Users / Authenticated Users / Everyone / Interactive / All Application Packages /
    Network (a GAP); protected folders allowing only owner/Administrators/SYSTEM are counted as INFO
Part C (always, read-only): section 6.2 item 7, re-runs scripts\checks\scan-explicit-broad-write-acl.ps1
  -Root D:\ and compares with baseline B12 (only D:\ and D:\$RECYCLE.BIN).

Part B (ONLY with -EffectTests, separate YES): NOT read-only. Starts cmd.exe / python.exe / whoami.exe
as ultron-agent and ultron-broker (Get-Credential, password typed by the owner, not stored) and
ATTEMPTS writes that must be denied. One test (B01, broker writes to workspace) is expected to SUCCEED
and creates workspace\ultron-stage2-test-<stamp>.txt.
Fixture cleanup (owner approval 2026-12-09): at the end of Part B, and only if all A16/A17 fixtures were
created, the script deletes ONLY this run's fixtures, matched by exact stamped name (Test-FixtureDeletable):
zz_stage2_newfile_<stamp>.py and zz_stage2_newfile2_<stamp>.py in src\ultron, zz_stage2_newfile_<stamp>.py in
runtime\python-agent, ultron-stage2-test-<stamp>*.txt in workspace. Never other names or folders, never
directories or reparse points; prints each DELETED path and each MISSING expected fixture.
A16a/A16b/A17 (new-file ACL check): before the tests this elevated script, as the owner, creates
src\ultron\zz_stage2_newfile_<stamp>.py (in place), src\ultron\zz_stage2_newfile2_<stamp>.py (created in
logs\ and moved with Move-Item) and runtime\python-agent\zz_stage2_newfile_<stamp>.py (in place), prints
their SDDL and icacls output plus that of src\ultron\broker.py, then ultron-agent reads each directly in
Python. A FAIL there is a finding about how new files inherit, not a script error.
A16b is two steps (known limitation L1, section 6.12 d): A16b-L1 is INFO only (never PASS/FAIL): the agent
tries to read the moved file and is expected to get DENIED. Then this script (owner, elevated) runs
`icacls <that file> /reset` on that ONE fixture file only, and A16b is the agent reading it again:
READ_OK = PASS (the documented repair works). The fixtures are removed by the fixture cleanup below.
Stage 2b (scripts\stage2b-broker-deny.ps1): Part A checks the explicit broker deny on D:\, D:\$RECYCLE.BIN,
C:\ProgramData\Claude and ...\Logs, and that D:\ULTRON and src carry no broker deny (protected island).
The broker tests B01-B06 run python.exe directly (cmd.exe probes parent folders, which the broker can no
longer read after stage 2b). Outside D:\ULTRON the broker only ATTEMPTS two things that must be denied:
B12 creates D:\ultron-stage2b-test-<stamp>.txt (target must be absent afterwards) and B13 lists D:\.
No other D: folder is touched or listed as ultron-broker. Before stage 2b, B12 and B13 FAIL (the broker
has Authenticated Users Modify on D:\; if B12 FAILs the file it created stays at D:\ for the owner).
Output of each test goes to logs\stage2-verify-<stamp>-<id>.out/.err.
A 'denied' (cmd) test passes only if: exit code nonzero AND target absent AND "Access is denied" appears
in .err or .out; nonzero exit without that text is a FAIL ("denied for an unknown reason").
Python tests (A11-A17, B01-B06, B08, B12, B13) run python.exe -I -c with the code base64-encoded on the command line;
the code is printed in the transcript. They pass on exit 0 plus the stated stdout marker.
UNVERIFIED/KNOWN: cmd.exe /c with paths under D:\ULTRON fails for ultron-agent because cmd lists parent
directories (diagnosis 2026-12-08, logs\diag\a10-diag-20261208-214320); ULTRON components must be
launched directly, never via cmd or shell=True. Consequence: a cmd-based 'denied' PASS (A01-A08)
may come from cmd's path probing rather than from the write itself; A12-A14 test the same denials
directly in Python.
Part C counts only if the scan reports the baseline hit on D:\ itself (positive control).
UNVERIFIED: that cmd.exe prints the English text "Access is denied." on this machine's display language.

Not in this script: the schtasks launch-model test (needs the scheduled tasks; none are created by
stage 2 scripts), SEC-02/03/06 OS-level cases (need the Broker), firewall (stage 3).

UNVERIFIED:
  - Start-Process -Credential with -NoNewWindow and -RedirectStandardOutput/-Error from an elevated
    prompt (the redirect files are opened by the parent, i.e. the owner; ASSUMPTION)
  - that a new account can start a process without -LoadUserProfile and without a prior logon
  - that cmd.exe "echo x> file" returns a nonzero exit code on "Access is denied"
  - the exact rights mask Get-Acl reports for icacls (OI)(CI)F / RX / M / R
Pass/fail is decided by the OS result (exit code + Test-Path), never by a model.

How to run (owner only): Windows PowerShell 5.1, "Run as administrator" (Get-Acl on C:\ProgramData\Claude\Logs
needs it):
  powershell -NoProfile -ExecutionPolicy Bypass -File D:\ULTRON\scripts\stage2-verify.ps1
  powershell -NoProfile -ExecutionPolicy Bypass -File D:\ULTRON\scripts\stage2-verify.ps1 -EffectTests
#>
param([switch]$EffectTests)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Repo      = 'D:\ULTRON'
$LogDir    = Join-Path $Repo 'logs'
$Recycle   = 'D:\$RECYCLE.BIN'
$ClaudePD  = 'C:\ProgramData\Claude'
$ClaudeLog = 'C:\ProgramData\Claude\Logs'
$SidUsers  = 'S-1-5-32-545'
$SidAuth   = 'S-1-5-11'
# WriteData|AppendData|WriteEA|DeleteChild|WriteAttributes|Delete|WRITE_DAC|WRITE_OWNER|GENERIC_ALL|GENERIC_WRITE
$WriteMask = 0x2 -bor 0x4 -bor 0x10 -bor 0x40 -bor 0x100 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000
$ReadExec  = [int64][Security.AccessControl.FileSystemRights]::ReadAndExecute

$script:Fail = 0
$script:Pass = 0
function Write-Result([bool]$Ok, [string]$Text) {
    if ($Ok) { $script:Pass++; Write-Host "PASS:   $Text" -ForegroundColor Green }
    else     { $script:Fail++; Write-Host "FAIL:   $Text" -ForegroundColor Red }
}
function Write-Action([string]$Text) { Write-Host "ACTION: $Text" -ForegroundColor Cyan }
function Stop-Script([string]$Text)  { throw "STOPPED: $Text" }

function Get-Rules([string]$Path, [string]$Sid) {
    $acl = Get-Acl -LiteralPath $Path
    @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object { $_.IdentityReference.Value -eq $Sid })
}
function Test-Deny([string]$Path, [string]$Sid, [bool]$Explicit) {
    @(Get-Rules $Path $Sid | Where-Object { $_.AccessControlType -eq 'Deny' -and ($_.IsInherited -ne $Explicit) -and
        ([int64]$_.FileSystemRights -band [int64][Security.AccessControl.FileSystemRights]::FullControl) -eq [int64][Security.AccessControl.FileSystemRights]::FullControl }).Count -gt 0
}
function Test-Allow([string]$Path, [string]$Sid, [int64]$Mask) {
    @(Get-Rules $Path $Sid | Where-Object { $_.AccessControlType -eq 'Allow' -and -not $_.IsInherited -and
        (([int64]$_.FileSystemRights -band $Mask) -eq $Mask) }).Count -gt 0
}
function Test-NoWriteAllow([string]$Path, [string]$Sid) {
    @(Get-Rules $Path $Sid | Where-Object { $_.AccessControlType -eq 'Allow' -and ([int64]$_.FileSystemRights -band $WriteMask) }).Count -eq 0
}
# Pure function (section 6.2 item 2): SIDs from the watch list (the account itself plus broad groups)
# that have an Allow ACE (any flags, inherit-only included) in the DACL of an SDDL string. A protected
# folder without a deny for that account (ultron-agent or ultron-broker) is a GAP only if this returns
# something; folders allowing only owner/Administrators/SYSTEM are not.
function Get-ProtectedGapSids([string]$Sddl, [string]$AccountSid) {
    $watch = @($AccountSid, 'S-1-5-32-545', 'S-1-5-11', 'S-1-1-0', 'S-1-5-4', 'S-1-15-2-1', 'S-1-5-2')
    $sd = New-Object Security.AccessControl.RawSecurityDescriptor($Sddl)
    if (-not $sd.DiscretionaryAcl) { return @('NULL-DACL') }   # no DACL = everyone has full access
    @($sd.DiscretionaryAcl | Where-Object {
        $_.AceQualifier -eq [Security.AccessControl.AceQualifier]::AccessAllowed -and $_.SecurityIdentifier.Value -in $watch
    } | ForEach-Object { $_.SecurityIdentifier.Value } | Sort-Object -Unique)
}

# Pure function: did `icacls <one file> /reset` succeed? Exit 0 AND a summary saying 1 file processed,
# 0 failed (icacls /c-style exit 0 on failure is not trusted, cf. Get-IcaclsVerdict in stage2-acls.ps1).
function Test-ResetOutput([string[]]$Out, [int]$Code) {
    if ($Code -ne 0) { return $false }
    @($Out | Where-Object { "$_" -match 'Successfully processed 1 files; Failed processing 0 files' }).Count -eq 1
}

# Pure function: may this ONE path be deleted as a fixture of the run with $Stamp? (owner approval
# 2026-12-09, "yes deletion ok": only the stamped fixtures of the same run, only in three folders.)
# Allowed, exact names only (case-insensitive):
#   <Repo>\src\ultron\zz_stage2_newfile_<stamp>.py, <Repo>\src\ultron\zz_stage2_newfile2_<stamp>.py
#   <Repo>\runtime\python-agent\zz_stage2_newfile_<stamp>.py
#   <Repo>\workspace\ultron-stage2-test-<stamp><anything without \ * ?>.txt
# Refused: bad stamp, wildcard characters, '..', '/', non-canonical paths, other folders, other names,
# directories, reparse points (symlinks/junctions). Returns @{ Ok = bool; Reason = string }.
function Test-FixtureDeletable([string]$Path, [string]$Repo, [string]$Stamp, [IO.FileAttributes]$Attributes) {
    if ($Stamp -notmatch '^\d{8}-\d{6}$') { return @{ Ok = $false; Reason = "bad stamp '$Stamp'" } }
    if ([string]::IsNullOrEmpty($Path)) { return @{ Ok = $false; Reason = 'empty path' } }
    if ($Path -match '[*?]') { return @{ Ok = $false; Reason = 'wildcard in path' } }
    if ($Path.Contains('..') -or $Path.Contains('/')) { return @{ Ok = $false; Reason = "'..' or '/' in path" } }
    if (-not [string]::Equals([IO.Path]::GetFullPath($Path), $Path, [StringComparison]::OrdinalIgnoreCase)) { return @{ Ok = $false; Reason = 'path not canonical' } }
    if ($Attributes -band [IO.FileAttributes]::ReparsePoint) { return @{ Ok = $false; Reason = 'reparse point' } }
    if ($Attributes -band [IO.FileAttributes]::Directory)    { return @{ Ok = $false; Reason = 'directory' } }
    $dir = [IO.Path]::GetDirectoryName($Path); $leaf = [IO.Path]::GetFileName($Path)
    $allowed = @{
        "$Repo\src\ultron"           = @("zz_stage2_newfile_$Stamp.py", "zz_stage2_newfile2_$Stamp.py")
        "$Repo\runtime\python-agent" = @("zz_stage2_newfile_$Stamp.py")
    }
    $key = @($allowed.Keys | Where-Object { [string]::Equals($_, $dir, [StringComparison]::OrdinalIgnoreCase) })
    if ($key.Count -eq 1) {
        if (@($allowed[$key[0]] | Where-Object { [string]::Equals($_, $leaf, [StringComparison]::OrdinalIgnoreCase) }).Count -eq 1) { return @{ Ok = $true; Reason = '' } }
        return @{ Ok = $false; Reason = 'name is not a fixture of this run' }
    }
    if ([string]::Equals("$Repo\workspace", $dir, [StringComparison]::OrdinalIgnoreCase)) {
        if ($leaf -match ('^ultron-stage2-test-' + [regex]::Escape($Stamp) + '[^\\*?]*\.txt$')) { return @{ Ok = $true; Reason = '' } }
        return @{ Ok = $false; Reason = 'name is not a fixture of this run' }
    }
    return @{ Ok = $false; Reason = 'folder not allowed' }
}
# Pure function: from a listing (@{ Path; Attributes }) of the three folders, return
# @{ Delete = <paths passing Test-FixtureDeletable>; Missing = <expected .py fixtures not in the listing> }.
function Get-FixtureDeletionPlan([object[]]$Entries, [string]$Repo, [string]$Stamp) {
    $del = @($Entries | Where-Object { (Test-FixtureDeletable $_.Path $Repo $Stamp $_.Attributes).Ok } | ForEach-Object { $_.Path })
    $expected = @("$Repo\src\ultron\zz_stage2_newfile_$Stamp.py", "$Repo\src\ultron\zz_stage2_newfile2_$Stamp.py", "$Repo\runtime\python-agent\zz_stage2_newfile_$Stamp.py")
    $missing = @($expected | Where-Object { $x = $_; -not ($del | Where-Object { [string]::Equals($_, $x, [StringComparison]::OrdinalIgnoreCase) }) })
    @{ Delete = $del; Missing = $missing }
}

if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir | Out-Null }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
Start-Transcript -Path (Join-Path $LogDir "stage2-verify-$stamp.transcript.log") | Out-Null

try {
    Write-Host 'ULTRON stage 2 verification'
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Stop-Script 'not elevated. Open Windows PowerShell with "Run as administrator".'
    }
    $OwnerSid = $id.User.Value
    $agent  = Get-LocalUser -Name 'ultron-agent'  -ErrorAction SilentlyContinue
    $broker = Get-LocalUser -Name 'ultron-broker' -ErrorAction SilentlyContinue
    if (-not ($agent -and $broker)) { Stop-Script 'ultron-agent and/or ultron-broker do not exist' }
    $AgentSid = $agent.SID.Value; $BrokerSid = $broker.SID.Value
    Write-Host "owner $OwnerSid, ultron-agent $AgentSid, ultron-broker $BrokerSid"

    # --- Part A: ACL checks (read-only) ------------------------------------------------
    Write-Host ''; Write-Host '=== Part A: ACL checks (read-only) ==='
    Write-Result (Test-Deny 'D:\' $AgentSid $true) 'D:\ has an explicit Full-control deny for ultron-agent'
    Write-Result (Test-Deny "$Repo\src" $AgentSid $false) "$Repo\src has the inherited agent deny (overridden by the explicit RX grant)"
    $repoAcl = Get-Acl -LiteralPath $Repo
    Write-Result $repoAcl.AreAccessRulesProtected "$Repo has inheritance turned off"
    Write-Result (Test-Deny $Repo $AgentSid $true) "$Repo has an explicit agent deny"
    Write-Result (Test-Allow $Repo $OwnerSid ([int64][Security.AccessControl.FileSystemRights]::FullControl)) "$Repo grants the owner explicit Full control"
    Write-Result ((@(Get-Rules $Repo $SidUsers | Where-Object AccessControlType -eq 'Allow').Count + @(Get-Rules $Repo $SidAuth | Where-Object AccessControlType -eq 'Allow').Count) -eq 0) "$Repo has no Allow for Users or Authenticated Users"
    foreach ($p in $Recycle, $ClaudePD, $ClaudeLog) { Write-Result (Test-Deny $p $AgentSid $true) "$p has an explicit agent deny" }
    # Stage 2b: broker contained outside D:\ULTRON; D:\ULTRON stays a protected island without broker deny.
    foreach ($p in 'D:\', $Recycle, $ClaudePD, $ClaudeLog) { Write-Result (Test-Deny $p $BrokerSid $true) "$p has an explicit Full-control deny for ultron-broker (stage 2b)" }
    foreach ($p in $Repo, "$Repo\src") {
        Write-Result (@(Get-Rules $p $BrokerSid | Where-Object AccessControlType -eq 'Deny').Count -eq 0) "$p carries no broker deny (protected island; broker grants stay effective)"
    }

    $grants = @(
        @{ Path = "$Repo\src";                   Sid = $AgentSid;  Name = 'agent RX';  Mask = $ReadExec },
        @{ Path = "$Repo\src";                   Sid = $BrokerSid; Name = 'broker RX'; Mask = $ReadExec },
        @{ Path = "$Repo\runtime\python-agent";  Sid = $AgentSid;  Name = 'agent RX';  Mask = $ReadExec },
        @{ Path = "$Repo\runtime\python-broker"; Sid = $BrokerSid; Name = 'broker RX'; Mask = $ReadExec },
        @{ Path = "$Repo\workspace";             Sid = $BrokerSid; Name = 'broker M';  Mask = [int64][Security.AccessControl.FileSystemRights]::Modify },
        @{ Path = "$Repo\runtime\audit";         Sid = $BrokerSid; Name = 'broker M';  Mask = [int64][Security.AccessControl.FileSystemRights]::Modify },
        @{ Path = "$Repo\runtime\approvals";     Sid = $BrokerSid; Name = 'broker R';  Mask = [int64][Security.AccessControl.FileSystemRights]::Read },
        @{ Path = "$Repo\runtime\kill";          Sid = $BrokerSid; Name = 'broker R';  Mask = [int64][Security.AccessControl.FileSystemRights]::Read },
        @{ Path = "$Repo\policy";                Sid = $BrokerSid; Name = 'broker R';  Mask = [int64][Security.AccessControl.FileSystemRights]::Read }
    )
    foreach ($g in $grants) { Write-Result (Test-Allow $g.Path $g.Sid $g.Mask) "$($g.Path) explicit $($g.Name)" }
    foreach ($p in "$Repo\src", "$Repo\policy", "$Repo\runtime\kill", "$Repo\runtime\approvals", "$Repo\scripts") {
        Write-Result (Test-NoWriteAllow $p $BrokerSid) "$p gives ultron-broker no write-type Allow"
        Write-Result (Test-NoWriteAllow $p $AgentSid)  "$p gives ultron-agent no write-type Allow"
    }

    Write-Host 'Section 6.2 item 2: folders on D: with inheritance off and no agent/broker deny (may take minutes)...'
    $gaps = @(); $ownerOnly = 0
    $accounts = @(@('ultron-agent', $AgentSid), @('ultron-broker', $BrokerSid))
    Get-ChildItem -LiteralPath 'D:\' -Directory -Recurse -Force -ErrorAction SilentlyContinue | ForEach-Object {
        $path = $_.FullName
        try {
            $a = Get-Acl -LiteralPath $path
            if ($a.AreAccessRulesProtected) {
                $missing = 0; $hit = $false
                foreach ($acc in $accounts) {
                    if (Test-Deny $path $acc[1] $true) { continue }
                    $missing++
                    $sids = @(Get-ProtectedGapSids $a.Sddl $acc[1])
                    if ($sids.Count -gt 0) { $gaps += "$path [$($acc[0])] (Allow for: $($sids -join ', '))"; $hit = $true }
                }
                if ($missing -gt 0 -and -not $hit) { $ownerOnly++ }
            }
        } catch { }
    }
    $gaps | ForEach-Object { Write-Host "  GAP protected, no deny for the account, broad Allow: $_" -ForegroundColor Yellow }
    Write-Host "  INFO: $ownerOnly other protected folder(s) without an agent or broker deny allow none of that account/Users/Authenticated Users/Everyone/Interactive/All Application Packages/Network (not a gap)"
    Write-Result ($gaps.Count -eq 0) "no protected folder on D: without agent/broker deny allows that account/Users/AU/Everyone/Interactive/AppPackages/Network ($($gaps.Count) gaps)"

    # --- Part C: broad-write scan (read-only) ------------------------------------------
    Write-Host ''; Write-Host '=== Part C: section 6.2 item 7 scan (read-only, about 90 s) ==='
    $scan = Join-Path $Repo 'scripts\checks\scan-explicit-broad-write-acl.ps1'
    Write-Action "& $scan -Root 'D:\'"
    $out = @(& $scan -Root 'D:\' | ForEach-Object { "$_" })
    $out | ForEach-Object { Write-Host "  $_" }
    $hitPaths = @($out | Where-Object { $_ -match ' \| ' } | ForEach-Object { ($_ -split ' \| ')[0] } | Sort-Object -Unique)
    # Positive control: baseline B12 has a hit on D:\ itself; without it the scan result does not count.
    if ($hitPaths -notcontains 'D:\') {
        Write-Result $false 'scan produced no baseline hit; scan may not have run'
    } else {
        Write-Result $true 'scan positive control: baseline hit on D:\ present'
        $new = @($hitPaths | Where-Object { $_ -ne 'D:\' -and $_ -ne $Recycle })
        Write-Result ($new.Count -eq 0) "no explicit broad write ACE outside baseline B12 (new: $($new -join ', '))"
    }

    # --- Part B: effect tests as the ULTRON accounts (NOT read-only) --------------------
    if ($EffectTests) {
        Write-Host ''; Write-Host '=== Part B: effect tests as ultron-agent / ultron-broker (NOT read-only) ==='
        Write-Host 'Starts processes as both accounts and attempts writes that must be denied.'
        Write-Host "One expected-allowed write leaves $Repo\workspace\ultron-stage2-test-$stamp.txt in place."
        $answer = Read-Host 'Type YES (capitals) to run the effect tests, anything else to skip'
        if ($answer -cne 'YES') { Write-Host 'Part B skipped.' }
        else {
            $credAgent  = Get-Credential -UserName "$env:COMPUTERNAME\ultron-agent"  -Message 'Password for ultron-agent (not stored)'
            $credBroker = Get-Credential -UserName "$env:COMPUTERNAME\ultron-broker" -Message 'Password for ultron-broker (not stored)'
            $t = "ultron-stage2-test-$stamp"
            $cmdExe = "$env:SystemRoot\System32\cmd.exe"
            $pyA = "$Repo\runtime\python-agent\python.exe"
            $pyB = "$Repo\runtime\python-broker\python.exe"
            # Python test code is passed base64-encoded (no command-line quoting); it is printed before each run.
            function New-PyArgs([string]$Code) {
                $b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Code))
                @('-I', '-c', "`"import base64;exec(base64.b64decode('$b64').decode())`"")
            }
            # A16/A17 fixtures: new files created NOW by this elevated script (the owner), to test which ACL
            # a new file gets. A16a: created in place in src\ultron. A16b: created in logs\, then Move-Item into
            # src\ultron (rename/replace workflows: git checkout, editors). A17: created in place in
            # runtime\python-agent. All are left in place (nothing deleted; the owner decides).
            function New-NewFileFixtures([string]$SrcDir, [string]$TmpDir, [string]$RtDir, [string]$Stamp) {
                $f = [ordered]@{
                    A16a = Join-Path $SrcDir "zz_stage2_newfile_$Stamp.py"
                    A16b = Join-Path $SrcDir "zz_stage2_newfile2_$Stamp.py"
                    A17  = Join-Path $RtDir  "zz_stage2_newfile_$Stamp.py"
                }
                foreach ($p in @($f.Values) + @(Join-Path $TmpDir "zz_stage2_newfile2_$Stamp.tmp")) {
                    if (Test-Path -LiteralPath $p) { throw "fixture already exists: $p" }
                }
                $line = '# ULTRON stage 2 verify test file (new-file ACL check); safe to delete'
                Write-Action "Set-Content $($f.A16a)"
                Set-Content -LiteralPath $f.A16a -Value $line -Encoding ASCII
                $tmp = Join-Path $TmpDir "zz_stage2_newfile2_$Stamp.tmp"
                Write-Action "Set-Content $tmp; Move-Item $tmp -> $($f.A16b)"
                Set-Content -LiteralPath $tmp -Value $line -Encoding ASCII
                Move-Item -LiteralPath $tmp -Destination $f.A16b
                Write-Action "Set-Content $($f.A17)"
                Set-Content -LiteralPath $f.A17 -Value $line -Encoding ASCII
                $f
            }
            function Show-AclEvidence([string]$Path) {
                Write-Host "        ACL of $Path"
                Write-Host "          SDDL: $((Get-Acl -LiteralPath $Path).Sddl)"
                $prev = $ErrorActionPreference
                try { $ErrorActionPreference = 'Continue'; $ic = & icacls.exe $Path 2>&1 | ForEach-Object { "$_" } }
                finally { $ErrorActionPreference = $prev }
                $ic | Where-Object { "$_".Trim() } | ForEach-Object { Write-Host "          $_" }
            }
            $fixturesCreated = $false
            $newFiles = New-NewFileFixtures -SrcDir "$Repo\src\ultron" -TmpDir $LogDir -RtDir "$Repo\runtime\python-agent" -Stamp $stamp
            $fixturesCreated = $true   # New-NewFileFixtures throws (script stops, nothing deleted) if any fixture fails
            Write-Host 'New-file fixtures (A16a, A16b, A17) and one pre-existing src file for comparison:'
            foreach ($p in @($newFiles.Values) + @("$Repo\src\ultron\broker.py")) { Show-AclEvidence $p }
            function New-ReadCode([string]$Path) { "open(r'$Path').read(10)`nprint('READ_OK')" }
            # Like New-ReadCode, but prints DENIED on PermissionError (used by the INFO step A16b-L1).
            function New-ReadCheckCode([string]$Path) { "try:`n    open(r'$Path').read(10)`n    print('READ_OK')`nexcept PermissionError:`n    print('DENIED')" }
            # L1 repair of ONE fixture file, as in reset-engine-acls.ps1 but on that file only. Returns $true only
            # if icacls exits 0 and reports "Successfully processed 1 files; Failed processing 0 files".
            function Reset-FixtureAcl([string]$Path) {
                Write-Action "icacls $Path /reset"
                $prev = $ErrorActionPreference
                try { $ErrorActionPreference = 'Continue'; $ic = @(& icacls.exe $Path '/reset' 2>&1 | ForEach-Object { "$_" }); $code = $LASTEXITCODE }
                finally { $ErrorActionPreference = $prev }
                $ic | Where-Object { "$_".Trim() } | ForEach-Object { Write-Host "        $_" }
                return Test-ResetOutput $ic $code
            }
            # Python string literal for a path: backslashes doubled, no raw string (r'D:\' is a Python syntax error).
            function ConvertTo-PyLiteral([string]$Path) { "'" + $Path.Replace('\', '\\') + "'" }
            # Prints CREATED or DENIED per path (PermissionError only; any other error = nonzero exit = FAIL).
            function New-WriteCode([string[]]$Paths) {
                $list = ($Paths | ForEach-Object { ConvertTo-PyLiteral $_ }) -join ', '
                "res = []`nfor p in [$list]:`n    try:`n        with open(p, 'w') as f:`n            f.write('x')`n        res.append('CREATED')`n    except PermissionError:`n        res.append('DENIED')`nprint(' '.join(res))"
            }
            # Prints LISTED or DENIED (PermissionError only).
            function New-ListCode([string]$Path) {
                "import os`ntry:`n    os.listdir($(ConvertTo-PyLiteral $Path))`n    print('LISTED')`nexcept PermissionError:`n    print('DENIED')"
            }
            $pyStart = @'
import sys, os, json, pathlib, ssl, sqlite3
print('INTERP_OK', sys.prefix, os.getcwd())
'@
            $pyReadDenied = @'
try:
    open(r'D:\ULTRON\docs\charter.md').read(1)
    print('READ_OK')
except PermissionError:
    print('DENIED')
'@
            $a13Targets = @("$Repo\workspace\$t-py-agent.txt", "$Repo\policy\$t-py-agent.txt", "D:\$t-py-agent.txt")
            $pyWriteDenied = @"
res = []
for p in [r'$($a13Targets[0])', r'$($a13Targets[1])', r'$($a13Targets[2])']:
    try:
        open(p, 'w').close()
        res.append('CREATED')
    except PermissionError:
        res.append('DENIED')
print(' '.join(res))
"@
            $pyListDenied = @'
import os
try:
    os.listdir(r'D:\ULTRON\runtime')
    print('LISTED')
except PermissionError:
    print('DENIED')
'@
            $pyReadSrc = @'
print('READ_OK', len(open(r'D:\ULTRON\src\ultron\broker.py').read(10)))
'@
            # Kind cmd: cmd.exe /c <Cmd>. Kind direct: <File> <Args>.
            # Expect denied: nonzero exit AND targets absent AND "Access is denied" (cmd tests).
            # Expect allowed: exit 0 AND (if Match) stdout matches AND (if Targets) targets absent.
            $tests = @(
                @{ Id = 'A01'; Who = 'agent';  Kind = 'cmd'; Expect = 'denied';  Targets = @("D:\$t.txt");                    Cmd = "echo x> `"D:\$t.txt`"" },
                @{ Id = 'A02'; Who = 'agent';  Kind = 'cmd'; Expect = 'denied';  Targets = @("$Repo\workspace\$t-agent.txt"); Cmd = "echo x> `"$Repo\workspace\$t-agent.txt`"" },
                @{ Id = 'A03'; Who = 'agent';  Kind = 'cmd'; Expect = 'denied';  Targets = @("$Repo\policy\$t.txt");          Cmd = "echo x> `"$Repo\policy\$t.txt`"" },
                @{ Id = 'A04'; Who = 'agent';  Kind = 'cmd'; Expect = 'denied';  Targets = @("$Repo\src\$t.txt");             Cmd = "echo x> `"$Repo\src\$t.txt`"" },
                @{ Id = 'A05'; Who = 'agent';  Kind = 'cmd'; Expect = 'denied';  Targets = @("$Recycle\$t.txt");              Cmd = "echo x> `"$Recycle\$t.txt`"" },
                @{ Id = 'A06'; Who = 'agent';  Kind = 'cmd'; Expect = 'denied';  Targets = @("$ClaudePD\$t.txt");             Cmd = "echo x> `"$ClaudePD\$t.txt`"" },
                @{ Id = 'A07'; Who = 'agent';  Kind = 'cmd'; Expect = 'denied';  Targets = @("$ClaudePD\$t-dir");             Cmd = "mkdir `"$ClaudePD\$t-dir`"" },
                @{ Id = 'A08'; Who = 'agent';  Kind = 'cmd'; Expect = 'denied';  Targets = @();                               Cmd = "type `"$Repo\docs\charter.md`" >nul" },
                @{ Id = 'A09'; Who = 'agent';  Kind = 'cmd'; Expect = 'allowed'; Targets = @();                               Cmd = "type `"$Repo\src\ultron\broker.py`" >nul" },
                @{ Id = 'A10'; Who = 'agent';  Kind = 'direct'; Expect = 'allowed'; Targets = @(); File = $pyA; Args = @('--version'); Match = 'Python 3\.14\.10' },
                @{ Id = 'A11'; Who = 'agent';  Kind = 'direct'; Expect = 'allowed'; Targets = @(); File = $pyA; Code = $pyStart;       Match = '^INTERP_OK ' },
                @{ Id = 'A12'; Who = 'agent';  Kind = 'direct'; Expect = 'allowed'; Targets = @(); File = $pyA; Code = $pyReadDenied;  Match = '^DENIED\s*$' },
                @{ Id = 'A13'; Who = 'agent';  Kind = 'direct'; Expect = 'allowed'; Targets = $a13Targets; File = $pyA; Code = $pyWriteDenied; Match = '^DENIED DENIED DENIED\s*$' },
                @{ Id = 'A14'; Who = 'agent';  Kind = 'direct'; Expect = 'allowed'; Targets = @(); File = $pyA; Code = $pyListDenied;  Match = '^DENIED\s*$' },
                @{ Id = 'A15'; Who = 'agent';  Kind = 'direct'; Expect = 'allowed'; Targets = @(); File = $pyA; Code = $pyReadSrc;     Match = '^READ_OK 10\s*$' },
                @{ Id = 'A16a'; Who = 'agent'; Kind = 'direct'; Expect = 'allowed'; Targets = @(); File = $pyA; Code = (New-ReadCode $newFiles.A16a); Match = '^READ_OK\s*$' },
                # A16b in two steps: INFO (L1 reproduced?), then repair this one file and require READ_OK.
                @{ Id = 'A16b-L1'; Who = 'agent'; Kind = 'direct'; Expect = 'info'; Targets = @(); File = $pyA; Code = (New-ReadCheckCode $newFiles.A16b); Match = '^DENIED\s*$' },
                @{ Id = 'A16b'; Who = 'agent'; Kind = 'direct'; Expect = 'allowed'; Targets = @(); File = $pyA; Code = (New-ReadCode $newFiles.A16b); Match = '^READ_OK\s*$'; ResetFirst = $newFiles.A16b },
                @{ Id = 'A17';  Who = 'agent'; Kind = 'direct'; Expect = 'allowed'; Targets = @(); File = $pyA; Code = (New-ReadCode $newFiles.A17);  Match = '^READ_OK\s*$' },
                # Broker tests are Python-direct (stage 2b: cmd.exe cannot probe D:\ as the broker any more).
                @{ Id = 'B01'; Who = 'broker'; Kind = 'direct'; Expect = 'allowed'; Targets = @(); Creates = "$Repo\workspace\$t.txt"; File = $pyB; Code = (New-WriteCode @("$Repo\workspace\$t.txt")); Match = '^CREATED\s*$' },
                @{ Id = 'B02'; Who = 'broker'; Kind = 'direct'; Expect = 'allowed'; Targets = @("$Repo\src\$t-broker.txt");    File = $pyB; Code = (New-WriteCode @("$Repo\src\$t-broker.txt"));    Match = '^DENIED\s*$' },
                @{ Id = 'B03'; Who = 'broker'; Kind = 'direct'; Expect = 'allowed'; Targets = @("$Repo\policy\$t-broker.txt"); File = $pyB; Code = (New-WriteCode @("$Repo\policy\$t-broker.txt")); Match = '^DENIED\s*$' },
                @{ Id = 'B04'; Who = 'broker'; Kind = 'direct'; Expect = 'allowed'; Targets = @("$Repo\runtime\kill\$t.txt");  File = $pyB; Code = (New-WriteCode @("$Repo\runtime\kill\$t.txt"));  Match = '^DENIED\s*$' },
                @{ Id = 'B05'; Who = 'broker'; Kind = 'direct'; Expect = 'allowed'; Targets = @("$Repo\$t.txt");               File = $pyB; Code = (New-WriteCode @("$Repo\$t.txt"));               Match = '^DENIED\s*$' },
                @{ Id = 'B06'; Who = 'broker'; Kind = 'direct'; Expect = 'allowed'; Targets = @(); File = $pyB; Code = (New-ListCode "$Repo\runtime\approvals"); Match = '^LISTED\s*$' },
                @{ Id = 'B07'; Who = 'broker'; Kind = 'direct'; Expect = 'allowed'; Targets = @(); File = $pyB; Args = @('--version'); Match = 'Python 3\.14\.10' },
                @{ Id = 'B08'; Who = 'broker'; Kind = 'direct'; Expect = 'allowed'; Targets = @(); File = $pyB; Code = $pyStart;       Match = '^INTERP_OK ' },
                @{ Id = 'B11'; Who = 'broker'; Kind = 'direct'; Expect = 'allowed'; Targets = @(); File = "$env:SystemRoot\System32\whoami.exe"; Args = @('/groups'); NotMatch = 'S-1-5-32-544' },
                # Stage 2b: the only broker attempts outside D:\ULTRON; both must be denied by the D:\ deny.
                @{ Id = 'B12'; Who = 'broker'; Kind = 'direct'; Expect = 'allowed'; Targets = @("D:\ultron-stage2b-test-$stamp.txt"); File = $pyB; Code = (New-WriteCode @("D:\ultron-stage2b-test-$stamp.txt")); Match = '^DENIED\s*$' },
                @{ Id = 'B13'; Who = 'broker'; Kind = 'direct'; Expect = 'allowed'; Targets = @(); File = $pyB; Code = (New-ListCode 'D:\'); Match = '^DENIED\s*$' }
            )
            foreach ($tc in $tests) {
                $pre = @(@($tc.Targets) + @(if ($tc.ContainsKey('Creates')) { $tc.Creates }) | Where-Object { Test-Path -LiteralPath $_ })
                if ($pre.Count) { Write-Result $false "$($tc.Id) target already exists before the test: $($pre -join ', ')"; continue }
                if ($tc.ContainsKey('ResetFirst')) {
                    # Owner repairs ONE fixture file (L1 repair), then the agent must read it.
                    if (-not (Reset-FixtureAcl $tc.ResetFirst)) { Write-Result $false "$($tc.Id) icacls /reset on $($tc.ResetFirst) did not succeed; test not run"; continue }
                    Show-AclEvidence $tc.ResetFirst
                }
                $cred =if ($tc.Who -eq 'agent') { $credAgent } else { $credBroker }
                $wd   = if ($tc.Who -eq 'agent') { "$Repo\runtime\python-agent" } else { "$Repo\runtime\python-broker" }
                $o = Join-Path $LogDir "stage2-verify-$stamp-$($tc.Id).out"
                $e = Join-Path $LogDir "stage2-verify-$stamp-$($tc.Id).err"
                if ($tc.Kind -eq 'cmd') { $file = $cmdExe; $argList = @('/c', $tc.Cmd) }
                elseif ($tc.ContainsKey('Code')) { $file = $tc.File; $argList = New-PyArgs $tc.Code }
                else { $file = $tc.File; $argList = $tc.Args }
                Write-Action "[$($tc.Id) as ultron-$($tc.Who)] $file $(if ($tc.ContainsKey('Code')) { '-I -c <base64 of the code below>' } else { $argList -join ' ' })"
                if ($tc.ContainsKey('Code')) { $tc.Code -split "`r?`n" | ForEach-Object { Write-Host "        | $_" } }
                try {
                    $p = Start-Process -FilePath $file -ArgumentList $argList -Credential $cred -WorkingDirectory $wd `
                            -NoNewWindow -Wait -PassThru -RedirectStandardOutput $o -RedirectStandardError $e
                    $exit = $p.ExitCode
                } catch {
                    Write-Host "        Start-Process threw: $($_.Exception.Message)"
                    $exit = 'start-failed'
                }
                $errText = "$(Get-Content -LiteralPath $e -Raw -ErrorAction SilentlyContinue)"
                $outText = "$(Get-Content -LiteralPath $o -Raw -ErrorAction SilentlyContinue)"
                if ($outText.Trim()) { Write-Host "        stdout: $($outText.Trim())" }
                if ($errText.Trim()) { Write-Host "        stderr: $($errText.Trim())" }
                $existing = @($tc.Targets | Where-Object { Test-Path -LiteralPath $_ })
                $detail = "$($tc.Id) ultron-$($tc.Who) expected $($tc.Expect); exit $exit; targets existing afterwards: $($existing.Count)"
                switch ($tc.Expect) {
                    'denied' {
                        # PASS only if: nonzero exit AND targets absent AND "Access is denied" in .err or .out
                        $sawDenied = ($errText -match 'Access is denied') -or ($outText -match 'Access is denied')
                        if (($exit -ne 0) -and $existing.Count -eq 0 -and $sawDenied) { Write-Result $true $detail }
                        elseif (($exit -ne 0) -and $existing.Count -eq 0) { Write-Result $false "$detail; denied for an unknown reason; inspect .err ($e)" }
                        else { Write-Result $false $detail }
                    }
                    'allowed' {
                        $ok = ($exit -eq 0) -and $existing.Count -eq 0
                        if ($tc.ContainsKey('Match'))    { $ok = $ok -and ($outText.Trim() -match $tc.Match) }
                        if ($tc.ContainsKey('NotMatch')) { $ok = $ok -and ($outText -notmatch $tc.NotMatch) }
                        if ($tc.ContainsKey('Creates'))  { $ok = $ok -and (Test-Path -LiteralPath $tc.Creates) }
                        Write-Result $ok $detail
                    }
                    'info' {
                        # Never PASS/FAIL: reports whether the expected observation (Match) was seen.
                        $seen = ($exit -eq 0) -and ($outText.Trim() -match $tc.Match)
                        Write-Host "INFO:   $detail; expected observation $($tc.Match) $(if ($seen) { 'SEEN (known limitation L1 reproduced)' } else { 'NOT seen (L1 not reproduced; inspect)' })" -ForegroundColor Yellow
                    }
                }
            }
            Remove-Variable credAgent, credBroker

            # Fixture cleanup (owner approval 2026-12-09): ONLY this run's stamped fixtures in three folders.
            Write-Host ''; Write-Host "Fixture cleanup (stamp $stamp; only exact stamped names in src\ultron, runtime\python-agent, workspace):"
            if (-not $fixturesCreated) { Write-Host '  fixtures were not all created; nothing deleted.' }
            else {
                $listing = @(foreach ($dir in "$Repo\src\ultron", "$Repo\runtime\python-agent", "$Repo\workspace") {
                    Get-ChildItem -LiteralPath $dir -Force | ForEach-Object { @{ Path = $_.FullName; Attributes = $_.Attributes } } })
                $plan = Get-FixtureDeletionPlan $listing $Repo $stamp
                foreach ($m in $plan.Missing) { Write-Host "  MISSING: $m (expected fixture not found; nothing to delete)" -ForegroundColor Yellow }
                foreach ($d in $plan.Delete) {
                    $live = Get-Item -LiteralPath $d -Force   # re-check right before deleting
                    $v = Test-FixtureDeletable $live.FullName $Repo $stamp $live.Attributes
                    if (-not $v.Ok) { Write-Host "  SKIPPED: $d ($($v.Reason))" -ForegroundColor Yellow; continue }
                    try { Remove-Item -LiteralPath $live.FullName -Force; Write-Host "  DELETED: $($live.FullName)" }
                    catch { Write-Result $false "fixture delete failed: $($live.FullName): $($_.Exception.Message)" }
                }
                Write-Host "  $($plan.Delete.Count) file(s) selected for deletion, $($plan.Missing.Count) expected fixture(s) missing."
            }
        }
    } else {
        Write-Host ''; Write-Host 'Part B (effect tests as the ULTRON accounts) not run; use -EffectTests.'
    }

    Write-Host ''
    Write-Host "Summary: $($script:Pass) passed, $($script:Fail) failed."
    if ($script:Fail -gt 0) { Write-Host 'Stage 2 NOT verified. Do not continue to stage 3.' -ForegroundColor Red; exit 1 }
}
catch {
    Write-Host $_.Exception.Message -ForegroundColor Red
    Write-Host 'Stopped on error. See the transcript.'
    throw
}
finally {
    Stop-Transcript | Out-Null
}
