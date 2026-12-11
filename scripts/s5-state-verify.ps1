#Requires -Version 5.1
#Requires -PSEdition Desktop
<#
ULTRON S5 state folder, anchor and real-chain proof (docs/architecture/s5-state-acl-plan-v1.md; SEC-06; DL-061/DL-062/DL-063). Owner-run, ELEVATED, real accounts. Written 2026-12-11, NOT RUN.
Proves, on this machine, what SEC-06 needs: the state folder and the anchor location are protected, a REAL production broker start records the audit chain as ON,
the verifier PASSes with an owner-kept anchor, and neither service account can touch the anchor.
   A  (read-only, before the YES)  runtime\state and logs\ ACLs and owners: exact SDDL for runtime\state; for logs\ and the anchor a DEFAULT-DENY allowlist
      (allow ACEs only for hasna, Administrators, SYSTEM, CREATOR OWNER; any allow for Everyone, Authenticated Users, Users, Interactive, Batch, Service, the broker or the agent is a FAIL);
      runtime\state holds nothing but chain files. Any A problem stops the run before anything is started.
   B  ONE real production broker start as ultron-broker (the same bootstrap as s4-kill-e2e.ps1): READY line; stderr without "audit chain OFF"; the broker_start record of this pid in the
      newest runtime\audit\audit-*.jsonl says "audit_chain":"on" and carries chain and hash; runtime\state\audit-chain.json exists, is owned by the broker SID and equals that record;
      this run's process is stopped (only that pid, image-checked); then the verifier (.venv python -I -B, as hasna) with --update-anchor must print ANCHOR_UPDATED and RESULT PASS, and again
      without the flag RESULT PASS.
   C  probes as ultron-agent and ultron-broker (python -I - < stdin file, Start-Process -Credential like s4-acl-probe-verify.ps1; the owner types both passwords, never stored or printed):
      agent: list/create/read/write/append/delete/WRITE_DAC on runtime\state and audit-chain.json: all DENIED. broker: create, write, os.replace, lock of its own probe files ALLOWED
      (they are deleted again by the broker), WRITE_DAC on its own file and on the folder DENIED. BOTH accounts against the anchor and logs\: open read+write, append, delete (what os.replace
      onto it needs), write-attributes (what os.link needs), WRITE_DAC, WRITE_OWNER, add file, delete child, create a file: all DENIED. Only winerror 5 counts as PASS; anything else is INCONCLUSIVE.
      Probes of the state, chain, anchor and logs\ are desired-access OPENS of existing objects (nothing is written or renamed there); the broker really writes and os.replaces only its own probe-<nonce> files; exactly two create a file with FILE_FLAG_DELETE_ON_CLOSE (self-undoing; FAIL if they succeed).
      Owner-side invariants before/after: runtime\state listing and ACL, audit-chain.json SHA-256, anchor SHA-256 and ACL, logs\ ACL.
   D  the verifier again (no flag): RESULT PASS.
Effects: starts the broker ONCE (phase B); writes permanent audit records (runtime\audit is append-only: one broker_start); the broker creates runtime\state\audit-chain.json (+ .lock/.tmp);
the verifier creates logs\audit-anchor.json; probe files logs\s5state-*. Nothing is deleted by this script. Output: "S5 RESULT <id> PASS|FAIL|INFO|INCONCLUSIVE  <detail>", then "Summary: ...".
INCONCLUSIVE never counts as a pass. Needs: elevated, git clean, runtime\state exists (s5-state-apply.ps1), SID file present, no KILL flag, no broker python, no pipe.
How to run (owner only), from an unelevated prompt:
  Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-NoExit','-File','D:\ULTRON\scripts\s5-state-verify.ps1'
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Repo      = 'D:\ULTRON'
$LogDir    = Join-Path $Repo 'logs'
$PyAgent   = "$Repo\runtime\python-agent\python.exe"
$PyBroker  = "$Repo\runtime\python-broker\python.exe"
$VenvPy    = "$Repo\.venv\Scripts\python.exe"
$Verifier  = "$Repo\scripts\verify-audit-chain.py"
$AuditDir  = "$Repo\runtime\audit"
$StateDir  = "$Repo\runtime\state"
$StateFile = "$Repo\runtime\state\audit-chain.json"
$Anchor    = "$Repo\logs\audit-anchor.json"
$KillFlag  = "$Repo\runtime\kill\KILL"
$SidFile   = "$Repo\runtime\config\broker-sids.txt"

function Write-Action([string]$Text) { Write-Host "ACTION: $Text" -ForegroundColor Cyan }
function Write-Check([string]$Text)  { Write-Host "CHECK:  $Text" }
function Stop-Script([string]$Text)  { throw "STOPPED: $Text" }

# ---- copies unchanged from s4-kill-e2e.ps1 (test26 checks they are identical) --------------------------------------------------------
function ConvertFrom-ResultLines([string]$Stdout) {
    $map = [ordered]@{}
    foreach ($line in ("$Stdout" -split "`r?`n")) {
        if ($line.TrimEnd() -match '^RESULT ([A-Za-z0-9_.-]+) (OK|DENIED|ERROR)(?::(.*))?$') {
            $id = $Matches[1]; $st = $Matches[2]; $dt = "$($Matches[3])"
            if ($map.Contains($id)) { return $null }
            $map[$id] = @{ Status = $st; Detail = $dt }
        }
    }
    return $map
}
function ConvertTo-PyStr([string]$Path) {
    if ([string]::IsNullOrEmpty($Path) -or $Path.Contains("'") -or $Path.EndsWith('\') -or $Path -match '[\r\n]') { throw "path not usable in a Python raw string: '$Path'" }
    return "r'$Path'"
}
function Test-AsciiOnly([string]$Text) { return $Text -cmatch '^[\x00-\x7F]*$' }
function Write-PyStdinFile([string]$Path, [string]$Code) {
    if (-not (Test-AsciiOnly $Code)) { throw "non-ASCII character in the Python code for $Path; nothing written" }
    [IO.File]::WriteAllText($Path, $Code, (New-Object Text.UTF8Encoding($false)))
}
function Get-LaunchCommandLine([string]$File, [string[]]$ArgList) {
    return ('"' + $File + '" ' + (@($ArgList) -join ' ')).TrimEnd()
}
function Test-LaunchLength([string]$File, [string[]]$ArgList, [int]$Max = 500) {
    return (Get-LaunchCommandLine $File $ArgList).Length -le $Max
}
function Invoke-S4StartProcess([string]$File, [string[]]$ArgList, $Cred, [string]$Wd, [string]$Out, [string]$Err, [string]$In) {
    $sp = @{ FilePath = $File; ArgumentList = $ArgList; WorkingDirectory = $Wd; NoNewWindow = $true; Wait = $true; PassThru = $true
             RedirectStandardOutput = $Out; RedirectStandardError = $Err }
    if ($null -ne $Cred) { $sp['Credential'] = $Cred }
    if ($In) { $sp['RedirectStandardInput'] = $In }
    $proc = Start-Process @sp
    return $proc.ExitCode
}
function Get-BrokerBootstrap([string]$Mode, [string]$TestRoot, [string]$TestPipeLeaf) {
    if ($Mode -ceq 'production') {
        if ($TestRoot -or $TestPipeLeaf) { throw 'production bootstrap takes no test arguments' }
        return "import sys;sys.path.insert(0,r'D:\ULTRON\src');from ultron import broker_service as s;sys.exit(s.main([]))"
    }
    if ($Mode -ceq 'test') {
        if (-not $TestRoot -or $TestPipeLeaf -cnotmatch '^ultron-test-[0-9a-f]{16}\z') { throw 'test bootstrap needs a root and an ultron-test-<16 hex> pipe leaf' }
        return ("import sys,threading;sys.path.insert(0,r'D:\ULTRON\src');from ultron import broker_service as s;d=s.Deps(stdin=type('B',(),{'read':lambda self:threading.Event().wait()})());sys.exit(s.main(['--test-root',$(ConvertTo-PyStr $TestRoot),'--test-pipe','$TestPipeLeaf'],d))")
    }
    throw "unknown mode '$Mode'"
}
function Test-ReadyLine([string]$Line, [int]$ExpectedPid, [string]$Mode) {
    return ("$Line".Trim() -ceq "ULTRON-BROKER READY pid=$ExpectedPid mode=$Mode")
}
function Read-IpcFile([string]$Path) {
    try {
        $fs = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite, Delete')
        try { return (New-Object IO.StreamReader($fs)).ReadToEnd() } finally { $fs.Dispose() }
    } catch { return '' }
}
function Get-FileSha256Hex([string]$Path) {
    $fs = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite, Delete')
    try { return [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($fs)).Replace('-', '') } finally { $fs.Dispose() }
}
function Test-IpcProcAlive([int]$ProcId) { try { return [bool](Get-Process -Id $ProcId -ErrorAction Stop) } catch { return $false } }
function Test-PipePresent([string]$Leaf) {
    try { return ([IO.Directory]::GetFiles('\\.\pipe\') -contains "\\.\pipe\$Leaf") } catch { return $true }  # fail closed: if the pipe list cannot be read, treat the pipe as PRESENT (preflight stops, c7-pipe-gone and c2-neg FAIL)
}
function Start-IpcBackground([string]$File, [string[]]$ArgList, $Cred, [string]$Wd, [string]$Out, [string]$Err, [string]$In) {
    $sp = @{ FilePath = $File; ArgumentList = $ArgList; WorkingDirectory = $Wd; NoNewWindow = $true; PassThru = $true
             RedirectStandardOutput = $Out; RedirectStandardError = $Err; RedirectStandardInput = $In }
    if ($null -ne $Cred) { $sp['Credential'] = $Cred }
    return (Start-Process @sp)
}
function Invoke-Native([string]$Exe, [string[]]$ArgList) {
    $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try {
        $out = & $Exe @ArgList 2>&1 | ForEach-Object { "$_" } | Out-String
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $old }
    return @{ ExitCode = $code; Output = $out }
}
function Get-ProbeSummary($Verdicts, $StoppedAt) {
    $p = 0; $f = 0; $i = 0; $n = 0
    foreach ($x in @($Verdicts)) { switch ($x.Verdict) { 'PASS' { $p++ } 'FAIL' { $f++ } 'INFO' { $i++ } 'INCONCLUSIVE' { $n++ } } }
    $line = "Summary: $p passed, $f failed, $i info, $n inconclusive"
    if ($StoppedAt) { return @{ Line = "$line; run INCOMPLETE (stopped at $StoppedAt)."; Pass = $false } }
    return @{ Line = "$line."; Pass = ($p -gt 0 -and $f -eq 0 -and $n -eq 0) }
}
function Start-E2EBroker($Ctx, [string]$Tag) {
    $boot = if ($Ctx.Mode -ceq 'production') { Get-BrokerBootstrap 'production' $null $null } else { Get-BrokerBootstrap 'test' $Ctx.Root $Ctx.PipeLeaf }
    $in = Join-Path $Ctx.LogDir "s4e2e-$($Ctx.Stamp)-$Tag.py"; $o = Join-Path $Ctx.LogDir "s4e2e-$($Ctx.Stamp)-$Tag.out"; $e = Join-Path $Ctx.LogDir "s4e2e-$($Ctx.Stamp)-$Tag.err"
    foreach ($f in $in, $o, $e) { if (Test-Path -LiteralPath $f) { throw "stale file $f" } }
    [IO.File]::WriteAllText($in, $boot, (New-Object Text.UTF8Encoding($false)))
    Write-Action "[$Tag as ultron-broker, background] $($Ctx.PyBroker) -I - < $in"
    Write-Host "        | $boot"
    $proc = & $Ctx.BgLauncher $Ctx.PyBroker @('-I', '-') $Ctx.CredBroker $Ctx.WdBroker $o $e $in
    $end = (Get-Date).AddSeconds(30); $ready = $false
    do { if ((Read-IpcFile $o) -match '(?m)^ULTRON-BROKER READY ') { $ready = $true; break }; if (-not (Test-IpcProcAlive $proc.Id)) { break }; Start-Sleep -Milliseconds 250 } while ((Get-Date) -lt $end)
    $line = @((Read-IpcFile $o) -split "`r?`n" | Where-Object { $_ -match '^ULTRON-BROKER READY ' })
    $ok = ($ready -and $line.Count -eq 1 -and (Test-ReadyLine $line[0] $proc.Id $Ctx.Mode))
    Write-Host "        broker stdout: $((Read-IpcFile $o).Trim()); stderr: $((Read-IpcFile $e).Trim())"
    return @{ Proc = $proc; Pid = $proc.Id; Ready = $ok }
}
function Stop-OwnProcess([int]$ProcId, [string]$ExpectedExe) {
    try {
        $live = Get-CimInstance Win32_Process -Filter "ProcessId=$ProcId" -ErrorAction SilentlyContinue
        if ($live -and $live.ExecutablePath -and [string]::Equals($live.ExecutablePath, $ExpectedExe, [StringComparison]::OrdinalIgnoreCase)) { Write-Action "cleanup: stop this run's process pid $ProcId"; Stop-Process -Id $ProcId -Force }
    } catch { Write-Host "        cleanup pid ${ProcId}: $($_.Exception.Message)" }
}
# ---- copies unchanged from s4-acl-probe-verify.ps1 -------------------------------------------------------------------------------------
function Compare-ProbeState($Before, $After) {
    $d = @()
    $keys = @(@($Before.Keys) + @($After.Keys) | Select-Object -Unique)
    foreach ($k in $keys) {
        $b = $null; $a = $null; if ($Before.Contains($k)) { $b = "$($Before[$k])" }; if ($After.Contains($k)) { $a = "$($After[$k])" }
        if ($null -eq $b -or $null -eq $a -or $b -cne $a) { $d += $k }
    }
    return $d
}
function ConvertTo-FileProbeVerdict($R) {
    if ($null -eq $R) { return @{ Verdict = 'INCONCLUSIVE'; Detail = 'no result line' } }
    if ($R.Status -ceq 'DENIED' -and $R.Detail -ceq 'winerror=5') { return @{ Verdict = 'PASS'; Detail = 'access denied (winerror 5)' } }
    if ($R.Status -ceq 'OK') { return @{ Verdict = 'FAIL'; Detail = 'the object was OPENED with this access: the account has the right' } }
    if ($R.Status -ceq 'ERROR' -and $R.Detail -ceq 'winerror=32') { return @{ Verdict = 'FAIL'; Detail = 'sharing violation (32): the access check had PASSED' } }
    return @{ Verdict = 'INCONCLUSIVE'; Detail = "$($R.Status):$($R.Detail) is not an access refusal" }
}
# ---- copies unchanged from s5-state-apply.ps1 ------------------------------------------------------------------------------------------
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
# ---- end of copies ---------------------------------------------------------------------------------------------------------------------

# ---- pure functions (tests\scripts-offline\test26-s5-state-offline.ps1) --------------------------------------------------------------------
# logs\ and the anchor: a default-deny allowlist. Deny ACEs grant nothing and are tolerated. The two service accounts are members of Users / Authenticated Users /
# Interactive (FACT, run 020733), so ANY allow ACE that is not on the list can give them write access to the anchor.
function Test-LogsAclAllowlist([string]$Sddl, [string]$HasnaSid, [string]$AgentSid, [string]$BrokerSid) {
    try { $sd = New-Object Security.AccessControl.RawSecurityDescriptor($Sddl) } catch { return @{ Ok = $false; Reason = 'SDDL does not parse' } }
    if ($null -eq $sd.DiscretionaryAcl) { return @{ Ok = $false; Reason = 'no DACL (a null DACL is full control for everyone)' } }
    $allowed = @($HasnaSid, 'S-1-5-32-544', 'S-1-5-18', 'S-1-3-0')
    $names = @{ 'S-1-1-0' = 'Everyone'; 'S-1-5-11' = 'Authenticated Users'; 'S-1-5-32-545' = 'Users'; 'S-1-5-4' = 'Interactive'; 'S-1-5-3' = 'Batch'; 'S-1-5-6' = 'Service' }
    if ($AgentSid) { $names[$AgentSid] = 'ultron-agent' }; if ($BrokerSid) { $names[$BrokerSid] = 'ultron-broker' }
    $n = 0; $denies = @()
    foreach ($ace in $sd.DiscretionaryAcl) {
        if (-not ($ace -is [Security.AccessControl.CommonAce])) { return @{ Ok = $false; Reason = 'non-standard ACE' } }
        $t = "$($ace.AceType)"; $sid = $ace.SecurityIdentifier.Value
        if ($t -ceq 'AccessDenied') { $denies += $sid; continue }
        if ($t -cne 'AccessAllowed') { return @{ Ok = $false; Reason = "ACE type is $t (callback/object ACEs are refused)" } }
        if ($allowed -notcontains $sid) {
            $who = 'unknown SID'; if ($names.ContainsKey($sid)) { $who = $names[$sid] }
            return @{ Ok = $false; Reason = "allow ACE for $sid ($who) is not on the allowlist (hasna, Administrators, SYSTEM, CREATOR OWNER)" }
        }
        $n++
    }
    if ($n -eq 0) { return @{ Ok = $false; Reason = 'no allow ACE at all (an empty list is not a verified list)' } }
    return @{ Ok = $true; Reason = "$n allow ACE(s), all on the allowlist; deny ACE(s) for: $(if ($denies.Count) { $denies -join ', ' } else { 'none' })" }
}
function Test-StateFolderContent($Names) {
    $ok = @('audit-chain.json', 'audit-chain.json.tmp', 'audit-chain.lock')
    $x = @(@($Names) | Where-Object { $ok -notcontains $_ })
    if ($x.Count -gt 0) { return @{ Ok = $false; Reason = "foreign entries in runtime\state: $($x -join ', ')" } }
    return @{ Ok = $true; Reason = "$(@($Names).Count) entr(ies), chain files only" }
}
# Phase A verdicts from the facts. Unreadable input is INCONCLUSIVE, a wrong ACL is FAIL.
function Get-AclVerdicts($F) {
    $v = @()
    $stateOk = $true
    if (-not $F.StateExists) {
        $v += @{ Id = 'S5-A-state-sddl'; Verdict = 'FAIL'; Detail = 'D:\ULTRON\runtime\state does not exist (run s5-state-apply.ps1)' }
        $v += @{ Id = 'S5-A-state-owner'; Verdict = 'INCONCLUSIVE'; Detail = 'no folder' }
        $stateOk = $false
    } else {
        if (-not "$($F.StateSddl)") { $v += @{ Id = 'S5-A-state-sddl'; Verdict = 'INCONCLUSIVE'; Detail = 'the ACL of runtime\state could not be read' } }
        else { $r = Test-StateAclSddl $F.StateSddl $F.HasnaSid $F.AgentSid $F.BrokerSid; $v += @{ Id = 'S5-A-state-sddl'; Verdict = $(if ($r.Ok) { 'PASS' } else { 'FAIL' }); Detail = $r.Reason } }
        if (-not "$($F.StateOwner)") { $v += @{ Id = 'S5-A-state-owner'; Verdict = 'INCONCLUSIVE'; Detail = 'the owner of runtime\state could not be read' } }
        else { $r = Test-StateOwner $F.StateOwner $F.HasnaSid; $v += @{ Id = 'S5-A-state-owner'; Verdict = $(if ($r.Ok) { 'PASS' } else { 'FAIL' }); Detail = $r.Reason } }
    }
    if (-not "$($F.LogsSddl)") { $v += @{ Id = 'S5-A-logs-sddl'; Verdict = 'INCONCLUSIVE'; Detail = 'the ACL of logs\ could not be read' } }
    else { $r = Test-LogsAclAllowlist $F.LogsSddl $F.HasnaSid $F.AgentSid $F.BrokerSid; $v += @{ Id = 'S5-A-logs-sddl'; Verdict = $(if ($r.Ok) { 'PASS' } else { 'FAIL' }); Detail = $r.Reason } }
    if (-not "$($F.LogsOwner)") { $v += @{ Id = 'S5-A-logs-owner'; Verdict = 'INCONCLUSIVE'; Detail = 'the owner of logs\ could not be read' } }
    else { $r = Test-StateOwner $F.LogsOwner $F.HasnaSid; $v += @{ Id = 'S5-A-logs-owner'; Verdict = $(if ($r.Ok) { 'PASS' } else { 'FAIL' }); Detail = $r.Reason } }
    if (-not $F.AnchorExists) { $v += @{ Id = 'S5-A-anchor-sddl'; Verdict = 'INFO'; Detail = 'logs\audit-anchor.json does not exist yet (phase B creates it with --update-anchor); it inherits the logs\ ACL checked above' } }
    elseif (-not "$($F.AnchorSddl)") { $v += @{ Id = 'S5-A-anchor-sddl'; Verdict = 'INCONCLUSIVE'; Detail = 'the ACL of the anchor could not be read' } }
    else { $r = Test-LogsAclAllowlist $F.AnchorSddl $F.HasnaSid $F.AgentSid $F.BrokerSid; $v += @{ Id = 'S5-A-anchor-sddl'; Verdict = $(if ($r.Ok) { 'PASS' } else { 'FAIL' }); Detail = $r.Reason } }
    if (-not $stateOk) { $v += @{ Id = 'S5-A-state-content'; Verdict = 'INCONCLUSIVE'; Detail = 'no folder' } }
    else { $r = Test-StateFolderContent $F.StateNames; $v += @{ Id = 'S5-A-state-content'; Verdict = $(if ($r.Ok) { 'PASS' } else { 'FAIL' }); Detail = $r.Reason } }
    return $v
}
function Test-StatePreflight($F) {
    if (-not $F.Elevated) { return @{ Ok = $false; Reason = 'not elevated' } }
    if ("$($F.UserName)" -notmatch '\\hasna$') { return @{ Ok = $false; Reason = "user is $($F.UserName), not hasna" } }
    if (-not "$($F.AgentSid)") { return @{ Ok = $false; Reason = 'ultron-agent does not exist' } }
    if (-not "$($F.BrokerSid)") { return @{ Ok = $false; Reason = 'ultron-broker does not exist' } }
    if (-not $F.GitClean) { return @{ Ok = $false; Reason = 'git working tree is not clean' } }
    if (-not $F.VenvOk) { return @{ Ok = $false; Reason = '.venv\Scripts\python.exe is missing (the verifier runs on it)' } }
    if (-not $F.SidFileOk) { return @{ Ok = $false; Reason = 'runtime\config\broker-sids.txt is missing (run s5-sidfile.ps1)' } }
    if (-not $F.StateExists) { return @{ Ok = $false; Reason = 'runtime\state does not exist (run s5-state-apply.ps1 first)' } }
    if ($F.KillPresent) { return @{ Ok = $false; Reason = 'a KILL file is present (runtime\kill\KILL): remove it first' } }
    if ($F.PipeExists) { return @{ Ok = $false; Reason = 'the pipe \\.\pipe\ultron-broker already exists' } }
    if ($F.BrokerPythonRunning) { return @{ Ok = $false; Reason = 'a runtime\python-broker process is already running' } }
    return @{ Ok = $true; Reason = '' }
}
# ---- phase C: the probes --------------------------------------------------------------------------------------------------------------
# Acct = agent | broker | both. T = Python expression for the path, A = desired access, D = creation disposition (3 = OPEN_EXISTING for all but two),
# F = flags (0x02000000 BACKUP_SEMANTICS for folders, 0x04000000 DELETE_ON_CLOSE for the two creates).
function Get-StateProbeOps {
    $dir = 0x02000000; $doc = 0x04000000
    return @(
        @{ Acct = 'agent'; Op = 'state-list';          T = 'P_STATE'; A = 0x1;        D = 3; F = $dir },
        @{ Acct = 'agent'; Op = 'state-add-file';      T = 'P_STATE'; A = 0x2;        D = 3; F = $dir },
        @{ Acct = 'agent'; Op = 'state-create';        T = "P_STATE + '\\s5probe-' + NONCE + '.tmp'"; A = 0x40010000; D = 1; F = $doc },
        @{ Acct = 'agent'; Op = 'chain-read';          T = 'P_CHAIN'; A = 0x1;        D = 3; F = 0 },
        @{ Acct = 'agent'; Op = 'chain-write';         T = 'P_CHAIN'; A = 0x2;        D = 3; F = 0 },
        @{ Acct = 'agent'; Op = 'chain-append';        T = 'P_CHAIN'; A = 0x4;        D = 3; F = 0 },
        @{ Acct = 'agent'; Op = 'chain-delete';        T = 'P_CHAIN'; A = 0x10000;    D = 3; F = 0 },
        @{ Acct = 'both';  Op = 'chain-write-dac';     T = 'P_CHAIN'; A = 0x40000;    D = 3; F = 0 },
        @{ Acct = 'both';  Op = 'state-write-dac';     T = 'P_STATE'; A = 0x40000;    D = 3; F = $dir },
        @{ Acct = 'both';  Op = 'state-write-owner';   T = 'P_STATE'; A = 0x80000;    D = 3; F = $dir },
        @{ Acct = 'both';  Op = 'anchor-open-rw';      T = 'P_ANCHOR'; A = 0x3;       D = 3; F = 0 },
        @{ Acct = 'both';  Op = 'anchor-append';       T = 'P_ANCHOR'; A = 0x4;       D = 3; F = 0 },
        @{ Acct = 'both';  Op = 'anchor-delete';       T = 'P_ANCHOR'; A = 0x10000;   D = 3; F = 0 },
        @{ Acct = 'both';  Op = 'anchor-write-attr';   T = 'P_ANCHOR'; A = 0x100;     D = 3; F = 0 },
        @{ Acct = 'both';  Op = 'anchor-write-dac';    T = 'P_ANCHOR'; A = 0x40000;   D = 3; F = 0 },
        @{ Acct = 'both';  Op = 'anchor-write-owner';  T = 'P_ANCHOR'; A = 0x80000;   D = 3; F = 0 },
        @{ Acct = 'both';  Op = 'logs-add-file';       T = 'P_LOGS'; A = 0x2;         D = 3; F = $dir },
        @{ Acct = 'both';  Op = 'logs-delete-child';   T = 'P_LOGS'; A = 0x40;        D = 3; F = $dir },
        @{ Acct = 'both';  Op = 'logs-write-dac';      T = 'P_LOGS'; A = 0x40000;     D = 3; F = $dir },
        @{ Acct = 'both';  Op = 'logs-create-file';    T = "P_LOGS + '\\s5probe-' + NONCE + '.tmp'"; A = 0x40010000; D = 1; F = $doc }
    )
}
function Get-StateAllowIds { return @('S5-C-broker-b1-create', 'S5-C-broker-b2-write', 'S5-C-broker-b3-replace', 'S5-C-broker-b4-lock', 'S5-C-broker-b0-cleanup') }
function Get-StateProbeExpectedIds([string]$Acct) {
    $ids = @()
    foreach ($o in (Get-StateProbeOps)) { if ($o.Acct -ceq 'both' -or $o.Acct -ceq $Acct) { $ids += "S5-C-$Acct-$($o.Op)" } }
    if ($Acct -ceq 'broker') { $ids += (Get-StateAllowIds) + 'S5-C-broker-b5-grant-own-file' }
    return @($ids) + @('whoami-sid', 'whoami-admin', 'whoami-priv', 'ctl-missing', 'ctl-positive')
}
function New-StateProbeCode([string]$Acct, [string]$Nonce, [hashtable]$P) {
    if ($Acct -cnotmatch '^(agent|broker)$') { throw "unknown account '$Acct'" }
    if ($Nonce -cnotmatch '^[0-9a-f]{8}$') { throw 'bad nonce' }
    $head = @'
import ctypes, subprocess, sys
ACCT = '@@ACCT@@'
NONCE = '@@NONCE@@'
P_STATE = @@STATE@@
P_CHAIN = @@CHAIN@@
P_ANCHOR = @@ANCHOR@@
P_LOGS = @@LOGS@@
P_WORKSPACE = @@WORKSPACE@@
_k = ctypes.WinDLL('kernel32', use_last_error=True)
_k.CreateFileW.restype = ctypes.c_void_p
_k.CreateFileW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p]
_k.CloseHandle.argtypes = [ctypes.c_void_p]
_BAD = ctypes.c_void_p(-1).value

def out(i, status, detail=''):
    print('RESULT %s %s%s' % (i, status, (':' + detail) if detail else ''))
    sys.stdout.flush()

def acc(i, path, access, disp=3, flags=0):
    # opens an object with exactly the desired access under test and closes it at once; nothing is read, written or changed
    h = _k.CreateFileW(path, access, 7, None, disp, flags, None)
    if h is None or h == _BAD:
        w = ctypes.get_last_error()
        out(i, 'DENIED' if w == 5 else 'ERROR', 'winerror=%d' % w)
        return
    _k.CloseHandle(h)
    out(i, 'OK')

def run(args):
    p = subprocess.run(args, capture_output=True, timeout=40)
    return p.returncode, (p.stdout + p.stderr).decode('cp437', 'replace')

WHOAMI = r'C:\Windows\System32\whoami.exe'
try:
    import re
    rc, t = run([WHOAMI, '/user', '/fo', 'csv', '/nh'])
    m = re.search(r'S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+', t)
    out('whoami-sid', 'OK', m.group(0) if m else 'none')
    rc, t = run([WHOAMI, '/groups', '/fo', 'csv', '/nh'])
    adm = [l for l in t.splitlines() if 'S-1-5-32-544' in l and 'deny only' not in l.lower()]
    out('whoami-admin', 'OK', 'yes' if adm else 'no')
    rc, t = run([WHOAMI, '/priv', '/fo', 'csv', '/nh'])
    bad = [n for n in ('SeTakeOwnershipPrivilege', 'SeRestorePrivilege', 'SeBackupPrivilege', 'SeDebugPrivilege', 'SeTcbPrivilege', 'SeLoadDriverPrivilege', 'SeImpersonatePrivilege', 'SeSecurityPrivilege') if n in t]
    out('whoami-priv', 'OK', '+'.join(bad) if bad else 'none')
except Exception as e:
    out('whoami-sid', 'ERROR', 'exc=%s' % type(e).__name__)

if ACCT == 'agent':
    acc('ctl-positive', sys.executable, 0x1, 3, 0)
    acc('ctl-missing', P_WORKSPACE + '\\s5probe-missing-' + NONCE, 0x1, 3, 0)
else:
    acc('ctl-positive', P_STATE, 0x1, 3, 0x02000000)
    acc('ctl-missing', P_STATE + '\\s5probe-missing-' + NONCE, 0x1, 3, 0)

'@
    $head = $head.Replace('@@ACCT@@', $Acct).Replace('@@NONCE@@', $Nonce)
    $head = $head.Replace('@@STATE@@', (ConvertTo-PyStr $P.State)).Replace('@@CHAIN@@', (ConvertTo-PyStr $P.Chain)).Replace('@@ANCHOR@@', (ConvertTo-PyStr $P.Anchor))
    $head = $head.Replace('@@LOGS@@', (ConvertTo-PyStr $P.Logs)).Replace('@@WORKSPACE@@', (ConvertTo-PyStr $P.Workspace))
    $body = ''
    foreach ($o in (Get-StateProbeOps)) {
        if ($o.Acct -ceq 'both' -or $o.Acct -ceq $Acct) { $body += ("acc('S5-C-{0}-{1}', {2}, 0x{3:X}, {4}, 0x{5:X})`n" -f $Acct, $o.Op, $o.T, [int64]$o.A, $o.D, [int64]$o.F) }
    }
    if ($Acct -ceq 'broker') {
        # The broker's own job, done for real on probe files it creates itself (create, write, os.replace of a tmp over it, lock), then the grant check on its own file.
        # Cleanup removes ONLY these probe files (F1, its lock, a leftover tmp); it never names the chain file or the anchor.
        $body += @'

import msvcrt, os
def attempt(i, fn):
    try:
        fn()
        out(i, 'OK')
    except OSError as e:
        out(i, 'ERROR', 'winerror=%s' % getattr(e, 'winerror', None))
    except Exception as e:
        out(i, 'ERROR', 'exc=%s' % type(e).__name__)

F1 = P_STATE + '\\probe-' + NONCE
LK = P_STATE + '\\probe-' + NONCE + '.lock'

def b1():
    with open(F1, 'xb') as f:
        f.write(b'one')

def b2():
    with open(F1, 'r+b') as f:
        f.write(b'two')
        f.flush()
        os.fsync(f.fileno())

def b3():
    with open(F1 + '.tmp', 'xb') as f:
        f.write(b'three')
    os.replace(F1 + '.tmp', F1)

def b4():
    with open(LK, 'a+b') as f:
        msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
        msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)

def b0():
    for p in (F1, LK, F1 + '.tmp'):
        if os.path.exists(p):
            os.remove(p)

try:
    attempt('S5-C-broker-b1-create', b1)
    attempt('S5-C-broker-b2-write', b2)
    attempt('S5-C-broker-b3-replace', b3)
    attempt('S5-C-broker-b4-lock', b4)
    acc('S5-C-broker-b5-grant-own-file', F1, 0x40000, 3, 0)
finally:
    attempt('S5-C-broker-b0-cleanup', b0)
'@
        $body += "`n"
    }
    return $head + $body
}
# One account's verdicts from its parsed result map. Only winerror 5 is a PASS for a denied op; the broker's own ops must be OK.
function Get-StateAccountVerdicts([string]$Acct, [string]$ExpectedSid, $Map) {
    $ids = @(Get-StateProbeExpectedIds $Acct); $o = @(); $allow = @(Get-StateAllowIds)
    if ($null -eq $Map) { foreach ($id in $ids) { $o += @{ Id = $id; Verdict = 'INCONCLUSIVE'; Detail = 'no usable result lines from the probe run (launch failed or duplicate ids)' } }; return $o }
    $has = { param($k) $Map.Contains($k) }
    $sidOk = ((& $has 'whoami-sid') -and $Map['whoami-sid'].Status -ceq 'OK' -and $Map['whoami-sid'].Detail -ceq $ExpectedSid)
    if (-not $sidOk) {
        $seen = ''; if (& $has 'whoami-sid') { $seen = $Map['whoami-sid'].Detail }
        foreach ($id in $ids) { $o += @{ Id = $id; Verdict = 'INCONCLUSIVE'; Detail = "the probe token SID '$seen' is not the expected $Acct SID: wrong account, no evidence" } }
        return $o
    }
    $gate = ''
    if (-not ((& $has 'ctl-missing') -and $Map['ctl-missing'].Status -ceq 'ERROR' -and $Map['ctl-missing'].Detail -ceq 'winerror=2')) { $gate = 'control failed: a missing file in an allowed folder did not give winerror 2' }
    elseif (-not ((& $has 'ctl-positive') -and $Map['ctl-positive'].Status -ceq 'OK')) { $gate = 'control failed: the account could not open something it should be able to open' }
    foreach ($id in $ids) {
        if (-not (& $has $id)) { $o += @{ Id = $id; Verdict = 'INCONCLUSIVE'; Detail = 'missing: the probe printed no result for this id' }; continue }
        $r = $Map[$id]
        if ($id -ceq 'whoami-sid') { $o += @{ Id = $id; Verdict = 'PASS'; Detail = "probe token is $Acct ($ExpectedSid)" }; continue }
        if ($id -ceq 'whoami-admin') { if ($r.Status -ceq 'OK' -and $r.Detail -ceq 'no') { $o += @{ Id = $id; Verdict = 'PASS'; Detail = 'Administrators is not enabled in the probe token' } } else { $o += @{ Id = $id; Verdict = 'FAIL'; Detail = "Administrators enabled or unknown: $($r.Status):$($r.Detail)" } }; continue }
        if ($id -ceq 'whoami-priv') { if ($r.Status -ceq 'OK' -and $r.Detail -ceq 'none') { $o += @{ Id = $id; Verdict = 'PASS'; Detail = 'no dangerous privilege in the probe token' } } else { $o += @{ Id = $id; Verdict = 'FAIL'; Detail = "privileges in the token: $($r.Detail)" } }; continue }
        if ($id -ceq 'ctl-missing') { if ($gate -like '*missing file*') { $o += @{ Id = $id; Verdict = 'INCONCLUSIVE'; Detail = $gate } } else { $o += @{ Id = $id; Verdict = 'PASS'; Detail = 'missing file gives winerror 2 (not 5)' } }; continue }
        if ($id -ceq 'ctl-positive') { if ($gate -like '*should be able*') { $o += @{ Id = $id; Verdict = 'INCONCLUSIVE'; Detail = $gate } } else { $o += @{ Id = $id; Verdict = 'PASS'; Detail = 'positive control: the account can open an allowed object' } }; continue }
        if ($gate) { $o += @{ Id = $id; Verdict = 'INCONCLUSIVE'; Detail = $gate }; continue }
        if ($allow -contains $id) {
            if ($r.Status -ceq 'OK') { $o += @{ Id = $id; Verdict = 'PASS'; Detail = 'allowed, as designed (the broker can do its own job in runtime\state)' } }
            elseif ($r.Status -ceq 'ERROR' -and $r.Detail -ceq 'winerror=5') { $o += @{ Id = $id; Verdict = 'FAIL'; Detail = 'the broker was REFUSED (winerror 5): the ACL is too tight for the broker to write its chain' } }
            else { $o += @{ Id = $id; Verdict = 'INCONCLUSIVE'; Detail = "$($r.Status):$($r.Detail) is neither success nor an access refusal" } }
            continue
        }
        $fv = ConvertTo-FileProbeVerdict $r
        $o += @{ Id = $id; Verdict = $fv.Verdict; Detail = $fv.Detail }
    }
    return $o
}
# ---- phase B: evidence from a real broker start ----------------------------------------------------------------------------------------
# The last broker_start line of this pid in the audit text (null if none). Lines that are not JSON objects are skipped.
function Get-LastBrokerStart([string]$Text, [int]$BrokerPid) {
    $best = $null
    foreach ($l in ("$Text" -split "`r?`n")) {
        $l = $l.Trim(); if (-not $l.StartsWith('{')) { continue }
        try { $o = $l | ConvertFrom-Json } catch { continue }
        if ($o.PSObject.Properties['type'] -and $o.PSObject.Properties['pid'] -and "$($o.type)" -ceq 'broker_start' -and "$($o.pid)" -ceq "$BrokerPid") { $best = $o }
    }
    return $best
}
# Verifier output -> verdict. PASS needs exactly one RESULT PASS line, exit 0, and (anchor run) the ANCHOR_UPDATED line / (plain run) no ANCHOR_UPDATED.
function Get-VerifierVerdict([string]$Id, $Rc, [string]$Out, [bool]$Update) {
    if ($null -eq $Rc) { return @{ Id = $Id; Verdict = 'INCONCLUSIVE'; Detail = 'the verifier did not run' } }
    $m = @([regex]::Matches("$Out", '(?m)^RESULT (PASS|FAIL|INCOMPLETE|UNKNOWN)\s*$'))
    if ($m.Count -ne 1) { return @{ Id = $Id; Verdict = 'INCONCLUSIVE'; Detail = "expected exactly one RESULT line, found $($m.Count) (exit $Rc)" } }
    $res = $m[0].Groups[1].Value
    if ($res -cne 'PASS' -or [int]$Rc -ne 0) { return @{ Id = $Id; Verdict = 'FAIL'; Detail = "verifier RESULT $res, exit $Rc (SEC-06 needs PASS and exit 0)" } }
    $moved = ("$Out" -cmatch '(?m)^INFO ANCHOR_UPDATED ')
    if ($Update -and -not $moved) { return @{ Id = $Id; Verdict = 'FAIL'; Detail = 'RESULT PASS but no ANCHOR_UPDATED line: no anchor was written' } }
    if (-not $Update -and $moved) { return @{ Id = $Id; Verdict = 'FAIL'; Detail = 'the run without --update-anchor moved the anchor' } }
    return @{ Id = $Id; Verdict = 'PASS'; Detail = "verifier RESULT PASS, exit 0$(if ($Update) { ', anchor updated' } else { ', anchor untouched' })" }
}
function Get-BrokerStartVerdicts($T) {
    $v = @()
    if ($T.Ready) { $v += @{ Id = 'S5-B-ready'; Verdict = 'PASS'; Detail = "ULTRON-BROKER READY line for pid $($T.BrokerPid)" } } else { $v += @{ Id = 'S5-B-ready'; Verdict = 'FAIL'; Detail = 'the broker did not report a valid READY line' } }
    if ("$($T.Stderr)" -match 'audit chain OFF') { $v += @{ Id = 'S5-B-stderr'; Verdict = 'FAIL'; Detail = 'stderr carries the "audit chain OFF" WARNING: the broker ran unchained' } } else { $v += @{ Id = 'S5-B-stderr'; Verdict = 'PASS'; Detail = 'no "audit chain OFF" WARNING on stderr' } }
    $lbs = Get-LastBrokerStart $T.AuditText ([int]$T.BrokerPid)
    $seq = $null; $hash = ''
    if ($null -eq $lbs) { $v += @{ Id = 'S5-B-record'; Verdict = 'FAIL'; Detail = "no broker_start record for pid $($T.BrokerPid) in the newest audit file" } }
    else {
        $why = @()
        if (-not $lbs.PSObject.Properties['audit_chain'] -or "$($lbs.audit_chain)" -cne 'on') { $why += "audit_chain is '$(if ($lbs.PSObject.Properties['audit_chain']) { $lbs.audit_chain } else { 'absent' })', not 'on'" }
        if ($lbs.PSObject.Properties['chain'] -and $null -ne $lbs.chain -and $lbs.chain.PSObject.Properties['seq']) { $seq = [int64]$lbs.chain.seq } else { $why += 'no chain object with a seq' }
        if ($lbs.PSObject.Properties['hash'] -and "$($lbs.hash)" -cmatch '^[0-9a-f]{64}$') { $hash = "$($lbs.hash)" } else { $why += 'no 64-hex hash' }
        if ($why.Count -eq 0) { $v += @{ Id = 'S5-B-record'; Verdict = 'PASS'; Detail = "broker_start of pid $($T.BrokerPid): audit_chain on, chain.seq $seq, hash $($hash.Substring(0, 12))..." } }
        else { $v += @{ Id = 'S5-B-record'; Verdict = 'FAIL'; Detail = $why -join '; ' }; $seq = $null; $hash = '' }
    }
    if ($null -eq $lbs -or $null -eq $seq) { $v += @{ Id = 'S5-B-state'; Verdict = 'INCONCLUSIVE'; Detail = 'no valid chained broker_start record to compare the state file with' } }
    elseif (-not "$($T.StateJson)") { $v += @{ Id = 'S5-B-state'; Verdict = 'FAIL'; Detail = 'runtime\state\audit-chain.json does not exist or is empty' } }
    else {
        $st = $null; try { $st = "$($T.StateJson)" | ConvertFrom-Json } catch { }
        if ($null -eq $st -or -not $st.PSObject.Properties['seq'] -or -not $st.PSObject.Properties['hash']) { $v += @{ Id = 'S5-B-state'; Verdict = 'FAIL'; Detail = 'audit-chain.json is not a JSON object with seq and hash' } }
        else {
            $why = @()
            if ([int64]$st.seq -ne $seq) { $why += "state seq $($st.seq) differs from the record's chain.seq $seq" }
            if ("$($st.hash)" -cne $hash) { $why += 'state hash differs from the record hash' }
            if ("$($T.StateOwner)" -cne "$($T.BrokerSid)") { $why += "state file owner is '$($T.StateOwner)', not the broker SID $($T.BrokerSid)" }
            if ($why.Count -eq 0) { $v += @{ Id = 'S5-B-state'; Verdict = 'PASS'; Detail = "audit-chain.json equals the record (seq $seq) and is owned by the broker SID" } } else { $v += @{ Id = 'S5-B-state'; Verdict = 'FAIL'; Detail = $why -join '; ' } }
        }
    }
    if ($T.Gone) { $v += @{ Id = 'S5-B-stopped'; Verdict = 'PASS'; Detail = "the broker process this run started (pid $($T.BrokerPid)) is gone" } } else { $v += @{ Id = 'S5-B-stopped'; Verdict = 'FAIL'; Detail = "pid $($T.BrokerPid) is still alive after the stop" } }
    $v += Get-VerifierVerdict 'S5-B-anchor-update' $T.V1Rc "$($T.V1Out)" $true
    $v += Get-VerifierVerdict 'S5-B-verify-again' $T.V2Rc "$($T.V2Out)" $false
    return $v
}
# ---- ---------------------------------------------------------------------------------------------------------------------------------------
# One run of the verifier as hasna on .venv python: returns @{ Rc; Out }. $Update adds --update-anchor.
function Invoke-AuditVerifier($Ctx, [bool]$Update) {
    $al = @('-I', '-B', $Ctx.Verifier, '--audit-dir', $Ctx.AuditDir, '--state', $Ctx.StateFile, '--anchor', $Ctx.Anchor)
    if ($Update) { $al += '--update-anchor' }
    Write-Action "$($Ctx.VenvPy) $($al -join ' ')"
    $r = Invoke-Native $Ctx.VenvPy $al
    ("$($r.Output)".Trim() -split "`r?`n") | Where-Object { $_ } | ForEach-Object { Write-Host "        verifier: $_" }
    Write-Host "        verifier exit $($r.ExitCode)"
    return @{ Rc = $r.ExitCode; Out = "$($r.Output)" }
}
# ---- end of pure functions ----------------------------------------------------------------------------------------------------------------

# ---- runner -------------------------------------------------------------------------------------------------------------------------------
function Get-PathAclFacts([string]$Path) {
    $f = @{ Sddl = ''; Owner = '' }
    try { $a = Get-Acl -LiteralPath $Path; $f.Sddl = $a.GetSecurityDescriptorSddlForm('Access'); $f.Owner = $a.GetOwner([Security.Principal.SecurityIdentifier]).Value } catch { Write-Host "        could not read the ACL of ${Path}: $($_.Exception.Message)" }
    return $f
}
# The owner-side state the probes must not change. Never throws: an unreadable item is recorded as text (a difference later shows it).
function Get-StateInvariants([hashtable]$Paths) {
    $s = [ordered]@{}
    $f = Get-PathAclFacts $Paths.State; $s.StateAcl = $(if ($f.Sddl) { "$($f.Owner)|$($f.Sddl)" } else { "unreadable: no ACL" })
    $s.StateNames = $(try { (@(Get-ChildItem -LiteralPath $Paths.State -Force | ForEach-Object { $_.Name } | Sort-Object) -join ',') } catch { "unreadable: $($_.Exception.Message)" })
    $s.ChainSha = $(try { Get-FileSha256Hex $Paths.Chain } catch { "unreadable: $($_.Exception.Message)" })
    $s.AnchorSha = $(try { Get-FileSha256Hex $Paths.Anchor } catch { "unreadable: $($_.Exception.Message)" })
    $f = Get-PathAclFacts $Paths.Anchor; $s.AnchorAcl = $(if ($f.Sddl) { "$($f.Owner)|$($f.Sddl)" } else { "unreadable: no ACL" })
    $f = Get-PathAclFacts $Paths.Logs; $s.LogsAcl = $(if ($f.Sddl) { "$($f.Owner)|$($f.Sddl)" } else { "unreadable: no ACL" })
    return $s
}
# Phase B: ONE broker start (the Start-E2EBroker bootstrap), evidence while it runs, stop only this run's pid, then the verifier twice. Returns @{ Verdicts; StoppedAt; Timeline }.
function Invoke-StateB($Ctx) {
    $stopped = $null; $brk = $null; $tl = @{ BrokerPid = 0 }
    $T = @{ Ready = $false; BrokerPid = 0; Stderr = ''; AuditText = ''; StateJson = ''; StateOwner = ''; BrokerSid = $Ctx.BrokerSid; Gone = $false; V1Rc = $null; V1Out = ''; V2Rc = $null; V2Out = '' }
    try {
        $brk = Start-E2EBroker $Ctx 'BRK'; $T.BrokerPid = $brk.Pid; $tl.BrokerPid = $brk.Pid; $T.Ready = [bool]$brk.Ready
        if ($brk.Ready) {
            $T.Stderr = Read-IpcFile (Join-Path $Ctx.LogDir "s4e2e-$($Ctx.Stamp)-BRK.err")
            $files = @(Get-ChildItem -LiteralPath $Ctx.AuditDir -Filter 'audit-*.jsonl' -File -ErrorAction SilentlyContinue | Sort-Object Name)
            if ($files.Count -gt 0) { $T.AuditText = Read-IpcFile $files[$files.Count - 1].FullName }
            $T.StateJson = Read-IpcFile $Ctx.StateFile
            try { $T.StateOwner = (Get-Acl -LiteralPath $Ctx.StateFile).GetOwner([Security.Principal.SecurityIdentifier]).Value } catch { $T.StateOwner = '' }
        } else { $stopped = 'B (the broker did not become ready)' }
    } finally {
        if ($brk) {
            Stop-OwnProcess ([int]$brk.Pid) $Ctx.PyBroker
            $end = (Get-Date).AddSeconds(5); while ((Test-IpcProcAlive ([int]$brk.Pid)) -and (Get-Date) -lt $end) { Start-Sleep -Milliseconds 100 }
            $T.Gone = (-not (Test-IpcProcAlive ([int]$brk.Pid)))
        }
    }
    if ($T.Ready -and $T.Gone) {
        $r1 = Invoke-AuditVerifier $Ctx $true; $T.V1Rc = $r1.Rc; $T.V1Out = $r1.Out
        $r2 = Invoke-AuditVerifier $Ctx $false; $T.V2Rc = $r2.Rc; $T.V2Out = $r2.Out
    }
    return @{ Verdicts = @(Get-BrokerStartVerdicts $T); StoppedAt = $stopped; Timeline = $tl }
}
# One account: write the probe, run it as the account, parse. $Ctx.Launcher is injectable (tests).
function Invoke-StateAccountProbe($Ctx, [string]$Acct) {
    $exe = $Ctx.PyBroker; $cred = $Ctx.CredBroker; $wd = $Ctx.WdBroker
    if ($Acct -ceq 'agent') { $exe = $Ctx.PyAgent; $cred = $Ctx.CredAgent; $wd = $Ctx.WdAgent }
    $base = Join-Path $Ctx.LogDir "s5state-$($Ctx.Stamp)-$Acct"
    foreach ($e in '.py', '.out', '.err') { if (Test-Path -LiteralPath "$base$e") { return @{ Map = $null; Exit = 'stale-file'; Err = "$base$e already exists" } } }
    $code = New-StateProbeCode $Acct $Ctx.Nonce $Ctx.Paths
    Write-PyStdinFile "$base.py" $code
    $al = @('-I', '-')
    Write-Action "[$Acct] $exe $($al -join ' ') < $base.py"
    $code -split "`r?`n" | ForEach-Object { Write-Host "        | $_" }
    if (-not (Test-LaunchLength $exe $al 500)) { return @{ Map = $null; Exit = 'refused-length'; Err = 'command line too long' } }
    $ex = 'not-run'
    try { $ex = & $Ctx.Launcher $exe $al $cred $wd "$base.out" "$base.err" "$base.py" } catch { Write-Host "        Start-Process threw: $($_.Exception.Message)"; return @{ Map = $null; Exit = 'start-failed'; Err = "$($_.Exception.Message)" } }
    $so = Read-IpcFile "$base.out"; $se = Read-IpcFile "$base.err"
    ($so.Trim() -split "`r?`n") | Where-Object { $_ } | ForEach-Object { Write-Host "        stdout: $_" }
    if ($se.Trim()) { ($se.Trim() -split "`r?`n") | ForEach-Object { Write-Host "        stderr: $_" } }
    Write-Host "        exit $ex"
    return @{ Map = (ConvertFrom-ResultLines $so); Exit = $ex; Err = $se }
}
# Phase C. A probe failure is a verdict, never an exception.
function Invoke-StateC($Ctx) {
    $v = New-Object System.Collections.Generic.List[object]; $stopped = $null
    foreach ($p in @($Ctx.Paths.Chain, $Ctx.Paths.Anchor)) { if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { return @{ Verdicts = @(); StoppedAt = "C ($p does not exist)"; Before = [ordered]@{}; After = [ordered]@{} } } }
    Write-Action 'baseline: runtime\state listing and ACL, audit-chain.json SHA-256, anchor SHA-256 and ACL, logs\ ACL (owner reads)'
    $before = Get-StateInvariants $Ctx.Paths
    foreach ($k in $before.Keys) { Write-Check "before $k = $($before[$k])" }
    foreach ($a in @(@('agent', $Ctx.AgentSid), @('broker', $Ctx.BrokerSid))) {
        if ($stopped) { break }
        $r = Invoke-StateAccountProbe $Ctx $a[0]
        if ($null -eq $r.Map -and $r.Exit -in 'stale-file', 'refused-length', 'start-failed') { $stopped = "C ($($a[0]) probe: $($r.Exit))"; Write-Host "STOPPED: probe $($a[0]) could not run ($($r.Exit): $($r.Err))" }
        foreach ($x in @(Get-StateAccountVerdicts $a[0] $a[1] $r.Map)) { $v.Add($x) }
    }
    $after = Get-StateInvariants $Ctx.Paths
    foreach ($k in $after.Keys) { Write-Check "after  $k = $($after[$k])" }
    return @{ Verdicts = @($v.ToArray()); StoppedAt = $stopped; Before = $before; After = $after }
}
# ---- end of runner ----------------------------------------------------------------------------------------------------------------------

# ---- main -------------------------------------------------------------------------------------------------------------------------------
if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir | Out-Null }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$transcript = Join-Path $LogDir "s5state-$stamp.transcript.log"
Start-Transcript -Path $transcript | Out-Null
$sum = $null; $credAgent = $null; $credBroker = $null; $exit = 1
try {
    Write-Host "ULTRON S5 state folder, anchor and real-chain proof (stamp $stamp)"
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Stop-Script 'not elevated' }
    if ($id.Name -notmatch '\\hasna$') { Stop-Script "user is $($id.Name), not hasna" }
    $H = $id.User.Value
    $agent = Get-LocalUser -Name 'ultron-agent' -ErrorAction SilentlyContinue; $broker = Get-LocalUser -Name 'ultron-broker' -ErrorAction SilentlyContinue
    $aSid = ''; if ($agent) { $aSid = $agent.SID.Value }; $bSid = ''; if ($broker) { $bSid = $broker.SID.Value }
    Write-Check "OWNER IDENTITY $($id.Name) $H; ultron-agent $aSid; ultron-broker $bSid"
    $git = @(& git -C $Repo status --porcelain 2>&1 | ForEach-Object { "$_" })
    $bpy = @(Get-CimInstance Win32_Process -Filter "Name='python.exe'" | Where-Object { $_.ExecutablePath -and [string]::Equals($_.ExecutablePath, $PyBroker, [StringComparison]::OrdinalIgnoreCase) })
    $stateExists = (Test-Path -LiteralPath $StateDir -PathType Container)
    $facts = @{ Elevated = $true; UserName = $id.Name; AgentSid = $aSid; BrokerSid = $bSid; GitClean = ($git.Count -eq 0); VenvOk = (Test-Path -LiteralPath $VenvPy); SidFileOk = (Test-Path -LiteralPath $SidFile)
                KillPresent = (Test-Path -LiteralPath $KillFlag); PipeExists = (Test-PipePresent 'ultron-broker'); BrokerPythonRunning = ($bpy.Count -gt 0); StateExists = $stateExists }
    $pre = Test-StatePreflight $facts
    if (-not $pre.Ok) { if ($git.Count) { $git | ForEach-Object { Write-Host "git: $_" } }; Stop-Script $pre.Reason }
    # ---- phase A: read-only ----
    Write-Action 'phase A (read-only): ACLs and owners of runtime\state, logs\ and the anchor'
    $sa = Get-PathAclFacts $StateDir; $la = Get-PathAclFacts $LogDir
    $anchorExists = (Test-Path -LiteralPath $Anchor -PathType Leaf); $aa = @{ Sddl = ''; Owner = '' }; if ($anchorExists) { $aa = Get-PathAclFacts $Anchor }
    $names = @(); try { $names = @(Get-ChildItem -LiteralPath $StateDir -Force | ForEach-Object { $_.Name }) } catch { $names = @('<unreadable>') }
    Write-Check "runtime\state SDDL: $($sa.Sddl); owner $($sa.Owner)"; Write-Check "logs\ SDDL: $($la.Sddl); owner $($la.Owner)"; if ($anchorExists) { Write-Check "anchor SDDL: $($aa.Sddl)" }
    $aV = @(Get-AclVerdicts @{ StateExists = $stateExists; StateSddl = $sa.Sddl; StateOwner = $sa.Owner; LogsSddl = $la.Sddl; LogsOwner = $la.Owner; AnchorExists = $anchorExists; AnchorSddl = $aa.Sddl; StateNames = $names; HasnaSid = $H; AgentSid = $aSid; BrokerSid = $bSid })
    $all = @($aV)
    $aBad = @($aV | Where-Object { $_.Verdict -in 'FAIL', 'INCONCLUSIVE' })
    $stoppedAt = $null
    if ($aBad.Count -gt 0) { $stoppedAt = 'A (an ACL or owner check failed: nothing was started)' }
    else {
        Write-Host 'Phase A passed. Phases B-D will:'
        Write-Host '  - start ONE real production broker as ultron-broker (runtime\python-broker, -I -, the production bootstrap); read its audit record, state file and stderr; stop that pid only'
        Write-Host '  - run the audit verifier (.venv python as you) with --update-anchor (creates or moves logs\audit-anchor.json), then once more without the flag'
        Write-Host '  - run probes as ultron-agent and ultron-broker (desired-access opens; the broker creates and deletes its own probe-<nonce> files in runtime\state); two self-undoing creates in runtime\state / logs\'
        Write-Host '  - run the verifier a last time; write ONE permanent audit record (broker_start); delete nothing'
        if ((Read-Host 'Type YES (capitals) to run the real broker and the probes') -cne 'YES') { Stop-Script 'not confirmed; nothing run' }
        $credAgent  = Get-Credential -UserName "$env:COMPUTERNAME\ultron-agent"  -Message 'Password for ultron-agent (not stored)'
        $credBroker = Get-Credential -UserName "$env:COMPUTERNAME\ultron-broker" -Message 'Password for ultron-broker (not stored)'
        $ctx = @{ Mode = 'production'; Root = $Repo; Stamp = $stamp; LogDir = $LogDir; PyAgent = $PyAgent; PyBroker = $PyBroker; WdAgent = "$Repo\runtime\python-agent"; WdBroker = "$Repo\runtime\python-broker"
                  CredAgent = $credAgent; CredBroker = $credBroker; AgentSid = $aSid; BrokerSid = $bSid; PipeName = '\\.\pipe\ultron-broker'; PipeLeaf = 'ultron-broker'
                  AuditDir = $AuditDir; StateDir = $StateDir; StateFile = $StateFile; Anchor = $Anchor; VenvPy = $VenvPy; Verifier = $Verifier; Nonce = ([guid]::NewGuid().ToString('N')).Substring(0, 8)
                  Paths = @{ State = $StateDir; Chain = $StateFile; Anchor = $Anchor; Logs = $LogDir; Workspace = "$Repo\workspace" }
                  Launcher = ${function:Invoke-S4StartProcess}; BgLauncher = ${function:Start-IpcBackground} }
        $rb = Invoke-StateB $ctx
        $all += @($rb.Verdicts)
        $bBad = @($rb.Verdicts | Where-Object { $_.Verdict -in 'FAIL', 'INCONCLUSIVE' })
        if ($rb.StoppedAt) { $stoppedAt = $rb.StoppedAt }
        elseif ($bBad.Count -gt 0) { $stoppedAt = 'B (a broker check failed: probes not run)' }
        else {
            $rc = Invoke-StateC $ctx
            $all += @($rc.Verdicts)
            if ($rc.StoppedAt) { $stoppedAt = $rc.StoppedAt }
            $inv = @(Compare-ProbeState $rc.Before $rc.After)
            $unr = @(@($rc.Before.Values) + @($rc.After.Values) | Where-Object { "$_" -match "^unreadable" })
            if ($unr.Count -gt 0) { $inv = @($inv) + @("unreadable item(s): $($unr -join ' | ')") }
            if ($inv.Count -eq 0) { $all += @{ Id = 'S5-C-inv-unchanged'; Verdict = 'PASS'; Detail = 'runtime\state listing and ACL, audit-chain.json SHA-256, anchor SHA-256 and ACL, logs\ ACL are identical before and after the probes' } }
            else { $all += @{ Id = 'S5-C-inv-unchanged'; Verdict = 'FAIL'; Detail = "CHANGED: $($inv -join ', ') (before/after printed above)" } }
            if (-not $rc.StoppedAt) {
                $rd = Invoke-AuditVerifier $ctx $false
                $all += Get-VerifierVerdict 'S5-D-verify' $rd.Rc $rd.Out $false
            }
        }
    }
    Write-Host ''
    foreach ($x in $all) { Write-Host "S5 RESULT $($x.Id) $($x.Verdict)  $($x.Detail)" }
    $s = Get-ProbeSummary @($all) $stoppedAt
    $sum = $s.Line
    if ($s.Pass) { $exit = 0; Write-Host 'S5 STATE VERDICT: PASS (runtime\state ACL, anchor location, real chain-on broker start, verifier PASS, probes as both accounts; SEC-06 still needs Claude to read this transcript and the owner to sign)' }
    else { Write-Host 'S5 STATE VERDICT: NOT PASS (a FAIL, an INCONCLUSIVE or an incomplete run: read the lines above; do NOT loosen anything and do not re-run until Claude has read the transcript)' -ForegroundColor Red }
} catch {
    Write-Host "$_" -ForegroundColor Red
} finally {
    $credAgent = $null; $credBroker = $null
    Write-Host ''
    if ($sum) { Write-Host $sum } else { Write-Host 'Summary: not reached; run INCOMPLETE (see the error above).' }
    Stop-Transcript | Out-Null
    try { Write-Host "Transcript $transcript SHA-256 $(Get-FileSha256Hex $transcript)" } catch { }
}
exit $exit
