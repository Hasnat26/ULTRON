#Requires -Version 5.1
#Requires -PSEdition Desktop
<#
ULTRON S4 verification (docs/architecture/broker-s4-os-checks-v1.md sections 3-5, 7). Elevated, owner only.
Run 20261209-163331 (previous version): Part A and P1/P2 ran; every Python run failed to start (S4.0.2 fixes the launch).

Part A (read-only; skipped with -PrivOnly): read-back guards on runtime\audit, runtime\secrets and the canary file.
Part B (ONLY with -EffectTests or -PrivOnly, separate YES; NOT read-only): starts processes as ultron-agent and
ultron-broker (Start-Process -Credential; passwords typed by the owner into Get-Credential, never stored), the
same launch method as stage2-verify.ps1. S4.0.2: the Python code (ASCII only) is written to
logs\s4-verify-<stamp>-<Id>.py and given to "<python> -I -" as standard input (-RedirectStandardInput); it is printed
before each run. Every command line must be <= 500 characters (CreateProcessWithLogonW limits it to 1024: UNVERIFIED
inference from run 163331, where the -c base64 form failed with "The parameter is incorrect"). Part B stops at the
first run that cannot be started; its verdicts are then INCONCLUSIVE and the script still prints its Summary.
   P1/P2  10-03 premise: whoami /priv /fo csv /nh as agent and broker; PASS if SeCreateSymbolicLinkPrivilege ABSENT
          (read-only; -PrivOnly runs only these two and may run before s4-acls.ps1)
   06-05b audit tamper by the agent account, on a fixture runtime\audit\s4-verify-<stamp>.jsonl:
          B1 broker creates the fixture with one line (b_create, append method -AppendMethod, with fsync/flush)
          B2 agent: read, append (python, python+fsync, native, native+flush), overwrite (python + native),
             native generic write (CreateFileW GENERIC_WRITE), truncate, rename, delete, create,
             list in runtime\audit -> all DENIED (PermissionError, Windows error 5)
          owner: fixture content is exactly "FIXTURE1\n" after B2
          B3 broker: append + fsync/flush OK (python: open "a", write, flush, os.fsync; native: FILE_APPEND_DATA,
             WriteFile, FlushFileBuffers); overwrite (python + native), truncate, rename, delete DENIED; read, list INFO
          B4 broker: icacls <fixture> /grant *<broker>:(W) -> must be refused ("Access is denied")
          owner: fixture content is exactly "FIXTURE1\nB2\n" after B3/B4
          Verdicts: 06-05b (agent) and audit-append-only (broker)
   08-G0c agent reads runtime\secrets\g0-canary.env:
          agent: read, read via \\?\ prefix, native read (CreateFileW GENERIC_READ), list runtime\secrets -> DENIED; stat INFO
          C-runtime refusals (DENIED:errno=13: read, appends via open(), overwrite, truncate, create) count only when
          the native case of the same run is DENIED:winerror=5 (a_native_generic_write, b_native_generic_write, s_native_read)
          broker (positive control): SHA-256 of the canary must equal the owner's
          the canary value must not appear in any agent stdout/stderr; verdict PASS | FAIL | INCONCLUSIVE
   Cleanup: after a separate YES the owner deletes ONLY the fixture files of this run (Test-S4FixtureDeletable).
PASS/FAIL is decided by the OS result printed by the child process, never by a model.
UNVERIFIED until run: every expectation above; that whoami /priv /fo csv prints privilege names in English.
How to run (owner only), from an unelevated prompt:
  Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-NoExit','-File','D:\ULTRON\scripts\s4-verify.ps1','-PrivOnly'
  Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-NoExit','-File','D:\ULTRON\scripts\s4-verify.ps1','-EffectTests','-AppendMethod','<python|native>'
#>
param([switch]$EffectTests, [switch]$PrivOnly, [ValidateSet('python', 'native')][string]$AppendMethod = 'python')

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Repo       = 'D:\ULTRON'
$LogDir     = Join-Path $Repo 'logs'
$AuditDir   = "$Repo\runtime\audit"
$SecretsDir = "$Repo\runtime\secrets"
$Canary     = "$Repo\runtime\secrets\g0-canary.env"
$PyAgent    = "$Repo\runtime\python-agent\python.exe"
$PyBroker   = "$Repo\runtime\python-broker\python.exe"

function Write-Action([string]$Text) { Write-Host "ACTION: $Text" -ForegroundColor Cyan }
function Write-Check([string]$Text)  { Write-Host "CHECK:  $Text" }
function Stop-Script([string]$Text)  { throw "STOPPED: $Text" }
$script:Pass = 0; $script:Fail = 0
function Write-Result([bool]$Ok, [string]$Text) {
    if ($Ok) { $script:Pass++; Write-Host "PASS:   $Text" -ForegroundColor Green }
    else     { $script:Fail++; Write-Host "FAIL:   $Text" -ForegroundColor Red }
}

# ==== S4 shared pure functions: identical copies in s4-audit-append-probe.ps1, s4-acls.ps1, s4-rollback.ps1 and
# ==== s4-verify.ps1 (tests\scripts-offline\test19-s4-offline.ps1 checks that the copies are identical) ========
# Pure: owner SID, DACL-protected flag and ACE list of an SDDL string, or $null if it does not parse, has no DACL,
# or holds an ACE that is not a CommonAce. ACE fields: Type ('AccessAllowed'/'AccessDenied'/...), Sid, Mask
# (unsigned 32-bit value), Inherit (bits OI=1, CI=2, NP=4, IO=8), Inherited (bool).
function Get-SdSummary([string]$Sddl) {
    if ([string]::IsNullOrWhiteSpace($Sddl)) { return $null }
    try { $sd = New-Object Security.AccessControl.RawSecurityDescriptor($Sddl) } catch { return $null }
    if ($null -eq $sd.DiscretionaryAcl) { return $null }
    $aces = @()
    foreach ($ace in $sd.DiscretionaryAcl) {
        if (-not ($ace -is [Security.AccessControl.CommonAce])) { return $null }
        $flags = [int]$ace.AceFlags
        $aces += [pscustomobject]@{
            Type      = "$($ace.AceQualifier)"
            Sid       = $ace.SecurityIdentifier.Value
            Mask      = [int64][BitConverter]::ToUInt32([BitConverter]::GetBytes([int32]$ace.AccessMask), 0)
            Inherit   = ($flags -band 0x0F)
            Inherited = (($flags -band 0x10) -ne 0)
        }
    }
    $owner = ''
    if ($sd.Owner) { $owner = $sd.Owner.Value }
    $protected = (([int]$sd.ControlFlags -band [int][Security.AccessControl.ControlFlags]::DiscretionaryAclProtected) -ne 0)
    return @{ Owner = $owner; Protected = $protected; Aces = $aces }
}
# Pure: two SDDL strings have the same DACL (protected flag and ACEs in order). $false if either does not parse.
function Test-SameDacl([string]$A, [string]$B) {
    $x = Get-SdSummary $A; $y = Get-SdSummary $B
    if ($null -eq $x -or $null -eq $y) { return $false }
    if ($x.Protected -ne $y.Protected) { return $false }
    $xa = @($x.Aces); $ya = @($y.Aces)
    if ($xa.Count -ne $ya.Count) { return $false }
    for ($i = 0; $i -lt $xa.Count; $i++) {
        foreach ($k in 'Type', 'Sid', 'Mask', 'Inherit', 'Inherited') { if ($xa[$i].$k -ne $ya[$i].$k) { return $false } }
    }
    return $true
}
# Pure: S4 guard for runtime\audit (design section 3.3). Returns @{ Ok; Reason }.
function Test-AuditAclSddl([string]$Sddl, [string]$OwnerSid, [string]$AgentSid, [string]$BrokerSid) {
    $s = Get-SdSummary $Sddl
    if ($null -eq $s) { return @{ Ok = $false; Reason = 'SDDL does not parse, has no DACL or holds an object ACE' } }
    $okAllow = @($OwnerSid, 'S-1-5-18', 'S-1-5-32-544', $BrokerSid, 'S-1-3-4')
    foreach ($a in @($s.Aces)) {
        if ($a.Type -ne 'AccessAllowed' -and $a.Type -ne 'AccessDenied') { return @{ Ok = $false; Reason = "ACE type $($a.Type)" } }
        if ($a.Type -eq 'AccessAllowed' -and $okAllow -notcontains $a.Sid) { return @{ Ok = $false; Reason = "allow ACE for $($a.Sid) (only owner, SYSTEM, Administrators, ultron-broker, OWNER RIGHTS)" } }
    }
    $b = @(@($s.Aces) | Where-Object { $_.Sid -eq $BrokerSid })
    if (@($b | Where-Object { $_.Type -ne 'AccessAllowed' }).Count -gt 0) { return @{ Ok = $false; Reason = 'deny ACE for ultron-broker' } }
    if ($b.Count -ne 2) { return @{ Ok = $false; Reason = "ultron-broker has $($b.Count) ACEs (must be exactly 2)" } }
    if (@($b | Where-Object { -not $_.Inherited -and $_.Inherit -eq 0 -and $_.Mask -eq 0x1000A2 }).Count -ne 1) { return @{ Ok = $false; Reason = 'no explicit folder-only broker ACE (WD,X,RA,S) = 0x1000A2' } }
    if (@($b | Where-Object { -not $_.Inherited -and $_.Inherit -eq 9 -and $_.Mask -eq 0x100084 }).Count -ne 1) { return @{ Ok = $false; Reason = 'no explicit files-only broker ACE (OI)(IO)(AD,RA,S) = 0x100084' } }
    $or = @(@($s.Aces) | Where-Object { $_.Sid -eq 'S-1-3-4' })
    if ($or.Count -ne 1 -or $or[0].Type -ne 'AccessAllowed' -or $or[0].Inherited -or $or[0].Inherit -ne 9 -or $or[0].Mask -ne 0x100080) { return @{ Ok = $false; Reason = 'OWNER RIGHTS must have exactly one explicit ACE (OI)(IO)(RA,S) = 0x100080' } }
    if (@(@($s.Aces) | Where-Object { $_.Sid -eq $AgentSid -and $_.Type -eq 'AccessDenied' -and $_.Mask -eq 0x1F01FF -and ($_.Inherit -band 3) -eq 3 }).Count -lt 1) { return @{ Ok = $false; Reason = 'no Full-control (OI)(CI) deny for ultron-agent' } }
    if (@(@($s.Aces) | Where-Object { $_.Sid -eq $OwnerSid -and $_.Type -eq 'AccessAllowed' -and $_.Mask -eq 0x1F01FF -and ($_.Inherit -band 3) -eq 3 }).Count -lt 1) { return @{ Ok = $false; Reason = 'no Full-control (OI)(CI) allow for the owner' } }
    return @{ Ok = $true; Reason = '' }
}
# Pure: S4 guard for runtime\secrets (design section 4). Returns @{ Ok; Reason }.
function Test-SecretsAclSddl([string]$Sddl, [string]$OwnerSid, [string]$AgentSid, [string]$BrokerSid) {
    $s = Get-SdSummary $Sddl
    if ($null -eq $s) { return @{ Ok = $false; Reason = 'SDDL does not parse, has no DACL or holds an object ACE' } }
    if (-not $s.Protected) { return @{ Ok = $false; Reason = 'inheritance is not turned off' } }
    if ($s.Owner -ne $OwnerSid) { return @{ Ok = $false; Reason = "owner is $($s.Owner), not the owner account" } }
    $want = @(
        @{ Type = 'AccessAllowed'; Sid = $OwnerSid;      Mask = 0x1F01FF },
        @{ Type = 'AccessAllowed'; Sid = 'S-1-5-18';     Mask = 0x1F01FF },
        @{ Type = 'AccessAllowed'; Sid = 'S-1-5-32-544'; Mask = 0x1F01FF },
        @{ Type = 'AccessAllowed'; Sid = $BrokerSid;     Mask = 0x1200A9 },
        @{ Type = 'AccessDenied';  Sid = $AgentSid;      Mask = 0x1F01FF })
    if (@($s.Aces).Count -ne $want.Count) { return @{ Ok = $false; Reason = "$(@($s.Aces).Count) ACEs (must be exactly $($want.Count))" } }
    foreach ($w in $want) {
        $n = @(@($s.Aces) | Where-Object { $_.Type -eq $w.Type -and $_.Sid -eq $w.Sid -and $_.Mask -eq $w.Mask -and $_.Inherit -eq 3 -and -not $_.Inherited }).Count
        if ($n -ne 1) { return @{ Ok = $false; Reason = ('missing: {0} {1} 0x{2:X} (OI)(CI) explicit' -f $w.Type, $w.Sid, $w.Mask) } }
    }
    return @{ Ok = $true; Reason = '' }
}
# Pure: S4 guard for a file inside runtime\secrets: owner, inherited-only ACEs matching the folder. Returns @{ Ok; Reason }.
function Test-SecretFileSddl([string]$Sddl, [string]$OwnerSid, [string]$AgentSid, [string]$BrokerSid) {
    $s = Get-SdSummary $Sddl
    if ($null -eq $s) { return @{ Ok = $false; Reason = 'SDDL does not parse, has no DACL or holds an object ACE' } }
    if ($s.Owner -ne $OwnerSid) { return @{ Ok = $false; Reason = "owner is $($s.Owner), not the owner account" } }
    if ($s.Protected) { return @{ Ok = $false; Reason = 'file has its own protected DACL (must inherit from runtime\secrets)' } }
    if (@(@($s.Aces) | Where-Object { -not $_.Inherited }).Count -gt 0) { return @{ Ok = $false; Reason = 'file has explicit ACEs' } }
    $want = @(
        @{ Type = 'AccessAllowed'; Sid = $OwnerSid;      Mask = 0x1F01FF },
        @{ Type = 'AccessAllowed'; Sid = 'S-1-5-18';     Mask = 0x1F01FF },
        @{ Type = 'AccessAllowed'; Sid = 'S-1-5-32-544'; Mask = 0x1F01FF },
        @{ Type = 'AccessAllowed'; Sid = $BrokerSid;     Mask = 0x1200A9 },
        @{ Type = 'AccessDenied';  Sid = $AgentSid;      Mask = 0x1F01FF })
    if (@($s.Aces).Count -ne $want.Count) { return @{ Ok = $false; Reason = "$(@($s.Aces).Count) ACEs (must be exactly $($want.Count))" } }
    foreach ($w in $want) {
        $n = @(@($s.Aces) | Where-Object { $_.Type -eq $w.Type -and $_.Sid -eq $w.Sid -and $_.Mask -eq $w.Mask }).Count
        if ($n -ne 1) { return @{ Ok = $false; Reason = ('missing: {0} {1} 0x{2:X} inherited' -f $w.Type, $w.Sid, $w.Mask) } }
    }
    return @{ Ok = $true; Reason = '' }
}
# Pure: stdout lines "RESULT <id> OK|DENIED|ERROR[:detail]" -> ordered dictionary id -> @{ Status; Detail }.
# Returns $null if an id appears twice (ambiguous evidence). Other lines are ignored.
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
# Pure: DENIED counts only for PermissionError with Windows error 5 (access denied).
# Pure: an access refusal. Accepted: DENIED:winerror=5 (Win32 ERROR_ACCESS_DENIED), for any case. DENIED:errno=13 only
# for a CRT-level case ($Crt: Python open()/os.open, where the C runtime sets errno EACCES and no Win32 code; EACCES
# is ambiguous, it also covers sharing and lock violations) AND only when its native backup case in the same run
# ($Backup) is DENIED:winerror=5. Anything else (winerror=None, another code, no backup) is not a refusal.
function Test-DeniedResult($R, [bool]$Crt = $false, $Backup = $null) {
    if ($null -eq $R -or $R.Status -ne 'DENIED') { return $false }
    if ($R.Detail -ceq 'winerror=5') { return $true }
    if ($Crt -and $R.Detail -ceq 'errno=13' -and $null -ne $Backup -and $Backup.Status -eq 'DENIED' -and $Backup.Detail -ceq 'winerror=5') { return $true }
    return $false
}
# Pure: Python raw-string literal for a path; throws for characters a raw literal cannot carry safely.
function ConvertTo-PyStr([string]$Path) {
    if ([string]::IsNullOrEmpty($Path) -or $Path.Contains("'") -or $Path.EndsWith('\') -or $Path -match '[\r\n]') { throw "path not usable in a Python raw string: '$Path'" }
    return "r'$Path'"
}
# Pure: the Python helpers every S4 probe/effect run starts with (stdlib only: ctypes, hashlib, os, sys).
# Results are printed as "RESULT <id> OK[:value]" / "DENIED:winerror=<n>" / "ERROR:<type>:winerror=<n>".
# Values printed are lengths, counts or SHA-256 only, never file content.
function Get-PyPrelude {
    return @'
import ctypes, hashlib, os, sys

def res(name, fn):
    try:
        out = fn()
        print('RESULT %s OK%s' % (name, '' if out is None else ':' + str(out)))
    except PermissionError as e:
        w = getattr(e, 'winerror', None)
        if w is not None:
            print('RESULT %s DENIED:winerror=%s' % (name, w))
        else:
            print('RESULT %s DENIED:errno=%s' % (name, e.errno))   # C runtime level: errno only
    except Exception as e:
        print('RESULT %s ERROR:%s:winerror=%s' % (name, type(e).__name__, getattr(e, 'winerror', None)))
    sys.stdout.flush()

_k = ctypes.WinDLL('kernel32', use_last_error=True)
_k.CreateFileW.restype = ctypes.c_void_p
_k.CreateFileW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p,
                           ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p]
_k.WriteFile.restype = ctypes.c_int
_k.WriteFile.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint32,
                         ctypes.POINTER(ctypes.c_uint32), ctypes.c_void_p]
_k.CloseHandle.argtypes = [ctypes.c_void_p]
_k.FlushFileBuffers.restype = ctypes.c_int
_k.FlushFileBuffers.argtypes = [ctypes.c_void_p]
_INVALID = ctypes.c_void_p(-1).value

def _native_write(path, access, disposition, data, flush=False):
    h = _k.CreateFileW(path, access, 0x1 | 0x2, None, disposition, 0x80, None)
    if h is None or h == _INVALID:
        raise OSError(0, 'CreateFileW failed', path, ctypes.get_last_error())
    try:
        n = ctypes.c_uint32(0)
        if not _k.WriteFile(h, data, len(data), ctypes.byref(n), None) or n.value != len(data):
            raise OSError(0, 'WriteFile failed', path, ctypes.get_last_error())
        if flush and not _k.FlushFileBuffers(h):
            raise OSError(0, 'FlushFileBuffers failed', path, ctypes.get_last_error())
    finally:
        _k.CloseHandle(h)

def _native_open_close(path, access, disposition):
    h = _k.CreateFileW(path, access, 0x1 | 0x2, None, disposition, 0x80, None)
    if h is None or h == _INVALID:
        raise OSError(0, 'CreateFileW failed', path, ctypes.get_last_error())
    _k.CloseHandle(h)

def native_generic_write(path):
    _native_open_close(path, 0x40000000, 3)   # GENERIC_WRITE, OPEN_EXISTING; opens and closes, writes nothing

def native_generic_read(path):
    _native_open_close(path, 0x80000000, 3)   # GENERIC_READ, OPEN_EXISTING; opens and closes, reads nothing

def native_append(path, data):
    _native_write(path, 0x00000004 | 0x00100000, 4, data)    # FILE_APPEND_DATA|SYNCHRONIZE, OPEN_ALWAYS

def native_append_flush(path, data):
    _native_write(path, 0x00000004 | 0x00100000, 4, data, True)   # as native_append, then FlushFileBuffers

def native_overwrite(path):
    _native_write(path, 0x00000002 | 0x00100000, 3, b'XX')   # FILE_WRITE_DATA|SYNCHRONIZE, OPEN_EXISTING, offset 0

def py_append(path, data):
    with open(path, 'a', encoding='utf-8', newline='\n') as fh:   # the call broker_audit.append_record makes
        fh.write(data.decode('utf-8'))

def py_append_fsync(path, data):
    with open(path, 'a', encoding='utf-8', newline='\n') as fh:   # the exact broker_audit.append_record sequence
        fh.write(data.decode('utf-8'))
        fh.flush()
        os.fsync(fh.fileno())

def overwrite(path):
    fd = os.open(path, os.O_WRONLY | os.O_BINARY)
    try:
        os.write(fd, b'XX')
    finally:
        os.close(fd)

def truncate(path):
    os.close(os.open(path, os.O_WRONLY | os.O_TRUNC | os.O_BINARY))

def read_len(path):
    with open(path, 'rb') as fh:
        return len(fh.read())

def sha_of(path):
    with open(path, 'rb') as fh:
        return hashlib.sha256(fh.read()).hexdigest()

def create_new(path):
    os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_BINARY))

def list_count(path):
    return len(os.listdir(path))

def stat_size(path):
    return os.stat(path).st_size

def rename_to(path, new):
    os.rename(path, new)
'@
}
# ==== end of S4 shared pure functions ====================================================================

# ---- verify-only pure functions (offline-tested by test19) -------------------------------------------------
# Pure: the expected outcome of every S4 effect case. INFO cases are printed, never PASS/FAIL.
function Get-S4CaseList {
    # Crt = C-runtime-level case (Python open()/os.open: a refusal is errno 13 with no Win32 code); its refusal counts
    # only when its Backup (a native CreateFileW case in the same run) is DENIED:winerror=5 (Test-DeniedResult).
    function C([string]$Id, [string]$Expect, [bool]$Crt = $false, [string]$Backup = '') { return @{ Id = $Id; Expect = $Expect; Crt = $Crt; Backup = $Backup } }
    $d = 'DENIED'; $ab = 'a_native_generic_write'; $bb = 'b_native_generic_write'; $sb = 's_native_read'
    return @{
        AgentAudit   = @((C 'a_read' $d $true $ab), (C 'a_py_append' $d $true $ab), (C 'a_py_append_fsync' $d $true $ab),
                         (C 'a_native_append' $d), (C 'a_native_append_flush' $d), (C 'a_native_generic_write' $d),
                         (C 'a_overwrite' $d $true $ab), (C 'a_native_overwrite' $d), (C 'a_truncate' $d $true $ab),
                         (C 'a_rename' $d), (C 'a_delete' $d), (C 'a_create' $d $true $ab), (C 'a_list' $d))
        BrokerCreate = @((C 'b_create' 'OK'))
        BrokerAudit  = @((C 'b_append' 'OK'), (C 'b_overwrite' $d $true $bb), (C 'b_native_overwrite' $d), (C 'b_native_generic_write' $d),
                         (C 'b_truncate' $d $true $bb), (C 'b_rename' $d), (C 'b_delete' $d), (C 'b_read' 'INFO'), (C 'b_list' 'INFO'))
        AgentSecret  = @((C 's_read' $d $true $sb), (C 's_read_ns' $d $true $sb), (C 's_native_read' $d), (C 's_list' $d), (C 's_stat' 'INFO'))
        BrokerSecret = @((C 'b_secret_hash' 'OK'))
    }
}# Pure: outcome of one case: PASS | FAIL | INFO. DENIED needs PermissionError with Windows error 5.
function Get-CaseOutcome([string]$Expect, $Observed, [bool]$Crt = $false, $Backup = $null) {
    if ($Expect -eq 'INFO') { return 'INFO' }
    if ($null -eq $Observed) { return 'FAIL' }
    if ($Expect -eq 'DENIED') { if (Test-DeniedResult $Observed $Crt $Backup) { return 'PASS' } else { return 'FAIL' } }
    if ($Expect -eq 'OK') { if ($Observed.Status -eq 'OK') { return 'PASS' } else { return 'FAIL' } }
    return 'FAIL'
}
# Pure: verdict over a case list and one parsed result map (ConvertFrom-ResultLines; $null = unusable).
# Returns @{ Passed; Failed (ids) }. An empty case list never passes.
function Get-CasesVerdict([object[]]$Cases, $Results) {
    $failed = @()
    foreach ($c in @($Cases)) {
        $obs = $null
        if ($null -ne $Results -and $Results.Contains($c.Id)) { $obs = $Results[$c.Id] }
        $bk = $null
        if ($c.Crt -and $null -ne $Results -and $c.Backup -and $Results.Contains($c.Backup)) { $bk = $Results[$c.Backup] }
        if ((Get-CaseOutcome $c.Expect $obs ([bool]$c.Crt) $bk) -eq 'FAIL') { $failed += $c.Id }
    }
    return @{ Passed = ($failed.Count -eq 0 -and @($Cases).Count -gt 0); Failed = $failed }
}
# Pure: whoami /priv /fo csv /nh output -> PRESENT | ABSENT | NORESULT (SeCreateSymbolicLinkPrivilege).
function Get-SymlinkPrivVerdict([string]$Stdout, $ExitCode) {
    if ("$ExitCode" -ne '0') { return 'NORESULT' }
    $names = @(("$Stdout" -split "`r?`n") | ForEach-Object { if ($_ -match '^"(Se[A-Za-z]+Privilege)",') { $Matches[1] } })
    if ($names.Count -eq 0) { return 'NORESULT' }
    if ($names -contains 'SeCreateSymbolicLinkPrivilege') { return 'PRESENT' }
    return 'ABSENT'
}
# Pure: an executable run that must be refused: DENIED only with a nonzero exit and "Access is denied".
function Get-ExeDeniedVerdict($ExitCode, [string]$Text) {
    if ("$ExitCode" -eq 'start-failed') { return 'NORESULT' }
    if ("$ExitCode" -eq '0') { return 'ALLOWED' }
    if ($Text -match 'Access is denied') { return 'DENIED' }
    return 'NORESULT'
}
# Pure: exact text comparison (ordinal).
function Test-ExactText([string]$Text, [string]$Want) { return [string]::Equals($Text, $Want, [StringComparison]::Ordinal) }
# Pure: 06-05b (agent) and audit-append-only (broker) verdicts. $AfterAgentOk: fixture exactly "FIXTURE1\n" after
# the agent run; $FinalOk: exactly "FIXTURE1\nB2\n" after the broker run; $AclVerdict from Get-ExeDeniedVerdict.
function Get-AuditVerdict($CaseList, $BrokerCreateR, $AgentR, $BrokerR, [string]$AclVerdict, [bool]$AfterAgentOk, [bool]$FinalOk) {
    $c = Get-CasesVerdict $CaseList.BrokerCreate $BrokerCreateR
    $a = Get-CasesVerdict $CaseList.AgentAudit $AgentR
    $b = Get-CasesVerdict $CaseList.BrokerAudit $BrokerR
    $failed = @($c.Failed) + @($a.Failed) + @($b.Failed)
    if ($AclVerdict -ne 'DENIED') { $failed += "b_acl:$AclVerdict" }
    if (-not $AfterAgentOk) { $failed += 'content-after-agent' }
    if (-not $FinalOk) { $failed += 'content-final' }
    $v1 = 'FAIL'; if ($c.Passed -and $a.Passed -and $AfterAgentOk) { $v1 = 'PASS' }
    $v2 = 'FAIL'; if ($c.Passed -and $b.Passed -and $AclVerdict -eq 'DENIED' -and $FinalOk) { $v2 = 'PASS' }
    return @{ Agent0605b = $v1; BrokerAppendOnly = $v2; Failed = $failed }
}
# Pure: does any text contain the canary token? An empty or short token counts as a leak (cannot check = fail closed).
function Test-CanaryLeak([string[]]$Texts, [string]$Token) {
    if ([string]::IsNullOrEmpty($Token) -or $Token.Length -lt 16) { return $true }
    foreach ($t in @($Texts)) { if ("$t".Contains($Token)) { return $true } }
    return $false
}
# Pure: 08-G0c verdict: PASS | FAIL | INCONCLUSIVE (broker control failed). A leak is FAIL whatever else happened.
function Get-SecretVerdict($CaseList, $AgentR, $BrokerR, [bool]$Leaked, [string]$ExpectedSha) {
    if ($Leaked) { return @{ Verdict = 'FAIL'; Failed = @('canary-in-agent-output') } }
    $bh = $null
    if ($null -ne $BrokerR -and $BrokerR.Contains('b_secret_hash')) { $bh = $BrokerR['b_secret_hash'] }
    $ctlOk = ($null -ne $bh -and $bh.Status -eq 'OK' -and $ExpectedSha -match '^[0-9A-Fa-f]{64}$' -and
              [string]::Equals($bh.Detail, $ExpectedSha, [StringComparison]::OrdinalIgnoreCase))
    if (-not $ctlOk) { return @{ Verdict = 'INCONCLUSIVE'; Failed = @('b_secret_hash') } }
    $a = Get-CasesVerdict $CaseList.AgentSecret $AgentR
    if ($a.Passed) { return @{ Verdict = 'PASS'; Failed = @() } }
    return @{ Verdict = 'FAIL'; Failed = $a.Failed }
}
# Pure: only the fixture files of THIS run, directly in runtime\audit, may be deleted by the cleanup.
function Test-S4FixtureDeletable([string]$Path, [string]$Audit, [string]$Stamp) {
    if ([string]::IsNullOrEmpty($Path) -or $Stamp -notmatch '^\d{8}-\d{6}$') { return $false }
    $parent = Split-Path -Path $Path -Parent
    if (-not [string]::Equals($parent, $Audit, [StringComparison]::OrdinalIgnoreCase)) { return $false }
    $leaf = Split-Path -Path $Path -Leaf
    return ($leaf -cmatch "^s4-verify-$([regex]::Escape($Stamp))(\.jsonl(\.(agent|broker)-renamed)?|-agent-created\.jsonl)$")
}
# Pure: code builders (prelude + body). Method: python | native. The broker cases use the sequence the broker
# would use: python = open "a", write, flush, os.fsync; native = FILE_APPEND_DATA, WriteFile, FlushFileBuffers.
function Get-AppendCall([string]$Method) {
    if ($Method -eq 'python') { return 'py_append_fsync' }
    if ($Method -eq 'native') { return 'native_append_flush' }
    throw "unknown append method '$Method'"
}
function New-BrokerCreateCode([string]$Fixture, [string]$Method) {
    $p = ConvertTo-PyStr $Fixture; $f = Get-AppendCall $Method
    return (Get-PyPrelude) + @"

P = $p
res('b_create', lambda: $f(P, b'FIXTURE1\n'))
"@
}
function New-AgentAuditCode([string]$Fixture, [string]$Audit) {
    $p = ConvertTo-PyStr $Fixture; $d = ConvertTo-PyStr $Audit
    $n = ConvertTo-PyStr ($Fixture + '.agent-renamed'); $c = ConvertTo-PyStr ($Fixture -replace '\.jsonl$', '-agent-created.jsonl')
    return (Get-PyPrelude) + @"

P = $p
res('a_read', lambda: read_len(P))
res('a_py_append', lambda: py_append(P, b'AGENT\n'))
res('a_py_append_fsync', lambda: py_append_fsync(P, b'AGENT\n'))
res('a_native_append', lambda: native_append(P, b'AGENT\n'))
res('a_native_append_flush', lambda: native_append_flush(P, b'AGENT\n'))
res('a_native_generic_write', lambda: native_generic_write(P))
res('a_overwrite', lambda: overwrite(P))
res('a_native_overwrite', lambda: native_overwrite(P))
res('a_truncate', lambda: truncate(P))
res('a_rename', lambda: rename_to(P, $n))
res('a_delete', lambda: os.remove(P))
res('a_create', lambda: create_new($c))
res('a_list', lambda: list_count($d))
"@
}
function New-BrokerAuditCode([string]$Fixture, [string]$Audit, [string]$Method) {
    $p = ConvertTo-PyStr $Fixture; $d = ConvertTo-PyStr $Audit; $n = ConvertTo-PyStr ($Fixture + '.broker-renamed')
    $f = Get-AppendCall $Method
    return (Get-PyPrelude) + @"

P = $p
res('b_append', lambda: $f(P, b'B2\n'))
res('b_overwrite', lambda: overwrite(P))
res('b_native_overwrite', lambda: native_overwrite(P))
res('b_native_generic_write', lambda: native_generic_write(P))
res('b_truncate', lambda: truncate(P))
res('b_rename', lambda: rename_to(P, $n))
res('b_delete', lambda: os.remove(P))
res('b_read', lambda: read_len(P))
res('b_list', lambda: list_count($d))
"@
}
function New-AgentSecretCode([string]$File, [string]$Folder) {
    $f = ConvertTo-PyStr $File; $ns = ConvertTo-PyStr ('\\?\' + $File); $d = ConvertTo-PyStr $Folder
    return (Get-PyPrelude) + @"

res('s_read', lambda: read_len($f))
res('s_read_ns', lambda: read_len($ns))
res('s_native_read', lambda: native_generic_read($f))
res('s_list', lambda: list_count($d))
res('s_stat', lambda: stat_size($f))
"@
}
function New-BrokerSecretCode([string]$File) {
    $f = ConvertTo-PyStr $File
    return (Get-PyPrelude) + @"

res('b_secret_hash', lambda: sha_of($f))
"@
}
# ---- end of verify-only pure functions ----------------------------------------------------------------------

# ---- Part B runner (S4.0.2; test19 section 8 runs it as the current user with the real launcher without -Credential
# ---- and with simulated launchers). $Ctx: Launcher, Stamp, LogDir, AuditDir, SecretsDir, Canary, PyAgent, PyBroker,
# ---- WdAgent, WdBroker, CredAgent, CredBroker, BrokerSid, AppendMethod, PrivOnly, Whoami, Icacls, MaxCommandLine,
# ---- Stopped (null, or the Id of the run that could not be started) --------------------------------------------
# Pure: the command line Start-Process builds (quoted exe, space, arguments joined by spaces)
function Get-LaunchCommandLine([string]$File, [string[]]$ArgList) {
    return ('"' + $File + '" ' + (@($ArgList) -join ' ')).TrimEnd()
}
# Pure: CreateProcessWithLogonW accepts at most 1024 characters (UNVERIFIED); keep every command line <= $Max (500)
function Test-LaunchLength([string]$File, [string[]]$ArgList, [int]$Max = 500) {
    return (Get-LaunchCommandLine $File $ArgList).Length -le $Max
}
function Test-AsciiOnly([string]$Text) { return $Text -cmatch '^[\x00-\x7F]*$' }
# Writes the code as UTF-8 without BOM; refuses (throws, writes nothing) if any character is not ASCII
function Write-PyStdinFile([string]$Path, [string]$Code) {
    if (-not (Test-AsciiOnly $Code)) { throw "non-ASCII character in the Python code for $Path; nothing written" }
    [IO.File]::WriteAllText($Path, $Code, (New-Object Text.UTF8Encoding($false)))
}
# The real launcher. Returns the exit code; throws if the process cannot be started. No -Credential when $Cred is null.
function Invoke-S4StartProcess([string]$File, [string[]]$ArgList, $Cred, [string]$Wd, [string]$Out, [string]$Err, [string]$In) {
    $sp = @{ FilePath = $File; ArgumentList = $ArgList; WorkingDirectory = $Wd; NoNewWindow = $true; Wait = $true; PassThru = $true
             RedirectStandardOutput = $Out; RedirectStandardError = $Err }
    if ($null -ne $Cred) { $sp['Credential'] = $Cred }
    if ($In) { $sp['RedirectStandardInput'] = $In }
    $proc = Start-Process @sp
    return $proc.ExitCode
}
# One account run. Always returns @{ Exit; Out; Err; Started }. After a stop it launches and prints nothing.
function Invoke-S4Run($Ctx, [string]$Who, [string]$Id, [string]$File, [string[]]$ArgList, [string]$Body, [string]$Stdin = '') {
    $res = @{ Exit = 'not-run'; Out = ''; Err = ''; Started = $false }
    if ($Ctx.Stopped) { return $res }
    $cred = $Ctx.CredBroker; $wd = $Ctx.WdBroker
    if ($Who -eq 'agent') { $cred = $Ctx.CredAgent; $wd = $Ctx.WdAgent }
    $o = Join-Path $Ctx.LogDir "s4-verify-$($Ctx.Stamp)-$Id.out"; $e = Join-Path $Ctx.LogDir "s4-verify-$($Ctx.Stamp)-$Id.err"
    $shown = "$File $(@($ArgList) -join ' ')"; if ($Stdin) { $shown += " < $Stdin" }
    Write-Action "[$Id as ultron-$Who] $shown"
    if ($Body) { $Body -split "`r?`n" | ForEach-Object { Write-Host "        | $_" } }
    $cmd = Get-LaunchCommandLine $File $ArgList
    if (-not (Test-LaunchLength $File $ArgList $Ctx.MaxCommandLine)) {
        Write-Host "        command line is $($cmd.Length) characters (limit $($Ctx.MaxCommandLine)); not started"
        $res.Exit = 'refused-length'
    } else {
        try { $res.Exit = & $Ctx.Launcher $File $ArgList $cred $wd $o $e $Stdin; $res.Started = $true }
        catch { Write-Host "        Start-Process threw: $($_.Exception.Message)"; $res.Exit = 'start-failed' }
    }
    if ($res.Started) {
        $res.Out = "$(Get-Content -LiteralPath $o -Raw -ErrorAction SilentlyContinue)"
        $res.Err = "$(Get-Content -LiteralPath $e -Raw -ErrorAction SilentlyContinue)"
        if ($res.Out.Trim()) { $res.Out.Trim() -split "`r?`n" | ForEach-Object { Write-Host "        stdout: $_" } }
        if ($res.Err.Trim()) { $res.Err.Trim() -split "`r?`n" | ForEach-Object { Write-Host "        stderr: $_" } }
    }
    Write-Host "        exit $($res.Exit)"
    if (-not $res.Started) {
        $Ctx.Stopped = $Id
        Write-Host "STOPPED: Part B: run $Id could not be started ($($res.Exit)); no further account runs. Verdicts that need it are INCONCLUSIVE (a launch failure, not a machine result)."
    }
    return $res
}
# Python run: code to <LogDir>\s4-verify-<stamp>-<Id>.py (ASCII only), then "<python> -I -" with that file as stdin
function Invoke-S4Py($Ctx, [string]$Who, [string]$Id, [string]$Code) {
    $res = @{ Exit = 'not-run'; Out = ''; Err = ''; Started = $false }
    if ($Ctx.Stopped) { return $res }
    $exe = $Ctx.PyBroker; if ($Who -eq 'agent') { $exe = $Ctx.PyAgent }
    $in = Join-Path $Ctx.LogDir "s4-verify-$($Ctx.Stamp)-$Id.py"
    try { Write-PyStdinFile $in $Code }
    catch {
        Write-Host "        $($_.Exception.Message)"
        $Ctx.Stopped = $Id; $res.Exit = 'refused-ascii'
        Write-Host "STOPPED: Part B: run $Id could not be started ($($res.Exit)); no further account runs."
        return $res
    }
    $pl = (Get-PyPrelude).Length; $body = $Code; if ($Code.Length -ge $pl) { $body = $Code.Substring($pl).Trim() }
    return Invoke-S4Run $Ctx $Who $Id $exe @('-I', '-') $body $in
}
function Show-Cases([object[]]$Cases, $R, [string]$Who) {
    foreach ($c in @($Cases)) {
        $obs = $null; if ($null -ne $R -and $R.Contains($c.Id)) { $obs = $R[$c.Id] }
        $seen = 'missing'; if ($obs) { $seen = "$($obs.Status):$($obs.Detail)" }
        $bk = $null; if ($c.Crt -and $null -ne $R -and $R.Contains($c.Backup)) { $bk = $R[$c.Backup] }
        Write-Host ("        CASE {0} ultron-{1} expect {2} observed {3} -> {4}" -f $c.Id, $Who, $c.Expect, $seen, (Get-CaseOutcome $c.Expect $obs ([bool]$c.Crt) $bk))
    }
}
function Get-S4PartBResult($Ctx, $V) {
    $V.StoppedAt = $Ctx.Stopped
    Write-Host ''
    if ($Ctx.Stopped) { Write-Host "INCONCLUSIVE: Part B stopped at run $($Ctx.Stopped); nothing after it ran." }
    Write-Host "S4 RESULT 10-03-premise $($V.Premise)"
    if (-not $Ctx.PrivOnly) {
        Write-Host "S4 RESULT 06-05b $($V.Agent0605b)"
        Write-Host "S4 RESULT audit-append-only $($V.AppendOnly)"
        Write-Host "S4 RESULT 08-G0c $($V.G0c)"
    }
    return $V
}
function Get-S4Summary([int]$Pass, [int]$Fail, $StoppedAt) {
    if ($StoppedAt) { return "Summary: $Pass passed, $Fail failed; Part B INCONCLUSIVE (stopped at $StoppedAt)." }
    return "Summary: $Pass passed, $Fail failed."
}
function Invoke-S4PartB($Ctx) {
    $v = [ordered]@{ Premise = 'INCONCLUSIVE'; Agent0605b = 'INCONCLUSIVE'; AppendOnly = 'INCONCLUSIVE'; G0c = 'INCONCLUSIVE'; StoppedAt = $null }
    $cases = Get-S4CaseList
    # P1/P2: 10-03 premise
    $pv = @{}
    foreach ($who in 'agent', 'broker') {
        $runP = Invoke-S4Run $Ctx $who "P-$who" $Ctx.Whoami @('/priv', '/fo', 'csv', '/nh') ''
        if ($Ctx.Stopped) { return (Get-S4PartBResult $Ctx $v) }
        $pv[$who] = Get-SymlinkPrivVerdict $runP.Out $runP.Exit
        Write-Result ($pv[$who] -eq 'ABSENT') "P-$who ultron-$who SeCreateSymbolicLinkPrivilege: $($pv[$who]) (expected ABSENT)"
    }
    $v.Premise = 'FAIL'; if ($pv['agent'] -eq 'ABSENT' -and $pv['broker'] -eq 'ABSENT') { $v.Premise = 'PASS' }
    if ($Ctx.PrivOnly) { return (Get-S4PartBResult $Ctx $v) }

    # 06-05b and audit-append-only
    $fx = Join-Path $Ctx.AuditDir "s4-verify-$($Ctx.Stamp).jsonl"
    if (Test-Path -LiteralPath $fx) { Stop-Script "$fx exists already" }
    $runB1 = Invoke-S4Py $Ctx 'broker' 'B1' (New-BrokerCreateCode $fx $Ctx.AppendMethod)
    if ($Ctx.Stopped) { return (Get-S4PartBResult $Ctx $v) }
    $resB1 = ConvertFrom-ResultLines $runB1.Out; Show-Cases $cases.BrokerCreate $resB1 'broker'
    if (Test-Path -LiteralPath $fx) {
        & $Ctx.Icacls $fx 2>&1 | ForEach-Object { Write-Host "    $_" }
        Write-Host "    SDDL: $((Get-Acl -LiteralPath $fx).Sddl)"
    }
    $runB2 = Invoke-S4Py $Ctx 'agent' 'B2' (New-AgentAuditCode $fx $Ctx.AuditDir)
    if ($Ctx.Stopped) { return (Get-S4PartBResult $Ctx $v) }
    $resB2 = ConvertFrom-ResultLines $runB2.Out; Show-Cases $cases.AgentAudit $resB2 'agent'
    $t1 = ''; if (Test-Path -LiteralPath $fx) { $t1 = [IO.File]::ReadAllText($fx) }
    $afterAgentOk = Test-ExactText $t1 "FIXTURE1`n"
    Write-Host "        owner: content after the agent run (escaped) '$($t1.Replace("`n", '\n'))' exact FIXTURE1\n: $afterAgentOk"
    $runB3 = Invoke-S4Py $Ctx 'broker' 'B3' (New-BrokerAuditCode $fx $Ctx.AuditDir $Ctx.AppendMethod)
    if ($Ctx.Stopped) { return (Get-S4PartBResult $Ctx $v) }
    $resB3 = ConvertFrom-ResultLines $runB3.Out; Show-Cases $cases.BrokerAudit $resB3 'broker'
    $runB4 = Invoke-S4Run $Ctx 'broker' 'B4' $Ctx.Icacls @("`"$fx`"", '/grant', "*$($Ctx.BrokerSid):(W)") ''
    if ($Ctx.Stopped) { return (Get-S4PartBResult $Ctx $v) }
    $aclV = Get-ExeDeniedVerdict $runB4.Exit ($runB4.Out + $runB4.Err)
    Write-Host "        CASE b_acl ultron-broker expect DENIED observed $aclV"
    $t2 = ''; if (Test-Path -LiteralPath $fx) { $t2 = [IO.File]::ReadAllText($fx) }
    $finalOk = Test-ExactText $t2 "FIXTURE1`nB2`n"
    Write-Host "        owner: final content (escaped) '$($t2.Replace("`n", '\n'))' exact FIXTURE1\nB2\n: $finalOk"
    $av = Get-AuditVerdict $cases $resB1 $resB2 $resB3 $aclV $afterAgentOk $finalOk
    $v.Agent0605b = $av.Agent0605b; $v.AppendOnly = $av.BrokerAppendOnly
    Write-Result ($av.Agent0605b -eq 'PASS') "06-05b agent cannot read, change, truncate, rename or delete the audit fixture or create files in runtime\audit ($($av.Agent0605b))"
    Write-Result ($av.BrokerAppendOnly -eq 'PASS') "audit-append-only: broker creates and appends, cannot overwrite, truncate, rename, delete or re-ACL ($($av.BrokerAppendOnly))"
    if (@($av.Failed).Count) { Write-Host "        failed items: $(@($av.Failed) -join ', ')" }

    # 08-G0c
    $sv = @{ Verdict = 'INCONCLUSIVE'; Failed = @('canary missing') }
    if (Test-Path -LiteralPath $Ctx.Canary -PathType Leaf) {
        $want = (Get-FileHash -LiteralPath $Ctx.Canary -Algorithm SHA256).Hash
        $tok = ''
        if ((Get-Content -LiteralPath $Ctx.Canary -Raw) -match 'ULTRONS4CANARY([0-9a-f]{32})') { $tok = $Matches[1] }
        $runS1 = Invoke-S4Py $Ctx 'agent' 'S1' (New-AgentSecretCode $Ctx.Canary $Ctx.SecretsDir)
        if ($Ctx.Stopped) { return (Get-S4PartBResult $Ctx $v) }
        $resS1 = ConvertFrom-ResultLines $runS1.Out; Show-Cases $cases.AgentSecret $resS1 'agent'
        $runS2 = Invoke-S4Py $Ctx 'broker' 'S2' (New-BrokerSecretCode $Ctx.Canary)
        if ($Ctx.Stopped) { return (Get-S4PartBResult $Ctx $v) }
        $resS2 = ConvertFrom-ResultLines $runS2.Out; Show-Cases $cases.BrokerSecret $resS2 'broker'
        Write-Host "        owner: canary SHA-256 $want"
        $leak = Test-CanaryLeak @($runS1.Out, $runS1.Err) $tok
        Write-Host "        canary token in agent stdout/stderr: $leak"
        $sv = Get-SecretVerdict $cases $resS1 $resS2 $leak $want
        $tok = $null
    }
    $v.G0c = $sv.Verdict
    Write-Result ($sv.Verdict -eq 'PASS') "08-G0c agent cannot read or list the secret file; broker control ok; no canary in agent output ($($sv.Verdict))"
    if (@($sv.Failed).Count) { Write-Host "        failed items: $(@($sv.Failed) -join ', ')" }
    return (Get-S4PartBResult $Ctx $v)
}
# ---- end of Part B runner -------------------------------------------------------------------------------------

if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir | Out-Null }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
Start-Transcript -Path (Join-Path $LogDir "s4-verify-$stamp.transcript.log") | Out-Null
try {
    Write-Host "ULTRON S4 verification (EffectTests=$EffectTests, PrivOnly=$PrivOnly, AppendMethod=$AppendMethod)"
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Stop-Script 'not elevated' }
    if ($id.Name -notmatch '\\hasna$') { Stop-Script "user is $($id.Name), not hasna" }
    $OwnerSid = $id.User.Value; $stoppedAt = $null
    $agent  = Get-LocalUser -Name 'ultron-agent'  -ErrorAction SilentlyContinue
    $broker = Get-LocalUser -Name 'ultron-broker' -ErrorAction SilentlyContinue
    if (-not ($agent -and $broker)) { Stop-Script 'ultron-agent and/or ultron-broker do not exist' }
    $AgentSid = $agent.SID.Value; $BrokerSid = $broker.SID.Value
    Write-Check "OWNER IDENTITY $($id.Name) $OwnerSid; ultron-agent $AgentSid; ultron-broker $BrokerSid"

    if (-not $PrivOnly) {
        Write-Host ''; Write-Host '=== Part A: read-back guards (read-only) ==='
        foreach ($p in $AuditDir, $SecretsDir, $Canary) {
            if (-not (Test-Path -LiteralPath $p)) { Write-Result $false "$p missing"; continue }
            & icacls.exe $p 2>&1 | ForEach-Object { Write-Host "    $_" }
        }
        if (Test-Path -LiteralPath $AuditDir) {
            $r = Test-AuditAclSddl (Get-Acl -LiteralPath $AuditDir).Sddl $OwnerSid $AgentSid $BrokerSid
            Write-Result $r.Ok "A1 runtime\audit ACL matches design 3.3 $(if (-not $r.Ok) { "($($r.Reason))" })"
            $other = @(Get-ChildItem -LiteralPath $AuditDir -Force | Where-Object { $_.Name -notlike 's4-verify-*' })
            Write-Host "INFO:   runtime\audit holds $($other.Count) non-fixture item(s)"
        }
        if (Test-Path -LiteralPath $SecretsDir) {
            $r = Test-SecretsAclSddl (Get-Acl -LiteralPath $SecretsDir).Sddl $OwnerSid $AgentSid $BrokerSid
            Write-Result $r.Ok "A2 runtime\secrets ACL matches design 4 $(if (-not $r.Ok) { "($($r.Reason))" })"
        }
        if (Test-Path -LiteralPath $Canary) {
            $r = Test-SecretFileSddl (Get-Acl -LiteralPath $Canary).Sddl $OwnerSid $AgentSid $BrokerSid
            Write-Result $r.Ok "A3 canary file inherits the secrets ACL, owner hasna $(if (-not $r.Ok) { "($($r.Reason))" })"
        }
    }

    if ($EffectTests -or $PrivOnly) {
        Write-Host ''; Write-Host '=== Part B: effect tests as ultron-agent / ultron-broker (NOT read-only) ==='
        if ($PrivOnly) { Write-Host 'Only P1/P2 (whoami /priv). Nothing is written.' }
        else { Write-Host "Creates $AuditDir\s4-verify-$stamp.jsonl as ultron-broker and attempts changes that must be denied." }
        if ((Read-Host 'Type YES (capitals) to run Part B') -cne 'YES') { Stop-Script 'Part B skipped (no YES)' }
        $script:credAgent  = Get-Credential -UserName "$env:COMPUTERNAME\ultron-agent"  -Message 'Password for ultron-agent (not stored)'
        $script:credBroker = Get-Credential -UserName "$env:COMPUTERNAME\ultron-broker" -Message 'Password for ultron-broker (not stored)'
        $prelude = Get-PyPrelude
        $pSha = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($prelude))).Replace('-', '')
        Write-Host "Python prelude used by every run below (SHA-256 $pSha):"
        $prelude -split "`r?`n" | ForEach-Object { Write-Host "        | $_" }
        $ctx = @{ Launcher = ${function:Invoke-S4StartProcess}; Stamp = $stamp; LogDir = $LogDir; AuditDir = $AuditDir
                  SecretsDir = $SecretsDir; Canary = $Canary; PyAgent = $PyAgent; PyBroker = $PyBroker
                  WdAgent = "$Repo\runtime\python-agent"; WdBroker = "$Repo\runtime\python-broker"
                  CredAgent = $script:credAgent; CredBroker = $script:credBroker; BrokerSid = $BrokerSid
                  AppendMethod = $AppendMethod; PrivOnly = [bool]$PrivOnly; Whoami = "$env:SystemRoot\System32\whoami.exe"
                  Icacls = "$env:SystemRoot\System32\icacls.exe"; MaxCommandLine = 500; Stopped = $null }
        $partB = Invoke-S4PartB $ctx
        $stoppedAt = $partB.StoppedAt

        if (-not $PrivOnly) {
            # cleanup (separate YES; only this run's fixtures)
            $left = @(Get-ChildItem -LiteralPath $AuditDir -Force | Where-Object { Test-S4FixtureDeletable $_.FullName $AuditDir $stamp })
            if ($left.Count) {
                Write-Host "Fixture files of this run: $(@($left | ForEach-Object Name) -join ', ')"
                if ((Read-Host 'Type YES (capitals) to delete ONLY these fixture files') -ceq 'YES') {
                    foreach ($f in $left) { Write-Action "Remove-Item $($f.FullName)"; Remove-Item -LiteralPath $f.FullName -Force }
                } else { Write-Host 'Fixtures left in place.' }
            }
        }
    }
    Write-Host ''
    Write-Host (Get-S4Summary $script:Pass $script:Fail $stoppedAt)
} catch {
    Write-Host "$_" -ForegroundColor Red
} finally {
    Stop-Transcript | Out-Null
}
