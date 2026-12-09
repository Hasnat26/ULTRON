#Requires -Version 5.1
#Requires -PSEdition Desktop
<#
ULTRON S4 audit-append probe (docs/architecture/broker-s4-os-checks-v1.md section 3.1). NOT RUN YET.
Owner only, UNELEVATED, as hasna. Touches nothing outside a NEW folder .pytest_tmp\s4-probe-<stamp>\ (git-ignored).

Question it answers: does Python open(path, "a") (the call broker_audit.append_record uses) work for a principal
that holds only AppendData (+ ReadAttributes, Synchronize) and NOT WriteData on an existing file? And does a native
CreateFileW(FILE_APPEND_DATA) append work? Do os.fsync / FlushFileBuffers work on such a handle? Are overwrite / truncate refused?

Does ONLY this, in order:
   1. pre-checks: NOT elevated; user is hasna; runtime\python-broker\python.exe exists; the probe folder is new
   2. creates .pytest_tmp\s4-probe-<stamp>\probe.jsonl with the text "LINE1\n"
   3. prints the plan; YES
   4. icacls <probe.jsonl> /inheritance:r /grant:r *<hasna SID>:(AD,RA,S)   (this ONE file only)
      read-back: SDDL printed; Get-SdSummary must show exactly one ACE: allow hasna 0x100084, not inherited
   5. runs runtime\python-broker\python.exe -I as hasna with the probe code (printed): py_append, py_append_fsync
      (open "a", write, flush, os.fsync: the exact broker_audit sequence), native_append, native_append_flush
      (FILE_APPEND_DATA, WriteFile, FlushFileBuffers), native_generic_write (CreateFileW GENERIC_WRITE, OPEN_EXISTING:
      the native back-up for the C-runtime refusals), overwrite, native_overwrite, truncate, read;
      each prints "RESULT <id> OK|DENIED:winerror=<n>|DENIED:errno=<n>|ERROR[:detail]"
      A C-runtime refusal (DENIED:errno=13) counts only if native_generic_write is DENIED:winerror=5 (S4.0.1).
   6. restores the file DACL: icacls <probe.jsonl> /grant:r *<hasna SID>:(F)  (owner's implicit WRITE_DAC)
   7. reads the final content and prints "PROBE VERDICT: <verdict>" (Get-AppendProbeVerdict)
Nothing is deleted (the probe folder stays for the owner). Stops on the first error.
Verdicts: PYTHON-APPEND-OK | NATIVE-APPEND-ONLY | APPEND-OK-FSYNC-DENIED | APPEND-DENIED | NOT-APPEND-ONLY | NORESULT
(design section 3.2). A and B require the fsync/flush case of that method as well.
Limits (UNVERIFIED until run): the principal is the file's OWNER (implicit READ_CONTROL/WRITE_DAC, no data rights);
it does not test creation of a NEW file under an inherited AppendData ACE (s4-verify.ps1 case b_create does).
How to run (owner), from an unelevated Windows PowerShell:
  powershell -NoProfile -ExecutionPolicy Bypass -File D:\ULTRON\scripts\s4-audit-append-probe.ps1
#>
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Repo     = 'D:\ULTRON'
$LogDir   = Join-Path $Repo 'logs'
$PyBroker = "$Repo\runtime\python-broker\python.exe"

function Write-Action([string]$Text) { Write-Host "ACTION: $Text" -ForegroundColor Cyan }
function Write-Check([string]$Text)  { Write-Host "CHECK:  $Text" }
function Stop-Script([string]$Text)  { throw "STOPPED: $Text" }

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

# Pure (probe only): the probe code for one existing file.
function New-ProbeCode([string]$Path) {
    $p = ConvertTo-PyStr $Path
    return (Get-PyPrelude) + @"

P = $p
res('py_append', lambda: py_append(P, b'A1\n'))
res('py_append_fsync', lambda: py_append_fsync(P, b'A2\n'))
res('native_append', lambda: native_append(P, b'A3\n'))
res('native_append_flush', lambda: native_append_flush(P, b'A4\n'))
res('native_generic_write', lambda: native_generic_write(P))
res('overwrite', lambda: overwrite(P))
res('native_overwrite', lambda: native_overwrite(P))
res('truncate', lambda: truncate(P))
res('read', lambda: read_len(P))
"@
}
# Pure (probe only): the probe's append cases, in run order: id, line written, and whether its line may be present
# although the case reported DENIED (fsync / FlushFileBuffers can fail AFTER the write succeeded).
function Get-ProbeAppendCases {
    return @(@{ Id = 'py_append'; Line = "A1`n"; MayRemain = $false }, @{ Id = 'py_append_fsync'; Line = "A2`n"; MayRemain = $true },
             @{ Id = 'native_append'; Line = "A3`n"; MayRemain = $false }, @{ Id = 'native_append_flush'; Line = "A4`n"; MayRemain = $true })
}
# Pure (probe only): the final file text must be LINE1 followed, in order, by the line of every append case that
# reported OK; a DENIED fsync/flush case may or may not have left its line; any other case must have left none.
function Test-AppendContent([string]$Text, $R) {
    $cands = @("LINE1`n")
    foreach ($c in Get-ProbeAppendCases) {
        $st = ''
        if ($null -ne $R -and $R.Contains($c.Id)) { $st = $R[$c.Id].Status }
        if ($st -eq 'OK') { $cands = @($cands | ForEach-Object { $_ + $c.Line }) }
        elseif ($c.MayRemain -and $st -eq 'DENIED') { $cands = @($cands) + @($cands | ForEach-Object { $_ + $c.Line }) }
    }
    return (@($cands | Where-Object { [string]::Equals($Text, $_, [StringComparison]::Ordinal) }).Count -gt 0)
}
# Pure (probe only): the probe cases that run at C-runtime level (refusal = errno 13, no Win32 code). Their refusal
# counts only when native_generic_write is DENIED:winerror=5 in the same run (Test-DeniedResult).
function Get-ProbeCrtCases { return @('py_append', 'py_append_fsync', 'overwrite', 'truncate', 'read') }
# Pure (probe only): verdict from the parsed results and the content check (design section 3.2).
# A and B need the fsync/flush case of that method too (the broker flushes every record to disk).
function Get-AppendProbeVerdict($R, [bool]$ContentOk) {
    if ($null -eq $R) { return 'NORESULT' }
    $crt = Get-ProbeCrtCases
    foreach ($k in 'py_append', 'py_append_fsync', 'native_append', 'native_append_flush', 'native_generic_write', 'overwrite', 'native_overwrite', 'truncate', 'read') {
        if (-not $R.Contains($k)) { return 'NORESULT' }
        if ($R[$k].Status -eq 'ERROR') { return 'NORESULT' }
        if ($R[$k].Status -eq 'DENIED' -and -not (Test-DeniedResult $R[$k] ($crt -contains $k) $R['native_generic_write'])) { return 'NORESULT' }
    }
    foreach ($k in 'overwrite', 'native_overwrite', 'truncate', 'native_generic_write') { if ($R[$k].Status -eq 'OK') { return 'NOT-APPEND-ONLY' } }
    if (-not $ContentOk) { return 'NOT-APPEND-ONLY' }
    # a flushed append that works while the plain append of the same method is refused is not explainable: inspect
    if ($R['py_append_fsync'].Status -eq 'OK' -and $R['py_append'].Status -ne 'OK') { return 'NORESULT' }
    if ($R['native_append_flush'].Status -eq 'OK' -and $R['native_append'].Status -ne 'OK') { return 'NORESULT' }
    if ($R['py_append_fsync'].Status -eq 'OK') { return 'PYTHON-APPEND-OK' }
    if ($R['native_append_flush'].Status -eq 'OK') { return 'NATIVE-APPEND-ONLY' }
    if ($R['py_append'].Status -eq 'OK' -or $R['native_append'].Status -eq 'OK') { return 'APPEND-OK-FSYNC-DENIED' }
    return 'APPEND-DENIED'
}# Pure: icacls succeeded on exactly one file.
function Test-IcaclsOk([string[]]$Out, $Code) {
    return ("$Code" -eq '0') -and (@($Out | Where-Object { "$_" -match 'Successfully processed 1 files; Failed processing 0 files' }).Count -eq 1)
}

if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir | Out-Null }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
Start-Transcript -Path (Join-Path $LogDir "s4-probe-$stamp.transcript.log") | Out-Null
try {
    Write-Host 'ULTRON S4 audit-append probe (unelevated, owner only, one new file under .pytest_tmp)'
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Stop-Script 'elevated. Run this probe from an UNELEVATED prompt as hasna.' }
    if ($id.Name -notmatch '\\hasna$') { Stop-Script "user is $($id.Name), not hasna" }
    $OwnerSid = $id.User.Value
    Write-Check "user $($id.Name) $OwnerSid, not elevated"
    if (-not (Test-Path -LiteralPath $PyBroker -PathType Leaf)) { Stop-Script "missing $PyBroker" }
    $ver = & $PyBroker -I -c 'import sys; print(sys.version.split()[0])'
    Write-Check "interpreter $PyBroker $ver"
    $dir = Join-Path $Repo ".pytest_tmp\s4-probe-$stamp"
    if (Test-Path -LiteralPath $dir) { Stop-Script "$dir already exists" }
    $file = Join-Path $dir 'probe.jsonl'

    Write-Host ''; Write-Host 'PLAN:'
    Write-Host "  New-Item $dir; write ""LINE1\n"" to $file"
    Write-Host "  icacls $file /inheritance:r /grant:r *${OwnerSid}:(AD,RA,S)"
    Write-Host "  $PyBroker -I -c <probe code, printed below>"
    Write-Host "  icacls $file /grant:r *${OwnerSid}:(F)   (restore)"
    $code = New-ProbeCode $file
    $code -split "`r?`n" | ForEach-Object { Write-Host "        | $_" }
    if ((Read-Host 'Type YES (capitals) to run the probe') -cne 'YES') { Stop-Script 'owner did not type YES; nothing changed' }

    Write-Action "New-Item $dir"
    New-Item -ItemType Directory -Path $dir | Out-Null
    [IO.File]::WriteAllText($file, "LINE1`n", (New-Object Text.UTF8Encoding($false)))
    Write-Host '  before:'; & icacls.exe $file | ForEach-Object { Write-Host "    $_" }

    Write-Action "icacls $file /inheritance:r /grant:r *${OwnerSid}:(AD,RA,S)"
    $out = @(& icacls.exe $file '/inheritance:r' '/grant:r' "*${OwnerSid}:(AD,RA,S)" 2>&1 | ForEach-Object { "$_" }); $rc = $LASTEXITCODE
    $out | ForEach-Object { Write-Host "    $_" }
    if (-not (Test-IcaclsOk $out $rc)) { Stop-Script "icacls failed (exit $rc)" }
    $sddl = (Get-Acl -LiteralPath $file).Sddl
    Write-Host "  SDDL after: $sddl"
    $s = Get-SdSummary $sddl
    $only = @($s.Aces)
    if (-not ($only.Count -eq 1 -and $only[0].Type -eq 'AccessAllowed' -and $only[0].Sid -eq $OwnerSid -and $only[0].Mask -eq 0x100084 -and -not $only[0].Inherited)) {
        Stop-Script 'read-back: the file DACL is not exactly one allow ACE hasna 0x100084 (AD,RA,S); probe not run'
    }
    Write-Check 'read-back: exactly one ACE, allow hasna (AD,RA,S) = 0x100084; no WriteData'

    $b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($code))
    Write-Action "$PyBroker -I -c <base64 of the probe code above>"
    $pyOut = @(& $PyBroker -I -c "import base64;exec(base64.b64decode('$b64').decode())" 2>&1 | ForEach-Object { "$_" }); $pyRc = $LASTEXITCODE
    $pyOut | ForEach-Object { Write-Host "    $_" }
    Write-Check "python exit $pyRc"

    Write-Action "icacls $file /grant:r *${OwnerSid}:(F)   (restore)"
    $out = @(& icacls.exe $file '/grant:r' "*${OwnerSid}:(F)" 2>&1 | ForEach-Object { "$_" }); $rc = $LASTEXITCODE
    $out | ForEach-Object { Write-Host "    $_" }
    if (-not (Test-IcaclsOk $out $rc)) { Stop-Script "restore failed (exit $rc); the file stays for the owner" }
    $text = [IO.File]::ReadAllText($file)
    Write-Host "  final content (escaped): $($text.Replace("`n", '\n'))"

    $R = ConvertFrom-ResultLines ($pyOut -join "`n")
    $verdict = Get-AppendProbeVerdict $R (Test-AppendContent $text $R)
    Write-Host ''
    Write-Host "PROBE VERDICT: $verdict" -ForegroundColor Yellow
    switch ($verdict) {
        'PYTHON-APPEND-OK'   { Write-Host '  open(path,"a") + write + flush + os.fsync (the broker sequence) works with AppendData only; overwrite and truncate were refused. Design 3.2 outcome A.' }
        'NATIVE-APPEND-ONLY' { Write-Host '  the Python sequence is refused; CreateFileW(FILE_APPEND_DATA) + WriteFile + FlushFileBuffers works; overwrite and truncate refused. Design 3.2 outcome B.' }
        'APPEND-OK-FSYNC-DENIED' { Write-Host '  an append works, but neither os.fsync nor FlushFileBuffers does with AppendData only. Design 3.2 outcome E: owner decision (drop fsync or fallback C); s4-acls.ps1 refuses this verdict.' }
        'APPEND-DENIED'      { Write-Host '  neither append path works with AppendData only. Design 3.2 outcome C (no append-only ACL design).' }
        'NOT-APPEND-ONLY'    { Write-Host '  an overwrite or truncate succeeded, or the content is wrong. The ACL does NOT give append-only. Design 3.2 outcome D.' }
        default              { Write-Host '  no usable result (missing/duplicate RESULT lines, ERROR, DENIED with another code, or errno=13 refusals without native_generic_write DENIED:winerror=5). Inspect the lines above.' }
    }
    Write-Host "Probe folder left in place: $dir"
} catch {
    Write-Host "$_" -ForegroundColor Red
} finally {
    Stop-Transcript | Out-Null
}
