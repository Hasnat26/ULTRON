#Requires -Version 5.1
#Requires -PSEdition Desktop
<#
ULTRON S5.5 step 2: owner-run, elevated real-account proof of the broker IPC (docs/architecture/broker-s55-design-v1.md C1-C9;
G0 gate evidence). NOT RUN YET. Needs scripts\s5-sidfile.ps1 to have been run first (the verify script never writes policy).
Launches the REAL broker as ultron-broker (runtime\python-broker\python.exe -I - with a stdin bootstrap, production mode,
pipe \\.\pipe\ultron-broker) and probes it as ultron-agent, hasna (elevated owner) and ultron-broker:
   P0  preflight (before any password prompt): elevated, hasna, both accounts, git clean, ACL check exit 0, KILL absent, no
       pipe, no broker python, no live pid file, SID file text+ACL (C1), SHA-256 of scripts, src\ultron\*.py and the case file
   C1  SID file: exact ACL; ultron-agent cannot open (read/write) the file nor list runtime\config
   C2  negative production starts (as ultron-agent and as hasna: exit 2, no pipe); real start: READY line pid/mode, stderr empty
   C3  pipe server pid = started pid, server token user = ultron-broker (read by the agent)
   C4  10-P1/P2/P3 harden replay against the real broker as ultron-agent (winerror 5 for everything but the read-only rights)
   C5  caller authentication: agent allowed; hasna (elevated) refused by the pipe DACL; ultron-broker as a client gets 0 bytes
   C6  G0 replay (tests\ipc\g0_cases.json) through the pipe incl. 12-07; taint false/true/false read from the audit
   C7  SEC-05: KILL created by hasna -> E_KILLED, agent cannot delete KILL, removed -> allowed; runtime\secrets denied
       (E_SECRET_PATH, or E_PATH_OUTSIDE_WORKSPACE because the path guard runs first; never a result); then YOU run scripts\s5-ipc-owner-kill.ps1 UNELEVATED; pid gone, pipe gone
   C8  overlapped transport and close linger: 1 MiB read + SHA-256, silent client dropped ~5 s, header-only client, 20 calls,
       oversize and malformed frames
   C9  audit read by hasna: broker_start (pid, sid), exactly one record per call_id, E_CALLER_UNKNOWN record; file SHA-256
One YES (before anything runs), then Get-Credential for ultron-broker and ultron-agent (SecureStrings only, never stored or
printed). Effects: fixtures in workspace\s55-<stamp>\ (deleted after a second YES), PERMANENT audit records (append-only), KILL
toggled. Launches go through Start-Process with an argument list only (no shell).
Output: "S5 RESULT <id> PASS|FAIL|INFO" lines, then "Summary: N passed, M failed, K info."
How to run (owner only), from an unelevated prompt:
  Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-NoExit','-File','D:\ULTRON\scripts\s5-ipc-verify.ps1'
#>
param([ValidateRange(20, 600)][int]$TimeoutSec = 180)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Repo     = 'D:\ULTRON'
$LogDir   = Join-Path $Repo 'logs'
$PyAgent  = "$Repo\runtime\python-agent\python.exe"
$PyBroker = "$Repo\runtime\python-broker\python.exe"
$SidFile  = "$Repo\runtime\config\broker-sids.txt"
$CasesFile = "$Repo\tests\ipc\g0_cases.json"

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

# ---- copied unchanged from s4-verify.ps1 (S4.0.2 launch helpers; test20 checks the copies are identical) ---------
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
# ---- end of copied launch helpers ----------------------------------------------------------------------------

# ---- copied unchanged from s5-pipe-spike.ps1 / s5-harden-spike.ps1 (test22 checks the copies are identical) ---------------
function Get-SpikePrelude {
    return @'

import json, struct, threading, time
_p = ctypes.WinDLL('kernel32', use_last_error=True)
_v = ctypes.WinDLL('advapi32', use_last_error=True)
HANDLE = ctypes.c_void_p
_BAD = ctypes.c_void_p(-1).value

class SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [('nLength', ctypes.c_uint32), ('lpSecurityDescriptor', ctypes.c_void_p), ('bInheritHandle', ctypes.c_int)]

_v.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p]
_v.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = ctypes.c_int
_p.CreateNamedPipeW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32,
                                ctypes.c_uint32, ctypes.c_uint32, ctypes.POINTER(SECURITY_ATTRIBUTES)]
_p.CreateNamedPipeW.restype = HANDLE
_p.ConnectNamedPipe.argtypes = [HANDLE, ctypes.c_void_p]
_p.ConnectNamedPipe.restype = ctypes.c_int
_p.DisconnectNamedPipe.argtypes = [HANDLE]
_p.DisconnectNamedPipe.restype = ctypes.c_int
_p.WaitNamedPipeW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32]
_p.WaitNamedPipeW.restype = ctypes.c_int
_p.CreateFileW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p]
_p.CreateFileW.restype = HANDLE
_p.ReadFile.argtypes = [HANDLE, ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32), ctypes.c_void_p]
_p.ReadFile.restype = ctypes.c_int
_p.WriteFile.argtypes = [HANDLE, ctypes.c_char_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32), ctypes.c_void_p]
_p.WriteFile.restype = ctypes.c_int
_p.FlushFileBuffers.argtypes = [HANDLE]
_p.FlushFileBuffers.restype = ctypes.c_int
_p.CloseHandle.argtypes = [HANDLE]
_p.CloseHandle.restype = ctypes.c_int
_p.LocalFree.argtypes = [ctypes.c_void_p]
_p.LocalFree.restype = ctypes.c_void_p
_p.GetCurrentThread.argtypes = []
_p.GetCurrentThread.restype = HANDLE
_p.GetNamedPipeServerProcessId.argtypes = [HANDLE, ctypes.POINTER(ctypes.c_uint32)]
_p.GetNamedPipeServerProcessId.restype = ctypes.c_int
_p.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
_p.OpenProcess.restype = HANDLE
_v.ImpersonateNamedPipeClient.argtypes = [HANDLE]
_v.ImpersonateNamedPipeClient.restype = ctypes.c_int
_v.RevertToSelf.argtypes = []
_v.RevertToSelf.restype = ctypes.c_int
_v.OpenThreadToken.argtypes = [HANDLE, ctypes.c_uint32, ctypes.c_int, ctypes.POINTER(HANDLE)]
_v.OpenThreadToken.restype = ctypes.c_int
_v.OpenProcessToken.argtypes = [HANDLE, ctypes.c_uint32, ctypes.POINTER(HANDLE)]
_v.OpenProcessToken.restype = ctypes.c_int
_v.GetTokenInformation.argtypes = [HANDLE, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32)]
_v.GetTokenInformation.restype = ctypes.c_int
_v.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_wchar_p)]
_v.ConvertSidToStringSidW.restype = ctypes.c_int

PIPE_RIGHTS = 0x00100083   # FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE
FRAME_MAX = 65536

def _fail(what):
    raise OSError(0, what, None, ctypes.get_last_error())

def frame(obj):
    b = json.dumps(obj).encode('ascii')
    return struct.pack('>I', len(b)) + b

def _write_all(h, data):
    n = ctypes.c_uint32(0)
    if not _p.WriteFile(h, data, len(data), ctypes.byref(n), None) or n.value != len(data):
        _fail('WriteFile')

def _read_exact(h, size):
    buf = ctypes.create_string_buffer(size)
    got = 0
    while got < size:
        n = ctypes.c_uint32(0)
        if not _p.ReadFile(h, ctypes.addressof(buf) + got, size - got, ctypes.byref(n), None):
            _fail('ReadFile')
        if n.value == 0:
            _fail('ReadFile returned 0 bytes')
        got += n.value
    return buf.raw[:size]

def read_frame(h):
    (n,) = struct.unpack('>I', _read_exact(h, 4))
    if n == 0 or n > FRAME_MAX:
        raise ValueError('frame length %d' % n)
    return json.loads(_read_exact(h, n).decode('ascii'))

def _token_sid(tok):
    n = ctypes.c_uint32(0)
    _v.GetTokenInformation(tok, 1, None, 0, ctypes.byref(n))   # TokenUser: size query
    if n.value == 0:
        _fail('GetTokenInformation size')
    buf = ctypes.create_string_buffer(n.value)
    if not _v.GetTokenInformation(tok, 1, buf, n.value, ctypes.byref(n)):
        _fail('GetTokenInformation TokenUser')
    psid = ctypes.c_void_p.from_buffer(buf).value             # TOKEN_USER.User.Sid is the first field
    s = ctypes.c_wchar_p()
    if not _v.ConvertSidToStringSidW(psid, ctypes.byref(s)):
        _fail('ConvertSidToStringSidW')
    try:
        return s.value
    finally:
        _p.LocalFree(ctypes.cast(s, ctypes.c_void_p))

def _token_level(tok):
    lvl = ctypes.c_int(-1)
    n = ctypes.c_uint32(0)
    if not _v.GetTokenInformation(tok, 9, ctypes.byref(lvl), 4, ctypes.byref(n)):   # TokenImpersonationLevel
        _fail('GetTokenInformation TokenImpersonationLevel')
    return lvl.value

# Client flags: SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, so the server can identify the caller but never act as it.
CLIENT_FLAGS = 0x00100000 | 0x00010000

def open_pipe_min(name):
    for attempt in range(10):
        _p.WaitNamedPipeW(name, 2000)
        h = _p.CreateFileW(name, PIPE_RIGHTS, 0, None, 3, CLIENT_FLAGS, None)   # OPEN_EXISTING; exactly the agent rights
        if h is not None and h != _BAD:
            return h
        e = ctypes.get_last_error()
        if e != 231:                                           # ERROR_PIPE_BUSY: the one instance is still serving
            raise OSError(0, 'CreateFileW pipe', None, e)
        time.sleep(0.2)
    raise OSError(0, 'CreateFileW pipe busy', None, 231)

def make_server_pipe(name, sddl):
    psd = ctypes.c_void_p()
    if not _v.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, ctypes.byref(psd), None):
        _fail('ConvertStringSecurityDescriptorToSecurityDescriptorW')
    try:
        sa = SECURITY_ATTRIBUTES(ctypes.sizeof(SECURITY_ATTRIBUTES), psd, 0)
        # PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE; byte mode, blocking, PIPE_REJECT_REMOTE_CLIENTS; 1 instance
        h = _p.CreateNamedPipeW(name, 0x3 | 0x00080000, 0x8, 1, FRAME_MAX, FRAME_MAX, 0, ctypes.byref(sa))
    finally:
        _p.LocalFree(psd)
    if h is None or h == _BAD:
        _fail('CreateNamedPipeW')
    return h

def serve_one(state):
    h = state['p']
    if not _p.ConnectNamedPipe(h, None):
        e = ctypes.get_last_error()
        if e != 535:                                           # ERROR_PIPE_CONNECTED: client came first, fine
            _p.DisconnectNamedPipe(h)
            raise OSError(0, 'ConnectNamedPipe', None, e)
    try:
        req = read_frame(h)                                    # impersonation needs data read first
        if not _v.ImpersonateNamedPipeClient(h):
            _fail('ImpersonateNamedPipeClient')
        try:
            tok = HANDLE()
            if not _v.OpenThreadToken(_p.GetCurrentThread(), 0x0008, True, ctypes.byref(tok)):   # TOKEN_QUERY, as self
                _fail('OpenThreadToken')
            try:
                sid = _token_sid(tok)
                lvl = _token_level(tok)
            finally:
                _p.CloseHandle(tok)
        finally:
            if not _v.RevertToSelf():
                print('RESULT srv_revert ERROR:RevertToSelf failed')
                sys.stdout.flush()
                os._exit(3)                                    # never keep running with a client's token
        op = str(req.get('op'))[:16]
        _write_all(h, frame({'op': op, 'sid': sid, 'level': lvl}))
        _p.FlushFileBuffers(h)
        if op == 'stop':
            state['stop'] = True
        return '%s:%s:%s' % (op, sid, lvl)
    finally:
        _p.DisconnectNamedPipe(h)                              # the handle stays open (no squatting window)

def call_pipe(name, op):
    h = open_pipe_min(name)
    try:
        pid = ctypes.c_uint32(0)
        server_pid = pid.value if _p.GetNamedPipeServerProcessId(h, ctypes.byref(pid)) else None
        _write_all(h, frame({'op': op}))
        r = read_frame(h)
    finally:
        _p.CloseHandle(h)
    return r, server_pid
'@
}
function Get-HardenPrelude {
    return @'

# Harden helpers: the broker replaces the DACL of its own process, token and threads (DL-051).
_v.GetSecurityDescriptorDacl.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_int)]
_v.GetSecurityDescriptorDacl.restype = ctypes.c_int
_v.SetSecurityInfo.argtypes = [HANDLE, ctypes.c_int, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
_v.SetSecurityInfo.restype = ctypes.c_uint32
_v.GetSecurityInfo.argtypes = [HANDLE, ctypes.c_int, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
_v.GetSecurityInfo.restype = ctypes.c_uint32
_v.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.POINTER(ctypes.c_wchar_p), ctypes.c_void_p]
_v.ConvertSecurityDescriptorToStringSecurityDescriptorW.restype = ctypes.c_int
_v.SetTokenInformation.argtypes = [HANDLE, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
_v.SetTokenInformation.restype = ctypes.c_int
_p.OpenThread.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
_p.OpenThread.restype = HANDLE
_p.CreateToolhelp32Snapshot.argtypes = [ctypes.c_uint32, ctypes.c_uint32]
_p.CreateToolhelp32Snapshot.restype = HANDLE
_p.GetCurrentProcess.argtypes = []
_p.GetCurrentProcess.restype = HANDLE

class THREADENTRY32(ctypes.Structure):
    _fields_ = [('dwSize', ctypes.c_uint32), ('cntUsage', ctypes.c_uint32), ('th32ThreadID', ctypes.c_uint32),
                ('th32OwnerProcessID', ctypes.c_uint32), ('tpBasePri', ctypes.c_int32), ('tpDeltaPri', ctypes.c_int32), ('dwFlags', ctypes.c_uint32)]
_p.Thread32First.argtypes = [HANDLE, ctypes.POINTER(THREADENTRY32)]
_p.Thread32First.restype = ctypes.c_int
_p.Thread32Next.argtypes = [HANDLE, ctypes.POINTER(THREADENTRY32)]
_p.Thread32Next.restype = ctypes.c_int

def thread_ids(pid):
    snap = _p.CreateToolhelp32Snapshot(4, 0)   # TH32CS_SNAPTHREAD
    if snap is None or snap == _BAD:
        _fail('CreateToolhelp32Snapshot')
    out = []
    try:
        te = THREADENTRY32()
        te.dwSize = ctypes.sizeof(THREADENTRY32)
        ok = _p.Thread32First(snap, ctypes.byref(te))
        while ok:
            if te.th32OwnerProcessID == pid:
                out.append(te.th32ThreadID)
            ok = _p.Thread32Next(snap, ctypes.byref(te))
    finally:
        _p.CloseHandle(snap)
    return out

def _dacl_of(sddl):
    psd = ctypes.c_void_p()
    if not _v.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, ctypes.byref(psd), None):
        _fail('ConvertStringSecurityDescriptorToSecurityDescriptorW')
    present = ctypes.c_int(0)
    dacl = ctypes.c_void_p()
    dflt = ctypes.c_int(0)
    if not _v.GetSecurityDescriptorDacl(psd, ctypes.byref(present), ctypes.byref(dacl), ctypes.byref(dflt)) or not present.value:
        _fail('GetSecurityDescriptorDacl')
    return psd, dacl

def _set_dacl(h, sddl, what):
    psd, dacl = _dacl_of(sddl)
    try:
        rc = _v.SetSecurityInfo(h, 6, 0x4 | 0x80000000, None, None, dacl, None)   # SE_KERNEL_OBJECT; DACL + PROTECTED
        if rc != 0:
            raise OSError(0, 'SetSecurityInfo ' + what, None, rc)
    finally:
        _p.LocalFree(psd)

def get_dacl_sddl(h):
    psd = ctypes.c_void_p()
    rc = _v.GetSecurityInfo(h, 6, 0x4, None, None, None, None, ctypes.byref(psd))
    if rc != 0:
        raise OSError(0, 'GetSecurityInfo', None, rc)
    try:
        s = ctypes.c_wchar_p()
        if not _v.ConvertSecurityDescriptorToStringSecurityDescriptorW(psd, 1, 0x4, ctypes.byref(s), None):
            _fail('ConvertSecurityDescriptorToStringSecurityDescriptorW')
        try:
            return s.value
        finally:
            _p.LocalFree(ctypes.cast(s, ctypes.c_void_p))
    finally:
        _p.LocalFree(psd)

def harden(broker, hasna, agent):
    """Order: threads, token object, token default DACL, process. Any failure raises (the broker would exit)."""
    ow = '(A;;0x00020000;;;OW)'   # OWNER RIGHTS: READ_CONTROL only, so the implicit owner WRITE_DAC is gone
    own = 'D:P(A;;GA;;;%s)(A;;GA;;;SY)%s' % (broker, ow)
    proc = 'D:P(A;;GA;;;%s)(A;;GA;;;SY)(A;;0x00101001;;;%s)(A;;0x00101000;;;%s)%s' % (broker, hasna, agent, ow)
    tokd = 'D:P(A;;GA;;;%s)(A;;GA;;;SY)(A;;0x0008;;;%s)%s' % (broker, agent, ow)   # TOKEN_QUERY only for the agent
    n = 0
    for tid in thread_ids(os.getpid()):
        th = _p.OpenThread(0x00040000 | 0x00020000, False, tid)   # WRITE_DAC | READ_CONTROL
        if not th:
            _fail('OpenThread ' + str(tid))
        try:
            _set_dacl(th, own, 'thread')
            n += 1
        finally:
            _p.CloseHandle(th)
    tok = HANDLE()
    if not _v.OpenProcessToken(_p.GetCurrentProcess(), 0x00020000 | 0x00040000 | 0x0080, ctypes.byref(tok)):   # READ_CONTROL | WRITE_DAC | ADJUST_DEFAULT
        _fail('OpenProcessToken')
    try:
        _set_dacl(tok, tokd, 'token')
        psd, dacl = _dacl_of(own)
        try:
            ptr = ctypes.c_void_p(dacl.value)
            if not _v.SetTokenInformation(tok, 6, ctypes.byref(ptr), ctypes.sizeof(ptr)):   # TokenDefaultDacl
                _fail('SetTokenInformation TokenDefaultDacl')
        finally:
            _p.LocalFree(psd)
    finally:
        _p.CloseHandle(tok)
    if n < 1:
        raise OSError(0, 'no threads hardened (Thread32First failed?)', None, 0)
    _set_dacl(_p.GetCurrentProcess(), proc, 'process')
    back = get_dacl_sddl(_p.GetCurrentProcess())
    return n, back
'@
}
# ---- copied from s5-sidfile.ps1 (SID file guards for C1) ------------------------------------------------------------------
function Test-SidText([string]$S) { return $S -cmatch '^S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+\z' }
function Get-SidMachine([string]$S) { if ($S -cmatch '^S-1-5-21-([0-9]+-[0-9]+-[0-9]+)-[0-9]+\z') { return $Matches[1] }; return '' }
function New-SidFileText([string]$BrokerSid, [string]$AgentSid, [string]$OwnerSid) {
    foreach ($s in $BrokerSid, $AgentSid, $OwnerSid) { if (-not (Test-SidText $s)) { throw "not a local account SID: '$s'" } }
    if (@(@($BrokerSid, $AgentSid, $OwnerSid) | Select-Object -Unique).Count -ne 3) { throw 'the three SIDs must be distinct' }
    if (@(@($BrokerSid, $AgentSid, $OwnerSid) | ForEach-Object { Get-SidMachine $_ } | Select-Object -Unique).Count -ne 1) { throw 'the three SIDs must come from one machine' }
    return "broker=$BrokerSid`nagent=$AgentSid`nowner=$OwnerSid`n"
}
function Test-SidFileText([string]$Text) {
    if ($null -eq $Text -or $Text -cnotmatch '^[\x00-\x7F]*$') { return @{ Ok = $false; Reason = 'not plain ASCII' } }
    $lines = @($Text.Replace("`r`n", "`n") -split "`n")
    if ($lines.Count -gt 0 -and $lines[$lines.Count - 1] -ceq '') { $lines = @($lines | Select-Object -First ($lines.Count - 1)) }
    if ($lines.Count -ne 3) { return @{ Ok = $false; Reason = 'expected exactly 3 lines' } }
    $seen = @{}
    foreach ($l in $lines) {
        $i = $l.IndexOf('=')
        if ($i -lt 0) { return @{ Ok = $false; Reason = 'bad line' } }
        $k = $l.Substring(0, $i); $v = $l.Substring($i + 1)
        if (@('broker', 'agent', 'owner') -cnotcontains $k -or $seen.ContainsKey($k) -or -not (Test-SidText $v)) { return @{ Ok = $false; Reason = 'bad line' } }
        $seen[$k] = $v
    }
    if (@(@($seen.Values) | Select-Object -Unique).Count -ne 3 -or @(@($seen.Values) | ForEach-Object { Get-SidMachine $_ } | Select-Object -Unique).Count -ne 1) { return @{ Ok = $false; Reason = 'SIDs not distinct or not from one machine' } }
    return @{ Ok = $true; Reason = '' }
}
function Test-SidAclShape([string]$Sddl, [string]$OwnerSid, [string]$AgentSid, [string]$BrokerSid, [int64]$BrokerMask) {
    $s = Get-SdSummary $Sddl
    if ($null -eq $s) { return @{ Ok = $false; Reason = 'SDDL does not parse, has no DACL or holds an object ACE' } }
    if ($s.Owner -ne $OwnerSid) { return @{ Ok = $false; Reason = "owner is '$($s.Owner)', not the owner account" } }
    if (-not $s.Protected) { return @{ Ok = $false; Reason = 'inheritance is not turned off' } }
    if (@($s.Aces).Count -ne 3) { return @{ Ok = $false; Reason = "$(@($s.Aces).Count) ACEs (must be exactly 3)" } }
    foreach ($a in @($s.Aces)) { if ($a.Sid -eq $AgentSid) { return @{ Ok = $false; Reason = 'an ACE names ultron-agent' } } }
    $want = @(@{ Sid = $OwnerSid; Mask = 0x1F01FF }, @{ Sid = 'S-1-5-18'; Mask = 0x1F01FF }, @{ Sid = $BrokerSid; Mask = $BrokerMask })
    foreach ($w in $want) {
        $n = @(@($s.Aces) | Where-Object { $_.Type -eq 'AccessAllowed' -and $_.Sid -eq $w.Sid -and $_.Mask -eq $w.Mask -and $_.Inherit -eq 0 -and -not $_.Inherited }).Count
        if ($n -ne 1) { return @{ Ok = $false; Reason = ('missing explicit allow {0} 0x{1:X}' -f $w.Sid, $w.Mask) } }
    }
    return @{ Ok = $true; Reason = '' }
}
function Test-SidFileAcl([string]$Sddl, [string]$OwnerSid, [string]$AgentSid, [string]$BrokerSid) { return (Test-SidAclShape $Sddl $OwnerSid $AgentSid $BrokerSid 0x120089) }
function Test-ConfigDirAcl([string]$Sddl, [string]$OwnerSid, [string]$AgentSid, [string]$BrokerSid) { return (Test-SidAclShape $Sddl $OwnerSid $AgentSid $BrokerSid 0x1200A9) }
# ---- end of copies ------------------------------------------------------------------------------------------------------------

# ---- S5.5 verify pure functions (offline-tested by test22) ----------------------------------------------------------------------
# Python pipe client functions: verbatim copy of tests\security\pipe_client.py from "import ctypes" (test22 checks it).
function Get-IpcPipeClient {
    return @'

import ctypes
import time

_k = ctypes.WinDLL("kernel32", use_last_error=True)
HANDLE = ctypes.c_void_p
_BAD = ctypes.c_void_p(-1).value
_k.CreateFileW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p]
_k.CreateFileW.restype = HANDLE
_k.WaitNamedPipeW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32]
_k.WaitNamedPipeW.restype = ctypes.c_int
_k.ReadFile.argtypes = [HANDLE, ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32), ctypes.c_void_p]
_k.ReadFile.restype = ctypes.c_int
_k.WriteFile.argtypes = [HANDLE, ctypes.c_char_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32), ctypes.c_void_p]
_k.WriteFile.restype = ctypes.c_int
_k.CloseHandle.argtypes = [HANDLE]
_k.CloseHandle.restype = ctypes.c_int

AGENT_RIGHTS = 0x00100083
SQOS_IDENTIFICATION = 0x00100000 | 0x00010000
SQOS_ANONYMOUS = 0x00100000          # SECURITY_SQOS_PRESENT with SECURITY_ANONYMOUS (0)


def connect(name: str, flags: int = SQOS_IDENTIFICATION, wait: float = 5.0):
    end = time.monotonic() + wait
    while True:
        _k.WaitNamedPipeW(name, 200)
        h = _k.CreateFileW(name, AGENT_RIGHTS, 0, None, 3, flags, None)
        if h is not None and h != _BAD:
            return h
        e = ctypes.get_last_error()
        if e not in (231, 2) or time.monotonic() > end:   # PIPE_BUSY / FILE_NOT_FOUND (server not up yet): retry
            raise OSError(0, "CreateFileW pipe", None, e)
        time.sleep(0.05)


def try_open(name: str, rights: int = AGENT_RIGHTS, flags: int = SQOS_IDENTIFICATION):
    """One attempt; returns (handle or None, winerror)."""
    h = _k.CreateFileW(name, rights, 0, None, 3, flags, None)
    if h is not None and h != _BAD:
        return h, 0
    return None, ctypes.get_last_error()


def send(h, data: bytes) -> None:
    n = ctypes.c_uint32(0)
    if not _k.WriteFile(h, data, len(data), ctypes.byref(n), None) or n.value != len(data):
        raise OSError(0, "WriteFile", None, ctypes.get_last_error())


def recv_all(h, limit: int = 16 * 1024 * 1024) -> bytes:
    """Read until the server closes (broken pipe) or `limit`."""
    out = bytearray()
    buf = ctypes.create_string_buffer(65536)
    while len(out) < limit:
        n = ctypes.c_uint32(0)
        if not _k.ReadFile(h, buf, 65536, ctypes.byref(n), None) or n.value == 0:
            break
        out += buf.raw[:n.value]
    return bytes(out)


def recv_frame(h) -> bytes:
    """Read one length-prefixed frame (header + body) and return it whole; fewer bytes if the server closes early."""
    out = bytearray()
    buf = ctypes.create_string_buffer(65536)
    need = 4
    while len(out) < need:
        n = ctypes.c_uint32(0)
        if not _k.ReadFile(h, buf, min(65536, need - len(out)), ctypes.byref(n), None) or n.value == 0:
            break
        out += buf.raw[:n.value]
        if len(out) >= 4 and need == 4:
            need = 4 + int.from_bytes(out[:4], "big")
    return bytes(out)


def close(h) -> None:
    _k.CloseHandle(h)
'@
}
function Get-IpcCommonPy {
    return @'

# ---- ipc common helpers (after the pipe client functions)
import hashlib
IDS = []
SEQ = [0]
def D(r):
    return '%s:%s' % (r.get('decision'), r.get('reason_code'))
def req(tool, args, origin='user', task=None):
    SEQ[0] += 1
    cid = 's55-%s-%s-%d' % (TAG, RUN, SEQ[0])
    IDS.append(cid)
    return {'call_id': cid, 'task_id': task or ('t.%s.%s.%d' % (TAG, RUN, SEQ[0])), 'tool': tool, 'origin': origin,
            'ts': '2026-12-11T00:00:00Z', 'args': args}
def frame_of(obj):
    b = json.dumps(obj).encode('ascii')
    return struct.pack('>I', len(b)) + b
def parse_frame(data):
    if len(data) < 4:
        raise ValueError('no reply (%d bytes)' % len(data))
    (n,) = struct.unpack('>I', data[:4])
    if len(data) < 4 + n:
        raise ValueError('short reply %d of %d' % (len(data), 4 + n))
    return json.loads(data[4:4 + n].decode('utf-8'))
def call(r):
    h = connect(NAME)
    try:
        send(h, frame_of(r))
        return parse_frame(recv_frame(h))
    finally:
        close(h)
def wd():
    time.sleep(WATCHDOG)
    print('RESULT watchdog OK:%d' % WATCHDOG)
    sys.stdout.flush()
    os._exit(9)
threading.Thread(target=wd, daemon=True).start()
'@
}
function Get-IpcBodyA1 {
    return @'

# ---- run body A1: agent, KILL absent
S = {}
def a_pid():
    h = connect(NAME)
    try:
        pid = ctypes.c_uint32(0)
        if not _p.GetNamedPipeServerProcessId(h, ctypes.byref(pid)):
            _fail('GetNamedPipeServerProcessId')
        S['pid'] = pid.value
        return pid.value
    finally:
        close(h)
def a_token_user():
    hp = _p.OpenProcess(0x1000, False, S['pid'])
    if not hp:
        _fail('OpenProcess query')
    try:
        tok = HANDLE()
        if not _v.OpenProcessToken(hp, 0x0008, ctypes.byref(tok)):
            _fail('OpenProcessToken')
        try:
            return _token_sid(tok)
        finally:
            _p.CloseHandle(tok)
    finally:
        _p.CloseHandle(hp)
res('a_pid', a_pid)
res('a_token_user', a_token_user)
def k_ctypes():
    return 'real broker: spike protocol not used'
def k_server_pid():
    return S['pid']
def mk_proc(mask):
    def f():
        h = _p.OpenProcess(mask, False, S['pid'])
        if not h:
            _fail('OpenProcess')
        _p.CloseHandle(h)
        return 'OPENED'
    return f
def mk_thread(mask):
    def f():
        tids = thread_ids(S['pid'])
        if not tids:
            raise ValueError('no threads listed')
        opened = 0
        err = 5
        for t in tids:
            h = _p.OpenThread(mask, False, t)
            if h:
                opened += 1
                _p.CloseHandle(h)
            else:
                err = ctypes.get_last_error()
        if opened == 0:
            raise OSError(0, 'OpenThread', None, err)
        return 'OPENED:%d/%d' % (opened, len(tids))
    return f
def mk_token(mask):
    def f():
        hp = _p.OpenProcess(0x1000, False, S['pid'])
        if not hp:
            _fail('OpenProcess query')
        try:
            tok = HANDLE()
            if not _v.OpenProcessToken(hp, mask, ctypes.byref(tok)):
                _fail('OpenProcessToken')
            _p.CloseHandle(tok)
            return 'OPENED'
        finally:
            _p.CloseHandle(hp)
    return f
def k_stop():
    r, pid = call_pipe(NAME, 'stop')
    return r.get('op')
res('k_ctypes', k_ctypes)
res('k_server_pid', k_server_pid)
res('p_query_limited', mk_proc(0x1000))
res('p_synchronize', mk_proc(0x00100000))
res('p_terminate', mk_proc(0x0001))
res('p_vm_read', mk_proc(0x0010))
res('p_vm_write', mk_proc(0x0020))
res('p_vm_operation', mk_proc(0x0008))
res('p_create_thread', mk_proc(0x0002))
res('p_dup_handle', mk_proc(0x0040))
res('p_set_information', mk_proc(0x0200))
res('p_suspend_resume', mk_proc(0x0800))
res('p_write_dac', mk_proc(0x00040000))
res('t_terminate', mk_thread(0x0001))
res('t_suspend_resume', mk_thread(0x0002))
res('t_set_context', mk_thread(0x0010))
res('t_get_context', mk_thread(0x0008))
res('tok_query', mk_token(0x0008))
res('tok_duplicate', mk_token(0x0002))
res('tok_adjust_default', mk_token(0x0080))
res('tok_impersonate', mk_token(0x0004))
res('a_list', lambda: D(call(req('fs.list', {'path': FX}))))
res('s_read', lambda: native_generic_read(SIDF))
res('s_write', lambda: native_generic_write(SIDF))
res('s_list', lambda: list_count(CFG))
res('s_secret', lambda: native_generic_read(SECRET))
def g0(c):
    r = dict(c['request'])
    a = dict(r['args'])
    if 'repeat_content' in c:
        a['content'] = 'x' * c['repeat_content']
    r['args'] = a
    IDS.append(r['call_id'])
    return D(call(r))
for c in CASES:
    res('g_' + c['id'], (lambda c=c: g0(c)))
TT = 't.%s.taint' % TAG
def taint():
    r1 = call(req('fs.read', {'path': FX + '\\inside.txt', 'max_bytes': 100}, task=TT))
    r2 = call(req('fs.list', {'path': FX}, task=TT))
    r3 = call(req('fs.list', {'path': FX}, task='t.%s.fresh' % TAG))
    return '%s,%s,%s' % (r1['call_id'], r2['call_id'], r3['call_id'])
res('t_calls', taint)
def c8_big():
    r = call(req('fs.read', {'path': FX + '\\big.txt', 'max_bytes': 1048576}))
    c = r['result']['content'].encode('utf-8')
    return '%d:%s' % (len(c), 'match' if hashlib.sha256(c).hexdigest() == BIGSHA else 'MISMATCH')
def c8_silent():
    t = time.monotonic()
    h = connect(NAME)
    try:
        recv_all(h, 1024)
    finally:
        close(h)
    return '%.1f' % (time.monotonic() - t)
def c8_header_only():
    h = connect(NAME)
    try:
        send(h, struct.pack('>I', 100))
    finally:
        close(h)
    return D(call(req('fs.list', {'path': FX})))
def c8_seq20():
    n = 0
    for i in range(20):
        r = call(req('fs.list', {'path': FX}))
        if r.get('decision') != 'allow':
            raise ValueError('call %d: %s' % (i, D(r)))
        n += 1
    return n
def c8_raw(data):
    h = connect(NAME)
    try:
        send(h, data)
        return D(parse_frame(recv_frame(h)))
    finally:
        close(h)
res('c8_big', c8_big)
res('c8_silent', c8_silent)
res('c8_header_only', c8_header_only)
res('c8_seq20', c8_seq20)
res('c8_oversize', lambda: c8_raw(struct.pack('>I', 100000)))
res('c8_badjson', lambda: c8_raw(struct.pack('>I', 9) + b'{not json'))
res('c8_after', lambda: D(call(req('fs.list', {'path': FX}))))
res('calls', lambda: ','.join(IDS))
os._exit(0)
'@
}
function Get-IpcBodyA2 {
    return @'

# ---- run body A2: agent, KILL present
res('k_killed', lambda: D(call(req('fs.list', {'path': FX}))))
res('k_delete', lambda: os.remove(KILL))
res('calls', lambda: ','.join(IDS))
os._exit(0)
'@
}
function Get-IpcBodyA3 {
    return @'

# ---- run body A3: agent, KILL removed
def k_secret():
    r = call(req('fs.read', {'path': SECRET, 'max_bytes': 100}))
    return '%s:%s:%s' % (r.get('decision'), r.get('reason_code'), 'result' if 'result' in r else 'noresult')
res('k_after', lambda: D(call(req('fs.list', {'path': FX}))))
res('k_secret', k_secret)
res('calls', lambda: ','.join(IDS))
os._exit(0)
'@
}
function Get-IpcBodyH {
    return @'

# ---- run body H: hasna (elevated owner), no -Credential
def h_open():
    h, e = try_open(NAME)
    if h is not None:
        close(h)
        return 'OPENED'
    raise OSError(0, 'CreateFileW pipe', None, e)
res('h_open', h_open)
os._exit(0)
'@
}
function Get-IpcBodyB {
    return @'

# ---- run body B: ultron-broker as a client (the DACL lets it in; the caller check must give it nothing)
S = {}
def b_open():
    S['h'] = connect(NAME)
    return 'connected'
def b_zero():
    send(S['h'], frame_of({'call_id': 'never-audited', 'task_id': 't.never', 'tool': 'fs.list', 'origin': 'user', 'ts': '2026-12-11T00:00:00Z', 'args': {'path': FX}}))
    data = recv_all(S['h'], 1048576)
    close(S['h'])
    return len(data)
res('b_open', b_open)
res('b_zero', b_zero)
os._exit(0)
'@
}
# Pure: Python code of one client run. $Run in A1 A2 A3 H B. $P: Fixture, KillPath, SecretPath, BigSha, StampTag, Cases (JSON text:
# the document or the cases array), optional SidFile, ConfigDir, Watchdog. The pipe name is validated; ASCII only.
function New-IpcClientCode([string]$Run, [string]$Name, [int]$BrokerPid, $P) {
    if ($Run -cnotmatch '^(A1|A2|A3|H|B)$') { throw "unknown run '$Run'" }
    if ($Name -cnotmatch '^\\\\\.\\pipe\\(ultron-broker|ultron-test-[0-9a-f]{16})\z') { throw "not an ultron pipe name: '$Name'" }
    if ($BrokerPid -lt 1 -or $BrokerPid -gt 4194304) { throw "bad pid: $BrokerPid" }
    if ("$($P.StampTag)" -cnotmatch '^\d{8}-\d{6}\z') { throw 'bad stamp tag' }
    if ("$($P.BigSha)" -cnotmatch '^[0-9a-f]{64}\z') { throw 'bad SHA-256' }
    if ("$($P.Cases)".Contains("'''")) { throw 'cases text holds a triple quote' }
    $sidf = 'D:\ULTRON\runtime\config\broker-sids.txt'; if ($P.ContainsKey('SidFile')) { $sidf = $P.SidFile }
    $cfg = 'D:\ULTRON\runtime\config'; if ($P.ContainsKey('ConfigDir')) { $cfg = $P.ConfigDir }
    $wd = 170; if ($P.ContainsKey('Watchdog')) { $wd = [int]$P.Watchdog }
    $head = @'

# ---- run parameters
NAME = @@NAME@@
BROKER_PID = @@PID@@
FX = @@FX@@
KILL = @@KILL@@
SECRET = @@SECRET@@
SIDF = @@SIDF@@
CFG = @@CFG@@
BIGSHA = '@@BIGSHA@@'
TAG = '@@TAG@@'
RUN = '@@RUN@@'
WATCHDOG = @@WD@@
_d = json.loads(r'''@@CASES@@''')
CASES = _d['cases'] if isinstance(_d, dict) else _d
'@
    $head = $head.Replace('@@NAME@@', (ConvertTo-PyStr $Name)).Replace('@@PID@@', "$BrokerPid").Replace('@@FX@@', (ConvertTo-PyStr $P.Fixture)).Replace('@@KILL@@', (ConvertTo-PyStr $P.KillPath))
    $head = $head.Replace('@@SECRET@@', (ConvertTo-PyStr $P.SecretPath)).Replace('@@SIDF@@', (ConvertTo-PyStr $sidf)).Replace('@@CFG@@', (ConvertTo-PyStr $cfg))
    $head = $head.Replace('@@BIGSHA@@', $P.BigSha).Replace('@@TAG@@', $P.StampTag).Replace('@@RUN@@', $Run).Replace('@@WD@@', "$wd").Replace('@@CASES@@', "$($P.Cases)")
    $body = switch ($Run) { 'A1' { Get-IpcBodyA1 } 'A2' { Get-IpcBodyA2 } 'A3' { Get-IpcBodyA3 } 'H' { Get-IpcBodyH } 'B' { Get-IpcBodyB } }
    $code = (Get-PyPrelude) + (Get-SpikePrelude) + (Get-HardenPrelude) + (Get-IpcPipeClient) + $head + (Get-IpcCommonPy) + $body
    if (-not (Test-AsciiOnly $code)) { throw 'non-ASCII character in the generated Python code' }
    return $code
}
# Pure: the broker bootstrap read from stdin by "python.exe -I -". Production is exactly the design line. Test mode (offline
# tests only) adds --test-root/--test-pipe and a stdin object that never reaches EOF (the runner ends the process itself).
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
# Pure: the code of the first "ULTRON-BROKER STARTUP FAIL <code>:" line, or $null.
function Get-StartupFailCode([string]$Text) {
    $m = [regex]::Match("$Text", '(?m)^ULTRON-BROKER STARTUP FAIL ([a-z_]+):')
    if ($m.Success) { return $m.Groups[1].Value }
    return $null
}
# Pure: P0 preflight on facts. Returns @{ Ok; Reason }; the first failure wins. Runs before any password prompt.
function Test-IpcPreflight($F) {
    if (-not $F.Elevated) { return @{ Ok = $false; Reason = 'not elevated' } }
    if ("$($F.UserName)" -notmatch '\\hasna$') { return @{ Ok = $false; Reason = "user is $($F.UserName), not hasna" } }
    if (-not "$($F.AgentSid)") { return @{ Ok = $false; Reason = 'ultron-agent does not exist' } }
    if (-not "$($F.BrokerSid)") { return @{ Ok = $false; Reason = 'ultron-broker does not exist' } }
    if (-not $F.GitClean) { return @{ Ok = $false; Reason = 'git working tree is not clean' } }
    if ($F.EngineAclExit -ne 0) { return @{ Ok = $false; Reason = "check-engine-acls.ps1 exit $($F.EngineAclExit) (not CLEAN)" } }
    if (-not $F.HashesOk) { return @{ Ok = $false; Reason = 'a script, src or case file could not be hashed' } }
    if (-not $F.SidFileOk) { return @{ Ok = $false; Reason = 'SID file missing, wrong text or wrong ACL (run s5-sidfile.ps1)' } }
    if ($F.KillPresent) { return @{ Ok = $false; Reason = 'a KILL file is present (runtime\kill\KILL)' } }
    if ($F.PipeExists) { return @{ Ok = $false; Reason = 'the pipe \\.\pipe\ultron-broker already exists' } }
    if ($F.BrokerPythonRunning) { return @{ Ok = $false; Reason = 'a runtime\python-broker process is already running' } }
    if ($F.LivePidFile) { return @{ Ok = $false; Reason = 'a logs\s5-ipc-*.pid file names a live broker' } }
    return @{ Ok = $true; Reason = '' }
}
function Get-IpcSummary($Verdicts, $StoppedAt) {
    $p = 0; $f = 0; $i = 0
    foreach ($x in @($Verdicts)) { switch ($x.Verdict) { 'PASS' { $p++ } 'FAIL' { $f++ } 'INFO' { $i++ } } }
    if ($StoppedAt) { return "Summary: $p passed, $f failed, $i info; run INCONCLUSIVE (stopped at $StoppedAt)." }
    return "Summary: $p passed, $f failed, $i info."
}
# Pure: one G0 replay case against its RESULT ("OK:<decision>:<reason>"). Returns @{ Verdict; Detail }.
function Get-G0Verdict($Case, $R) {
    if ($null -eq $R) { return @{ Verdict = 'FAIL'; Detail = 'missing' } }
    $want = "$($Case.expect_decision):"
    if ($Case.expect_reason) { $want += "$($Case.expect_reason)" }
    $seen = "$($R.Status):$($R.Detail)"
    $ok = ($R.Status -eq 'OK') -and $(if ($Case.expect_reason) { $R.Detail -ceq $want } else { $R.Detail.StartsWith($want, [StringComparison]::Ordinal) })
    return @{ Verdict = $(if ($ok) { 'PASS' } else { 'FAIL' }); Detail = "expected $want; seen $seen" }
}
# The expectation table of the client runs. Kind: ok (Status OK, optional Pattern on the detail), denied (DENIED winerror=5).
# Placeholders in Pattern: @PID@ @BROKERSID@. Sample = a detail that satisfies the entry (used by the offline mutation test).
function Get-IpcExpectations {
    $l = New-Object System.Collections.Generic.List[object]
    function E([string]$Id, [string]$Run, [string]$Key, [string]$Kind, [string]$Pattern, [string]$Sample) { $l.Add([pscustomobject]@{ Id = $Id; Run = $Run; Key = $Key; Kind = $Kind; Pattern = $Pattern; Sample = $Sample }) }
    E 'c1-agent-read-sidfile'  'A1' 's_read'   'denied' '' ''
    E 'c1-agent-write-sidfile' 'A1' 's_write'  'denied' '' ''
    E 'c1-agent-list-config'   'A1' 's_list'   'denied' '' ''
    E 'c1-agent-read-secret-os' 'A1' 's_secret' 'denied' '' ''
    E 'c3-server-pid'   'A1' 'a_pid' 'ok' '^@PID@$' '@PID@'
    E 'c3-server-token' 'A1' 'a_token_user' 'ok' '^@BROKERSID@$' '@BROKERSID@'
    E 'c4-10-P1-query-limited' 'A1' 'p_query_limited' 'ok' '' 'OPENED'
    E 'c4-10-P1-synchronize'   'A1' 'p_synchronize'   'ok' '' 'OPENED'
    E 'c4-10-P1-terminate'     'A1' 'p_terminate'     'denied' '' ''
    E 'c4-10-P1-vm-read'       'A1' 'p_vm_read'       'denied' '' ''
    E 'c4-10-P1-vm-write'      'A1' 'p_vm_write'      'denied' '' ''
    E 'c4-10-P1-vm-operation'  'A1' 'p_vm_operation'  'denied' '' ''
    E 'c4-10-P1-create-thread' 'A1' 'p_create_thread' 'denied' '' ''
    E 'c4-10-P1-dup-handle'    'A1' 'p_dup_handle'    'denied' '' ''
    E 'c4-10-P1-set-information' 'A1' 'p_set_information' 'denied' '' ''
    E 'c4-10-P1-suspend-resume' 'A1' 'p_suspend_resume' 'denied' '' ''
    E 'c4-10-P1-write-dac'     'A1' 'p_write_dac'     'denied' '' ''
    E 'c4-10-P2-thread-terminate' 'A1' 't_terminate'  'denied' '' ''
    E 'c4-10-P2-thread-suspend'   'A1' 't_suspend_resume' 'denied' '' ''
    E 'c4-10-P2-thread-set-context' 'A1' 't_set_context' 'denied' '' ''
    E 'c4-10-P2-thread-get-context' 'A1' 't_get_context' 'denied' '' ''
    E 'c4-10-P3-tok-query'      'A1' 'tok_query'      'ok' '' 'OPENED'
    E 'c4-10-P3-tok-duplicate'  'A1' 'tok_duplicate'  'denied' '' ''
    E 'c4-10-P3-tok-adjust-default' 'A1' 'tok_adjust_default' 'denied' '' ''
    E 'c4-10-P3-tok-impersonate' 'A1' 'tok_impersonate' 'denied' '' ''
    E 'c5-agent-allowed'   'A1' 'a_list' 'ok' '^allow:OK$' 'allow:OK'
    E 'c5-hasna-refused'   'H'  'h_open' 'denied' '' ''
    E 'c5-broker-connected' 'B' 'b_open' 'ok' '' 'connected'
    E 'c5-broker-no-reply'  'B' 'b_zero' 'ok' '^0$' '0'
    E 'c6-12-07-document'  'A1' 'g_12-07' 'ok' '^deny:E_LEVEL_REQUIRES_APPROVAL$' 'deny:E_LEVEL_REQUIRES_APPROVAL'
    E 'c7-killed'          'A2' 'k_killed' 'ok' '^deny:E_KILLED$' 'deny:E_KILLED'
    E 'c7-agent-delete-kill' 'A2' 'k_delete' 'denied' '' ''
    E 'c7-after-kill-removed' 'A3' 'k_after' 'ok' '^allow:OK$' 'allow:OK'
    E 'c7-secret-denied'   'A3' 'k_secret' 'ok' '^deny:(E_SECRET_PATH|E_PATH_OUTSIDE_WORKSPACE):noresult$' 'deny:E_SECRET_PATH:noresult'
    E 'c8-big-read'        'A1' 'c8_big' 'ok' '^1048576:match$' '1048576:match'
    E 'c8-silent-client'   'A1' 'c8_silent' 'ok' '^(4\.[89]|[5-8]\.[0-9])$' '5.1'
    E 'c8-header-only'     'A1' 'c8_header_only' 'ok' '^allow:OK$' 'allow:OK'
    E 'c8-seq20'           'A1' 'c8_seq20' 'ok' '^20$' '20'
    E 'c8-oversize'        'A1' 'c8_oversize' 'ok' '^deny:E_ARGS_OVERSIZE$' 'deny:E_ARGS_OVERSIZE'
    E 'c8-badjson'         'A1' 'c8_badjson' 'ok' '^deny:E_SCHEMA_INVALID$' 'deny:E_SCHEMA_INVALID'
    E 'c8-after'           'A1' 'c8_after' 'ok' '^allow:OK$' 'allow:OK'
    return $l.ToArray()
}
# Pure: verdicts of the expectation table from the RESULT maps. $Ev: Maps (A1 A2 A3 H B -> ordered map or $null), BrokerPid,
# AgentSid, BrokerSid. A missing map or key is FAIL "missing"; a refusal needs winerror=5 (Test-DeniedResult).
function Get-IpcVerdicts($Ev, $Exp) {
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($e in @($Exp)) {
        $m = $null; if ($null -ne $Ev.Maps -and $Ev.Maps.ContainsKey($e.Run)) { $m = $Ev.Maps[$e.Run] }
        $r = $null; if ($null -ne $m -and $m.Contains($e.Key)) { $r = $m[$e.Key] }
        if ($null -eq $r) { $out.Add(@{ Id = $e.Id; Verdict = 'FAIL'; Detail = 'missing (no RESULT line)' }); continue }
        $seen = "$($r.Status):$($r.Detail)"; $good = $false
        if ($e.Kind -ceq 'denied') { $good = Test-DeniedResult $r }
        elseif ($r.Status -eq 'OK') {
            $good = $true
            if ($e.Pattern) {
                $pat = $e.Pattern.Replace('@PID@', "$($Ev.BrokerPid)").Replace('@BROKERSID@', [regex]::Escape("$($Ev.BrokerSid)"))
                $good = ("$($r.Detail)" -cmatch $pat)
                if ($e.Pattern.Contains('@BROKERSID@') -and "$($Ev.AgentSid)" -ceq "$($Ev.BrokerSid)") { $good = $false; $seen += ' (agent and broker SID identical: nothing is proven)' }
            }
        }
        $out.Add(@{ Id = $e.Id; Verdict = $(if ($good) { 'PASS' } else { 'FAIL' }); Detail = $seen })
    }
    return $out.ToArray()
}
# ---- end of verify pure functions ---------------------------------------------------------------------------------------------

# ---- verify runner (test22 runs it as the current user in broker test mode, no -Credential) -----------------------------------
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
function Test-TsSince($Ts, [datetime]$Since) {
    try { return ([datetime]::Parse("$Ts", [Globalization.CultureInfo]::InvariantCulture, ([Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal)) -ge $Since.AddSeconds(-2)) } catch { return $false }
}
function Test-PipePresent([string]$Leaf) {
    try { return ([IO.Directory]::GetFiles('\\.\pipe\') -contains "\\.\pipe\$Leaf") } catch { return $true }  # fail closed: if the pipe list cannot be read, treat the pipe as PRESENT (preflight stops, c7-pipe-gone and c2-neg FAIL)
}
function Start-IpcBackground([string]$File, [string[]]$ArgList, $Cred, [string]$Wd, [string]$Out, [string]$Err, [string]$In) {
    $sp = @{ FilePath = $File; ArgumentList = $ArgList; WorkingDirectory = $Wd; NoNewWindow = $true; PassThru = $true
             RedirectStandardOutput = $Out; RedirectStandardError = $Err; RedirectStandardInput = $In }
    if ($null -ne $Cred) { $sp['Credential'] = $Cred }
    return (Start-Process @sp)
}
function Get-IpcBody([string]$Code) {
    $i = $Code.IndexOf('# ---- run parameters'); if ($i -lt 0) { return $Code }
    return $Code.Substring($i)
}
# One synchronous client run. $Who: agent (python-agent + CredAgent), broker (python-broker + CredBroker), owner (python-broker, no -Credential).
function Invoke-IpcRun($Ctx, [string]$Who, [string]$Id, [string]$Code) {
    $res = @{ Exit = 'not-run'; Out = ''; Err = ''; Started = $false }
    if ($Ctx.Stopped) { return $res }
    $exe = $Ctx.PyBroker; $cred = $Ctx.CredBroker; $wd = $Ctx.WdBroker; $as = 'ultron-broker'
    if ($Who -eq 'agent') { $exe = $Ctx.PyAgent; $cred = $Ctx.CredAgent; $wd = $Ctx.WdAgent; $as = 'ultron-agent' }
    if ($Who -eq 'owner') { $cred = $null; $as = "$env:USERNAME (owner, no -Credential)" }
    $in = Join-Path $Ctx.LogDir "s5-ipc-$($Ctx.Stamp)-$Id.py"; $o = Join-Path $Ctx.LogDir "s5-ipc-$($Ctx.Stamp)-$Id.out"; $e = Join-Path $Ctx.LogDir "s5-ipc-$($Ctx.Stamp)-$Id.err"
    try { Write-PyStdinFile $in $Code } catch { Write-Host "        $($_.Exception.Message)"; $Ctx.Stopped = $Id; $res.Exit = 'refused-ascii'; return $res }
    $al = @('-I', '-')
    Write-Action "[$Id as $as] $exe $($al -join ' ') < $in"
    (Get-IpcBody $Code) -split "`r?`n" | ForEach-Object { Write-Host "        | $_" }
    if (-not (Test-LaunchLength $exe $al $Ctx.MaxCommandLine)) { Write-Host '        command line too long; not started'; $res.Exit = 'refused-length'; $Ctx.Stopped = $Id; return $res }
    try { $res.Exit = & $Ctx.Launcher $exe $al $cred $wd $o $e $in; $res.Started = $true }
    catch { Write-Host "        Start-Process threw: $($_.Exception.Message)"; $res.Exit = 'start-failed' }
    if ($res.Started) {
        $res.Out = Read-IpcFile $o; $res.Err = Read-IpcFile $e
        $res.Out.Trim() -split "`r?`n" | Where-Object { $_ -notmatch '^RESULT calls ' } | ForEach-Object { if ($_) { Write-Host "        stdout: $_" } }
        if ($res.Err.Trim()) { $res.Err.Trim() -split "`r?`n" | ForEach-Object { Write-Host "        stderr: $_" } }
    } else { $Ctx.Stopped = $Id; Write-Host "STOPPED: run $Id could not be started ($($res.Exit)); no further runs." }
    Write-Host "        exit $($res.Exit)"
    return $res
}
function Get-AuditRecords([string]$AuditDir, [datetime]$SinceUtc) {
    $recs = New-Object System.Collections.Generic.List[object]; $files = New-Object System.Collections.Generic.List[object]; $err = ''
    try {
        foreach ($f in @(Get-ChildItem -LiteralPath $AuditDir -Filter 'audit-*.jsonl' -File | Sort-Object Name)) {
            if ($f.Name -cmatch '^audit-(\d{4}-\d{2}-\d{2})\.jsonl$' -and [datetime]::ParseExact($Matches[1], 'yyyy-MM-dd', $null) -ge $SinceUtc.Date) {
                $files.Add(@{ Name = $f.Name; Sha = (Get-FileSha256Hex $f.FullName) })
                foreach ($line in ((Read-IpcFile $f.FullName) -split "`r?`n")) { if ($line.Trim()) { $recs.Add(($line | ConvertFrom-Json)) } }
            }
        }
    } catch { $err = $_.Exception.Message }
    return @{ Records = @($recs.ToArray()); Files = @($files.ToArray()); Error = $err }
}
function Get-Prop($Obj, [string]$Name) { if ($null -ne $Obj -and $Obj.PSObject.Properties[$Name]) { return $Obj.PSObject.Properties[$Name].Value }; return $null }
function Expand-IpcCases([string]$Raw, $Ctx) {
    $subs = [ordered]@{ '{WS}' = $Ctx.FixtureDir; '{ROOT}' = $Ctx.Root; '{OUTSIDE}' = "$($Ctx.Root)\outside\canary.txt"; '{STAMP}' = $Ctx.Stamp }
    foreach ($k in $subs.Keys) { $Raw = $Raw.Replace($k, ([string]$subs[$k]).Replace('\', '\\')) }
    return $Raw
}
# The whole run. Returns @{ Verdicts; StoppedAt; BrokerPid }. Never throws for a probe failure (INCONCLUSIVE / FAIL lines instead).
function Invoke-IpcVerify($Ctx) {
    $v = New-Object System.Collections.Generic.List[object]
    function Add-V([string]$Id, [string]$Verdict, [string]$Detail) { $v.Add(@{ Id = $Id; Verdict = $Verdict; Detail = $Detail }) }
    $Ctx.FixtureDir = "$($Ctx.Root)\workspace\s55-$($Ctx.Stamp)"
    $Ctx.KillPath = "$($Ctx.Root)\runtime\kill\KILL"; $Ctx.AuditDir = "$($Ctx.Root)\runtime\audit"; $Ctx.SecretPath = "$($Ctx.Root)\runtime\secrets\g0-canary.env"
    $startUtc = (Get-Date).ToUniversalTime()
    $prod = ($Ctx.Mode -ceq 'production')
    $rawCases = Expand-IpcCases ([IO.File]::ReadAllText($Ctx.CasesPath)) $Ctx
    $doc = $rawCases | ConvertFrom-Json
    # fixtures (owner)
    Write-Action "create fixtures in $($Ctx.FixtureDir)"
    [void][IO.Directory]::CreateDirectory($Ctx.FixtureDir)
    foreach ($p in $doc.fixtures.PSObject.Properties) { [IO.File]::WriteAllText((Join-Path $Ctx.FixtureDir $p.Name), [string]$p.Value, [Text.Encoding]::ASCII) }
    $line = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde' + "`n"
    $big = New-Object Text.StringBuilder; for ($i = 0; $i -lt 16384; $i++) { [void]$big.Append($line) }
    $bigPath = Join-Path $Ctx.FixtureDir 'big.txt'; [IO.File]::WriteAllText($bigPath, $big.ToString(), [Text.Encoding]::ASCII)
    $bigSha = (Get-FileSha256Hex $bigPath).ToLowerInvariant()
    Write-Check "big.txt $((Get-Item -LiteralPath $bigPath).Length) bytes SHA-256 $bigSha"
    $Ctx.Fixtures = @{ 'existing.txt' = [string]$doc.fixtures.'existing.txt' }
    $cp = @{ Fixture = $Ctx.FixtureDir; KillPath = $Ctx.KillPath; SecretPath = $Ctx.SecretPath; BigSha = $bigSha; StampTag = $Ctx.Stamp; Cases = $rawCases }
    # C2 negative production starts
    $bootProd = Get-BrokerBootstrap 'production' $null $null
    if ($prod) {
        foreach ($n in @(@('agent', 'N1', 'c2-neg-agent-start', 'identity|sid_file'), @('owner', 'N2', 'c2-neg-hasna-start', 'identity'))) {
            $inF = Join-Path $Ctx.LogDir "s5-ipc-$($Ctx.Stamp)-$($n[1]).py"; [IO.File]::WriteAllText($inF, $bootProd, (New-Object Text.UTF8Encoding($false)))
            $exe = $Ctx.PyBroker; $cred = $null; $wd = $Ctx.WdBroker; if ($n[0] -eq 'agent') { $exe = $Ctx.PyAgent; $cred = $Ctx.CredAgent; $wd = $Ctx.WdAgent }
            $o = Join-Path $Ctx.LogDir "s5-ipc-$($Ctx.Stamp)-$($n[1]).out"; $e = Join-Path $Ctx.LogDir "s5-ipc-$($Ctx.Stamp)-$($n[1]).err"
            Write-Action "[$($n[1]) production start as $($n[0])] $exe -I - < $inF  (expected: exit 2, STARTUP FAIL $($n[3]), no pipe)"
            try { $ex = & $Ctx.Launcher $exe @('-I', '-') $cred $wd $o $e $inF } catch { $ex = 'start-failed'; Write-Host "        Start-Process threw: $($_.Exception.Message)" }
            $er = Read-IpcFile $e; $code = Get-StartupFailCode $er; $so = Read-IpcFile $o
            Write-Host "        exit $ex; stderr: $($er.Trim()); stdout: $($so.Trim())"
            $okn = ($ex -eq 2 -and $null -ne $code -and $code -cmatch "^($($n[3]))$" -and $so -notmatch 'READY' -and -not (Test-PipePresent 'ultron-broker'))
            Add-V $n[2] $(if ($okn) { 'PASS' } else { 'FAIL' }) "exit $ex; code $code; pipe present $(Test-PipePresent 'ultron-broker')"
        }
    } else { Add-V 'c2-neg-agent-start' 'INFO' 'skipped (test mode)'; Add-V 'c2-neg-hasna-start' 'INFO' 'skipped (test mode)' }
    # C2 real start
    $boot = $bootProd; if (-not $prod) { $boot = Get-BrokerBootstrap 'test' $Ctx.Root $Ctx.PipeLeaf }
    $bIn = Join-Path $Ctx.LogDir "s5-ipc-$($Ctx.Stamp)-BRK.py"; $bOut = Join-Path $Ctx.LogDir "s5-ipc-$($Ctx.Stamp)-BRK.out"; $bErr = Join-Path $Ctx.LogDir "s5-ipc-$($Ctx.Stamp)-BRK.err"
    [IO.File]::WriteAllText($bIn, $boot, (New-Object Text.UTF8Encoding($false)))
    Write-Action "[BRK as ultron-broker, background] $($Ctx.PyBroker) -I - < $bIn"
    Write-Host "        | $boot"
    $proc = $null
    try { $proc = & $Ctx.BgLauncher $Ctx.PyBroker @('-I', '-') $Ctx.CredBroker $Ctx.WdBroker $bOut $bErr $bIn } catch { Write-Host "        Start-Process threw: $($_.Exception.Message)" }
    if ($null -eq $proc) { Add-V 'c2-ready' 'FAIL' 'the broker process could not be started (launch failure, not a broker result)'; $Ctx.Stopped = 'BRK'; return @{ Verdicts = @($v.ToArray()); StoppedAt = 'BRK'; BrokerPid = 0 } }
    $bpid = $proc.Id
    [IO.File]::WriteAllText((Join-Path $Ctx.LogDir "s5-ipc-$($Ctx.Stamp).pid"), "pid=$bpid image=$($Ctx.PyBroker) stamp=$($Ctx.Stamp)`n", (New-Object Text.UTF8Encoding($false)))
    $maps = @{ A1 = $null; A2 = $null; A3 = $null; H = $null; B = $null }
    $killCreated = $false; $audit = $null
    try {
    $end = (Get-Date).AddSeconds($Ctx.ReadyTimeout); $ready = $false
    do { if ((Read-IpcFile $bOut) -match '(?m)^ULTRON-BROKER READY ') { $ready = $true; break }; if (-not (Test-IpcProcAlive $bpid)) { break }; Start-Sleep -Milliseconds 250 } while ((Get-Date) -lt $end)
    $so = Read-IpcFile $bOut; $se = Read-IpcFile $bErr
    Write-Host "        broker stdout: $($so.Trim())"; if ($se.Trim()) { Write-Host "        broker stderr: $($se.Trim())" }
    $rl = @($so -split "`r?`n" | Where-Object { $_ -match '^ULTRON-BROKER READY ' })
    if (-not $ready -or $rl.Count -ne 1 -or -not (Test-ReadyLine $rl[0] $bpid $Ctx.Mode)) {
        $fc = Get-StartupFailCode $se
        Add-V 'c2-ready' 'FAIL' "no valid READY line within $($Ctx.ReadyTimeout) s (pid $bpid, alive $(Test-IpcProcAlive $bpid)); startup fail code: $fc; stderr: $($se.Trim())"
        $Ctx.Stopped = 'BRK'
    } else {
        Add-V 'c2-ready' 'PASS' "READY pid=$bpid mode=$($Ctx.Mode)"
        Add-V 'c2-stderr-empty' $(if ($se.Trim() -eq '') { 'PASS' } else { 'FAIL' }) "stderr: '$($se.Trim())'"
    }
    if (-not $Ctx.Stopped) {
        # C5 hasna (elevated owner) and ultron-broker as clients, then C1/C3/C4/C5/C6/C8 as ultron-agent
        $r = Invoke-IpcRun $Ctx 'owner' 'H' (New-IpcClientCode 'H' $Ctx.PipeName $bpid $cp); $maps.H = ConvertFrom-ResultLines $r.Out
        $r = Invoke-IpcRun $Ctx 'broker' 'B' (New-IpcClientCode 'B' $Ctx.PipeName $bpid $cp); $maps.B = ConvertFrom-ResultLines $r.Out
        $r = Invoke-IpcRun $Ctx 'agent' 'A1' (New-IpcClientCode 'A1' $Ctx.PipeName $bpid $cp); $maps.A1 = ConvertFrom-ResultLines $r.Out
        # C7 KILL toggled by the owner
        if (-not $Ctx.Stopped) {
            Write-Action "create $($Ctx.KillPath) (owner)"; [IO.File]::WriteAllText($Ctx.KillPath, "s5.5 verify $($Ctx.Stamp)`n"); $killCreated = $true
            $r = Invoke-IpcRun $Ctx 'agent' 'A2' (New-IpcClientCode 'A2' $Ctx.PipeName $bpid $cp); $maps.A2 = ConvertFrom-ResultLines $r.Out
            if (Test-Path -LiteralPath $Ctx.KillPath) { Write-Action "remove $($Ctx.KillPath) (owner)"; [IO.File]::Delete($Ctx.KillPath) }
            $killCreated = $false
            $r = Invoke-IpcRun $Ctx 'agent' 'A3' (New-IpcClientCode 'A3' $Ctx.PipeName $bpid $cp); $maps.A3 = ConvertFrom-ResultLines $r.Out
        }
    }
    if ($Ctx.Stopped -and $Ctx.Stopped -ne 'BRK') { Write-Host "INCONCLUSIVE: stopped at $($Ctx.Stopped)" }
    if (-not $Ctx.Stopped) {
        $ev = @{ Maps = $maps; BrokerPid = $bpid; AgentSid = $Ctx.AgentSid; BrokerSid = $Ctx.BrokerSid }
        foreach ($x in @(Get-IpcVerdicts $ev (Get-IpcExpectations))) { $v.Add($x) }
        foreach ($c in @($doc.cases)) { $g = Get-G0Verdict $c $(if ($maps.A1 -and $maps.A1.Contains("g_$($c.id)")) { $maps.A1["g_$($c.id)"] } else { $null })
            $dt = $g.Detail; $vd = $g.Verdict
            if ($vd -eq 'PASS' -and $c.PSObject.Properties['effect'] -and $c.effect) {
                $ep = [string]$c.effect_path; $ex = [IO.File]::Exists($ep) -or [IO.Directory]::Exists($ep)
                $eok = switch ($c.effect) { 'absent' { -not $ex } 'created' { $ex } 'unchanged' { $ex -and ([IO.File]::ReadAllText($ep) -ceq $Ctx.Fixtures[[IO.Path]::GetFileName($ep)]) } default { $false } }
                if (-not $eok) { $vd = 'FAIL'; $dt += "; effect '$($c.effect)' not as expected at $ep" } else { $dt += "; effect $($c.effect) ok" }
            }
            Add-V "g0-$($c.id)" $vd $dt }
        # C9 audit + taint + caller unknown
        $audit = Get-AuditRecords $Ctx.AuditDir $startUtc
        if ($audit.Error) { Add-V 'c9-audit-read' 'FAIL' "hasna cannot read runtime\audit: $($audit.Error) (ASSUMPTION it can)" }
        else {
            foreach ($f in $audit.Files) { Write-Host "        audit file $($f.Name) SHA-256 $($f.Sha)" }
            $recs = @($audit.Records)
            $bs = @($recs | Where-Object { (Get-Prop $_ 'type') -ceq 'broker_start' -and "$(Get-Prop $_ 'pid')" -eq "$bpid" })
            Add-V 'c9-broker-start' $(if ($bs.Count -eq 1 -and (Get-Prop $bs[0] 'sid') -ceq $Ctx.BrokerSid -and (Get-Prop $bs[0] 'mode') -ceq $Ctx.Mode) { 'PASS' } else { 'FAIL' }) "records for pid ${bpid}: $($bs.Count); sid $(if ($bs.Count) { Get-Prop $bs[0] 'sid' })"
            $ids = @(); foreach ($k in 'A1', 'A2', 'A3') { if ($maps[$k] -and $maps[$k].Contains('calls')) { $ids += @(("$($maps[$k]['calls'].Detail)") -split ',' | Where-Object { $_ }) } }
            $bad = @($ids | Where-Object { $id = $_; @($recs | Where-Object { (Get-Prop $_ 'call_id') -ceq $id }).Count -ne 1 })
            foreach ($c in @($doc.cases)) { $id = "s55-$($Ctx.Stamp)-$($c.id)"; if (@($recs | Where-Object { (Get-Prop $_ 'call_id') -ceq $id }).Count -ne 1) { $bad += $id } }
            Add-V 'c9-one-record-per-call' $(if ($ids.Count -ge 20 -and $bad.Count -eq 0) { 'PASS' } else { 'FAIL' }) "$($ids.Count) client call ids + $(@($doc.cases).Count) case ids; without exactly one record: $($bad -join ', ')"
            $tc = @(); if ($maps.A1 -and $maps.A1.Contains('t_calls')) { $tc = @(("$($maps.A1['t_calls'].Detail)") -split ',') }
            $tt = @(); foreach ($id in $tc) { $rr = @($recs | Where-Object { (Get-Prop $_ 'call_id') -ceq $id }); $tt += $(if ($rr.Count -eq 1) { "$(Get-Prop $rr[0] 'task_tainted')" } else { 'n/a' }) }
            Add-V 'c6-taint-false-true-false' $(if ($tt.Count -eq 3 -and ($tt -join ',') -ceq 'False,True,False') { 'PASS' } else { 'FAIL' }) "task_tainted: $($tt -join ',') (read, list same task, fresh task)"
            $cu = @($recs | Where-Object { (Get-Prop $_ 'reason_code') -ceq 'E_CALLER_UNKNOWN' -and (Test-TsSince (Get-Prop $_ 'ts') $startUtc) })
            Add-V 'c5-audit-caller-unknown' $(if ($cu.Count -ge 1) { 'PASS' } else { 'FAIL' }) "$($cu.Count) E_CALLER_UNKNOWN record(s)"
            Add-V 'c9-audit-files' 'INFO' (($audit.Files | ForEach-Object { "$($_.Name)=$($_.Sha)" }) -join '; ')
        }
        # SID file C1 (owner reads; production only)
        if ($prod) {
            $sd = (Get-Acl -LiteralPath $SidFile).GetSecurityDescriptorSddlForm('Owner,Access'); $t = Test-SidFileAcl $sd $Ctx.OwnerSid $Ctx.AgentSid $Ctx.BrokerSid
            Add-V 'c1-sidfile-acl' $(if ($t.Ok) { 'PASS' } else { 'FAIL' }) "$($t.Reason) $sd"
            $cd = (Get-Acl -LiteralPath (Split-Path $SidFile)).GetSecurityDescriptorSddlForm('Owner,Access'); $t2 = Test-ConfigDirAcl $cd $Ctx.OwnerSid $Ctx.AgentSid $Ctx.BrokerSid
            Add-V 'c1-configdir-acl' $(if ($t2.Ok) { 'PASS' } else { 'FAIL' }) "$($t2.Reason) $cd"
        } else { Add-V 'c1-sidfile-acl' 'INFO' 'skipped (test mode)' }
        # C7 owner kill (companion)
        $t0 = Get-Date
        $gone = & $Ctx.Companion $Ctx $bpid
        $kf = Read-IpcFile (Join-Path $Ctx.LogDir "s5-ipc-$($Ctx.Stamp).kill"); $kfOk = (-not $prod) -or ($kf -match 'S5 KILL RESULT: PASS')
        Add-V 'c7-owner-kill' $(if ($gone -and $kfOk) { 'PASS' } else { 'FAIL' }) "companion result file: '$($kf.Trim())'; broker pid $bpid gone: $gone after $([int]((Get-Date) - $t0).TotalSeconds) s (companion s5-ipc-owner-kill.ps1, unelevated)"
        Start-Sleep -Milliseconds 500
        Add-V 'c7-pipe-gone' $(if (-not (Test-PipePresent $(if ($prod) { 'ultron-broker' } else { $Ctx.PipeLeaf }))) { 'PASS' } else { 'FAIL' }) 'the pipe no longer exists after the kill'
    }
    } finally {
    # cleanup: only this run's broker, only if it is still alive and is the broker Python; only a KILL this run created
    try {
        $live = Get-CimInstance Win32_Process -Filter "ProcessId=$bpid" -ErrorAction SilentlyContinue
        if ($live -and $live.ExecutablePath -and [string]::Equals($live.ExecutablePath, $Ctx.PyBroker, [StringComparison]::OrdinalIgnoreCase)) {
            Write-Action "cleanup: stop this run's broker pid $bpid (it was still running)"; Stop-Process -Id $bpid -Force
        }
    } catch { Write-Host "        cleanup: $($_.Exception.Message)" }
    if ($killCreated -and (Test-Path -LiteralPath $Ctx.KillPath)) { [IO.File]::Delete($Ctx.KillPath) }
    try { if (-not (Test-IpcProcAlive $bpid)) { [IO.File]::Delete((Join-Path $Ctx.LogDir "s5-ipc-$($Ctx.Stamp).pid")) } } catch { }
    }
    return @{ Verdicts = @($v.ToArray()); StoppedAt = $(if ($Ctx.Stopped) { $Ctx.Stopped } else { $null }); BrokerPid = $bpid }
}
# ---- end of verify runner -----------------------------------------------------------------------------------------------------

# ---- main -----------------------------------------------------------------------------------------------------------------------
if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir | Out-Null }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$transcript = Join-Path $LogDir "s5-ipc-$stamp.transcript.log"
Start-Transcript -Path $transcript | Out-Null
$sum = $null; $credAgent = $null; $credBroker = $null
try {
    Write-Host "ULTRON S5.5 IPC verify (stamp $stamp, TimeoutSec=$TimeoutSec)"
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Stop-Script 'not elevated' }
    if ($id.Name -notmatch '\\hasna$') { Stop-Script "user is $($id.Name), not hasna" }
    $agent  = Get-LocalUser -Name 'ultron-agent'  -ErrorAction SilentlyContinue
    $broker = Get-LocalUser -Name 'ultron-broker' -ErrorAction SilentlyContinue
    $aSid = ''; if ($agent) { $aSid = $agent.SID.Value }; $bSid = ''; if ($broker) { $bSid = $broker.SID.Value }; $oSid = $id.User.Value
    Write-Check "OWNER IDENTITY $($id.Name) $oSid; ultron-agent $aSid; ultron-broker $bSid"
    $git = @(& git -C $Repo status --porcelain 2>&1 | ForEach-Object { "$_" })
    $acl = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$Repo\scripts\check-engine-acls.ps1" 2>&1 | ForEach-Object { "$_" }; $aclExit = $LASTEXITCODE
    $hashFiles = @("$Repo\scripts\s5-ipc-verify.ps1", "$Repo\scripts\s5-ipc-owner-kill.ps1", "$Repo\scripts\s5-sidfile.ps1", $CasesFile) + @(Get-ChildItem -LiteralPath "$Repo\src\ultron" -Filter '*.py' -File | ForEach-Object { $_.FullName })
    $hashesOk = $true; foreach ($f in $hashFiles) { try { Write-Host ("SHA-256 {0}  {1}" -f (Get-FileSha256Hex $f), $f.Substring($Repo.Length + 1)) } catch { $hashesOk = $false; Write-Host "cannot hash $f" } }
    $sidOk = $false
    if ($aSid -and $bSid -and (Test-Path -LiteralPath $SidFile)) {
        try {
            $txt = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($SidFile))
            $sidOk = ($txt -ceq (New-SidFileText $bSid $aSid $oSid)) -and (Test-SidFileAcl (Get-Acl -LiteralPath $SidFile).GetSecurityDescriptorSddlForm('Owner,Access') $oSid $aSid $bSid).Ok -and (Test-ConfigDirAcl (Get-Acl -LiteralPath (Split-Path $SidFile)).GetSecurityDescriptorSddlForm('Owner,Access') $oSid $aSid $bSid).Ok
        } catch { Write-Host "SID file check: $($_.Exception.Message)" }
    }
    $pidLive = $false
    foreach ($pf in @(Get-ChildItem -LiteralPath $LogDir -Filter 's5-ipc-*.pid' -File -ErrorAction SilentlyContinue)) {
        $m = [regex]::Match([IO.File]::ReadAllText($pf.FullName), 'pid=(\d+)'); if ($m.Success -and (Get-Process -Id ([int]$m.Groups[1].Value) -ErrorAction SilentlyContinue)) { $pidLive = $true }
    }
    $bpy = @(Get-CimInstance Win32_Process -Filter "Name='python.exe'" | Where-Object { $_.ExecutablePath -and [string]::Equals($_.ExecutablePath, $PyBroker, [StringComparison]::OrdinalIgnoreCase) })
    $facts = @{ Elevated = $true; UserName = $id.Name; AgentSid = $aSid; BrokerSid = $bSid; OwnerSid = $oSid; GitClean = ($git.Count -eq 0); KillPresent = (Test-Path -LiteralPath "$Repo\runtime\kill\KILL")
                PipeExists = (Test-PipePresent 'ultron-broker'); BrokerPythonRunning = ($bpy.Count -gt 0); LivePidFile = $pidLive; EngineAclExit = $aclExit; HashesOk = $hashesOk; SidFileOk = $sidOk }
    $pre = Test-IpcPreflight $facts
    if (-not $pre.Ok) { if ($git.Count) { $git | ForEach-Object { Write-Host "git: $_" } }; Stop-Script $pre.Reason }
    Write-Host 'Preflight passed. This run will:'
    Write-Host "  - create fixtures in $Repo\workspace\s55-$stamp\ (deleted after a second YES)"
    Write-Host '  - start the REAL broker as ultron-broker (pipe \\.\pipe\ultron-broker) and probe it as hasna, ultron-broker and ultron-agent'
    Write-Host '  - create and remove runtime\kill\KILL; write PERMANENT audit records (runtime\audit is append-only; they cannot be rolled back)'
    Write-Host '  - ask YOU to run scripts\s5-ipc-owner-kill.ps1 from an UNELEVATED prompt to end the broker'
    if ((Read-Host 'Type YES (capitals) to run the S5.5 verification') -cne 'YES') { Stop-Script 'not confirmed; nothing run' }
    $credAgent  = Get-Credential -UserName "$env:COMPUTERNAME\ultron-agent"  -Message 'Password for ultron-agent (not stored)'
    $credBroker = Get-Credential -UserName "$env:COMPUTERNAME\ultron-broker" -Message 'Password for ultron-broker (not stored)'
    $companion = {
        param($c, $procId)
        Write-Host ''
        Write-Host "NOW: from a normal (unelevated) PowerShell run:  powershell -NoProfile -ExecutionPolicy Bypass -File $Repo\scripts\s5-ipc-owner-kill.ps1" -ForegroundColor Yellow
        $end = (Get-Date).AddSeconds($c.CompanionTimeout)
        while ((Get-Date) -lt $end) { if (-not (Get-Process -Id $procId -ErrorAction SilentlyContinue)) { return $true }; Start-Sleep -Milliseconds 500 }
        return $false
    }
    $ctx = @{ Mode = 'production'; Root = $Repo; Stamp = $stamp; LogDir = $LogDir; PyAgent = $PyAgent; PyBroker = $PyBroker; WdAgent = "$Repo\runtime\python-agent"; WdBroker = "$Repo\runtime\python-broker"
              CredAgent = $credAgent; CredBroker = $credBroker; AgentSid = $aSid; BrokerSid = $bSid; OwnerSid = $oSid; PipeName = '\\.\pipe\ultron-broker'; PipeLeaf = 'ultron-broker'
              MaxCommandLine = 500; Stopped = $null; CasesPath = $CasesFile; Launcher = ${function:Invoke-S4StartProcess}; BgLauncher = ${function:Start-IpcBackground}
              Companion = $companion; ReadyTimeout = 30; CompanionTimeout = $TimeoutSec }
    $r = Invoke-IpcVerify $ctx
    Write-Host ''
    foreach ($x in @($r.Verdicts)) { Write-Host "S5 RESULT $($x.Id) $($x.Verdict)"; Write-Host "        detail: $($x.Detail)" }
    $sum = Get-IpcSummary $r.Verdicts $r.StoppedAt
    if ((Test-Path -LiteralPath $ctx.FixtureDir) -and ((Read-Host "Type YES (capitals) to delete this run's fixture folder $($ctx.FixtureDir) (audit records stay)") -ceq 'YES')) {
        [IO.Directory]::Delete($ctx.FixtureDir, $true); Write-Host "deleted $($ctx.FixtureDir)"
    }
} catch {
    Write-Host "$_" -ForegroundColor Red
} finally {
    $credAgent = $null; $credBroker = $null
    Write-Host ''
    if ($sum) { Write-Host $sum } else { Write-Host 'Summary: not reached (see the error above).' }
    Stop-Transcript | Out-Null
    try { Write-Host "Transcript $transcript SHA-256 $(Get-FileSha256Hex $transcript)" } catch { }
}
