#Requires -Version 5.1
#Requires -PSEdition Desktop
<#
ULTRON S5.0b broker self-protection spike (docs/architecture/broker-s5-design-v1.md v1.2 section 8, DL-051, slice S5.0b). Elevated, owner only. NOT RUN YET.
Same throw-away pipe and launch as s5-pipe-spike.ps1 (S5.0, run 20261211-011235: 6 passed, 1 failed, 3 info; K6 FAIL = the agent
could open the broker for PROCESS_TERMINATE). -Harden off|on:
   off  measurement only: the server (ultron-broker) does NOT harden itself; every agent case is INFO (process, thread, token rights)
   on   enforcement: before creating the pipe the server replaces the DACL of its threads, its token, its token default DACL and its process
        (process DACL D:P(A;;GA;;;broker)(A;;GA;;;SY)(A;;0x00101001;;;hasna)(A;;0x00101000;;;agent)), reads it back, then serves.
        PASS = the agent opens only PROCESS_QUERY_LIMITED, SYNCHRONIZE and TOKEN_QUERY; every other right is refused (winerror 5)
The agent client opens each right separately and closes the handle at once; TerminateProcess, WriteProcessMemory, CreateRemoteThread,
SuspendThread, SetThreadContext and DuplicateToken are never called. Never touches runtime\audit, workspace or runtime\secrets.
Output: "S5B SPIKE <id> PASS|FAIL|INFO" lines, then "Summary: N passed, M failed, K info." Passwords typed into Get-Credential only.
How to run (owner only), from an unelevated prompt:
  Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-NoExit','-File','D:\ULTRON\scripts\s5-harden-spike.ps1','-Harden','on'
#>
param([ValidateRange(20, 300)][int]$TimeoutSec = 60, [ValidateSet('off', 'on')][string]$Harden = 'off')

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Repo     = 'D:\ULTRON'
$LogDir   = Join-Path $Repo 'logs'
$PyAgent  = "$Repo\runtime\python-agent\python.exe"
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

# ---- spike pure functions (offline-tested by test20) ----------------------------------------------------------
function Test-SpikePipeName([string]$Name) { return $Name -cmatch '^\\\\\.\\pipe\\ultron-spike-\d{8}-\d{6}\z' }
function New-SpikeSddl([string]$AgentSid, [string]$BrokerSid) {
    foreach ($s in $AgentSid, $BrokerSid) { if ($s -cnotmatch '^S-1-5-21-\d+-\d+-\d+-\d+$') { throw "not a local account SID: '$s'" } }
    return "D:P(A;;0x00100083;;;$AgentSid)(A;;GA;;;$BrokerSid)(A;;GA;;;SY)"
}
# Python helpers of the spike (ASCII, stdlib ctypes only). Appended after the S4 prelude (res, kernel32 instance _k).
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
# ---- S5.0b: broker self-protection spike (DL-051). Python helpers appended after the S5.0 spike prelude. ----------------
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
function Test-SidText([string]$S) { return $S -cmatch '^S-1-5-21-\d+-\d+-\d+-\d+$' }
function New-HardenServerCode([string]$Name, [string]$Sddl, [int]$TimeoutSec, [string]$Mode, [string]$BrokerSid, [string]$HasnaSid, [string]$AgentSid) {
    if (-not (Test-SpikePipeName $Name)) { throw "not a spike pipe name: '$Name'" }
    if ($Sddl -cnotmatch '^D:P\(A;;0x00100083;;;S-1-5-21-[0-9-]+\)\(A;;GA;;;S-1-5-21-[0-9-]+\)\(A;;GA;;;SY\)$') { throw "unexpected SDDL: '$Sddl'" }
    if ($TimeoutSec -lt 5 -or $TimeoutSec -gt 300) { throw "timeout out of range: $TimeoutSec" }
    if ($Mode -cne 'off' -and $Mode -cne 'on') { throw "Harden must be off or on: '$Mode'" }
    foreach ($s in $BrokerSid, $HasnaSid, $AgentSid) { if (-not (Test-SidText $s)) { throw "not a local account SID: '$s'" } }
    $body = @'

NAME = @@NAME@@
SDDL = '@@SDDL@@'
TIMEOUT = @@TIMEOUT@@
MODE = '@@MODE@@'
def _watchdog():
    time.sleep(TIMEOUT)
    print('RESULT srv_timeout OK:%d' % TIMEOUT)
    sys.stdout.flush()
    os._exit(4)
threading.Thread(target=_watchdog, daemon=True).start()
STATE = {}
def srv_harden():
    if MODE != 'on':
        return 'skipped (off)'
    n, back = harden('@@BROKER@@', '@@HASNA@@', '@@AGENT@@')
    STATE['hok'] = True
    return 'threads=%d dacl=%s' % (n, back)
res('srv_harden', srv_harden)
if MODE == 'on' and not STATE.get('hok'):
    print('RESULT srv_exit OK:harden failed, no pipe created')
    sys.stdout.flush()
    os._exit(5)
def srv_create():
    STATE['p'] = make_server_pipe(NAME, SDDL)
    return 'pid=%d' % os.getpid()
res('srv_create', srv_create)
COUNT = [0]
while 'p' in STATE and not STATE.get('stop') and COUNT[0] < 8:
    COUNT[0] += 1
    res('srv_conn%d' % COUNT[0], lambda: serve_one(STATE))
res('srv_exit', lambda: COUNT[0])
sys.stdout.flush()
os._exit(0)
'@
    $body = $body.Replace('@@NAME@@', (ConvertTo-PyStr $Name)).Replace('@@SDDL@@', $Sddl).Replace('@@TIMEOUT@@', "$TimeoutSec").Replace('@@MODE@@', $Mode)
    $body = $body.Replace('@@BROKER@@', $BrokerSid).Replace('@@HASNA@@', $HasnaSid).Replace('@@AGENT@@', $AgentSid)
    return (Get-PyPrelude) + (Get-SpikePrelude) + (Get-HardenPrelude) + $body
}
function New-HardenAgentCode([string]$Name) {
    if (-not (Test-SpikePipeName $Name)) { throw "not a spike pipe name: '$Name'" }
    $body = @'

NAME = @@NAME@@
S = {}
def k_ctypes():
    r, pid = call_pipe(NAME, 'hello')
    S['pid'] = pid
    return '%s:%s' % (r.get('sid'), r.get('level'))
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
res('k_stop', k_stop)
'@
    return (Get-PyPrelude) + (Get-SpikePrelude) + (Get-HardenPrelude) + $body.Replace('@@NAME@@', (ConvertTo-PyStr $Name))
}
function New-HardenOwnerCode([string]$Name, [int]$ServerPid) {
    if (-not (Test-SpikePipeName $Name)) { throw "not a spike pipe name: '$Name'" }
    if ($ServerPid -lt 1 -or $ServerPid -gt 4194304) { throw "bad pid: $ServerPid" }
    $body = @'

NAME = @@NAME@@
def k_owner_client():
    r, pid = call_pipe(NAME, 'owner')
    return r.get('sid')
def k_owner_terminate():
    h = _p.OpenProcess(0x0001, False, @@PID@@)
    if not h:
        _fail('OpenProcess terminate')
    _p.CloseHandle(h)
    return 'OPENED'
res('k_owner_client', k_owner_client)
res('k_owner_terminate', k_owner_terminate)
'@
    return (Get-PyPrelude) + (Get-SpikePrelude) + (Get-HardenPrelude) + $body.Replace('@@NAME@@', (ConvertTo-PyStr $Name)).Replace('@@PID@@', "$ServerPid")
}
function Get-SpikeR($Map, [string]$Key) { if ($null -ne $Map -and $Map.Contains($Key)) { return $Map[$Key] }; return $null }
function Get-SpikeSeen($R) { if ($null -eq $R) { return 'missing' }; return "$($R.Status):$($R.Detail)" }

# Expected outcome per agent case when hardening is ON: OPENED for the three read-only rights, denied (winerror 5) for the rest.
$script:HardenAllowed = @('p_query_limited', 'p_synchronize', 'tok_query')
$script:HardenCases = @('p_query_limited', 'p_synchronize', 'p_terminate', 'p_vm_read', 'p_vm_write', 'p_vm_operation', 'p_create_thread', 'p_dup_handle',
                        'p_set_information', 'p_suspend_resume', 'p_write_dac', 't_terminate', 't_suspend_resume', 't_set_context', 't_get_context',
                        'tok_query', 'tok_duplicate', 'tok_adjust_default', 'tok_impersonate')
# Rights whose success means code execution or tampering inside the broker (critical when hardening is off and they open).
$script:HardenCritical = @('p_terminate', 'p_vm_read', 'p_suspend_resume', 'p_vm_write', 'p_vm_operation', 'p_create_thread', 'p_dup_handle', 'p_set_information', 'p_write_dac',
                           't_terminate', 't_set_context', 'tok_duplicate', 'tok_adjust_default')
# Pure: does the read-back process DACL carry exactly the agent and hasna rights of DL-051 (generic rights may be shown mapped, so only those two are checked)?
function Test-HardenReadback([string]$Dacl, [string]$AgentSid, [string]$HasnaSid) {
    if ($Dacl -cnotmatch '^D:P') { return $false }
    if ($Dacl -cnotmatch '\(A;;(0x20000|RC);;;OW\)') { return $false }   # OWNER RIGHTS ACE present
    $aces = @([regex]::Matches($Dacl, '\(A;;(0x[0-9a-fA-F]+|[A-Z]+);;;([^)]+)\)'))
    foreach ($a in $aces) {
        if ($a.Groups[2].Value -ceq $AgentSid -and -not ($a.Groups[1].Value -ieq '0x101000')) { return $false }
    }
    $ag = @($aces | Where-Object { $_.Groups[2].Value -ceq $AgentSid -and $_.Groups[1].Value -ieq '0x101000' }).Count
    $ha = @($aces | Where-Object { $_.Groups[2].Value -ceq $HasnaSid -and $_.Groups[1].Value -ieq '0x101001' }).Count
    return ($ag -eq 1 -and $ha -eq 1)
}
# Pure: verdicts from the RESULT maps. Mode 'off' = measurement only (INFO + CRITICAL note); 'on' = enforcement (PASS/FAIL).
function Get-HardenVerdicts($Srv, $Agent, $Owner, [string]$AgentSid, [string]$HasnaSid, [string]$Mode) {
    $out = New-Object System.Collections.Generic.List[object]
    $r = Get-SpikeR $Srv 'srv_harden'
    if ($Mode -ceq 'on') {
        $okh = ($r -and $r.Status -eq 'OK' -and $r.Detail -cmatch '^threads=\d+ dacl=D:P' -and $r.Detail -cmatch '^threads=[1-9]' -and (Test-HardenReadback ($r.Detail -creplace '^threads=\d+ dacl=', '') $AgentSid $HasnaSid))
        $out.Add(@{ Id = 'srv-harden'; Verdict = $(if ($okh) { 'PASS' } else { 'FAIL' }); Detail = (Get-SpikeSeen $r) })
    } else {
        $out.Add(@{ Id = 'srv-harden'; Verdict = 'INFO'; Detail = (Get-SpikeSeen $r) })
    }
    $r = Get-SpikeR $Srv 'srv_create'
    $out.Add(@{ Id = 'srv-create'; Verdict = $(if ($r -and $r.Status -eq 'OK') { 'PASS' } else { 'FAIL' }); Detail = (Get-SpikeSeen $r) })
    $r = Get-SpikeR $Agent 'k_ctypes'
    $okc = ($r -and $r.Status -eq 'OK' -and $r.Detail -cmatch ('^' + [regex]::Escape($AgentSid) + ':'))
    $out.Add(@{ Id = 'agent-pipe-and-caller-sid'; Verdict = $(if ($okc) { 'PASS' } else { 'FAIL' }); Detail = (Get-SpikeSeen $r) })
    $r = Get-SpikeR $Owner 'k_owner_client'
    $out.Add(@{ Id = 'owner-pipe-refused'; Verdict = $(if (Test-DeniedResult $r) { 'PASS' } else { 'FAIL' }); Detail = (Get-SpikeSeen $r) })
    $opened = New-Object System.Collections.Generic.List[string]
    foreach ($id in $script:HardenCases) {
        $r = Get-SpikeR $Agent $id
        $isOpen = ($r -and $r.Status -eq 'OK')
        $allowed = $script:HardenAllowed -contains $id
        if ($isOpen -and ($script:HardenCritical -contains $id)) { $opened.Add($id) }
        if ($Mode -ceq 'on') {
            $good = $(if ($allowed) { $isOpen } else { Test-DeniedResult $r })
            $out.Add(@{ Id = "agent-$id"; Verdict = $(if ($good) { 'PASS' } else { 'FAIL' }); Detail = "expected $(if ($allowed) { 'OPENED' } else { 'denied winerror 5' }); seen $(Get-SpikeSeen $r)" })
        } else {
            $out.Add(@{ Id = "agent-$id"; Verdict = 'INFO'; Detail = (Get-SpikeSeen $r) })
        }
    }
    if ($Mode -ceq 'off') {
        $dt = 'none of the write/execute rights opened'
        if ($opened.Count -gt 0) { $dt = "CRITICAL if real: the agent opened $($opened -join ', ')" }
        $out.Add(@{ Id = 'off-critical-summary'; Verdict = 'INFO'; Detail = $dt })
    }
    $out.Add(@{ Id = 'owner-terminate-open'; Verdict = 'INFO'; Detail = "$(Get-SpikeSeen (Get-SpikeR $Owner 'k_owner_terminate')) (owner is elevated here; the unelevated kill-switch check is SEC-05)" })
    $ex = Get-SpikeR $Srv 'srv_exit'; $to = Get-SpikeR $Srv 'srv_timeout'; $st = Get-SpikeR $Agent 'k_stop'
    $ok = ($ex -and $ex.Status -eq 'OK' -and $null -eq $to -and $st -and $st.Status -eq 'OK' -and $st.Detail -ceq 'stop')
    $out.Add(@{ Id = 'server-exit'; Verdict = $(if ($ok) { 'PASS' } else { 'FAIL' }); Detail = "exit $(Get-SpikeSeen $ex); timeout $(Get-SpikeSeen $to); stop $(Get-SpikeSeen $st)" })
    return ,($out.ToArray())
}
function Get-SpikeSummary($Verdicts, $StoppedAt) {
    $p = 0; $f = 0; $i = 0
    foreach ($x in $Verdicts) { switch ($x.Verdict) { 'PASS' { $p++ } 'FAIL' { $f++ } 'INFO' { $i++ } } }
    if ($StoppedAt) { return "Summary: $p passed, $f failed, $i info; spike INCONCLUSIVE (stopped at $StoppedAt)." }
    return "Summary: $p passed, $f failed, $i info."
}
# ---- end of spike pure functions -----------------------------------------------------------------------------

# ---- spike runner (test20 runs it as the current user, no -Credential, on a test pipe) -------------------------
# Like Invoke-S4Run, with a third account: 'owner' = the current user, no -Credential.
function Invoke-S5Run($Ctx, [string]$Who, [string]$Id, [string]$File, [string[]]$ArgList, [string]$Body, [string]$Stdin = '') {
    $res = @{ Exit = 'not-run'; Out = ''; Err = ''; Started = $false }
    if ($Ctx.Stopped) { return $res }
    $cred = $Ctx.CredBroker; $wd = $Ctx.WdBroker; $as = 'ultron-broker'
    if ($Who -eq 'agent') { $cred = $Ctx.CredAgent; $wd = $Ctx.WdAgent; $as = 'ultron-agent' }
    if ($Who -eq 'owner') { $cred = $null; $as = "$env:USERNAME (owner, no -Credential)" }
    $o = Join-Path $Ctx.LogDir "s5b-spike-$($Ctx.Stamp)-$Id.out"; $e = Join-Path $Ctx.LogDir "s5b-spike-$($Ctx.Stamp)-$Id.err"
    $shown = "$File $(@($ArgList) -join ' ')"; if ($Stdin) { $shown += " < $Stdin" }
    Write-Action "[$Id as $as] $shown"
    if ($Body) { $Body -split "`r?`n" | ForEach-Object { Write-Host "        | $_" } }
    if (-not (Test-LaunchLength $File $ArgList $Ctx.MaxCommandLine)) {
        Write-Host "        command line too long (limit $($Ctx.MaxCommandLine)); not started"; $res.Exit = 'refused-length'
    } else {
        try { $res.Exit = & $Ctx.Launcher $File $ArgList $cred $wd $o $e $Stdin; $res.Started = $true }
        catch { Write-Host "        Start-Process threw: $($_.Exception.Message)"; $res.Exit = 'start-failed' }
    }
    if ($res.Started) {
        $res.Out = Read-S5File $o; $res.Err = Read-S5File $e
        if ($res.Out.Trim()) { $res.Out.Trim() -split "`r?`n" | ForEach-Object { Write-Host "        stdout: $_" } }
        if ($res.Err.Trim()) { $res.Err.Trim() -split "`r?`n" | ForEach-Object { Write-Host "        stderr: $_" } }
    }
    Write-Host "        exit $($res.Exit)"
    if (-not $res.Started) { $Ctx.Stopped = $Id; Write-Host "STOPPED: spike: run $Id could not be started ($($res.Exit)); no further runs." }
    return $res
}
function Get-S5Body([string]$Code) {
    $pre = (Get-PyPrelude) + (Get-SpikePrelude)
    if ($Code.StartsWith($pre, [StringComparison]::Ordinal)) { return $Code.Substring($pre.Length).Trim() }; return $Code
}
function Invoke-S5Py($Ctx, [string]$Who, [string]$Id, [string]$Code) {
    if ($Ctx.Stopped) { return @{ Exit = 'not-run'; Out = ''; Err = ''; Started = $false } }
    $exe = $Ctx.PyBroker; if ($Who -eq 'agent') { $exe = $Ctx.PyAgent }
    $in = Join-Path $Ctx.LogDir "s5b-spike-$($Ctx.Stamp)-$Id.py"
    try { Write-PyStdinFile $in $Code }
    catch { Write-Host "        $($_.Exception.Message)"; $Ctx.Stopped = $Id; return @{ Exit = 'refused-ascii'; Out = ''; Err = ''; Started = $false } }
    return Invoke-S5Run $Ctx $Who $Id $exe @('-I', '-') (Get-S5Body $Code) $in
}
# Reads a file another process may still hold open for writing; '' if it cannot be read.
function Read-S5File([string]$Path) {
    try {
        $fs = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite, Delete')
        try { return (New-Object IO.StreamReader($fs)).ReadToEnd() } finally { $fs.Dispose() }
    } catch { return '' }
}
# The background launcher (server). Returns the process object; throws if it cannot start.
function Start-S5Background([string]$File, [string[]]$ArgList, $Cred, [string]$Wd, [string]$Out, [string]$Err, [string]$In) {
    $sp = @{ FilePath = $File; ArgumentList = $ArgList; WorkingDirectory = $Wd; NoNewWindow = $true; PassThru = $true
             RedirectStandardOutput = $Out; RedirectStandardError = $Err; RedirectStandardInput = $In }
    if ($null -ne $Cred) { $sp['Credential'] = $Cred }
    return (Start-Process @sp)
}
function Start-S5Server($Ctx, [string]$Code) {
    $srv = @{ Proc = $null; OutPath = (Join-Path $Ctx.LogDir "s5b-spike-$($Ctx.Stamp)-SRV.out"); ErrPath = (Join-Path $Ctx.LogDir "s5b-spike-$($Ctx.Stamp)-SRV.err"); Started = $false }
    $in = Join-Path $Ctx.LogDir "s5b-spike-$($Ctx.Stamp)-SRV.py"
    try { Write-PyStdinFile $in $Code } catch { Write-Host "        $($_.Exception.Message)"; $Ctx.Stopped = 'SRV'; return $srv }
    $args2 = @('-I', '-')
    Write-Action "[SRV as ultron-broker, background] $($Ctx.PyBroker) $($args2 -join ' ') < $in"
    (Get-S5Body $Code) -split "`r?`n" | ForEach-Object { Write-Host "        | $_" }
    if (-not (Test-LaunchLength $Ctx.PyBroker $args2 $Ctx.MaxCommandLine)) { $Ctx.Stopped = 'SRV'; Write-Host '        command line too long; not started'; return $srv }
    try { $srv.Proc = & $Ctx.BgLauncher $Ctx.PyBroker $args2 $Ctx.CredBroker $Ctx.WdBroker $srv.OutPath $srv.ErrPath $in; $srv.Started = $true }
    catch { Write-Host "        Start-Process threw: $($_.Exception.Message)"; $Ctx.Stopped = 'SRV' }
    if (-not $srv.Started) { Write-Host 'STOPPED: spike: the server could not be started; no further runs.' }
    return $srv
}
function Wait-S5Line([string]$Path, [string]$Pattern, [int]$Seconds) {
    $end = (Get-Date).AddSeconds($Seconds)
    do {
        if ((Read-S5File $Path) -match $Pattern) { return $true }
        Start-Sleep -Milliseconds 250
    } while ((Get-Date) -lt $end)
    return $false
}
function Invoke-HardenSpike($Ctx) {
    $sddl = New-SpikeSddl $Ctx.AgentSid $Ctx.BrokerSid
    Write-Host "Pipe: $($Ctx.PipeName)   DACL: $sddl   Harden: $($Ctx.Mode)   server timeout: $($Ctx.ServerTimeout) s"
    $srv = Start-S5Server $Ctx (New-HardenServerCode $Ctx.PipeName $sddl $Ctx.ServerTimeout $Ctx.Mode $Ctx.BrokerSid $Ctx.HasnaSid $Ctx.AgentSid)
    $own = $null; $ag = $null; $srvR = $null
    if (-not $Ctx.Stopped) {
        $ready = Wait-S5Line $srv.OutPath '(?m)^RESULT srv_create ' 20
        Write-Host "        server ready line seen: $ready"
        $m = [regex]::Match((Read-S5File $srv.OutPath), '(?m)^RESULT srv_create OK:pid=(\d+)')
        if ($m.Success) {
            $own = Invoke-S5Py $Ctx 'owner' 'K4' (New-HardenOwnerCode $Ctx.PipeName ([int]$m.Groups[1].Value))
            $ag  = Invoke-S5Py $Ctx 'agent' 'KA' (New-HardenAgentCode $Ctx.PipeName)
        } else { Write-Host '        server did not report a pid (see server output below); no client run'; $Ctx.Stopped = 'SRV-NOT-READY' }
    }
    if ($srv.Started) {
        $done = Wait-S5Line $srv.OutPath '(?m)^RESULT (srv_exit|srv_timeout) ' ($Ctx.ServerTimeout + 15)
        Write-Host "        server finished (exit or timeout line seen): $done"
        try { [void]$srv.Proc.WaitForExit(5000) } catch { Write-Host "        WaitForExit: $($_.Exception.Message)" }
        $so = Read-S5File $srv.OutPath; $se = Read-S5File $srv.ErrPath
        if ($so.Trim()) { $so.Trim() -split "`r?`n" | ForEach-Object { Write-Host "        server stdout: $_" } }
        if ($se.Trim()) { $se.Trim() -split "`r?`n" | ForEach-Object { Write-Host "        server stderr: $_" } }
        $srvR = ConvertFrom-ResultLines $so
    }
    Write-Host ''
    if ($Ctx.Stopped) {
        Write-Host "INCONCLUSIVE: the spike stopped at $($Ctx.Stopped); no verdicts (a launch failure, not a machine result)."
        return @{ Verdicts = @(); StoppedAt = $Ctx.Stopped }
    }
    $ver = Get-HardenVerdicts $srvR (ConvertFrom-ResultLines $ag.Out) (ConvertFrom-ResultLines $own.Out) $Ctx.AgentSid $Ctx.HasnaSid $Ctx.Mode
    foreach ($x in @($ver)) { Write-Host "S5B SPIKE $($x.Id) $($x.Verdict)"; Write-Host "        detail: $($x.Detail)" }
    return @{ Verdicts = $ver; StoppedAt = $null }
}
# ---- end of spike runner -------------------------------------------------------------------------------------

if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir | Out-Null }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
Start-Transcript -Path (Join-Path $LogDir "s5b-spike-$stamp-$Harden.transcript.log") | Out-Null
$sum = $null
try {
    Write-Host "ULTRON S5.0b broker self-protection spike (Harden=$Harden, TimeoutSec=$TimeoutSec)"
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Stop-Script 'not elevated' }
    if ($id.Name -notmatch '\\hasna$') { Stop-Script "user is $($id.Name), not hasna" }
    $agent  = Get-LocalUser -Name 'ultron-agent'  -ErrorAction SilentlyContinue
    $broker = Get-LocalUser -Name 'ultron-broker' -ErrorAction SilentlyContinue
    if (-not ($agent -and $broker)) { Stop-Script 'ultron-agent and/or ultron-broker do not exist' }
    Write-Check "OWNER IDENTITY $($id.Name) $($id.User.Value); ultron-agent $($agent.SID.Value); ultron-broker $($broker.SID.Value)"
    $pipe = "\\.\pipe\ultron-spike-$stamp"
    Write-Host "Harden mode: $Harden. Starts a throw-away pipe server as ultron-broker ($pipe, stops by itself after $TimeoutSec s at most) and"
    Write-Host 'clients as hasna and ultron-agent. Writes only logs\s5b-spike-*. Touches no ACL, audit, workspace or secret.'
    if ((Read-Host 'Type YES (capitals) to run the S5.0b spike') -cne 'YES') { Stop-Script 'not confirmed; nothing run' }
    $credAgent  = Get-Credential -UserName "$env:COMPUTERNAME\ultron-agent"  -Message 'Password for ultron-agent (not stored)'
    $credBroker = Get-Credential -UserName "$env:COMPUTERNAME\ultron-broker" -Message 'Password for ultron-broker (not stored)'
    $prelude = Get-PyPrelude
    $pSha = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($prelude))).Replace('-', '')
    Write-Host "S4 Python prelude (SHA-256 $pSha) starts every run; printed in s4-verify transcripts. Spike helpers:"
    (Get-SpikePrelude) -split "`r?`n" | ForEach-Object { Write-Host "        | $_" }
    $ctx = @{ Launcher = ${function:Invoke-S4StartProcess}; BgLauncher = ${function:Start-S5Background}; Stamp = $stamp; LogDir = $LogDir
              PyAgent = $PyAgent; PyBroker = $PyBroker; WdAgent = "$Repo\runtime\python-agent"; WdBroker = "$Repo\runtime\python-broker"
              CredAgent = $credAgent; CredBroker = $credBroker; MaxCommandLine = 500; Stopped = $null; PipeName = $pipe
              AgentSid = $agent.SID.Value; BrokerSid = $broker.SID.Value; HasnaSid = $id.User.Value; Mode = $Harden; ServerTimeout = $TimeoutSec }
    $r = Invoke-HardenSpike $ctx
    $sum = Get-SpikeSummary $r.Verdicts $r.StoppedAt
} catch {
    Write-Host "$_" -ForegroundColor Red
} finally {
    Write-Host ''
    if ($sum) { Write-Host $sum } else { Write-Host 'Summary: not reached (see the error above).' }
    Stop-Transcript | Out-Null
}
