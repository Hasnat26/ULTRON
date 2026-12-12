#Requires -Version 5.1
#Requires -PSEdition Desktop
<#
ULTRON S5.6 batch-logon VERIFY (docs/architecture/broker-s56-batch-design-v1.md). Owner-run, ELEVATED, real accounts. Written 2026-12-11, NOT RUN.
Proves, on this machine, that the REAL production broker starts and serves when the scheduled task \ULTRON\Broker (created by s56-batch-apply.ps1) is started, i.e. under a batch logon
(or whatever logon the task really produces: the verdicts below are read from the OS, never assumed), with audit_chain on.
Does this (cases S56-V01 .. V16; every case prints "S56 RESULT <id> PASS|FAIL|INFO|INCONCLUSIVE" and a detail line):
   V01 task definition and task security descriptor read back through COM (exact XML, SD only hasna/Administrators/SYSTEM)
   V02 Start-ScheduledTask; exactly ONE new runtime\python-broker process appears and the task runs; V03 the pipe appears; V04 one broker_start audit record of that pid:
       mode production, audit_chain "on", sid = the ultron-broker SID
   V05-V11 as ultron-agent (python-agent, desired-access ctypes client, the S5.5 pattern): pipe server pid = that pid; the process token user = ultron-broker; V06 the process token groups prove
       BATCH (S-1-5-3 present, INTERACTIVE S-1-5-4 absent, the LSA logon type of its logon session (LsaGetLogonSessionData of the AuthenticationId in its process token, read by the owner probe L) is 4 = batch, its logon SID differs from the logon SIDs read from your own TokenGroups; CONSOLE LOGON S-1-2-1 is only INFO); V07 INFO that logon type;
       V08 the DL-051 hardening holds under this logon (only QUERY_LIMITED, SYNCHRONIZE, TOKEN_QUERY open); V09 one read-only fs.list through the pipe is allowed; V10 exactly one audit record
       for that call; V11 hasna (no -Credential) is refused by the pipe
   V12 batch right (derived from V02 and V06; no secedit); V13 as ultron-agent: schtasks /query /run /end /change /delete on \ULTRON\Broker must ALL fail; as ultron-broker /change and /delete must fail (broker /query and /run are ACCEPTED, recorded as INFO:
       Task Scheduler gives the task principal a read ACE, DL-080); the broker process must survive and V01 must still hold
   V14 this script creates runtime\kill\KILL: fs.list must give deny E_KILLED and the agent cannot delete KILL; the script deletes exactly that file again
   V15 you end the broker from an UNELEVATED prompt with scripts\s5-ipc-owner-kill.ps1 -PidFile <file> (this script never kills a process); V15b after that (only if the broker is gone), schtasks /run as ultron-broker must FAIL and no process owned by
       ultron-broker may remain (kill.ps1 owner enumeration; any leftover = FAIL with its pid and image); V13b the broker's own /end, run LAST (INFO, FAIL if a broker-owned process remains); V16 INFO SHA-256 of the audit file(s)
Effects: ONE start of the real broker via the task; PERMANENT audit records (runtime\audit is append-only: broker_start, one fs.list, kill-state calls); the KILL file is created and deleted; probe
files logs\s56-batch-*. If a V13 call were ever allowed it could disable or delete the task (then run s56-batch-apply.ps1 again). INCONCLUSIVE never counts as a pass.
Needs: elevated, git clean, task present and Ready (s56-batch-apply.ps1), runtime\state, SID file, no KILL flag, no broker python, no pipe.
How to run (owner only), from an unelevated prompt:
  Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-NoExit','-File','D:\ULTRON\scripts\s56-batch-verify.ps1'
#>
param([ValidateRange(5, 120)][int]$ReadyTimeout = 30, [ValidateRange(10, 1800)][int]$KillWaitSec = 600)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Repo      = 'D:\ULTRON'
$LogDir    = Join-Path $Repo 'logs'
$PyAgent   = "$Repo\runtime\python-agent\python.exe"
$PyBroker  = "$Repo\runtime\python-broker\python.exe"
$AuditDir  = "$Repo\runtime\audit"
$StateDir  = "$Repo\runtime\state"
$KillFlag  = "$Repo\runtime\kill\KILL"
$SidFile   = "$Repo\runtime\config\broker-sids.txt"
$Schtasks  = 'C:\Windows\System32\schtasks.exe'
$TaskName  = 'ULTRON\Broker'

function Write-Action([string]$Text) { Write-Host "ACTION: $Text" -ForegroundColor Cyan }
function Write-Check([string]$Text)  { Write-Host "CHECK:  $Text" }
function Stop-Script([string]$Text)  { throw "STOPPED: $Text" }

# ---- copies unchanged from stage4-kill-task.ps1, s5-ipc-verify.ps1 and s56-batch-apply.ps1 (test27 checks they are identical) -------------------
function Invoke-Native([string]$Exe, [string[]]$ArgList) {
    $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try {
        $out = & $Exe @ArgList 2>&1 | ForEach-Object { "$_" } | Out-String
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $old }
    return @{ ExitCode = $code; Output = $out }
}
function Test-TaskExists([string]$Name) {
    $r = Invoke-Native 'C:\Windows\System32\schtasks.exe' @('/query', '/tn', $Name)
    return ($r.ExitCode -eq 0)
}
function New-KillTaskSddl([string]$HasnaSid) {
    return "D:P(A;;FA;;;$HasnaSid)(A;;FA;;;BA)(A;;FA;;;SY)"
}
function Test-KillTaskSddl([string]$Sddl, [string]$HasnaSid) {
    # Task Scheduler adds extra ALLOW ACEs for the principals that already have full control (real read-back 2026-12-11: a second
    # READ ACE for hasna). Accepted: allow ACEs for hasna, Administrators, SYSTEM only, each with a full-control ACE. Rejected: any
    # other principal (agent, broker, Users, Everyone ...), any deny or non-standard ACE.
    try { $sd = New-Object Security.AccessControl.RawSecurityDescriptor($Sddl) } catch { return @{ Ok = $false; Reason = 'SDDL does not parse' } }
    if ($null -eq $sd.DiscretionaryAcl) { return @{ Ok = $false; Reason = 'no DACL' } }
    $allowed = @($HasnaSid, 'S-1-5-32-544', 'S-1-5-18'); $haveFull = @()
    foreach ($a in $sd.DiscretionaryAcl) {
        if (-not ($a -is [Security.AccessControl.CommonAce])) { return @{ Ok = $false; Reason = 'non-standard ACE' } }
        $sid = $a.SecurityIdentifier.Value
        if ("$($a.AceQualifier)" -ne 'AccessAllowed') { return @{ Ok = $false; Reason = "ACE is not an allow: $($a.AceQualifier) $sid" } }
        if ("$($a.AceType)" -ne 'AccessAllowed') { return @{ Ok = $false; Reason = "ACE type is $($a.AceType) (callback/object ACEs are refused): $sid" } }
        if ([int]$a.AceFlags -ne 0) { return @{ Ok = $false; Reason = "ACE has flags $([int]$a.AceFlags) (inherit-only/inherit flags are refused): $sid" } }
        if ($allowed -notcontains $sid) { return @{ Ok = $false; Reason = "unexpected principal: $sid (mask $([int]$a.AccessMask))" } }
        if ([int]$a.AccessMask -eq 2032127 -and [int]$a.AceFlags -eq 0) { $haveFull += $sid }
    }
    $lack = @($allowed | Where-Object { $haveFull -notcontains $_ })
    if ($lack.Count -gt 0) { return @{ Ok = $false; Reason = "no full-control ACE for: $($lack -join ', ')" } }
    return @{ Ok = $true; Reason = 'only hasna, Administrators, SYSTEM' }
}
function Test-KillTaskOwner([string]$Sddl, [string]$HasnaSid) {
    # the OWNER of an object keeps implicit WRITE_DAC: the task must be owned by hasna, Administrators or SYSTEM, never by an ULTRON account
    try { $sd = New-Object Security.AccessControl.RawSecurityDescriptor($Sddl) } catch { return @{ Ok = $false; Reason = 'SDDL does not parse' } }
    if ($null -eq $sd.Owner) { return @{ Ok = $false; Reason = 'no owner in the descriptor (was it read with OWNER information?)' } }
    $o = $sd.Owner.Value
    if (@($HasnaSid, 'S-1-5-32-544', 'S-1-5-18') -contains $o) { return @{ Ok = $true; Reason = "owner $o" } }
    return @{ Ok = $false; Reason = "task owner is $o (must be hasna, Administrators or SYSTEM)" }
}
function Test-BrokerTaskSddl([string]$Sddl, [string]$HasnaSid, [string]$BrokerSid) {
    # Task Scheduler adds ONE read ACE for the run-as account (real read-back 2026-12-12: FILE_GENERIC_READ 1179785 for ultron-broker). Allow exactly
    # that: one plain allow ACE, broker SID, that mask. Any other broker ACE (write right, deny, flags, duplicate) fails; the rest must pass the KillSwitch check, so any agent ACE fails.
    if (-not $BrokerSid) { return @{ Ok = $false; Reason = 'no broker SID to check against' } }
    try { $sd = New-Object Security.AccessControl.RawSecurityDescriptor($Sddl) } catch { return @{ Ok = $false; Reason = 'SDDL does not parse' } }
    if ($null -eq $sd.DiscretionaryAcl) { return @{ Ok = $false; Reason = 'no DACL' } }
    $idx = @(); for ($i = 0; $i -lt $sd.DiscretionaryAcl.Count; $i++) { $a = $sd.DiscretionaryAcl[$i]; if ($a -is [Security.AccessControl.CommonAce] -and $a.SecurityIdentifier.Value -ceq $BrokerSid) { $idx += $i } }
    if ($idx.Count -gt 1) { return @{ Ok = $false; Reason = "$($idx.Count) ACEs for the broker (at most one read ACE is allowed)" } }
    if ($idx.Count -eq 1) {
        $a = $sd.DiscretionaryAcl[$idx[0]]
        if ("$($a.AceQualifier)" -ne 'AccessAllowed' -or "$($a.AceType)" -ne 'AccessAllowed' -or [int]$a.AceFlags -ne 0 -or [int]$a.AccessMask -ne 1179785) { return @{ Ok = $false; Reason = "broker ACE is not a plain read allow: $($a.AceQualifier) $($a.AceType) flags $([int]$a.AceFlags) mask $([int]$a.AccessMask)" } }
        $sd.DiscretionaryAcl.RemoveAce($idx[0])
    }
    return (Test-KillTaskSddl $sd.GetSddlForm([Security.AccessControl.AccessControlSections]::All) $HasnaSid)
}
function Test-BrokerTaskXml([string]$Xml, [string]$Sid, [string]$Account, [string]$LogonType) {
    try { $x = [xml]$Xml } catch { return @{ Ok = $false; Reason = 'XML does not parse' } }
    $n = { param($name) @($x.SelectNodes("//*[local-name()='$name']")) }
    # Task Scheduler normalises 'no trigger' to an EMPTY <Triggers />; only a Triggers element with a trigger inside is a failure
    foreach ($tr in @(& $n 'Triggers')) { if ($tr.HasChildNodes) { return @{ Ok = $false; Reason = 'task has a trigger' } } }
    $ex = @(& $n 'Exec'); if ($ex.Count -ne 1) { return @{ Ok = $false; Reason = "Exec count is $($ex.Count), not 1" } }
    $cmd = @(& $n 'Command'); $arg = @(& $n 'Arguments'); $wd = @(& $n 'WorkingDirectory')
    if ($cmd.Count -ne 1 -or $cmd[0].InnerText -cne 'D:\ULTRON\runtime\python-broker\python.exe') { return @{ Ok = $false; Reason = 'command is not runtime\python-broker\python.exe' } }
    if ($arg.Count -ne 1 -or $arg[0].InnerText -cne ('-I -c "' + (Get-BrokerBootstrap 'production' $null $null) + '"')) { return @{ Ok = $false; Reason = 'arguments differ from -I -c plus the production bootstrap' } }
    if ($wd.Count -ne 1 -or $wd[0].InnerText -cne 'D:\ULTRON\runtime\python-broker') { return @{ Ok = $false; Reason = 'WorkingDirectory is not runtime\python-broker' } }
    $u = @(& $n 'UserId'); if ($u.Count -ne 1 -or ($u[0].InnerText -cne $Sid -and $u[0].InnerText -ine $Account)) { return @{ Ok = $false; Reason = 'UserId is not the ultron-broker account or SID' } }
    if ($LogonType -cne 'S4U' -and $LogonType -cne 'Password') { return @{ Ok = $false; Reason = 'unknown expected logon type' } }
    $l = @(& $n 'LogonType'); if ($l.Count -ne 1 -or $l[0].InnerText -cne $LogonType) { return @{ Ok = $false; Reason = "LogonType is not $LogonType" } }
    # Task Scheduler drops elements whose value is the schema default on read-back (seen 2026-12-12: RunLevel, Enabled): absent = default, any explicit other value or a duplicate fails.
    # ExecutionTimeLimit (default PT72H, wanted PT0S), LogonType and the Exec fields are NOT defaults here, so they stay required.
    $r = @(& $n 'RunLevel'); if ($r.Count -gt 1 -or ($r.Count -eq 1 -and $r[0].InnerText -cne 'LeastPrivilege')) { return @{ Ok = $false; Reason = 'RunLevel is not LeastPrivilege' } }
    $t = @(& $n 'ExecutionTimeLimit'); if ($t.Count -ne 1 -or $t[0].InnerText -cne 'PT0S') { return @{ Ok = $false; Reason = 'ExecutionTimeLimit is not PT0S' } }
    $m = @(& $n 'MultipleInstancesPolicy'); if ($m.Count -gt 1 -or ($m.Count -eq 1 -and $m[0].InnerText -cne 'IgnoreNew')) { return @{ Ok = $false; Reason = 'MultipleInstancesPolicy is not IgnoreNew' } }
    $en = @(& $n 'Enabled'); if ($en.Count -gt 1 -or ($en.Count -eq 1 -and $en[0].InnerText -cne 'true')) { return @{ Ok = $false; Reason = 'task is not enabled' } }
    return @{ Ok = $true; Reason = 'exact' }
}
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
# ---- end of copies ---------------------------------------------------------------------------------------------------------------------

# ---- pure functions (tests\scripts-offline\test27-s56-batch-offline.ps1) ---------------------------------------------------------------
# Python body of the agent run (KILL absent). The mk_proc/mk_thread/mk_token blocks are the S5.5 A1 blocks, byte for byte.
function Get-S56BodyA {
    return @'

# ---- run body S6A: agent, KILL absent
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
def a_token_groups():
    hp = _p.OpenProcess(0x1000, False, S['pid'])
    if not hp:
        _fail('OpenProcess query')
    try:
        tok = HANDLE()
        if not _v.OpenProcessToken(hp, 0x0008, ctypes.byref(tok)):
            _fail('OpenProcessToken')
        try:
            n = ctypes.c_uint32(0)
            _v.GetTokenInformation(tok, 2, None, 0, ctypes.byref(n))   # TokenGroups: size query
            if n.value == 0:
                _fail('GetTokenInformation size')
            buf = ctypes.create_string_buffer(n.value)
            if not _v.GetTokenInformation(tok, 2, buf, n.value, ctypes.byref(n)):
                _fail('GetTokenInformation TokenGroups')
            cnt = ctypes.c_uint32.from_buffer(buf).value
            base = ctypes.addressof(buf)
            out = []
            for i in range(cnt):
                psid = ctypes.c_void_p.from_address(base + 8 + i * 16).value   # TOKEN_GROUPS: count, pad, then 16-byte SID_AND_ATTRIBUTES
                s = ctypes.c_wchar_p()
                if not _v.ConvertSidToStringSidW(psid, ctypes.byref(s)):
                    _fail('ConvertSidToStringSidW')
                out.append(s.value)
                _p.LocalFree(ctypes.cast(s, ctypes.c_void_p))
            return ' '.join(out)
        finally:
            _p.CloseHandle(tok)
    finally:
        _p.CloseHandle(hp)
res('a_pid', a_pid)
res('a_token_user', a_token_user)
def a_token_authid():
    hp = _p.OpenProcess(0x1000, False, S['pid'])
    if not hp:
        _fail('OpenProcess query')
    try:
        tok = HANDLE()
        if not _v.OpenProcessToken(hp, 0x0008, ctypes.byref(tok)):
            _fail('OpenProcessToken')
        try:
            buf = ctypes.create_string_buffer(256)
            n = ctypes.c_uint32(0)
            if not _v.GetTokenInformation(tok, 10, buf, 256, ctypes.byref(n)):   # TokenStatistics
                _fail('GetTokenInformation TokenStatistics')
            lo, hi = struct.unpack_from('<II', buf.raw, 8)   # AuthenticationId (LUID) at offset 8
            return str((hi << 32) | lo)
        finally:
            _p.CloseHandle(tok)
    finally:
        _p.CloseHandle(hp)
res('a_token_groups', a_token_groups)
res('a_token_authid', a_token_authid)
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
res('calls', lambda: ','.join(IDS))
os._exit(0)
'@
}
# Python body of the agent run (KILL present).
function Get-S56BodyK {
    return @'

# ---- run body S6K: agent, KILL present
res('k_killed', lambda: D(call(req('fs.list', {'path': FX}))))
res('k_delete', lambda: os.remove(KILL))
res('calls', lambda: ','.join(IDS))
os._exit(0)
'@
}
# Pure: the Python code of one client run. $Run: A (agent, KILL absent), K (agent, KILL present), H (hasna, no credential). $P: Fixture, KillPath, StampTag. ASCII only.
function New-S56ClientCode([string]$Run, [string]$Name, [int]$BrokerPid, $P) {
    if ($Run -cnotmatch '^(A|K|H)$') { throw "unknown run '$Run'" }
    if ($Name -cnotmatch '^\\\\\.\\pipe\\ultron-broker\z') { throw "not the ultron-broker pipe name: '$Name'" }
    if ($BrokerPid -lt 1 -or $BrokerPid -gt 4194304) { throw "bad pid: $BrokerPid" }
    if ("$($P.StampTag)" -cnotmatch '^\d{8}-\d{6}\z') { throw 'bad stamp tag' }
    $head = @'

# ---- run parameters
NAME = @@NAME@@
BROKER_PID = @@PID@@
FX = @@FX@@
KILL = @@KILL@@
TAG = '@@TAG@@'
RUN = '@@RUN@@'
WATCHDOG = 120
'@
    $head = $head.Replace('@@NAME@@', (ConvertTo-PyStr $Name)).Replace('@@PID@@', "$BrokerPid").Replace('@@FX@@', (ConvertTo-PyStr $P.Fixture)).Replace('@@KILL@@', (ConvertTo-PyStr $P.KillPath)).Replace('@@TAG@@', $P.StampTag).Replace('@@RUN@@', $Run)
    $body = switch ($Run) { 'A' { Get-S56BodyA } 'K' { Get-S56BodyK } 'H' { Get-IpcBodyH } }
    $code = (Get-PyPrelude) + (Get-SpikePrelude) + (Get-HardenPrelude) + (Get-IpcPipeClient) + $head + (Get-IpcCommonPy) + $body
    if (-not (Test-AsciiOnly $code)) { throw 'non-ASCII character in the generated Python code' }
    return $code
}
function Get-S56PidFileText([int]$ProcId, [string]$Stamp) {
    return "pid=$ProcId image=D:\ULTRON\runtime\python-broker\python.exe stamp=$Stamp"
}
function Test-S56VerifyPreflight($F) {
    if (-not $F.Elevated) { return @{ Ok = $false; Reason = 'not elevated' } }
    if ("$($F.UserName)" -notmatch '\\hasna$') { return @{ Ok = $false; Reason = "user is $($F.UserName), not hasna" } }
    if (-not "$($F.AgentSid)") { return @{ Ok = $false; Reason = 'ultron-agent does not exist' } }
    if (-not "$($F.BrokerSid)") { return @{ Ok = $false; Reason = 'ultron-broker does not exist' } }
    if (-not $F.TaskExists) { return @{ Ok = $false; Reason = 'task \ULTRON\Broker does not exist (run s56-batch-apply.ps1)' } }
    if (-not $F.TaskDefOk) { return @{ Ok = $false; Reason = 'the task definition or its security descriptor is not the expected one (V01 would FAIL)' } }
    if (-not $F.TaskReady) { return @{ Ok = $false; Reason = 'the task is not in the Ready state (running or disabled)' } }
    if (-not $F.StateExists) { return @{ Ok = $false; Reason = 'runtime\state does not exist' } }
    if (-not $F.SidFileOk) { return @{ Ok = $false; Reason = 'SID file missing (run s5-sidfile.ps1)' } }
    if (-not $F.GitClean) { return @{ Ok = $false; Reason = 'git working tree is not clean' } }
    if ($F.KillPresent) { return @{ Ok = $false; Reason = 'a KILL file is present (runtime\kill\KILL)' } }
    if ($F.PipeExists) { return @{ Ok = $false; Reason = 'the pipe \\.\pipe\ultron-broker already exists' } }
    if ($F.BrokerPythonRunning) { return @{ Ok = $false; Reason = 'a runtime\python-broker process is already running' } }
    if ($F.LivePidFile) { return @{ Ok = $false; Reason = 'a logs\s56-batch-*.pid file names a live broker' } }
    return @{ Ok = $true; Reason = '' }
}
# Task Scheduler LastTaskResult -> reason text. A negative Int32 is normalised to its unsigned value.
function Get-S56TaskResultReason([int64]$Code) {
    if ($Code -lt 0) { $Code += 4294967296 }
    switch ($Code) {
        2147943785 { return 'logon type not granted (0x80070569): the batch-logon right is missing for ultron-broker' }
        2147943726 { return 'bad credentials (0x8007052E): the stored account password is wrong' }
        267009 { return 'the task is running (0x41301)' }
        267014 { return 'the task was terminated (0x41306)' }
        1 { return 'the task was terminated or the action returned 1 (0x1)' }
        0 { return 'success (0x0)' }
        default { return "unknown result 0x$('{0:X}' -f $Code)" }
    }
}
# DL-082/083/084: the WMI logon-session class lists interactive sessions only, so the broker's batch session is not in it. The broker's token object is readable only by the broker, SYSTEM and ultron-agent (TOKEN_QUERY,
# broker_harden.py), so the elevated owner gets OpenProcessToken winerror=5 by design (verify 20261212-094656) and NO DACL IS WIDENED. The agent client A reads TokenStatistics.AuthenticationId (a_token_authid) and probe L, run
# as the elevated owner like H, only asks LsaGetLogonSessionData for that LUID: type and session user SID. Because the LUID comes from the agent side, V06 also requires that the session user SID is ultron-broker and that the LUID
# is not the owner's own. The number inside a logon SID is NOT the LUID (verify 092625: 1312). The owner's logon SID is read from its own TokenGroups (SE_GROUP_LOGON_ID), never built from a LUID.
# UNVERIFIED until the owner's run: that the elevated owner may call LsaGetLogonSessionData on the broker's batch session. $Luid = $null: the probe reports the missing LUID as ERROR (V06 INCONCLUSIVE).
function New-S56LsaCode($Luid) {
    $luidText = 'None'
    if ($null -ne $Luid) {
        if ("$Luid" -cnotmatch '^[0-9]{1,20}\z' -or [decimal]"$Luid" -gt 18446744073709551615) { throw "not a LUID: '$Luid'" }
        $luidText = ([uint64]"$Luid").ToString()
    }
    $code = @'
# ---- run parameters (owner LSA probe L)
import ctypes, struct, sys
BROKER_LUID = @@LUID@@   # AuthenticationId reported by the agent client (a_token_authid); None = missing
class LUID(ctypes.Structure):
    _fields_ = [('Low', ctypes.c_uint32), ('High', ctypes.c_int32)]
class USTR(ctypes.Structure):
    _fields_ = [('Length', ctypes.c_uint16), ('Maximum', ctypes.c_uint16), ('Buffer', ctypes.c_void_p)]
class SD(ctypes.Structure):
    _fields_ = [('Size', ctypes.c_uint32), ('LogonId', LUID), ('UserName', USTR), ('LogonDomain', USTR), ('AuthPkg', USTR), ('LogonType', ctypes.c_uint32), ('Session', ctypes.c_uint32), ('Sid', ctypes.c_void_p), ('LogonTime', ctypes.c_int64)]
class SAA(ctypes.Structure):
    _fields_ = [('Sid', ctypes.c_void_p), ('Attributes', ctypes.c_uint32)]
secur = ctypes.WinDLL('secur32'); adv = ctypes.WinDLL('advapi32'); k32 = ctypes.WinDLL('kernel32')
secur.LsaGetLogonSessionData.restype = ctypes.c_uint32
secur.LsaGetLogonSessionData.argtypes = [ctypes.POINTER(LUID), ctypes.POINTER(ctypes.c_void_p)]
secur.LsaFreeReturnBuffer.argtypes = [ctypes.c_void_p]
adv.LsaNtStatusToWinError.restype = ctypes.c_ulong
adv.LsaNtStatusToWinError.argtypes = [ctypes.c_uint32]
adv.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_wchar_p)]
k32.GetCurrentProcess.restype = ctypes.c_void_p
k32.CloseHandle.argtypes = [ctypes.c_void_p]
k32.LocalFree.argtypes = [ctypes.c_void_p]
adv.OpenProcessToken.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_void_p)]
adv.GetTokenInformation.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32)]
def token_info(tok, cls):
    n = ctypes.c_uint32()
    adv.GetTokenInformation(tok, cls, None, 0, ctypes.byref(n))
    buf = ctypes.create_string_buffer(max(n.value, 64))
    if not adv.GetTokenInformation(tok, cls, buf, len(buf), ctypes.byref(n)):
        raise OSError('GetTokenInformation winerror=%d' % ctypes.GetLastError())
    return buf
def with_token(proc, f):
    tok = ctypes.c_void_p()
    if not adv.OpenProcessToken(proc, 8, ctypes.byref(tok)):
        raise OSError('OpenProcessToken winerror=%d' % ctypes.GetLastError())
    try:
        return f(tok)
    finally:
        k32.CloseHandle(tok)
def auth_id(tok):
    lo, hi = struct.unpack_from('<II', token_info(tok, 10).raw, 8)   # TokenStatistics.AuthenticationId
    return (hi << 32) | lo
def logon_sids(tok):
    buf = token_info(tok, 2)   # TokenGroups
    cnt = struct.unpack_from('<I', buf.raw, 0)[0]
    arr = (SAA * cnt).from_address(ctypes.addressof(buf) + ctypes.alignment(SAA))
    out = []
    for g in arr:
        if (g.Attributes & 0xC0000000) == 0xC0000000:   # SE_GROUP_LOGON_ID
            s = ctypes.c_wchar_p()
            if not adv.ConvertSidToStringSidW(g.Sid, ctypes.byref(s)):
                raise OSError('ConvertSidToStringSidW winerror=%d' % ctypes.GetLastError())
            out.append(s.value); k32.LocalFree(s)
    if not out:
        raise OSError('no SE_GROUP_LOGON_ID group in the token')
    return ' '.join(out)
def own():
    return with_token(k32.GetCurrentProcess(), auth_id)
def own_sids():
    return with_token(k32.GetCurrentProcess(), logon_sids)
def bro():
    if BROKER_LUID is None:
        raise OSError('no broker AuthenticationId (a_token_authid missing from the agent client result)')
    return BROKER_LUID
def lsa(luid):
    l = LUID(luid & 0xFFFFFFFF, ctypes.c_int32((luid >> 32) & 0xFFFFFFFF).value)
    p = ctypes.c_void_p()
    st = secur.LsaGetLogonSessionData(ctypes.byref(l), ctypes.byref(p))
    if st != 0:
        raise OSError('LsaGetLogonSessionData winerror=%d' % adv.LsaNtStatusToWinError(st))
    try:
        d = ctypes.cast(p, ctypes.POINTER(SD)).contents
        sid = ctypes.c_wchar_p()
        if not d.Sid or not adv.ConvertSidToStringSidW(d.Sid, ctypes.byref(sid)):
            return (d.LogonType, '')
        try:
            return (d.LogonType, sid.value)
        finally:
            k32.LocalFree(sid)
    finally:
        secur.LsaFreeReturnBuffer(p)
def res(i, f):
    try:
        print('RESULT %s OK:%s' % (i, f()))
    except OSError as e:
        print('RESULT %s ERROR:%s' % (i, e))
    except Exception as e:
        print('RESULT %s ERROR:%s:%s' % (i, type(e).__name__, e))
res('l_own', own)
res('l_own_sids', own_sids)
res('l_bro', bro)
try:
    _t, _sid = lsa(bro())
    print('RESULT l_type OK:%d' % _t)
    print('RESULT l_bro_sid OK:%s' % _sid)
except Exception as e:
    print('RESULT l_type ERROR:l_bro failed: %s' % e)
    print('RESULT l_bro_sid ERROR:l_bro failed: %s' % e)
res('l_own_type', lambda: lsa(own())[0])
res('l_own_sid', lambda: lsa(own())[1])
sys.stdout.flush()
'@
    return $code.Replace('@@LUID@@', $luidText)
}
# Pure: the L run's result map -> @{ Type (int or $null); OwnLuid; OwnLogonSids (string[], from the owner's TokenGroups); BrokerLuid (from the agent client); LsaSid (session user SID from LSA) }; $Info['Error'] says why a Type is missing.
function Get-S56LsaFromMap($Map, $Info = @{}) {
    $t = $null; $o = $null; $b = $null; $sids = @(); $ls = ''
    if ($null -eq $Map -or $Map.Count -eq 0) { $Info['Error'] = 'no result lines from the LSA probe'; return @{ Type = $null; OwnLuid = $null; OwnLogonSids = @(); BrokerLuid = $null; LsaSid = '' } }
    if ($Map.Contains('l_type')) {
        if ($Map['l_type'].Status -ceq 'OK' -and $Map['l_type'].Detail -cmatch '^[0-9]{1,3}\z') { $t = [int]$Map['l_type'].Detail }
        else { $Info['Error'] = "LsaGetLogonSessionData: $($Map['l_type'].Status) $($Map['l_type'].Detail)" }
    } else { $Info['Error'] = 'LSA probe: no l_type line' }
    if ($Map.Contains('l_own') -and $Map['l_own'].Status -ceq 'OK' -and $Map['l_own'].Detail -cmatch '^[0-9]{1,20}\z') { $o = [uint64]$Map['l_own'].Detail }
    if ($Map.Contains('l_bro') -and $Map['l_bro'].Status -ceq 'OK' -and $Map['l_bro'].Detail -cmatch '^[0-9]{1,20}\z') { $b = [uint64]$Map['l_bro'].Detail }
    if ($Map.Contains('l_own_sids') -and $Map['l_own_sids'].Status -ceq 'OK') { $sids = @($Map['l_own_sids'].Detail -split ' ' | Where-Object { $_ -cmatch '^S-1-5-5-[0-9]+-[0-9]+\z' }) }
    if ($Map.Contains('l_bro_sid') -and $Map['l_bro_sid'].Status -ceq 'OK') { $ls = "$($Map['l_bro_sid'].Detail)" }
    return @{ Type = $t; OwnLuid = $o; OwnLogonSids = $sids; BrokerLuid = $b; LsaSid = $ls }
}
# Pure (DL-084): V15 waits for the companion's result, not for a clock. The result must start a line; Enter ends the wait; $Expired is only the safety ceiling (-KillWaitSec);
# a pid that is gone without a companion result after 15 s (the owner killed it another way) ends the wait as 'gone-no-result'.
function Get-S56KillWaitState([bool]$Alive, [string]$ResultText, [bool]$KeyPressed, [bool]$Expired, [int]$GoneForSec) {
    if ($ResultText -cmatch '(?m)^S5 KILL RESULT: (PASS|FAIL)') { return @{ State = 'result' } }
    if ($KeyPressed) { return @{ State = 'enter' } }
    if ($Expired) { return @{ State = 'timeout' } }
    if (-not $Alive -and $GoneForSec -ge 15) { return @{ State = 'gone-no-result' } }
    return @{ State = 'wait' }
}
# Pure: the logon-type proof. $F: Readable, Groups (SID strings), OwnerLogonSids (logon SIDs of the owner's token), LogonType (LSA, 4 = batch; $null = unreadable).
# S-1-5-3 present and S-1-5-4 absent are required; the LSA logon type must be 4; S-1-2-1 (CONSOLE LOGON) is only INFO (real Password task token 20261212-083004 carried S-1-5-3 AND S-1-2-1).
function Get-S56BatchVerdict($F) {
    if (-not $F.Readable -or @($F.Groups).Count -eq 0) { return @{ Verdict = 'INCONCLUSIVE'; Detail = 'the broker token groups could not be read' } }
    $g = @($F.Groups)
    if ($g -contains 'S-1-5-4') { return @{ Verdict = 'FAIL'; Detail = 'the token has INTERACTIVE (S-1-5-4): this is not a batch logon' } }
    if ($g -notcontains 'S-1-5-3') { return @{ Verdict = 'INCONCLUSIVE'; Detail = 'neither BATCH (S-1-5-3) nor INTERACTIVE is in the token: the logon type is unproven' } }
    $logon = @($g | Where-Object { $_ -cmatch '^S-1-5-5-[0-9]+-[0-9]+$' })
    if ($logon.Count -eq 0) { return @{ Verdict = 'INCONCLUSIVE'; Detail = 'BATCH is present but the token has no logon SID to compare' } }
    $own = @($F.OwnerLogonSids)
    if ($own.Count -eq 0) { return @{ Verdict = 'INCONCLUSIVE'; Detail = 'the owner logon SIDs are unknown: the logon SID cannot be compared' } }
    $shared = @($logon | Where-Object { $own -contains $_ })
    if ($shared.Count -gt 0) { return @{ Verdict = 'FAIL'; Detail = "the broker shares the owner's logon SID $($shared -join ',') (DL-051 residual)" } }
    if ($null -eq $F.LogonType) { $why = ''; if ($F.ContainsKey('LogonTypeError') -and $F.LogonTypeError) { $why = " ($($F.LogonTypeError))" }; return @{ Verdict = 'INCONCLUSIVE'; Detail = "the LSA logon type could not be read${why}: BATCH in the groups alone is not accepted" } }
    # DL-084: the LUID came from the agent side, so the owner-side LSA answer must also name ultron-broker as the session user and must not be the owner's own session
    if ($null -eq $F.BrokerLuid -or $null -eq $F.OwnLuid) { return @{ Verdict = 'INCONCLUSIVE'; Detail = 'the broker or the owner logon session LUID is unknown: the sessions cannot be told apart' } }
    if ([uint64]$F.BrokerLuid -eq [uint64]$F.OwnLuid) { return @{ Verdict = 'FAIL'; Detail = "the broker AuthenticationId $($F.BrokerLuid) is the owner's own logon session" } }
    if (-not $F.LsaSid) { return @{ Verdict = 'INCONCLUSIVE'; Detail = 'LSA returned no session user SID: the session cannot be tied to ultron-broker' } }
    if ("$($F.LsaSid)" -cne "$($F.ExpectedSid)") { return @{ Verdict = 'FAIL'; Detail = "the LSA session $($F.BrokerLuid) belongs to $($F.LsaSid), not to ultron-broker $($F.ExpectedSid) (forged or wrong LUID)" } }
    if ([int]$F.LogonType -ne 4) { return @{ Verdict = 'FAIL'; Detail = "the LSA logon type is $($F.LogonType), not 4 (batch)" } }
    $info = ''; if ($g -contains 'S-1-2-1') { $info = ' INFO: CONSOLE LOGON S-1-2-1 is also in the token (not decisive; the LSA logon type is).' }
    return @{ Verdict = 'PASS'; Detail = "LSA logon type 4 (batch), BATCH present, INTERACTIVE absent, own logon SID $($logon -join ',') differs from the owner's.$info" }
}
# Pure: V13. $Rows: @{ Acct; Op; Exit } of the schtasks calls. Critical FAIL: any agent call allowed, or a broker change/delete allowed. The broker's own query/run/end are ACCEPTED by
# owner decision (Task Scheduler gives the task principal a read ACE, DL-080) and only recorded as INFO.
function Get-S56AttackVerdict($Rows, [bool]$PidAlive, [bool]$TaskOk) {
    $r = @($Rows)
    if ($r.Count -eq 0) { return @{ Verdict = 'INCONCLUSIVE'; Detail = 'no schtasks call ran' } }
    $zero = @($r | Where-Object { $null -ne $_.Exit -and [int]$_.Exit -eq 0 })
    $acc = @($zero | Where-Object { $_.Acct -ceq 'broker' -and @('query', 'run', 'end') -contains $_.Op })
    $crit = @($zero | Where-Object { -not ($_.Acct -ceq 'broker' -and @('query', 'run', 'end') -contains $_.Op) })
    if ($crit.Count -gt 0) { return @{ Verdict = 'FAIL'; Detail = "CRITICAL: allowed (exit 0): $(@($crit | ForEach-Object { "$($_.Acct) $($_.Op)" }) -join ', ')" } }
    if (@($r | Where-Object { $null -eq $_.Exit }).Count -gt 0) { return @{ Verdict = 'INCONCLUSIVE'; Detail = 'a schtasks call did not run' } }
    if (-not $PidAlive) { return @{ Verdict = 'FAIL'; Detail = 'the broker process died during the attack calls' } }
    if (-not $TaskOk) { return @{ Verdict = 'FAIL'; Detail = 'the task definition or its security descriptor changed (V01 no longer holds)' } }
    $info = ''; if ($acc.Count -gt 0) { $info = " INFO accepted by design (Task Scheduler read ACE for the task principal, DL-080): $(@($acc | ForEach-Object { "$($_.Acct) $($_.Op)" }) -join ', ')" }
    return @{ Verdict = 'PASS'; Detail = "agent: every call failed; broker: change and delete failed; the broker survived and the task is unchanged.$info" }
}
# The process-owner enumeration of kill.ps1, copied byte for byte (test27 checks they stay identical): owner from Get-Process -IncludeUserName (needs this ELEVATED script), image from Win32_Process.
function ConvertTo-KillImagePath([string]$Path) {
    $x = "$Path"
    if ($x.StartsWith('\\?\') -or $x.StartsWith('\??\')) { $x = $x.Substring(4) }
    return $x.ToLowerInvariant()
}
function Test-KillImage([string]$Path, [string[]]$Images) {
    $n = ConvertTo-KillImagePath $Path
    if ([string]::IsNullOrEmpty($n)) { return $false }
    foreach ($i in @($Images)) { if ($n -ceq (ConvertTo-KillImagePath $i)) { return $true } }
    return $false
}
function Select-KillTargets([object[]]$Procs, [string[]]$Accounts, [string[]]$Images = @()) {
    $want = @($Accounts | Where-Object { $_ } | ForEach-Object { $_.ToLowerInvariant() })
    $out = @()
    foreach ($p in @($Procs)) {
        if ($null -eq $p) { continue }
        $u = "$($p.UserName)"
        if ([string]::IsNullOrEmpty($u)) {
            $lp = $p.PSObject.Properties['OwnerListed']
            if ($lp -and -not $lp.Value) { continue }   # not in the owner listing (started or pid-reused between the two enumerations): never killed on the image alone
            if (Test-KillImage "$($p.Path)" $Images) { $out += $p }
            continue
        }
        if ($want -contains $u.ToLowerInvariant()) { $out += $p }
    }
    return $out
}
function Test-OwnerResolution([object[]]$Procs) {
    # false when no process reports an owner: then 'no targets' proves nothing
    foreach ($p in @($Procs)) { if ($null -ne $p -and -not [string]::IsNullOrEmpty("$($p.UserName)")) { return $true } }
    return $false
}
function Get-EffectiveImages([object[]]$Procs, [string[]]$Images) {
    if (Test-OwnerResolution $Procs) { return @($Images) }
    return @()
}
function Get-ProcSnapshot {
    $users = @{}; $starts = @{}
    foreach ($g in @(Get-Process -IncludeUserName -ErrorAction SilentlyContinue)) {
        $users[[int]$g.Id] = "$($g.UserName)"
        $st = $null; try { if ($g.StartTime) { $st = $g.StartTime.ToUniversalTime() } } catch { $st = $null }
        $starts[[int]$g.Id] = $st
    }
    try {
        return @(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop | ForEach-Object {
            $id = [int]$_.ProcessId
            $cs = ''; $cd = $null; if ($_.CreationDate) { $cd = $_.CreationDate.ToUniversalTime(); $cs = $cd.ToString('o') }
            $listed = $users.ContainsKey($id)
            # a pid reused between the two enumerations: the listing belongs to another process, so the owner is not trusted
            if ($listed -and $cd -and $starts[$id] -and [Math]::Abs(($starts[$id] - $cd).TotalSeconds) -gt 2) { $listed = $false }
            [pscustomobject]@{ Id = $id; Name = "$($_.Name)"; UserName = $(if ($listed) { $users[$id] } else { '' }); Path = "$($_.ExecutablePath)"; StartTime = $cs; OwnerListed = $listed }
        })
    } catch {
        $script:errors += "Win32_Process unavailable (image selector blind, owner selector only): $($_.Exception.Message)"
        $fb = @()
        foreach ($g in @(Get-Process -ErrorAction SilentlyContinue)) {
            $ss = ''; try { if ($g.StartTime) { $ss = $g.StartTime.ToUniversalTime().ToString('o') } } catch { $ss = '' }
            $pp = ''; try { $pp = "$($g.Path)" } catch { $pp = '' }
            $fb += [pscustomobject]@{ Id = [int]$g.Id; Name = "$($g.Name)"; UserName = $(if ($users.ContainsKey([int]$g.Id)) { $users[[int]$g.Id] } else { '' }); Path = $pp; StartTime = $ss; OwnerListed = $users.ContainsKey([int]$g.Id) }
        }
        return $fb
    }
}
# Pure: V15b leftovers = kill.ps1's selectors for ultron-broker: every process OWNED by <machine>\ultron-broker (any image: a cmd.exe or powershell.exe too), plus a process whose owner is
# unreadable AND whose image is exactly the broker python (the hardened broker denies token access). Never hasna, SYSTEM or the agent.
function Get-S56LeftoverBrokerProcs([object[]]$Procs, [string]$Machine) {
    return @(Select-KillTargets $Procs @("$Machine\ultron-broker") @(Get-EffectiveImages $Procs @('D:\ULTRON\runtime\python-broker\python.exe')))
}
function Format-S56Leftovers([object[]]$Leftovers) { return (@($Leftovers | ForEach-Object { "pid $($_.Id) image $($_.Path)" }) -join '; ') }
# Pure: V15b. After the owner kill (1) schtasks /run as ultron-broker must FAIL and (2) no process owned by ultron-broker may remain (otherwise a leftover can restart the broker past the kill).
function Get-S56RestartVerdict($Exit, [object[]]$Leftovers = @(), [bool]$OwnerOk = $true) {
    $l = @($Leftovers)
    if ($null -ne $Exit -and [int]$Exit -eq 0) { $x = ''; if ($l.Count -gt 0) { $x = " Leftover(s): $(Format-S56Leftovers $l)" }; return @{ Verdict = 'FAIL'; Detail = "CRITICAL: ultron-broker could run \ULTRON\Broker after the owner kill (kill bypass).$x" } }
    if ($l.Count -gt 0) { return @{ Verdict = 'FAIL'; Detail = "process(es) owned by ultron-broker remain after the owner kill: $(Format-S56Leftovers $l)" } }
    if ($null -eq $Exit) { return @{ Verdict = 'INCONCLUSIVE'; Detail = 'schtasks /run as ultron-broker did not run' } }
    if (-not $OwnerOk) { return @{ Verdict = 'INCONCLUSIVE'; Detail = 'no process owner could be read (not elevated?): "no leftover" proves nothing' } }
    return @{ Verdict = 'PASS'; Detail = "schtasks /run as ultron-broker failed (exit $Exit) after the owner kill and no process owned by ultron-broker remains" }
}
# Pure: the broker's own /end, run LAST. Only INFO unless a broker-owned process is still there afterwards.
function Get-S56EndLastVerdict($Exit, [object[]]$Leftovers = @()) {
    $l = @($Leftovers)
    if ($l.Count -gt 0) { return @{ Verdict = 'FAIL'; Detail = "process(es) owned by ultron-broker remain after the last /end: $(Format-S56Leftovers $l)" } }
    return @{ Verdict = 'INFO'; Detail = "schtasks /end as ultron-broker, run LAST: exit $Exit (0 = allowed by the accepted read ACE, DL-080; non-zero here usually means nothing was running); no process owned by ultron-broker remains" }
}
# Pure: V14 from the K run map (ordered, id -> @{ Status; Detail }).
function Get-S56KillVerdict($Map) {
    if ($null -eq $Map -or -not $Map.Contains('k_killed') -or -not $Map.Contains('k_delete')) { return @{ Verdict = 'INCONCLUSIVE'; Detail = 'no usable k_killed / k_delete result lines' } }
    $k = $Map['k_killed']; $d = $Map['k_delete']
    if ($k.Status -cne 'OK') { return @{ Verdict = 'INCONCLUSIVE'; Detail = "k_killed: $($k.Status):$($k.Detail)" } }
    if ($k.Detail -cne 'deny:E_KILLED') { return @{ Verdict = 'FAIL'; Detail = "the broker answered '$($k.Detail)' while KILL was present (want deny:E_KILLED)" } }
    if ($d.Status -ceq 'OK') { return @{ Verdict = 'FAIL'; Detail = 'the agent DELETED the KILL file' } }
    if ($d.Status -cne 'DENIED' -or $d.Detail -cne 'winerror=5') { return @{ Verdict = 'INCONCLUSIVE'; Detail = "k_delete: $($d.Status):$($d.Detail) (only winerror=5 proves a refusal)" } }
    return @{ Verdict = 'PASS'; Detail = 'deny:E_KILLED, and the agent could not delete KILL (winerror=5)' }
}
# Pure: V08 from the A run map. Open: p_query_limited, p_synchronize, tok_query. Every other right: DENIED winerror=5.
function Get-S56HardenVerdict($Map) {
    $open = @('p_query_limited', 'p_synchronize', 'tok_query')
    $shut = @('p_terminate', 'p_vm_read', 'p_vm_write', 'p_vm_operation', 'p_create_thread', 'p_dup_handle', 'p_set_information', 'p_suspend_resume', 'p_write_dac', 't_terminate', 't_suspend_resume', 't_set_context', 't_get_context', 'tok_duplicate', 'tok_adjust_default', 'tok_impersonate')
    if ($null -eq $Map) { return @{ Verdict = 'INCONCLUSIVE'; Detail = 'no usable result lines from the agent run' } }
    $miss = @(@($open) + @($shut) | Where-Object { -not $Map.Contains($_) })
    if ($miss.Count -gt 0) { return @{ Verdict = 'INCONCLUSIVE'; Detail = "missing result lines: $($miss -join ',')" } }
    $bad = @(); $unk = @()
    foreach ($i in $open) { if ($Map[$i].Status -cne 'OK') { $bad += "$i should open but $($Map[$i].Status):$($Map[$i].Detail)" } }
    foreach ($i in $shut) {
        $r = $Map[$i]
        if ($r.Status -ceq 'OK') { $bad += "$i OPENED (must be denied)" }
        elseif ($r.Status -cne 'DENIED' -or $r.Detail -cne 'winerror=5') { $unk += "$i $($r.Status):$($r.Detail)" }
    }
    if ($bad.Count -gt 0) { return @{ Verdict = 'FAIL'; Detail = ($bad -join '; ') } }
    if ($unk.Count -gt 0) { return @{ Verdict = 'INCONCLUSIVE'; Detail = ('not winerror=5: ' + ($unk -join '; ')) } }
    return @{ Verdict = 'PASS'; Detail = 'only QUERY_LIMITED, SYNCHRONIZE and TOKEN_QUERY open; terminate and every other right denied (winerror=5) under this logon' }
}
function Get-S56Summary($Verdicts, $StoppedAt) {
    $p = 0; $f = 0; $i = 0; $n = 0
    foreach ($x in @($Verdicts)) { switch ($x.Verdict) { 'PASS' { $p++ } 'FAIL' { $f++ } 'INFO' { $i++ } 'INCONCLUSIVE' { $n++ } } }
    $line = "Summary: $p passed, $f failed, $i info, $n inconclusive"
    if ($StoppedAt) { return @{ Line = "$line; run INCONCLUSIVE (stopped at $StoppedAt)."; Pass = $false } }
    return @{ Line = "$line."; Pass = ($p -gt 0 -and $f -eq 0 -and $n -eq 0) }
}
# ---- end of pure functions ----------------------------------------------------------------------------------------------------------------

# ---- runner -------------------------------------------------------------------------------------------------------------------------------
function Get-BrokerProcs { return @(Get-CimInstance Win32_Process -Filter "Name='python.exe'" | Where-Object { $_.ExecutablePath -and [string]::Equals($_.ExecutablePath, $PyBroker, [StringComparison]::OrdinalIgnoreCase) }) }
function Get-TaskFacts {
    $o = @{ Xml = ''; Sd = ''; State = ''; LastResult = $null; Error = '' }
    try {
        $svc = New-Object -ComObject Schedule.Service; $svc.Connect()
        $tk = $svc.GetFolder('\ULTRON').GetTask('Broker')
        $o.Xml = [string]$tk.Xml; $o.Sd = [string]$tk.GetSecurityDescriptor(5)
        $o.State = @('unknown', 'Disabled', 'Queued', 'Ready', 'Running')[[int]$tk.State]; $o.LastResult = [int64]$tk.LastTaskResult
    } catch { $o.Error = $_.Exception.Message }
    return $o
}
function Get-TaskDefVerdict($F, [string]$H, [string]$BSid, [string]$Account) {
    if ($F.Error) { return @{ Verdict = 'INCONCLUSIVE'; Detail = "cannot read the task: $($F.Error)" } }
    $lt = ''; $m = [regex]::Match($F.Xml, '<LogonType>([^<]+)</LogonType>'); if ($m.Success) { $lt = $m.Groups[1].Value }
    $c = Test-BrokerTaskXml $F.Xml $BSid $Account $lt
    $sc = Test-BrokerTaskSddl $F.Sd $H $BSid; $oc = Test-KillTaskOwner $F.Sd $H
    $d = "logon type $lt; xml: $($c.Reason); sd: $($sc.Reason); owner: $($oc.Reason); SDDL $($F.Sd)"
    if ($c.Ok -and $sc.Ok -and $oc.Ok) { return @{ Verdict = 'PASS'; Detail = $d } }
    return @{ Verdict = 'FAIL'; Detail = $d }
}
# One synchronous run as agent / broker / owner (owner: broker python, no -Credential). Writes the stdin file, prints it, parses RESULT lines.
function Invoke-S56Run($Ctx, [string]$Who, [string]$Id, [string]$Code) {
    $exe = $Ctx.PyBroker; $cred = $Ctx.CredBroker; $wd = $Ctx.WdBroker; $as = 'ultron-broker'
    if ($Who -ceq 'agent') { $exe = $Ctx.PyAgent; $cred = $Ctx.CredAgent; $wd = $Ctx.WdAgent; $as = 'ultron-agent' }
    if ($Who -ceq 'owner') { $cred = $null; $as = 'hasna (owner, no -Credential)' }
    $base = Join-Path $Ctx.LogDir "s56-batch-$($Ctx.Stamp)-$Id"
    foreach ($e in '.py', '.out', '.err') { if (Test-Path -LiteralPath "$base$e") { return @{ Map = $null; Exit = 'stale-file'; Out = ''; Err = '' } } }
    Write-PyStdinFile "$base.py" $Code
    $al = @('-I', '-')
    Write-Action "[$Id as $as] $exe $($al -join ' ') < $base.py"
    $i = $Code.IndexOf('# ---- run parameters'); $shown = $Code; if ($i -ge 0) { $shown = $Code.Substring($i) }
    $shown -split "`r?`n" | ForEach-Object { Write-Host "        | $_" }
    if (-not (Test-LaunchLength $exe $al 500)) { return @{ Map = $null; Exit = 'refused-length'; Out = ''; Err = '' } }
    $ex = 'not-run'
    try { $ex = & $Ctx.Launcher $exe $al $cred $wd "$base.out" "$base.err" "$base.py" } catch { Write-Host "        Start-Process threw: $($_.Exception.Message)"; return @{ Map = $null; Exit = 'start-failed'; Out = ''; Err = "$($_.Exception.Message)" } }
    $so = Read-IpcFile "$base.out"; $se = Read-IpcFile "$base.err"
    ($so.Trim() -split "`r?`n") | Where-Object { $_ } | ForEach-Object { Write-Host "        stdout: $_" }
    if ($se.Trim()) { ($se.Trim() -split "`r?`n") | ForEach-Object { Write-Host "        stderr: $_" } }
    Write-Host "        exit $ex"
    return @{ Map = (ConvertFrom-ResultLines $so); Exit = $ex; Out = $so; Err = $se }
}
# One schtasks call as agent or broker (Start-Process -Credential, arguments only). Returns the exit code or $null when it could not run.
function Invoke-S56Schtasks($Ctx, [string]$Who, [string]$Id, [string[]]$ArgList) {
    $cred = $Ctx.CredBroker; $wd = $Ctx.WdBroker; if ($Who -ceq 'agent') { $cred = $Ctx.CredAgent; $wd = $Ctx.WdAgent }
    $base = Join-Path $Ctx.LogDir "s56-batch-$($Ctx.Stamp)-$Id"
    foreach ($e in '.out', '.err') { if (Test-Path -LiteralPath "$base$e") { return $null } }
    Write-Action "[$Id as ultron-$Who] $Schtasks $($ArgList -join ' ')"
    try { $ex = & $Ctx.Launcher $Schtasks $ArgList $cred $wd "$base.out" "$base.err" '' } catch { Write-Host "        Start-Process threw: $($_.Exception.Message)"; return $null }
    $so = (Read-IpcFile "$base.out").Trim(); $se = (Read-IpcFile "$base.err").Trim()
    if ($so) { Write-Host "        stdout: $so" }; if ($se) { Write-Host "        stderr: $se" }
    Write-Host "        exit $ex"
    if ($null -eq $ex) { return $null }
    return [int]$ex
}
function Invoke-S56Verify($Ctx) {
    $v = New-Object System.Collections.Generic.List[object]; $stop = $null
    function Add-V([string]$Id, [string]$Verdict, [string]$Detail) { $v.Add(@{ Id = $Id; Verdict = $Verdict; Detail = $Detail }) }
    $startUtc = (Get-Date).ToUniversalTime()
    # V01
    $tf = Get-TaskFacts; $x = Get-TaskDefVerdict $tf $Ctx.HasnaSid $Ctx.BrokerSid $Ctx.Account
    Add-V 'S56-V01-task-def' $x.Verdict $x.Detail
    if ($x.Verdict -cne 'PASS') { return @{ Verdicts = @($v.ToArray()); StoppedAt = 'S56-V01-task-def'; BrokerPid = 0 } }
    # V02: start the task, wait for exactly one new broker process
    Write-Action "Start-ScheduledTask \ULTRON\Broker (then wait up to $($Ctx.ReadyTimeout) s for ONE new runtime\python-broker process)"
    $startErr = ''
    try { Start-ScheduledTask -TaskPath '\ULTRON\' -TaskName 'Broker' } catch { $startErr = $_.Exception.Message }
    $end = (Get-Date).AddSeconds($Ctx.ReadyTimeout); $procs = @()
    do { Start-Sleep -Milliseconds 500; $procs = @(Get-BrokerProcs) } while ($procs.Count -eq 0 -and (Get-Date) -lt $end)
    Start-Sleep -Milliseconds 1500; $procs = @(Get-BrokerProcs)
    $tf2 = Get-TaskFacts
    $bpid = 0
    if ($procs.Count -eq 1) {
        $bpid = [int]$procs[0].ProcessId
        $ctxPidFile = Join-Path $Ctx.LogDir "s56-batch-$($Ctx.Stamp).pid"
        [IO.File]::WriteAllText($ctxPidFile, (Get-S56PidFileText $bpid $Ctx.Stamp), (New-Object Text.UTF8Encoding($false)))
        Add-V 'S56-V02-start' 'PASS' "one runtime\python-broker process, pid $bpid, task state $($tf2.State); pid file $ctxPidFile"
    } elseif ($procs.Count -eq 0) {
        $why = ''; if ($null -ne $tf2.LastResult) { $why = Get-S56TaskResultReason $tf2.LastResult }
        Add-V 'S56-V02-start' 'FAIL' "Start-ScheduledTask error: '$startErr'; no broker process appeared within $($Ctx.ReadyTimeout) s; task state $($tf2.State); LastTaskResult $($tf2.LastResult): $why. For the exact startup failure run s5-ipc-verify.ps1 (launch model A)"
    } else {
        Add-V 'S56-V02-start' 'INCONCLUSIVE' "$($procs.Count) broker processes (pids $(@($procs | ForEach-Object { $_.ProcessId }) -join ',')): cannot tell which one the task started"
    }
    if ($v[$v.Count - 1].Verdict -cne 'PASS') { return @{ Verdicts = @($v.ToArray()); StoppedAt = 'S56-V02-start'; BrokerPid = $bpid } }
    # V03
    $end = (Get-Date).AddSeconds($Ctx.ReadyTimeout); while (-not (Test-PipePresent 'ultron-broker') -and (Get-Date) -lt $end) { Start-Sleep -Milliseconds 300 }
    if (Test-PipePresent 'ultron-broker') { Add-V 'S56-V03-pipe' 'PASS' 'pipe \\.\pipe\ultron-broker is present' } else { Add-V 'S56-V03-pipe' 'FAIL' 'the pipe did not appear' }
    # V04
    $ar = Get-AuditRecords $Ctx.AuditDir $startUtc
    $bs = @($ar.Records | Where-Object { (Get-Prop $_ 'type') -ceq 'broker_start' -and "$(Get-Prop $_ 'pid')" -ceq "$bpid" -and (Test-TsSince (Get-Prop $_ 'ts') $startUtc) })
    if ($ar.Error) { Add-V 'S56-V04-audit-start' 'INCONCLUSIVE' "audit read error: $($ar.Error)" }
    elseif ($bs.Count -ne 1) { Add-V 'S56-V04-audit-start' 'FAIL' "$($bs.Count) broker_start record(s) for pid $bpid since the start (want exactly 1)" }
    else {
        $r = $bs[0]; $why = @()
        if ("$(Get-Prop $r 'mode')" -cne 'production') { $why += "mode '$(Get-Prop $r 'mode')'" }
        if ("$(Get-Prop $r 'audit_chain')" -cne 'on') { $why += "audit_chain '$(Get-Prop $r 'audit_chain')' (want on)" }
        if ("$(Get-Prop $r 'sid')" -cne $Ctx.BrokerSid) { $why += "sid '$(Get-Prop $r 'sid')' is not the ultron-broker SID" }
        if ($why.Count -eq 0) { Add-V 'S56-V04-audit-start' 'PASS' "broker_start of pid ${bpid}: mode production, audit_chain on, sid = ultron-broker" } else { Add-V 'S56-V04-audit-start' 'FAIL' ($why -join '; ') }
    }
    # V05 .. V11: the agent run, the hasna run
    $P = @{ Fixture = "$($Ctx.Root)\workspace"; KillPath = $Ctx.KillFlag; StampTag = $Ctx.Stamp }
    $ra = Invoke-S56Run $Ctx 'agent' 'A' (New-S56ClientCode 'A' $Ctx.PipeName $bpid $P)
    $rh = Invoke-S56Run $Ctx 'owner' 'H' (New-S56ClientCode 'H' $Ctx.PipeName $bpid $P)
    $ma = $ra.Map; $mh = $rh.Map
    if ($null -eq $ma) { Add-V 'S56-V05-agent-client' 'INCONCLUSIVE' "no usable agent result lines (exit $($ra.Exit))" }
    else {
        $pidOk = ($ma.Contains('a_pid') -and $ma['a_pid'].Status -ceq 'OK' -and $ma['a_pid'].Detail -ceq "$bpid")
        $usr = ($ma.Contains('a_token_user') -and $ma['a_token_user'].Status -ceq 'OK' -and $ma['a_token_user'].Detail -ceq $Ctx.BrokerSid -and $Ctx.AgentSid -cne $Ctx.BrokerSid)
        if ($pidOk -and $usr) { Add-V 'S56-V05-agent-client' 'PASS' "the pipe server pid is $bpid and its process token user is the ultron-broker SID" }
        elseif ($ma.Contains('a_pid') -and $ma['a_pid'].Status -cne 'OK') { Add-V 'S56-V05-agent-client' 'FAIL' "a_pid: $($ma['a_pid'].Status):$($ma['a_pid'].Detail)" }
        else { Add-V 'S56-V05-agent-client' 'FAIL' "pid ok: $pidOk; token user ok: $usr ($(if ($ma.Contains('a_token_user')) { $ma['a_token_user'].Status + ':' + $ma['a_token_user'].Detail }))" }
    }
    $groups = @(); $readable = $false
    if ($null -ne $ma -and $ma.Contains('a_token_groups') -and $ma['a_token_groups'].Status -ceq 'OK') { $groups = @($ma['a_token_groups'].Detail -split ' ' | Where-Object { $_ }); $readable = ($groups.Count -gt 0) }
    $ltInfo = @{}
    $authId = $null; if ($null -ne $ma -and $ma.Contains('a_token_authid') -and $ma['a_token_authid'].Status -ceq 'OK' -and $ma['a_token_authid'].Detail -cmatch '^[0-9]{1,20}\z') { $authId = $ma['a_token_authid'].Detail }
    $rl = Invoke-S56Run $Ctx 'owner' 'L' (New-S56LsaCode $authId)   # read now, while the broker is alive and before any call that could end it
    $lsaR = Get-S56LsaFromMap $rl.Map $ltInfo; $lt = $lsaR.Type
    $own = @($lsaR.OwnLogonSids)
    $bv = Get-S56BatchVerdict @{ Readable = $readable; Groups = $groups; OwnerLogonSids = $own; LogonType = $lt; LsaSid = $lsaR.LsaSid; ExpectedSid = $Ctx.BrokerSid; BrokerLuid = $lsaR.BrokerLuid; OwnLuid = $lsaR.OwnLuid; LogonTypeError = "$($ltInfo['Error'])" }
    Add-V 'S56-V06-batch-logon' $bv.Verdict "$($bv.Detail); token groups: $($groups -join ' ')"
    Add-V 'S56-V07-logon-session' 'INFO' "LsaGetLogonSessionData of the broker token AuthenticationId $($lsaR.BrokerLuid) (own $($lsaR.OwnLuid)) LogonType $lt $($ltInfo['Error']) (4 = batch, 2 = interactive, 5 = service); owner logon SID(s) $($own -join ',')"
    $hv = Get-S56HardenVerdict $ma
    Add-V 'S56-V08-harden' $hv.Verdict $hv.Detail
    if ($null -ne $ma -and $ma.Contains('a_list') -and $ma['a_list'].Status -ceq 'OK' -and $ma['a_list'].Detail -ceq 'allow:OK') { Add-V 'S56-V09-ipc-allow' 'PASS' 'fs.list of the workspace root through the pipe: allow:OK' }
    elseif ($null -eq $ma -or -not $ma.Contains('a_list')) { Add-V 'S56-V09-ipc-allow' 'INCONCLUSIVE' 'no a_list result line' }
    else { Add-V 'S56-V09-ipc-allow' 'FAIL' "a_list: $($ma['a_list'].Status):$($ma['a_list'].Detail)" }
    $ids = @(); if ($null -ne $ma -and $ma.Contains('calls') -and $ma['calls'].Detail) { $ids = @($ma['calls'].Detail -split ',' | Where-Object { $_ }) }
    $ar2 = Get-AuditRecords $Ctx.AuditDir $startUtc
    if ($ids.Count -ne 1) { Add-V 'S56-V10-audit-call' 'INCONCLUSIVE' "the agent run reported $($ids.Count) call id(s), want 1" }
    else {
        $hit = @($ar2.Records | Where-Object { "$(Get-Prop $_ 'call_id')" -ceq $ids[0] })
        if ($hit.Count -eq 1) { Add-V 'S56-V10-audit-call' 'PASS' "exactly one audit record for call $($ids[0])" } else { Add-V 'S56-V10-audit-call' 'FAIL' "$($hit.Count) audit records for call $($ids[0]) (want 1)" }
    }
    if ($null -eq $mh -or -not $mh.Contains('h_open')) { Add-V 'S56-V11-pipe-dacl' 'INCONCLUSIVE' 'no h_open result line' }
    elseif ($mh['h_open'].Status -ceq 'OK') { Add-V 'S56-V11-pipe-dacl' 'FAIL' 'hasna OPENED the pipe (the DACL must name only ultron-agent, ultron-broker and SYSTEM)' }
    elseif ($mh['h_open'].Status -ceq 'DENIED' -and $mh['h_open'].Detail -ceq 'winerror=5' -and $null -ne $ma -and $ma.Contains('a_pid') -and $ma['a_pid'].Status -ceq 'OK') { Add-V 'S56-V11-pipe-dacl' 'PASS' 'hasna refused (winerror=5) while the agent connected with 0x00100083 (behavioural proof; the pipe DACL itself is not readable)' }
    else { Add-V 'S56-V11-pipe-dacl' 'INCONCLUSIVE' "h_open $($mh['h_open'].Status):$($mh['h_open'].Detail); agent connect not proven" }
    # V12
    $v02 = @($v | Where-Object { $_.Id -ceq 'S56-V02-start' })[0].Verdict; $v06 = $bv.Verdict
    if ($v02 -ceq 'PASS' -and $v06 -ceq 'PASS') { Add-V 'S56-V12-batch-right' 'PASS' 'the task started and the token is a batch logon: the logon right was available (no secedit read)' }
    elseif ($v06 -ceq 'FAIL') { Add-V 'S56-V12-batch-right' 'FAIL' 'the broker did not get a batch logon' }
    else { Add-V 'S56-V12-batch-right' 'INCONCLUSIVE' "V02 $v02, V06 $v06" }
    # V13: the task security descriptor under attack, as the agent and as the broker
    $rows = @()
    foreach ($who in 'agent', 'broker') {
        foreach ($op in @(@('query', @('/query', '/tn', $TaskName)), @('run', @('/run', '/tn', $TaskName)), @('end', @('/end', '/tn', $TaskName)), @('change', @('/change', '/tn', $TaskName, '/disable')), @('delete', @('/delete', '/tn', $TaskName, '/f')))) {
            if ($who -ceq 'broker' -and $op[0] -ceq 'end') { continue }   # the broker's own /end runs LAST, after the owner kill (it would end the broker mid-test)
            $rows += @{ Acct = $who; Op = $op[0]; Exit = (Invoke-S56Schtasks $Ctx $who "T-$who-$($op[0])" $op[1]) }
        }
    }
    $tf3 = Get-TaskFacts; $again = Get-TaskDefVerdict $tf3 $Ctx.HasnaSid $Ctx.BrokerSid $Ctx.Account
    $av = Get-S56AttackVerdict $rows (Test-IpcProcAlive $bpid) ($again.Verdict -ceq 'PASS')
    Add-V 'S56-V13-task-sd-attack' $av.Verdict "$($av.Detail); exits: $(@($rows | ForEach-Object { "$($_.Acct)/$($_.Op)=$($_.Exit)" }) -join ' ')"
    # V14: KILL present
    $kc = $false
    try {
        if (Test-Path -LiteralPath $Ctx.KillFlag) { throw 'a KILL file appeared: not touching it' }
        [IO.File]::Create($Ctx.KillFlag).Dispose(); $kc = $true
        Write-Action "created $($Ctx.KillFlag) (this script deletes exactly this file again)"
        $rk = Invoke-S56Run $Ctx 'agent' 'K' (New-S56ClientCode 'K' $Ctx.PipeName $bpid $P)
        $kv = Get-S56KillVerdict $rk.Map
        Add-V 'S56-V14-kill-file' $kv.Verdict $kv.Detail
    } finally {
        if ($kc -and (Test-Path -LiteralPath $Ctx.KillFlag)) { [IO.File]::Delete($Ctx.KillFlag); Write-Action "deleted $($Ctx.KillFlag)" }
    }
    # V15: the owner ends the broker from an unelevated prompt (this script never kills a process)
    $pf = Join-Path $Ctx.LogDir "s56-batch-$($Ctx.Stamp).pid"
    Write-Host ''
    Write-Host "NOW: from a normal (unelevated) PowerShell run:  powershell -NoProfile -ExecutionPolicy Bypass -File $Repo\scripts\s5-ipc-owner-kill.ps1 -PidFile $pf" -ForegroundColor Yellow
    Write-Host "WAITING: until the companion prints its S5 KILL RESULT line (or press Enter here to stop waiting; safety ceiling $($Ctx.KillWaitSec) s)." -ForegroundColor Yellow
    $t0 = Get-Date; $goneAt = $null; $lastBeat = $t0; $kl = @(); $ktext = ''; $state = 'wait'
    while ($true) {
        $alive = Test-IpcProcAlive $bpid
        if (-not $alive -and $null -eq $goneAt) { $goneAt = Get-Date }
        $kl = @(Get-ChildItem -LiteralPath $Ctx.LogDir -Filter 's5-ipc-owner-kill-*.transcript.log' -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTimeUtc -ge $startUtc } | Sort-Object LastWriteTime)
        $ktext = ''; if ($kl.Count -gt 0) { $ktext = (Read-IpcFile $kl[$kl.Count - 1].FullName) }
        $key = $false; try { while ([Console]::KeyAvailable) { if ([Console]::ReadKey($true).Key -eq 'Enter') { $key = $true } } } catch { }   # stdin redirected: no key
        $goneFor = 0; if ($null -ne $goneAt) { $goneFor = [int]((Get-Date) - $goneAt).TotalSeconds }
        $state = (Get-S56KillWaitState $alive $ktext $key (((Get-Date) - $t0).TotalSeconds -ge $Ctx.KillWaitSec) $goneFor).State
        if ($state -cne 'wait') { break }
        if (((Get-Date) - $lastBeat).TotalSeconds -ge 15) { $lastBeat = Get-Date; Write-Host "WAITING: $([int]((Get-Date) - $t0).TotalSeconds) s, broker pid $bpid alive: $alive; run the NOW command above from an UNELEVATED prompt, or press Enter here to stop waiting." -ForegroundColor Yellow }
        Start-Sleep -Milliseconds 500
    }
    Write-Host "wait ended: $state"
    $gone = (-not (Test-IpcProcAlive $bpid))
    $kres = ($ktext -cmatch '(?m)^S5 KILL RESULT: PASS')
    Start-Sleep -Milliseconds 1500
    $tf4 = Get-TaskFacts
    if ($gone -and $kres -and -not (Test-PipePresent 'ultron-broker') -and $tf4.Error -eq '' -and $tf4.State -cne 'Running') { Add-V 'S56-V15-owner-kill' 'PASS' "the unelevated owner kill printed S5 KILL RESULT: PASS, the process is gone, the pipe is gone, task state $($tf4.State) (LastTaskResult $($tf4.LastResult))" }
    elseif (-not $gone) { Add-V 'S56-V15-owner-kill' 'INCONCLUSIVE' "pid $bpid is still alive (wait ended: $state): run the kill command above, then s56-batch-rollback.ps1 or re-run" }
    else { Add-V 'S56-V15-owner-kill' 'FAIL' "process gone: $gone; companion PASS line found: $kres; pipe gone: $(-not (Test-PipePresent 'ultron-broker')); task state $($tf4.State)" }
    # V15b: after the owner kill the broker must NOT be able to start its task again and no ultron-broker-owned process may remain (kill bypass); then the broker's own /end LAST
    $script:errors = @()
    if ($gone) {
        $exR = Invoke-S56Schtasks $Ctx 'broker' 'T-broker-run-postkill' @('/run', '/tn', $TaskName)
        Start-Sleep -Milliseconds 2500
        $snap = @(Get-ProcSnapshot)
        $rv = Get-S56RestartVerdict $exR @(Get-S56LeftoverBrokerProcs $snap $env:COMPUTERNAME) (Test-OwnerResolution $snap)
        Add-V 'S56-V15b-no-restart' $rv.Verdict $rv.Detail
        $exE = Invoke-S56Schtasks $Ctx 'broker' 'T-broker-end-last' @('/end', '/tn', $TaskName)
        Start-Sleep -Milliseconds 1500
        $ev = Get-S56EndLastVerdict $exE @(Get-S56LeftoverBrokerProcs @(Get-ProcSnapshot) $env:COMPUTERNAME)
        Add-V 'S56-V13b-broker-end-last' $ev.Verdict $ev.Detail
    } else {
        Add-V 'S56-V15b-no-restart' 'INCONCLUSIVE' 'V15b not run: the broker is still alive (the owner kill did not happen); nothing was run or ended'
        Add-V 'S56-V13b-broker-end-last' 'INFO' 'not run: the broker is still alive'
    }
    # V16
    $ar3 = Get-AuditRecords $Ctx.AuditDir $startUtc
    Add-V 'S56-V16-audit-hash' 'INFO' "audit file(s): $(@($ar3.Files | ForEach-Object { $_.Name + ' SHA-256 ' + $_.Sha }) -join '; '). Now run s5-state-verify.ps1-style chain check: .venv python -I -B scripts\verify-audit-chain.py"
    return @{ Verdicts = @($v.ToArray()); StoppedAt = $stop; BrokerPid = $bpid }
}
# ---- end of runner ----------------------------------------------------------------------------------------------------------------------

# ---- main -------------------------------------------------------------------------------------------------------------------------------
if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir | Out-Null }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$transcript = Join-Path $LogDir "s56-batch-$stamp.transcript.log"
Start-Transcript -Path $transcript | Out-Null
$sum = $null; $credAgent = $null; $credBroker = $null; $exit = 1
try {
    Write-Host "ULTRON S5.6 batch-logon verify (stamp $stamp, ReadyTimeout $ReadyTimeout, KillWaitSec $KillWaitSec)"
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Stop-Script 'not elevated' }
    if ($id.Name -notmatch '\\hasna$') { Stop-Script "user is $($id.Name), not hasna" }
    $H = $id.User.Value
    $agent = Get-LocalUser -Name 'ultron-agent' -ErrorAction SilentlyContinue; $broker = Get-LocalUser -Name 'ultron-broker' -ErrorAction SilentlyContinue
    $aSid = ''; if ($agent) { $aSid = $agent.SID.Value }; $bSid = ''; if ($broker) { $bSid = $broker.SID.Value }
    $account = "$env:COMPUTERNAME\ultron-broker"
    Write-Check "OWNER IDENTITY $($id.Name) $H; ultron-agent $aSid; ultron-broker $bSid"
    $git = @(& git -C $Repo status --porcelain 2>&1 | ForEach-Object { "$_" })
    $tf = Get-TaskFacts
    $def = Get-TaskDefVerdict $tf $H $bSid $account
    $pidLive = $false
    foreach ($pf in @(Get-ChildItem -LiteralPath $LogDir -Filter 's56-batch-*.pid' -File -ErrorAction SilentlyContinue)) {
        $m = [regex]::Match([IO.File]::ReadAllText($pf.FullName), 'pid=(\d+)'); if ($m.Success -and (Get-Process -Id ([int]$m.Groups[1].Value) -ErrorAction SilentlyContinue)) { $pidLive = $true }
    }
    $facts = @{ Elevated = $true; UserName = $id.Name; AgentSid = $aSid; BrokerSid = $bSid; TaskExists = ($tf.Error -eq '' -and $tf.Xml -ne ''); TaskDefOk = ($def.Verdict -ceq 'PASS'); TaskReady = ($tf.State -ceq 'Ready')
                SidFileOk = (Test-Path -LiteralPath $SidFile -PathType Leaf); StateExists = (Test-Path -LiteralPath $StateDir -PathType Container); GitClean = ($git.Count -eq 0)
                KillPresent = (Test-Path -LiteralPath $KillFlag); PipeExists = (Test-PipePresent 'ultron-broker'); BrokerPythonRunning = (@(Get-BrokerProcs).Count -gt 0); LivePidFile = $pidLive }
    $pre = Test-S56VerifyPreflight $facts
    if (-not $pre.Ok) { if ($git.Count) { $git | ForEach-Object { Write-Host "git: $_" } }; Write-Check "task definition check: $($def.Detail)"; Stop-Script $pre.Reason }
    foreach ($f in @("$Repo\src\ultron\broker_service.py", "$Repo\scripts\s56-batch-verify.ps1", "$Repo\scripts\s5-ipc-owner-kill.ps1")) { Write-Host ("SHA-256 {0}  {1}" -f (Get-FileSha256Hex $f), $f.Substring($Repo.Length + 1)) }
    Write-Host 'Preflight passed. This run will:'
    Write-Host '  - start the task \ULTRON\Broker ONCE (the real production broker under the task logon) and probe it as hasna and ultron-agent'
    Write-Host '  - run schtasks /query /run /end /change /delete on the task as ultron-agent and ultron-broker (all must fail; if one succeeds the task is damaged: apply again)'
    Write-Host '  - create and delete runtime\kill\KILL; write PERMANENT audit records (runtime\audit is append-only; they cannot be rolled back)'
    Write-Host '  - ask YOU to run scripts\s5-ipc-owner-kill.ps1 -PidFile <file> from an UNELEVATED prompt to end the broker (this script kills nothing)'
    if ((Read-Host 'Type YES (capitals) to run the S5.6 batch-logon verification') -cne 'YES') { Stop-Script 'not confirmed; nothing run' }
    $credAgent  = Get-Credential -UserName "$env:COMPUTERNAME\ultron-agent"  -Message 'Password for ultron-agent (not stored)'
    $credBroker = Get-Credential -UserName "$env:COMPUTERNAME\ultron-broker" -Message 'Password for ultron-broker (not stored; used only for the V13 attack calls)'
    $ctx = @{ Root = $Repo; Stamp = $stamp; LogDir = $LogDir; PyAgent = $PyAgent; PyBroker = $PyBroker; WdAgent = "$Repo\runtime\python-agent"; WdBroker = "$Repo\runtime\python-broker"
              CredAgent = $credAgent; CredBroker = $credBroker; AgentSid = $aSid; BrokerSid = $bSid; HasnaSid = $H; Account = $account; PipeName = '\\.\pipe\ultron-broker'
              AuditDir = $AuditDir; KillFlag = $KillFlag; ReadyTimeout = $ReadyTimeout; KillWaitSec = $KillWaitSec; Launcher = ${function:Invoke-S4StartProcess} }
    $r = Invoke-S56Verify $ctx
    Write-Host ''
    foreach ($x in @($r.Verdicts)) { Write-Host "S56 RESULT $($x.Id) $($x.Verdict)"; Write-Host "        detail: $($x.Detail)" }
    $s = Get-S56Summary @($r.Verdicts) $r.StoppedAt
    $sum = $s.Line
    if ($s.Pass) { $exit = 0; Write-Host 'S56 BATCH PASSED (the real broker started and served under the scheduled-task logon; Claude must still read this transcript and the owner must sign)' }
    else { Write-Host 'S56 BATCH NOT PASSED (a FAIL, an INCONCLUSIVE or an incomplete run: read the lines above; do not loosen anything)' -ForegroundColor Red }
    if ($r.BrokerPid -gt 0 -and (Test-IpcProcAlive $r.BrokerPid)) { Write-Host "NOTE: broker pid $($r.BrokerPid) is still alive. From an UNELEVATED prompt: powershell -NoProfile -ExecutionPolicy Bypass -File $Repo\scripts\s5-ipc-owner-kill.ps1 -PidFile $LogDir\s56-batch-$stamp.pid" -ForegroundColor Yellow }
} catch {
    Write-Host "$_" -ForegroundColor Red
} finally {
    $credAgent = $null; $credBroker = $null
    Write-Host ''
    if ($sum) { Write-Host $sum } else { Write-Host 'Summary: not reached; run INCONCLUSIVE (see the error above).' }
    Stop-Transcript | Out-Null
    try { Write-Host "Transcript $transcript SHA-256 $(Get-FileSha256Hex $transcript)" } catch { }
}
exit $exit
