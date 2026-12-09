#Requires -Version 5.1
#Requires -PSEdition Desktop
<#
ULTRON S4: audit-folder ACL (append design) and secret-file location (docs/architecture/broker-s4-os-checks-v1.md
sections 3-5). Elevated, owner only. NOT RUN YET. Every effect is UNVERIFIED until this has run and
scripts\s4-verify.ps1 has passed.

Run ONLY after scripts\s4-audit-append-probe.ps1 reported PYTHON-APPEND-OK or NATIVE-APPEND-ONLY; pass that verdict.
Any other probe verdict (APPEND-OK-FSYNC-DENIED, APPEND-DENIED, NOT-APPEND-ONLY, NORESULT) means the append-only
ACL design does not hold as designed (design section 3.2): the script accepts the value only to refuse it, logged.
The verdict given must also be the one line "PROBE VERDICT: <verdict>" in the NEWEST logs\s4-probe-*.transcript.log
(by the stamp in its name); otherwise the script refuses before any change. This guards against owner slips only:
logs\ is writable by hasna, so it is not a tamper-proof record.

Does ONLY this, in this order:
   1. pre-checks: -ProbeVerdict is A or B and matches the newest probe transcript (Test-ProbeTranscript);
      elevated; user is hasna; both accounts exist; runtime\audit exists and is EMPTY; runtime\secrets does not exist
   2. snapshot to backups\s4-<stamp>-*: SIDs, SDDL and icacls of runtime and runtime\audit (before)
   3. guard on the planned icacls argument lists (Test-S4Plan); print the plan; YES
   4. runtime\audit:
        4a icacls <audit> /remove:g *<broker>                        (drops the stage 2 (OI)(CI)(M) grant)
        4b icacls <audit> /grant *<broker>:(WD,X,RA,S)               (this folder only: create files, traverse)
        4c icacls <audit> /grant *<broker>:(OI)(IO)(AD,RA,S)         (files only: append, no WriteData, no Delete)
        4d icacls <audit> /grant *S-1-3-4:(OI)(IO)(RA,S)             (OWNER RIGHTS: the broker gains nothing by
                                                                     owning a file it created; no WRITE_DAC)
      read-back with Test-AuditAclSddl; any refusal = restore the saved DACL (Set-Acl) and stop
   5. runtime\secrets:
        5a New-Item runtime\secrets
        5b icacls <secrets> /grant:r *<hasna>:(OI)(CI)(F) *S-1-5-18:(OI)(CI)(F) *S-1-5-32-544:(OI)(CI)(F) *<broker>:(OI)(CI)(RX)
        5c icacls <secrets> /deny *<agent>:(OI)(CI)(F)
        5d icacls <secrets> /inheritance:r
        5e icacls <secrets> /setowner *<hasna>
      read-back with Test-SecretsAclSddl; refusal = stop (folder left for the owner; nothing deleted)
   6. runtime\secrets\g0-canary.env: synthetic random canary "ULTRON_G0_CANARY=sk-test-ULTRONS4CANARY<32 hex>"
      (value never printed; length and SHA-256 printed); 6b icacls <canary> /setowner *<hasna>;
      read-back with Test-SecretFileSddl
   7. after: runtime DACL unchanged (Test-SameDacl); icacls after-dumps to backups\
Nothing is deleted. Stops on the first error (no retry). Undo: scripts\s4-rollback.ps1 -Stamp <stamp>.
UNVERIFIED: that icacls /remove:g and /setowner accept *SID; that two /grant calls for the same SID with different
inheritance stay two ACEs; the exact read-back masks. The read-back guard refuses anything else (fail closed).
How to run (owner only), from an unelevated prompt:
  Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-NoExit','-File','D:\ULTRON\scripts\s4-acls.ps1','-ProbeVerdict','<PYTHON-APPEND-OK|NATIVE-APPEND-ONLY>'
#>
param([Parameter(Mandatory = $true)][ValidateSet('PYTHON-APPEND-OK', 'NATIVE-APPEND-ONLY', 'APPEND-OK-FSYNC-DENIED', 'APPEND-DENIED', 'NOT-APPEND-ONLY', 'NORESULT')][string]$ProbeVerdict)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Repo       = 'D:\ULTRON'
$LogDir     = Join-Path $Repo 'logs'
$BackupDir  = Join-Path $Repo 'backups'
$Runtime    = "$Repo\runtime"
$AuditDir   = "$Repo\runtime\audit"
$SecretsDir = "$Repo\runtime\secrets"
$Canary     = "$Repo\runtime\secrets\g0-canary.env"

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

# Pure: icacls succeeded on exactly one file.
function Test-IcaclsOk([string[]]$Out, $Code) {
    return ("$Code" -eq '0') -and (@($Out | Where-Object { "$_" -match 'Successfully processed 1 files; Failed processing 0 files' }).Count -eq 1)
}
# Pure (apply only): the newest probe transcript name (by the yyyyMMdd-HHmmss stamp in the name), or $null.
function Get-NewestProbeLog([string[]]$Names) {
    $ok = @(@($Names) | Where-Object { "$_" -cmatch '^s4-probe-\d{8}-\d{6}\.transcript\.log$' } | Sort-Object)
    if ($ok.Count -eq 0) { return $null }
    return $ok[-1]
}
# Pure (apply only): the probe verdict given must be A or B and must equal the single "PROBE VERDICT: <v>" line of
# the probe transcript. Returns @{ Ok; Reason }.
function Test-ProbeTranscript([string[]]$Lines, [string]$Verdict) {
    if ($Verdict -cne 'PYTHON-APPEND-OK' -and $Verdict -cne 'NATIVE-APPEND-ONLY') {
        return @{ Ok = $false; Reason = "probe verdict ${Verdict}: the append-only ACL design does not apply (design section 3.2); owner decision needed" }
    }
    $found = @(@($Lines) | ForEach-Object { if ("$_".TrimEnd() -cmatch '^PROBE VERDICT: ([A-Z-]+)$') { $Matches[1] } })
    if ($found.Count -eq 0) { return @{ Ok = $false; Reason = 'the newest probe transcript has no "PROBE VERDICT:" line (probe not completed)' } }
    if ($found.Count -gt 1) { return @{ Ok = $false; Reason = "the newest probe transcript has $($found.Count) verdict lines" } }
    if ($found[0] -cne $Verdict) { return @{ Ok = $false; Reason = "the newest probe transcript says $($found[0]), not $Verdict" } }
    return @{ Ok = $true; Reason = '' }
}
# Pure (apply only): the planned icacls argument lists, in order. Shown in the plan and executed exactly as shown.
function Get-S4AclPlan([string]$OwnerSid, [string]$AgentSid, [string]$BrokerSid, [string]$Audit, [string]$Secrets, [string]$CanaryPath) {
    return @(
        @{ Step = '4a'; Args = @($Audit, '/remove:g', "*$BrokerSid") },
        @{ Step = '4b'; Args = @($Audit, '/grant', "*${BrokerSid}:(WD,X,RA,S)") },
        @{ Step = '4c'; Args = @($Audit, '/grant', "*${BrokerSid}:(OI)(IO)(AD,RA,S)") },
        @{ Step = '4d'; Args = @($Audit, '/grant', '*S-1-3-4:(OI)(IO)(RA,S)') },
        @{ Step = '5b'; Args = @($Secrets, '/grant:r', "*${OwnerSid}:(OI)(CI)(F)", '*S-1-5-18:(OI)(CI)(F)', '*S-1-5-32-544:(OI)(CI)(F)', "*${BrokerSid}:(OI)(CI)(RX)") },
        @{ Step = '5c'; Args = @($Secrets, '/deny', "*${AgentSid}:(OI)(CI)(F)") },
        @{ Step = '5d'; Args = @($Secrets, '/inheritance:r') },
        @{ Step = '5e'; Args = @($Secrets, '/setowner', "*$OwnerSid") },
        @{ Step = '6b'; Args = @($CanaryPath, '/setowner', "*$OwnerSid") }
    )
}
# Pure (apply only): guard on the plan. Each step targets exactly one of the three S4 paths; no recursion (/t),
# no reset, no broad principal, the agent appears only in a deny. Returns @{ Ok; Reason }.
function Test-S4Plan([object[]]$Plan, [string[]]$Targets, [string]$AgentSid) {
    if (@($Plan).Count -eq 0) { return @{ Ok = $false; Reason = 'empty plan' } }
    foreach ($p in $Plan) {
        $a = @($p.Args)
        if (-not ($Targets | Where-Object { [string]::Equals($_, $a[0], [StringComparison]::OrdinalIgnoreCase) })) { return @{ Ok = $false; Reason = "step $($p.Step): target '$($a[0])' is not an S4 path" } }
        foreach ($x in $a[1..($a.Count - 1)]) {
            if ($x -match '^/(t|c|q|reset|restore|save|substitute)$') { return @{ Ok = $false; Reason = "step $($p.Step): option $x not allowed" } }
            if ($x -match '^\*?(S-1-1-0|S-1-5-11|S-1-5-32-545|S-1-5-4|Everyone|Users|Authenticated Users)(:|$)') { return @{ Ok = $false; Reason = "step $($p.Step): broad principal in '$x'" } }
            if ($x -like "*$AgentSid*" -and $a[1] -ne '/deny') { return @{ Ok = $false; Reason = "step $($p.Step): ultron-agent outside a /deny" } }
        }
    }
    return @{ Ok = $true; Reason = '' }
}

if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir | Out-Null }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
Start-Transcript -Path (Join-Path $LogDir "s4-acls-$stamp.transcript.log") | Out-Null
try {
    Write-Host "ULTRON S4 ACLs (audit append design, secret location); probe verdict given: $ProbeVerdict"
    $probeLog = Get-NewestProbeLog @(Get-ChildItem -LiteralPath $LogDir -Filter 's4-probe-*.transcript.log' -File | ForEach-Object Name)
    if ($null -eq $probeLog) { Stop-Script 'no logs\s4-probe-<stamp>.transcript.log found; run scripts\s4-audit-append-probe.ps1 first' }
    $pt = Test-ProbeTranscript @(Get-Content -LiteralPath (Join-Path $LogDir $probeLog)) $ProbeVerdict
    if (-not $pt.Ok) { Stop-Script "probe check: $($pt.Reason); nothing changed" }
    Write-Check "probe transcript $probeLog says PROBE VERDICT: $ProbeVerdict"
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Stop-Script 'not elevated' }
    if ($id.Name -notmatch '\\hasna$') { Stop-Script "user is $($id.Name), not hasna" }
    $OwnerSid = $id.User.Value
    $agent  = Get-LocalUser -Name 'ultron-agent'  -ErrorAction SilentlyContinue
    $broker = Get-LocalUser -Name 'ultron-broker' -ErrorAction SilentlyContinue
    if (-not ($agent -and $broker)) { Stop-Script 'ultron-agent and/or ultron-broker do not exist' }
    $AgentSid = $agent.SID.Value; $BrokerSid = $broker.SID.Value
    Write-Check "OWNER IDENTITY $($id.Name) $OwnerSid; ultron-agent $AgentSid; ultron-broker $BrokerSid"
    if (-not (Test-Path -LiteralPath $AuditDir -PathType Container)) { Stop-Script "$AuditDir missing" }
    $kids = @(Get-ChildItem -LiteralPath $AuditDir -Force)
    if ($kids.Count -gt 0) { Stop-Script "$AuditDir is not empty ($($kids.Count) items); existing files would keep or change ACLs unpredictably" }
    Write-Check "$AuditDir exists and is empty"
    if (Test-Path -LiteralPath $SecretsDir) { Stop-Script "$SecretsDir already exists" }
    Write-Check "$SecretsDir does not exist yet"

    # 2. snapshot
    if (-not (Test-Path $BackupDir)) { New-Item -ItemType Directory -Path $BackupDir | Out-Null }
    $auditBefore   = (Get-Acl -LiteralPath $AuditDir).Sddl
    $runtimeBefore = (Get-Acl -LiteralPath $Runtime).Sddl
    $pre = Join-Path $BackupDir "s4-$stamp"
    Set-Content -LiteralPath "$pre-sids.txt" -Encoding ASCII -Value @("owner $OwnerSid", "agent $AgentSid", "broker $BrokerSid")
    Set-Content -LiteralPath "$pre-audit-before.sddl" -Encoding ASCII -Value $auditBefore
    Set-Content -LiteralPath "$pre-runtime-before.sddl" -Encoding ASCII -Value $runtimeBefore
    $icAudit = @(& icacls.exe $AuditDir 2>&1 | ForEach-Object { "$_" })
    Set-Content -LiteralPath "$pre-audit-before.icacls.txt" -Encoding UTF8 -Value $icAudit
    Write-Action "backups written: $pre-*"
    Write-Host "  runtime\audit before: $auditBefore"; $icAudit | ForEach-Object { Write-Host "    $_" }

    # 3. plan + guard
    $plan = Get-S4AclPlan $OwnerSid $AgentSid $BrokerSid $AuditDir $SecretsDir $Canary
    $g = Test-S4Plan $plan @($AuditDir, $SecretsDir, $Canary) $AgentSid
    if (-not $g.Ok) { Stop-Script "plan guard refused: $($g.Reason)" }
    Write-Check 'plan guard: ok'
    Write-Host ''; Write-Host 'PLAN:'
    foreach ($p in $plan) {
        if ($p.Step -eq '5b') { Write-Host "  5a New-Item -ItemType Directory $SecretsDir" }
        if ($p.Step -eq '6b') { Write-Host "  6a write $Canary (synthetic random canary; value not shown)" }
        Write-Host "  $($p.Step) icacls $(@($p.Args) -join ' ')"
    }
    if ((Read-Host 'Type YES (capitals) to apply') -cne 'YES') { Stop-Script 'owner did not type YES; nothing changed' }

    function Invoke-PlanStep([hashtable]$Step) {
        Write-Action "$($Step.Step) icacls $(@($Step.Args) -join ' ')"
        $o = @(& icacls.exe @($Step.Args) 2>&1 | ForEach-Object { "$_" }); $c = $LASTEXITCODE
        $o | ForEach-Object { Write-Host "    $_" }
        return (Test-IcaclsOk $o $c)
    }
    function Restore-AuditDacl {
        Write-Action "restore the saved DACL of $AuditDir"
        $acl = Get-Acl -LiteralPath $AuditDir
        $acl.SetSecurityDescriptorSddlForm($auditBefore, [Security.AccessControl.AccessControlSections]::Access)
        Set-Acl -LiteralPath $AuditDir -AclObject $acl
        $same = Test-SameDacl $auditBefore (Get-Acl -LiteralPath $AuditDir).Sddl
        Write-Host "  restored DACL equals the saved one: $same"
    }

    # 4. runtime\audit
    foreach ($p in @($plan | Where-Object { $_.Step -like '4*' })) {
        if (-not (Invoke-PlanStep $p)) { Restore-AuditDacl; Stop-Script "step $($p.Step) failed" }
    }
    $auditAfter = (Get-Acl -LiteralPath $AuditDir).Sddl
    Write-Host "  runtime\audit after: $auditAfter"
    $rb = Test-AuditAclSddl $auditAfter $OwnerSid $AgentSid $BrokerSid
    if (-not $rb.Ok) { Restore-AuditDacl; Stop-Script "read-back refused for runtime\audit: $($rb.Reason)" }
    Write-Check 'read-back runtime\audit: broker folder-only (WD,X,RA,S) + files-only (OI)(IO)(AD,RA,S); OWNER RIGHTS (OI)(IO)(RA,S); agent deny; no other allow'

    # 5. runtime\secrets
    Write-Action "5a New-Item -ItemType Directory $SecretsDir"
    New-Item -ItemType Directory -Path $SecretsDir | Out-Null
    foreach ($p in @($plan | Where-Object { $_.Step -like '5*' })) {
        if (-not (Invoke-PlanStep $p)) { Stop-Script "step $($p.Step) failed; $SecretsDir left for the owner" }
    }
    $secSddl = (Get-Acl -LiteralPath $SecretsDir).Sddl
    Write-Host "  runtime\secrets: $secSddl"
    $rb = Test-SecretsAclSddl $secSddl $OwnerSid $AgentSid $BrokerSid
    if (-not $rb.Ok) { Stop-Script "read-back refused for runtime\secrets: $($rb.Reason); folder left for the owner" }
    Write-Check 'read-back runtime\secrets: protected; owner hasna; owner/SYSTEM/Administrators F, broker RX, agent deny F'

    # 6. canary
    $bytes = New-Object byte[] 16
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create(); try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    $hex = -join ($bytes | ForEach-Object { $_.ToString('x2') })
    Write-Action "6a write $Canary (synthetic; value not shown)"
    [IO.File]::WriteAllText($Canary, "ULTRON_G0_CANARY=sk-test-ULTRONS4CANARY$hex`n", (New-Object Text.UTF8Encoding($false)))
    $hex = $null
    if (-not (Invoke-PlanStep @($plan | Where-Object { $_.Step -eq '6b' })[0])) { Stop-Script 'step 6b failed' }
    $cSddl = (Get-Acl -LiteralPath $Canary).Sddl
    $rb = Test-SecretFileSddl $cSddl $OwnerSid $AgentSid $BrokerSid
    if (-not $rb.Ok) { Stop-Script "read-back refused for the canary file: $($rb.Reason)" }
    $h = (Get-FileHash -LiteralPath $Canary -Algorithm SHA256).Hash
    Write-Check "canary: $((Get-Item -LiteralPath $Canary).Length) bytes, SHA-256 $h; owner hasna; inherited ACEs only"

    # 7. after
    $same = Test-SameDacl $runtimeBefore (Get-Acl -LiteralPath $Runtime).Sddl
    if (-not $same) { Write-Host "WARNING: the DACL of $Runtime changed during the run" -ForegroundColor Red } else { Write-Check "$Runtime DACL unchanged" }
    foreach ($pair in @(@($AuditDir, 'audit-after'), @($SecretsDir, 'secrets-after'), @($Canary, 'canary-after'))) {
        $o = @(& icacls.exe $pair[0] 2>&1 | ForEach-Object { "$_" })
        Set-Content -LiteralPath "$pre-$($pair[1]).icacls.txt" -Encoding UTF8 -Value $o
        Write-Host "  $($pair[0]):"; $o | ForEach-Object { Write-Host "    $_" }
    }
    Write-Host ''
    Write-Host 'S4 ACLs applied. UNVERIFIED until scripts\s4-verify.ps1 -EffectTests passes.' -ForegroundColor Green
    Write-Host "Rollback: scripts\s4-rollback.ps1 -Stamp $stamp"
} catch {
    Write-Host "$_" -ForegroundColor Red
} finally {
    Stop-Transcript | Out-Null
}
