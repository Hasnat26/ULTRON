#Requires -Version 5.1
#Requires -PSEdition Desktop
<#
ULTRON S5.5 step 1: create the pinned SID file runtime\config\broker-sids.txt (docs/architecture/broker-s55-design-v1.md C1;
src\ultron\broker_service.py reads it at production start). Elevated, owner only. NOT RUN YET.
Does ONLY this:
   1. pre-checks: elevated; user is hasna; ultron-agent and ultron-broker exist; SIDs read from the local accounts
   2. prints what it will create; asks YES (capitals)
   3. creates runtime\config (only if absent) with a protected DACL: hasna FA, SYSTEM FA, ultron-broker read+execute (0x1200a9)
   4. creates broker-sids.txt (FileMode CreateNew, never overwritten, ASCII, three LF lines broker=/agent=/owner=) with a
      protected DACL created WITH the file: owner hasna, hasna FA, SYSTEM FA, ultron-broker FR; ultron-agent has NO ACE
   5. read-back: owner, protected flag, exact ACE list (Test-SidFileAcl / Test-ConfigDirAcl); text parse (Test-SidFileText)
   6. writes backups\s5-sidfile-<stamp>.txt (what this run created + SHA-256) for s5-sidfile-rollback.ps1 -Stamp
An existing identical file is kept (ACL only verified); a different one stops the script (nothing overwritten, no ACL edited).
Whether ultron-agent really cannot open the file is proven by s5-ipc-verify (C1), which holds the agent password prompt.
Never asks for a password, never touches runtime\audit, runtime\secrets, workspace, other ACLs.
How to run (owner only), from an unelevated prompt:
  Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-NoExit','-File','D:\ULTRON\scripts\s5-sidfile.ps1'
#>
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Repo      = 'D:\ULTRON'
$LogDir    = Join-Path $Repo 'logs'
$BackupDir = Join-Path $Repo 'backups'
$ConfigDir = "$Repo\runtime\config"
$SidFile   = "$ConfigDir\broker-sids.txt"

function Write-Action([string]$Text) { Write-Host "ACTION: $Text" -ForegroundColor Cyan }
function Write-Check([string]$Text)  { Write-Host "CHECK:  $Text" }
function Stop-Script([string]$Text)  { throw "STOPPED: $Text" }

# ---- copied unchanged from s4-verify.ps1 (test22 checks the copy is identical) ---------------------------------------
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
# ---- end of copied function -------------------------------------------------------------------------------------------

# ---- S5.5 sidfile pure functions (offline-tested by test22) ---------------------------------------------------------------
function Test-SidText([string]$S) { return $S -cmatch '^S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+\z' }
function Get-SidMachine([string]$S) { if ($S -cmatch '^S-1-5-21-([0-9]+-[0-9]+-[0-9]+)-[0-9]+\z') { return $Matches[1] }; return '' }
# Text of the file: exactly the three lines the broker parser accepts (broker_service.parse_sid_file). Throws on bad SIDs.
function New-SidFileText([string]$BrokerSid, [string]$AgentSid, [string]$OwnerSid) {
    foreach ($s in $BrokerSid, $AgentSid, $OwnerSid) { if (-not (Test-SidText $s)) { throw "not a local account SID: '$s'" } }
    if (@(@($BrokerSid, $AgentSid, $OwnerSid) | Select-Object -Unique).Count -ne 3) { throw 'the three SIDs must be distinct' }
    if (@(@($BrokerSid, $AgentSid, $OwnerSid) | ForEach-Object { Get-SidMachine $_ } | Select-Object -Unique).Count -ne 1) { throw 'the three SIDs must come from one machine' }
    return "broker=$BrokerSid`nagent=$AgentSid`nowner=$OwnerSid`n"
}
# Pure mirror of broker_service.parse_sid_file: @{ Ok; Reason }. (test22 compares both parsers on the same inputs.)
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
function New-SidFileSddl([string]$OwnerSid, [string]$BrokerSid) {
    foreach ($s in $OwnerSid, $BrokerSid) { if (-not (Test-SidText $s)) { throw "not a local account SID: '$s'" } }
    return "O:${OwnerSid}D:P(A;;FA;;;$OwnerSid)(A;;FA;;;SY)(A;;FR;;;$BrokerSid)"
}
function New-ConfigDirSddl([string]$OwnerSid, [string]$BrokerSid) {
    foreach ($s in $OwnerSid, $BrokerSid) { if (-not (Test-SidText $s)) { throw "not a local account SID: '$s'" } }
    return "O:${OwnerSid}D:P(A;;FA;;;$OwnerSid)(A;;FA;;;SY)(A;;0x1200a9;;;$BrokerSid)"
}
# Pure: exact ACL guard. Owner is the owner account, DACL protected, exactly three explicit non-inheritable allow ACEs:
# owner Full (0x1F01FF), SYSTEM Full, broker $BrokerMask. Anything else (agent, Users, Everyone, deny, extra) fails.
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
# Pure: 'create' (no file), 'keep' (identical text), 'refuse' (a different file exists; it is never overwritten).
function Resolve-SidFileAction([bool]$FileExists, [string]$ExistingText, [string]$WantedText) {
    if (-not $FileExists) { return 'create' }
    if ([string]::Equals($ExistingText, $WantedText, [StringComparison]::Ordinal)) { return 'keep' }
    return 'refuse'
}
# Pure: pre-checks on facts (the main part gathers them). Returns @{ Ok; Reason }; the first failure wins.
function Test-SidfilePreflight($F) {
    if (-not $F.Elevated) { return @{ Ok = $false; Reason = 'not elevated' } }
    if ("$($F.UserName)" -notmatch '\\hasna$') { return @{ Ok = $false; Reason = "user is $($F.UserName), not hasna" } }
    if (-not (Test-SidText "$($F.AgentSid)")) { return @{ Ok = $false; Reason = 'ultron-agent does not exist (no local account SID)' } }
    if (-not (Test-SidText "$($F.BrokerSid)")) { return @{ Ok = $false; Reason = 'ultron-broker does not exist (no local account SID)' } }
    if (-not (Test-SidText "$($F.OwnerSid)")) { return @{ Ok = $false; Reason = 'owner SID is not a local account SID' } }
    return @{ Ok = $true; Reason = '' }
}
# Record of what this run created, for the rollback. Lines: created_dir=0|1, created_file=0|1, sha256=<64 hex or empty>.
function New-SidFileRecord([bool]$CreatedDir, [bool]$CreatedFile, [string]$Sha256) {
    return "created_dir=$([int]$CreatedDir)`ncreated_file=$([int]$CreatedFile)`nsha256=$Sha256`n"
}
function ConvertFrom-SidFileRecord([string]$Text) {
    $m = [regex]::Match("$Text", '^created_dir=([01])\ncreated_file=([01])\nsha256=([0-9A-F]{64})?\n\z')
    if (-not $m.Success) { return $null }
    return @{ CreatedDir = ($m.Groups[1].Value -eq '1'); CreatedFile = ($m.Groups[2].Value -eq '1'); Sha256 = $m.Groups[3].Value }
}
# ---- end of sidfile pure functions ----------------------------------------------------------------------------------------

function Get-Sddl([string]$Path) { return (Get-Acl -LiteralPath $Path).GetSecurityDescriptorSddlForm('Owner,Access') }
function Get-FileSha256([string]$Path) {
    $fs = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    try { return [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($fs)).Replace('-', '') } finally { $fs.Dispose() }
}

# ---- main -----------------------------------------------------------------------------------------------------------------------
if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir | Out-Null }
if (-not (Test-Path $BackupDir)) { New-Item -ItemType Directory -Path $BackupDir | Out-Null }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
Start-Transcript -Path (Join-Path $LogDir "s5-sidfile-$stamp.transcript.log") | Out-Null
$summary = 'S5 SIDFILE RESULT: not reached (see the error above).'
try {
    Write-Host "ULTRON S5.5 step 1: SID file (stamp $stamp)"
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Stop-Script 'not elevated' }
    $agent  = Get-LocalUser -Name 'ultron-agent'  -ErrorAction SilentlyContinue
    $broker = Get-LocalUser -Name 'ultron-broker' -ErrorAction SilentlyContinue
    $facts = @{ Elevated = $true; UserName = $id.Name; AgentSid = $(if ($agent) { $agent.SID.Value } else { '' }); BrokerSid = $(if ($broker) { $broker.SID.Value } else { '' }); OwnerSid = $id.User.Value }
    $pf = Test-SidfilePreflight $facts
    if (-not $pf.Ok) { Stop-Script $pf.Reason }
    $ownerSid = $facts.OwnerSid; $agentSid = $facts.AgentSid; $brokerSid = $facts.BrokerSid
    Write-Check "OWNER IDENTITY $($id.Name) $ownerSid; ultron-agent $agentSid; ultron-broker $brokerSid"
    $wanted = New-SidFileText $brokerSid $agentSid $ownerSid
    $dirExists = Test-Path -LiteralPath $ConfigDir
    $fileExists = Test-Path -LiteralPath $SidFile
    $existing = ''
    if ($fileExists) { $existing = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($SidFile)) }
    $act = Resolve-SidFileAction $fileExists $existing $wanted
    if ($act -eq 'refuse') { Stop-Script "$SidFile exists with different content; nothing overwritten, nothing changed" }
    Write-Host "Folder $ConfigDir : $(if ($dirExists) { 'exists (its ACL is only verified)' } else { 'will be created, protected DACL' })"
    Write-Host "File   $SidFile : $(if ($act -eq 'keep') { 'exists, identical text (kept; ACL only verified)' } else { 'will be created (CreateNew), protected DACL, ultron-agent has no ACE' })"
    Write-Host 'Content (SIDs only, no secret):'; $wanted.TrimEnd("`n") -split "`n" | ForEach-Object { Write-Host "        | $_" }
    Write-Host "File SDDL:   $(New-SidFileSddl $ownerSid $brokerSid)"
    Write-Host "Folder SDDL: $(New-ConfigDirSddl $ownerSid $brokerSid)"
    if ((Read-Host 'Type YES (capitals) to create/verify the SID file') -cne 'YES') { Stop-Script 'not confirmed; nothing changed' }

    $createdDir = $false; $createdFile = $false
    if (-not $dirExists) {
        Write-Action "create $ConfigDir with the protected DACL"
        $ds = New-Object Security.AccessControl.DirectorySecurity; $ds.SetSecurityDescriptorSddlForm((New-ConfigDirSddl $ownerSid $brokerSid))
        [void][IO.Directory]::CreateDirectory($ConfigDir, $ds)
        $createdDir = $true
        [IO.File]::WriteAllText((Join-Path $BackupDir "s5-sidfile-$stamp.txt"), (New-SidFileRecord $true $false ''), (New-Object Text.UTF8Encoding($false)))
    }
    $dr = Test-ConfigDirAcl (Get-Sddl $ConfigDir) $ownerSid $agentSid $brokerSid
    Write-Check "folder ACL: $(if ($dr.Ok) { 'PASS' } else { 'FAIL: ' + $dr.Reason })"
    if (-not $dr.Ok) { Stop-Script "folder ACL is not the expected one ($($dr.Reason)); nothing further done" }
    if ($act -eq 'create') {
        Write-Action "create $SidFile (CreateNew, ASCII) with the protected DACL"
        $fsec = New-Object Security.AccessControl.FileSecurity; $fsec.SetSecurityDescriptorSddlForm((New-SidFileSddl $ownerSid $brokerSid))
        $bytes = [Text.Encoding]::ASCII.GetBytes($wanted)
        $fh = New-Object IO.FileStream($SidFile, [IO.FileMode]::CreateNew, [Security.AccessControl.FileSystemRights]'Write, ReadPermissions', [IO.FileShare]::None, 4096, [IO.FileOptions]::None, $fsec)
        try { $fh.Write($bytes, 0, $bytes.Length); $fh.Flush() } finally { $fh.Dispose() }
        $createdFile = $true
    }
    $sha = Get-FileSha256 $SidFile
    [IO.File]::WriteAllText((Join-Path $BackupDir "s5-sidfile-$stamp.txt"), (New-SidFileRecord $createdDir $createdFile $(if ($createdFile) { $sha } else { '' })), (New-Object Text.UTF8Encoding($false)))
    $fr = Test-SidFileAcl (Get-Sddl $SidFile) $ownerSid $agentSid $brokerSid
    if (-not $fr.Ok -and $fr.Reason -like 'owner is*') {
        Write-Action 'the owner is not hasna: set it explicitly to hasna (SetOwner, own SID)'
        $acl = Get-Acl -LiteralPath $SidFile; $acl.SetOwner((New-Object Security.Principal.SecurityIdentifier($ownerSid))); Set-Acl -LiteralPath $SidFile -AclObject $acl
        $fr = Test-SidFileAcl (Get-Sddl $SidFile) $ownerSid $agentSid $brokerSid
    }
    $tr = Test-SidFileText ([Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($SidFile)))
    Write-Check "file ACL: $(if ($fr.Ok) { 'PASS' } else { 'FAIL: ' + $fr.Reason }); text parse: $(if ($tr.Ok) { 'PASS' } else { 'FAIL: ' + $tr.Reason }); SHA-256 $sha"
    Write-Host "File SDDL read back: $(Get-Sddl $SidFile)"
    Write-Host "Record for the rollback: backups\s5-sidfile-$stamp.txt   (rollback: s5-sidfile-rollback.ps1 -Stamp $stamp)"
    if ($fr.Ok -and $tr.Ok) { $summary = "S5 SIDFILE RESULT: PASS (stamp $stamp, SHA-256 $sha)" } else { $summary = "S5 SIDFILE RESULT: FAIL (stamp $stamp): $($fr.Reason) $($tr.Reason)" }
} catch {
    Write-Host "$_" -ForegroundColor Red
} finally {
    Write-Host ''
    Write-Host $summary
    Stop-Transcript | Out-Null
}
