#Requires -Version 5.1
#Requires -PSEdition Desktop
<#
ULTRON S5.5 rollback of s5-sidfile.ps1 (docs/architecture/broker-s55-design-v1.md). Elevated, owner only. NOT RUN YET.
Does ONLY this:
   1. pre-checks: elevated; user is hasna; backups\s5-sidfile-<Stamp>.txt exists and parses (what that run created + SHA-256)
   2. plan (Get-SidFileRollbackPlan): deletes ONLY what the recorded run created: the SID file (only if its SHA-256 still
      matches) and then the folder runtime\config (only if the run created it and nothing else is in it). A foreign file, a
      changed hash or a file this run did not create stops the script with nothing deleted.
   3. prints the plan; asks YES (capitals); deletes (non-recursive .NET calls); read-back that they are gone
Audit records written by a broker run (s5-ipc-verify) cannot be rolled back: runtime\audit is append-only (accepted).
Never touches runtime\audit, runtime\secrets, workspace, any other ACL. Never asks for a password.
How to run (owner only), from an unelevated prompt:
  Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-NoExit','-File','D:\ULTRON\scripts\s5-sidfile-rollback.ps1','-Stamp','<yyyyMMdd-HHmmss of the s5-sidfile run>'
#>
param([Parameter(Mandatory = $true)][ValidatePattern('^\d{8}-\d{6}$')][string]$Stamp)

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

# ---- rollback pure functions (offline-tested by test22; the record format is that of s5-sidfile.ps1) ----------------------
function ConvertFrom-SidFileRecord([string]$Text) {
    $m = [regex]::Match("$Text", '^created_dir=([01])\ncreated_file=([01])\nsha256=([0-9A-F]{64})?\n\z')
    if (-not $m.Success) { return $null }
    return @{ CreatedDir = ($m.Groups[1].Value -eq '1'); CreatedFile = ($m.Groups[2].Value -eq '1'); Sha256 = $m.Groups[3].Value }
}
# Pure: what to delete. $Rec = parsed record; $FileSha = current SHA-256 of the file ('' if absent); $DirEntries = names in the folder.
# Returns @{ Ok; Reason; Actions } with Actions in order ('delete-file', 'delete-dir'). Never plans more than the record says.
function Get-SidFileRollbackPlan($Rec, [bool]$DirExists, [bool]$FileExists, [string]$FileSha, [string[]]$DirEntries) {
    $actions = New-Object System.Collections.Generic.List[string]
    if ($null -eq $Rec) { return @{ Ok = $false; Reason = 'no usable record'; Actions = @() } }
    if ($FileExists -and -not $Rec.CreatedFile) { return @{ Ok = $false; Reason = 'the SID file exists but the recorded run did not create it'; Actions = @() } }
    if ($FileExists) {
        if ($FileSha -cne $Rec.Sha256) { return @{ Ok = $false; Reason = 'the SID file changed since the recorded run (SHA-256 differs)'; Actions = @() } }
        $actions.Add('delete-file')
    }
    if ($DirExists -and $Rec.CreatedDir) {
        $others = @(@($DirEntries) | Where-Object { $_ -and $_ -cne 'broker-sids.txt' })
        if ($others.Count -gt 0) { return @{ Ok = $false; Reason = "the folder holds other entries: $($others -join ', ')"; Actions = @() } }
        if ($DirEntries -and @($DirEntries) -contains 'broker-sids.txt' -and -not $FileExists) { return @{ Ok = $false; Reason = 'inconsistent state'; Actions = @() } }
        $actions.Add('delete-dir')
    }
    return @{ Ok = $true; Reason = ''; Actions = @($actions.ToArray()) }
}
# ---- end of rollback pure functions ----------------------------------------------------------------------------------------

function Get-FileSha256([string]$Path) {
    $fs = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    try { return [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($fs)).Replace('-', '') } finally { $fs.Dispose() }
}

# ---- main -----------------------------------------------------------------------------------------------------------------------
if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir | Out-Null }
Start-Transcript -Path (Join-Path $LogDir "s5-sidfile-rollback-$Stamp-$(Get-Date -Format 'HHmmss').transcript.log") | Out-Null
$summary = 'S5 SIDFILE ROLLBACK RESULT: not reached (see the error above).'
try {
    Write-Host "ULTRON S5.5 SID file rollback (record stamp $Stamp)"
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Stop-Script 'not elevated' }
    if ($id.Name -notmatch '\\hasna$') { Stop-Script "user is $($id.Name), not hasna" }
    $recPath = Join-Path $BackupDir "s5-sidfile-$Stamp.txt"
    if (-not (Test-Path -LiteralPath $recPath)) { Stop-Script "record not found: $recPath" }
    $rec = ConvertFrom-SidFileRecord ([IO.File]::ReadAllText($recPath))
    if ($null -eq $rec) { Stop-Script "record does not parse: $recPath" }
    $dirExists = Test-Path -LiteralPath $ConfigDir; $fileExists = Test-Path -LiteralPath $SidFile
    $sha = ''; if ($fileExists) { $sha = Get-FileSha256 $SidFile }
    $entries = @(); if ($dirExists) { $entries = @([IO.Directory]::GetFileSystemEntries($ConfigDir) | ForEach-Object { [IO.Path]::GetFileName($_) }) }
    $plan = Get-SidFileRollbackPlan $rec $dirExists $fileExists $sha $entries
    Write-Host "Record: created_dir=$($rec.CreatedDir) created_file=$($rec.CreatedFile) sha256=$($rec.Sha256)"
    Write-Host "Now:    folder exists=$dirExists file exists=$fileExists file SHA-256=$sha entries=$($entries -join ',')"
    if (-not $plan.Ok) { Stop-Script "$($plan.Reason); nothing deleted" }
    if (@($plan.Actions).Count -eq 0) { $summary = 'S5 SIDFILE ROLLBACK RESULT: nothing to do (already gone)'; return }
    Write-Host "Plan: $(@($plan.Actions) -join ', ') (the audit records of any broker run stay: runtime\audit is append-only)"
    if ((Read-Host 'Type YES (capitals) to delete exactly this') -cne 'YES') { Stop-Script 'not confirmed; nothing deleted' }
    foreach ($a in @($plan.Actions)) {
        if ($a -eq 'delete-file') { Write-Action "delete $SidFile"; [IO.File]::Delete($SidFile) }
        if ($a -eq 'delete-dir')  { Write-Action "delete (non-recursive) $ConfigDir"; [IO.Directory]::Delete($ConfigDir, $false) }
    }
    $gone = (-not (Test-Path -LiteralPath $SidFile)) -and ((-not $rec.CreatedDir) -or -not (Test-Path -LiteralPath $ConfigDir))
    Write-Check "read-back: removed what the plan said: $gone"
    if ($gone) { $summary = 'S5 SIDFILE ROLLBACK RESULT: PASS' } else { $summary = 'S5 SIDFILE ROLLBACK RESULT: FAIL (still present)' }
} catch {
    Write-Host "$_" -ForegroundColor Red
} finally {
    Write-Host ''
    Write-Host $summary
    Stop-Transcript | Out-Null
}
