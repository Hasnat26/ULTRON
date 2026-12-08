#Requires -Version 5.1
#Requires -PSEdition Desktop
<#
ULTRON stage 3a rollback: remove ONLY the firewall rules named ULTRON-S3-* in group "ULTRON stage 3"
(docs/architecture/stage3-firewall-design.md v2.1, section 6). Elevated, owner only. NOT RUN YET.
Run it when stage3a-firewall-verify.ps1 reports "3a FAILED" (test 3a.9), or to undo stage 3a.

Does ONLY this, in this order:
   1. pre-checks: elevated; owner is hasna; list rules named ULTRON-S3-*; EVERY one must pass
      Test-RollbackTarget (exact prefix AND group "ULTRON stage 3"), otherwise stop before any change
   2. snapshot: rule list and the SHA-256 of all rules except ULTRON-S3-*
   3. optional -ProfileBackup <backups\stage3a-<stamp>-profiles-before.json>: path checked by
      Test-ProfileBackupPath; the saved LogBlocked values are shown
   4. print plan; YES
   5. backups\stage3a-rollback-<stamp>-rules-before.txt
   6. Remove-NetFirewallRule -Name <exact name> for each listed rule (one by one, printed first)
   7. with -ProfileBackup: Set-NetFirewallProfile -Name <p> -LogBlocked <saved value> per profile
   8. after: zero ULTRON-S3-* rules; hash of all rules equals the step-2 hash of the others
Removes nothing else. Stops on the first error (no retry).
How to run (owner only), from an unelevated prompt:
  Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-NoExit','-File','D:\ULTRON\scripts\stage3a-firewall-rollback.ps1'
  (add ,'-ProfileBackup','D:\ULTRON\backups\stage3a-<stamp>-profiles-before.json' if apply ran with -LogBlocked)
#>
param([string]$ProfileBackup)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Repo       = 'D:\ULTRON'
$LogDir     = Join-Path $Repo 'logs'
$BackupDir  = Join-Path $Repo 'backups'
$RulePrefix = 'ULTRON-S3-'
$RuleGroup  = 'ULTRON stage 3'

function Write-Action([string]$Text) { Write-Host "ACTION: $Text" -ForegroundColor Cyan }
function Write-Check([string]$Text)  { Write-Host "CHECK:  $Text" }
function Stop-Script([string]$Text)  { throw "STOPPED: $Text" }

# ---- Shared pure function (identical copy in apply, rollback and verify; offline-tested) ------------
# Pure: SHA-256 (hex) of the ordinal-sorted rows, skipping rows whose first field starts with $ExcludePrefix.
function Get-RowsHash([string[]]$Rows, [string]$ExcludePrefix) {
    $keep = @($Rows | Where-Object { -not ($ExcludePrefix -and "$_".StartsWith($ExcludePrefix, [StringComparison]::Ordinal)) })
    [Array]::Sort($keep, [StringComparer]::Ordinal)
    $bytes = [Text.Encoding]::UTF8.GetBytes(($keep -join "`n"))
    $sha = [Security.Cryptography.SHA256]::Create()
    try { -join ($sha.ComputeHash($bytes) | ForEach-Object { $_.ToString('X2') }) } finally { $sha.Dispose() }
}
# ---- Rollback pure functions (offline-tested) --------------------------------------------------------
# Pure: may this rule be removed? Exact prefix (case-sensitive), safe characters, AND exact group.
function Test-RollbackTarget([string]$Name, [string]$Group) {
    if ("$Name" -cnotmatch '^ULTRON-S3-[A-Za-z0-9-]+$') { return @{ Ok = $false; Reason = "name '$Name' not ULTRON-S3-<letters/digits/->" } }
    if ("$Group" -cne 'ULTRON stage 3') { return @{ Ok = $false; Reason = "rule $Name has group '$Group', not 'ULTRON stage 3'" } }
    return @{ Ok = $true; Reason = '' }
}
# Pure: is $Path an apply-script profile backup in $BackupDir? Canonical, no wildcard/'..'/'/', exact name.
function Test-ProfileBackupPath([string]$Path, [string]$BackupDir) {
    if ([string]::IsNullOrEmpty($Path)) { return @{ Ok = $false; Reason = 'empty path' } }
    if ($Path -match '[*?]' -or $Path.Contains('..') -or $Path.Contains('/')) { return @{ Ok = $false; Reason = "wildcard, '..' or '/' in path" } }
    try { $full = [IO.Path]::GetFullPath($Path) } catch { return @{ Ok = $false; Reason = 'path not parseable' } }
    if (-not [string]::Equals($full, $Path, [StringComparison]::OrdinalIgnoreCase)) { return @{ Ok = $false; Reason = 'path not canonical' } }
    if (-not [string]::Equals([IO.Path]::GetDirectoryName($Path), $BackupDir, [StringComparison]::OrdinalIgnoreCase)) { return @{ Ok = $false; Reason = 'not in the backups folder' } }
    if ([IO.Path]::GetFileName($Path) -notmatch '^stage3a-\d{8}-\d{6}-profiles-before\.json$') { return @{ Ok = $false; Reason = 'not a stage3a profile backup name' } }
    return @{ Ok = $true; Reason = '' }
}
# Pure: LogBlocked values from the backup JSON text: @{ <profile> = 'True'|'False'|'NotConfigured' } or $null.
function Get-SavedLogBlocked([string]$Json) {
    # PS 5.1: ConvertFrom-Json emits a JSON array as ONE pipeline object; -InputObject + foreach unrolls it.
    try { $o = ConvertFrom-Json -InputObject $Json } catch { return $null }
    $r = @{}
    foreach ($p in $o) {
        if ("$($p.Name)" -notin @('Domain', 'Private', 'Public')) { return $null }
        if ("$($p.LogBlocked)" -notin @('True', 'False', 'NotConfigured')) { return $null }
        $r["$($p.Name)"] = "$($p.LogBlocked)"
    }
    if ($r.Count -ne 3) { return $null }
    return $r
}

function Get-RuleRows {
    @(Get-NetFirewallRule -PolicyStore PersistentStore | ForEach-Object { "$($_.Name)|$($_.Direction)|$($_.Action)|$($_.Enabled)|$($_.Profile)" })
}

if (-not (Test-Path $LogDir))    { New-Item -ItemType Directory -Path $LogDir | Out-Null }
if (-not (Test-Path $BackupDir)) { New-Item -ItemType Directory -Path $BackupDir | Out-Null }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
Start-Transcript -Path (Join-Path $LogDir "stage3a-rollback-$stamp.transcript.log") | Out-Null

try {
    Write-Host 'ULTRON stage 3a rollback - remove ULTRON-S3-* firewall rules only'

    # --- 1. Pre-checks -------------------------------------------------------------------
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Stop-Script 'not elevated. Launch with Start-Process -Verb RunAs (see header).'
    }
    Write-Check "running elevated as $($id.Name) ($($id.User.Value))"
    Write-Host "OWNER IDENTITY: $($id.Name.ToUpperInvariant())" -ForegroundColor Yellow
    if (-not $id.Name.EndsWith('\hasna', [StringComparison]::OrdinalIgnoreCase)) { Stop-Script 'elevated as a different account; stop' }

    $targets = @(Get-NetFirewallRule -Name "$RulePrefix*" -PolicyStore PersistentStore -ErrorAction SilentlyContinue)
    foreach ($r in $targets) {
        Write-Check "found $($r.Name) | group '$($r.Group)' | $($r.Direction) $($r.Action) enabled $($r.Enabled)"
        $v = Test-RollbackTarget "$($r.Name)" "$($r.Group)"
        if (-not $v.Ok) { Stop-Script "$($v.Reason). Nothing removed; check manually." }
    }
    if ($targets.Count -eq 0) { Write-Check "no $RulePrefix* rule exists" }

    # --- 2. Snapshot -------------------------------------------------------------------------
    $rowsBefore = Get-RuleRows
    $hashOthers = Get-RowsHash $rowsBefore $RulePrefix
    Write-Check "before: $($rowsBefore.Count) rules; hash of all rules except $RulePrefix* $hashOthers"

    # --- 3. Optional profile backup -------------------------------------------------------------
    $saved = $null
    if ($ProfileBackup) {
        $pv = Test-ProfileBackupPath $ProfileBackup $BackupDir
        if (-not $pv.Ok) { Stop-Script "-ProfileBackup refused: $($pv.Reason)" }
        if (-not (Test-Path -LiteralPath $ProfileBackup -PathType Leaf)) { Stop-Script "-ProfileBackup not found: $ProfileBackup" }
        $saved = Get-SavedLogBlocked (Get-Content -LiteralPath $ProfileBackup -Raw)
        if (-not $saved) { Stop-Script "-ProfileBackup content not usable: $ProfileBackup" }
        foreach ($k in 'Domain', 'Private', 'Public') { Write-Check "saved LogBlocked for ${k}: $($saved[$k])" }
    }
    if ($targets.Count -eq 0 -and -not $saved) { Write-Host 'Nothing to do.'; return }

    # --- 4. Plan and confirmation -------------------------------------------------------------
    Write-Host ''
    Write-Host 'Planned changes (in this order):'
    Write-Host "  backup: rule list -> $BackupDir\stage3a-rollback-$stamp-rules-before.txt"
    foreach ($r in $targets) { Write-Host "  Remove-NetFirewallRule -Name $($r.Name)" }
    if ($saved) { foreach ($k in 'Domain', 'Private', 'Public') { Write-Host "  Set-NetFirewallProfile -Name $k -LogBlocked $($saved[$k])" } }
    Write-Host '  nothing else is changed or removed'
    $answer = Read-Host 'Type YES (capitals) to continue, anything else to stop'
    if ($answer -cne 'YES') { Stop-Script 'not confirmed; no changes made' }

    # --- 5. Backup ----------------------------------------------------------------------------
    $bk = Join-Path $BackupDir "stage3a-rollback-$stamp-rules-before.txt"
    Write-Action "write $bk"
    $rowsBefore | Set-Content -LiteralPath $bk -Encoding UTF8

    # --- 6. Remove ----------------------------------------------------------------------------
    foreach ($r in $targets) {
        Write-Action "Remove-NetFirewallRule -Name $($r.Name)"
        Remove-NetFirewallRule -Name $r.Name -PolicyStore PersistentStore
    }

    # --- 7. Restore LogBlocked ------------------------------------------------------------------
    if ($saved) {
        foreach ($k in 'Domain', 'Private', 'Public') {
            Write-Action "Set-NetFirewallProfile -Name $k -LogBlocked $($saved[$k])"
            Set-NetFirewallProfile -Name $k -LogBlocked $saved[$k]
        }
    }

    # --- 8. After checks ------------------------------------------------------------------------
    $left = @(Get-NetFirewallRule -Name "$RulePrefix*" -PolicyStore PersistentStore -ErrorAction SilentlyContinue)
    if ($left.Count) { Stop-Script "$($left.Count) $RulePrefix* rule(s) still present: $($left.Name -join ', ')" }
    Write-Check "zero $RulePrefix* rules"
    $hashAfter = Get-RowsHash (Get-RuleRows) ''
    if ($hashAfter -ne $hashOthers) { Stop-Script "rule list hash after ($hashAfter) differs from the pre-rollback hash of the other rules ($hashOthers); review manually" }
    Write-Check "rule list hash after rollback equals the pre-rollback hash of all other rules ($hashAfter)"
    Write-Host ''
    Write-Host 'Stage 3a rollback done. Stage 3a capabilities (G1/G3 SEC-07) are NOT unblocked.'
}
catch {
    Write-Host $_.Exception.Message -ForegroundColor Red
    Write-Host 'Stopped on first error. See the transcript.'
    throw
}
finally {
    Stop-Transcript | Out-Null
}
