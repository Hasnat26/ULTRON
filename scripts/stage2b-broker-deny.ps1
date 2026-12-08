#Requires -Version 5.1
#Requires -PSEdition Desktop
<#
ULTRON isolation, stage 2b: contain ultron-broker outside D:\ULTRON (docs/architecture/isolation-options-v1.md,
sections 6.12 c and 6.13). Elevated, owner only. NOT RUN YET.

Does ONLY this, in this order:
   1. pre-checks: elevated; owner is hasna; both accounts exist; stage 2 applied (D:\ULTRON inheritance off,
      explicit agent deny on D:\ and D:\ULTRON, the broker's explicit stage 2 grants present); stage 2b not
      applied (no broker deny on D:\, D:\$RECYCLE.BIN, C:\ProgramData\Claude, ...\Logs);
      scripts\check-engine-acls.ps1 must be CLEAN (exit 0)
   2. read-only listing of the TOP LEVEL of D:\ (folder names and ACL protection flag only, no content, no
      recursion) to pick ONE sample folder that inherits from D:\ (not ULTRON, $RECYCLE.BIN, System Volume
      Information); only its path is printed. No sample = stop before any change.
   3. snapshot (SDDL) of D:\ULTRON and the stage 2 grant folders
   4. print plan; YES
   5. icacls /save backups into D:\ULTRON\backups\: D:\ (root only), D:\$RECYCLE.BIN (tree),
      C:\ProgramData\Claude (tree); file with the account SIDs
   6. root deny:       icacls D:\ /deny *<broker SID>:(OI)(CI)F /c   (no /t: inheritance propagates it;
                       D:\ULTRON is protected, so it does not get it)
   7. check: explicit broker deny on D:\; inherited broker deny on the sample folder
   8. explicit denies:  D:\$RECYCLE.BIN, C:\ProgramData\Claude, C:\ProgramData\Claude\Logs
   9. check: D:\ULTRON snapshot unchanged and the broker's grants present -> "D:\ULTRON explicit grants untouched";
      check-engine-acls.ps1 again, must be CLEAN
Prints every command before running it. Stops on the first error (no retry). Deletes nothing.
No firewall rules, no scheduled tasks, no process is started as the ULTRON accounts.
Next: scripts\check-engine-acls.ps1, then scripts\stage2-verify.ps1 -EffectTests.
Undo: scripts\stage2b-rollback.ps1 (run it BEFORE stage2-rollback.ps1).
Get-IcaclsVerdict / Invoke-Icacls are copied verbatim from scripts\stage2-acls.ps1 (same classification).

FACT (stage 2 run 212050): the same /deny for ultron-agent on D:\ propagated to all non-protected folders
and reported only D:\System Volume Information as failed (tolerated here too).
UNVERIFIED: that the broker can still start python.exe and reach its grants inside D:\ULTRON after the
deny (ASSUMPTION from the agent, which works with the same D:\ deny; stage2-verify B07/B08/B01-B06 test it).
How to run (owner only): Windows PowerShell 5.1, "Run as administrator":
  powershell -NoProfile -ExecutionPolicy Bypass -File D:\ULTRON\scripts\stage2b-broker-deny.ps1
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Repo      = 'D:\ULTRON'
$LogDir    = Join-Path $Repo 'logs'
$BackupDir = Join-Path $Repo 'backups'
$Check     = Join-Path $Repo 'scripts\check-engine-acls.ps1'
$Recycle   = 'D:\$RECYCLE.BIN'
$ClaudePD  = 'C:\ProgramData\Claude'
$ClaudeLog = 'C:\ProgramData\Claude\Logs'
$TolerableFailurePaths = @('D:\System Volume Information')
$SnapshotPaths = @($Repo, "$Repo\src", "$Repo\runtime", "$Repo\runtime\python-agent", "$Repo\runtime\python-broker", "$Repo\workspace",
                   "$Repo\runtime\audit", "$Repo\runtime\approvals", "$Repo\runtime\kill", "$Repo\policy")

function Write-Action([string]$Text) { Write-Host "ACTION: $Text" -ForegroundColor Cyan }
function Write-Check([string]$Text)  { Write-Host "CHECK:  $Text" }
function Stop-Script([string]$Text)  { throw "STOPPED: $Text" }

function Get-IcaclsVerdict([string[]]$Out, [int]$Code, [bool]$TolerateKnown, [string[]]$Tolerated) {
    # Pure function: classifies icacls output; returns @{ Stop = <message or $null>; Check = <message or $null> }.
    # With /c, icacls exits 0 even when files fail (FACT, tested 2026-12-08), so the summary line
    # "Failed processing N files" is checked too. No summary line = result unknown = stop (fail closed).
    $summary = @($Out | Where-Object { $_ -match 'Failed processing \d+ files' })
    if ($summary.Count -eq 0) { return @{ Stop = "icacls printed no 'Failed processing N files' summary (exit code $Code); result unknown"; Check = $null } }
    $failed = 0
    foreach ($s in $summary) { if ($s -match 'Failed processing (\d+) files') { $failed += [int]$Matches[1] } }
    if ($Code -eq 0 -and $failed -eq 0) { return @{ Stop = $null; Check = $null } }
    if (-not $TolerateKnown) { return @{ Stop = "icacls exit code $Code, failed files $failed"; Check = $null } }
    # Failure lines: not "processed file:" (icacls /t per-file lines; file names may contain "failed"),
    # not the "Successfully processed" summary, and containing an icacls error text.
    $failLines = @($Out | ForEach-Object { "$_".Trim() } | Where-Object {
        $_ -notmatch '^processed file:' -and $_ -notmatch '^Successfully processed' -and
        $_ -match 'Access is denied|The system cannot find|The process cannot access|cannot' })
    # Every failure line must name a tolerated path, and every failed file needs such a line.
    $unexpected = @($failLines | Where-Object { $l = $_; -not ($Tolerated | Where-Object { $l.StartsWith($_, [StringComparison]::OrdinalIgnoreCase) }) })
    if ($unexpected.Count -gt 0 -or $failLines.Count -eq 0 -or $failLines.Count -lt $failed) {
        return @{ Stop = "icacls exit code $Code, failed files $failed, failure lines $($failLines.Count): unexpected failures: $($unexpected -join ' | ')"; Check = $null }
    }
    return @{ Stop = $null; Check = "icacls exit code $Code, failed files $failed; only tolerated paths failed: $($failLines -join ' | ')" }
}
function Invoke-Icacls([string[]]$IcaclsArgs, [switch]$TolerateKnown) {
    $shown = ($IcaclsArgs | ForEach-Object { if ($_ -match '\s') { "`"$_`"" } else { $_ } }) -join ' '
    Write-Action "icacls $shown"
    # Windows PowerShell 5.1: under ErrorActionPreference=Stop each stderr line of a native command
    # redirected with 2>&1 becomes a terminating NativeCommandError. Use Continue only around the call.
    $prevEap = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $out = & icacls.exe @IcaclsArgs 2>&1 | ForEach-Object { "$_" }
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevEap
    }
    # The per-file "processed file:" lines of /t (often 100 000+) are counted, not echoed.
    $perFile = @($out | Where-Object { "$_".Trim() -match '^processed file:' }).Count
    $out | Where-Object { "$_".Trim() -notmatch '^processed file:' } | ForEach-Object { Write-Host "        $_" }
    if ($perFile -gt 0) { Write-Host "        ($perFile 'processed file:' lines not shown)" }
    $v = Get-IcaclsVerdict -Out $out -Code $code -TolerateKnown ([bool]$TolerateKnown) -Tolerated $TolerableFailurePaths
    if ($v.Stop)  { Stop-Script $v.Stop }
    if ($v.Check) { Write-Check $v.Check }
}

# Pure function: does the DACL of $Sddl hold a Deny ACE for $Sid that covers Full control (FA or GENERIC_ALL),
# applies to the object itself (not inherit-only), and is inherited ($Inherited) or explicit?
function Test-DenySddl([string]$Sddl, [string]$Sid, [bool]$Inherited) {
    $sd = New-Object Security.AccessControl.RawSecurityDescriptor($Sddl)
    if (-not $sd.DiscretionaryAcl) { return $false }
    foreach ($ace in $sd.DiscretionaryAcl) {
        if (-not ($ace -is [Security.AccessControl.CommonAce])) { continue }
        if ($ace.AceQualifier -ne [Security.AccessControl.AceQualifier]::AccessDenied) { continue }
        if ($ace.SecurityIdentifier.Value -ne $Sid) { continue }
        $flags = [int]$ace.AceFlags
        if ($flags -band [int][Security.AccessControl.AceFlags]::InheritOnly) { continue }
        if ([bool]($flags -band [int][Security.AccessControl.AceFlags]::Inherited) -ne $Inherited) { continue }
        $m = [int64][BitConverter]::ToUInt32([BitConverter]::GetBytes([int32]$ace.AccessMask), 0)
        if ($m -band 0x10000000) { $m = $m -bor 0x1F01FF }   # GENERIC_ALL
        if (($m -band 0x1F01FF) -eq 0x1F01FF) { return $true }
    }
    return $false
}
# Pure function: pick the sample folder for the inheritance check from top-level entries
# (@{ Path; Protected }). Excludes ULTRON, $RECYCLE.BIN, System Volume Information; first non-protected
# by name (ordinal, case-insensitive); $null if none.
function Select-SampleFolder([object[]]$Entries) {
    $skip = @('D:\ULTRON', 'D:\$RECYCLE.BIN', 'D:\System Volume Information')
    $c = @($Entries | Where-Object { $p = $_.Path; -not $_.Protected -and -not ($skip | Where-Object { $_ -ieq $p }) } |
        Sort-Object { $_.Path.ToUpperInvariant() })
    if ($c.Count -eq 0) { return $null }
    return $c[0].Path
}
function Get-Sddl([string]$Path) { (Get-Acl -LiteralPath $Path).Sddl }
function Test-ExplicitGrant([string]$Path, [string]$Sid) {
    @((Get-Acl -LiteralPath $Path).GetAccessRules($true, $false, [Security.Principal.SecurityIdentifier]) |
        Where-Object { $_.IdentityReference.Value -eq $Sid -and $_.AccessControlType -eq 'Allow' }).Count -gt 0
}
function Invoke-EngineCheck([string]$Label) {
    Write-Action "$Label : powershell -NoProfile -ExecutionPolicy Bypass -File $Check"
    $prevEap = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'   # same PS 5.1 native-stderr rule as Invoke-Icacls
        $out = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $Check 2>&1 | ForEach-Object { "$_" }
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevEap
    }
    $out | ForEach-Object { Write-Host "        $_" }
    Write-Check "$Label : check-engine-acls.ps1 exit code $code"
    return $code
}

if (-not (Test-Path $LogDir))    { New-Item -ItemType Directory -Path $LogDir | Out-Null }
if (-not (Test-Path $BackupDir)) { New-Item -ItemType Directory -Path $BackupDir | Out-Null }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
Start-Transcript -Path (Join-Path $LogDir "stage2b-$stamp.transcript.log") | Out-Null

try {
    Write-Host 'ULTRON stage 2b - deny ultron-broker on D: outside D:\ULTRON'

    # --- 1. Pre-checks -----------------------------------------------------------
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Stop-Script 'not elevated. Open Windows PowerShell with "Run as administrator".'
    }
    $OwnerSid = $id.User.Value
    Write-Check "running elevated as $($id.Name) ($OwnerSid)"
    Write-Host "OWNER IDENTITY: $($id.Name.ToUpperInvariant())" -ForegroundColor Yellow
    if (-not $id.Name.EndsWith('\hasna', [StringComparison]::OrdinalIgnoreCase)) { Stop-Script 'elevated as a different account; stop' }

    $agent  = Get-LocalUser -Name 'ultron-agent'  -ErrorAction SilentlyContinue
    $broker = Get-LocalUser -Name 'ultron-broker' -ErrorAction SilentlyContinue
    if (-not ($agent -and $broker)) { Stop-Script 'ultron-agent and/or ultron-broker do not exist' }
    $AgentSid = $agent.SID.Value; $BrokerSid = $broker.SID.Value
    Write-Check "ultron-agent $AgentSid, ultron-broker $BrokerSid"

    foreach ($p in @('D:\', $Recycle, $ClaudePD, $ClaudeLog, $Check) + $SnapshotPaths) {
        if (-not (Test-Path -LiteralPath $p)) { Stop-Script "required path missing: $p" }
    }
    # Stage 2 applied?
    if (-not (Get-Acl -LiteralPath $Repo).AreAccessRulesProtected) { Stop-Script "$Repo inheritance is on; stage 2 not applied" }
    if (-not (Test-DenySddl (Get-Sddl 'D:\') $AgentSid $false)) { Stop-Script 'no explicit agent deny on D:\; stage 2 not applied' }
    if (-not (Test-DenySddl (Get-Sddl $Repo) $AgentSid $false)) { Stop-Script "no explicit agent deny on $Repo; stage 2 not applied" }
    $brokerGrants = @("$Repo\src", "$Repo\runtime\python-broker", "$Repo\workspace", "$Repo\runtime\audit", "$Repo\runtime\approvals", "$Repo\runtime\kill", "$Repo\policy")
    foreach ($g in $brokerGrants) { if (-not (Test-ExplicitGrant $g $BrokerSid)) { Stop-Script "explicit broker grant missing on $g; stage 2 state unexpected" } }
    Write-Check 'stage 2 applied (inheritance off on D:\ULTRON, agent denies, broker grants present)'
    # Stage 2b not applied yet?
    foreach ($p in 'D:\', $Recycle, $ClaudePD, $ClaudeLog) {
        if (Test-DenySddl (Get-Sddl $p) $BrokerSid $false) { Stop-Script "$p already has a broker deny; stage 2b may have run. Check manually." }
    }
    Write-Check 'stage 2b not applied yet'
    $before = Invoke-EngineCheck 'BEFORE'
    if ($before -ne 0) { Stop-Script "check-engine-acls.ps1 is not clean (exit $before); run reset-engine-acls.ps1 first" }

    # --- 2. Sample folder (read-only listing of D:\ top level) --------------------
    Write-Action 'read-only listing of D:\ top-level folders (names and protection flag only)'
    $entries = @(Get-ChildItem -LiteralPath 'D:\' -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object {
        $prot = $true
        try { $prot = (Get-Acl -LiteralPath $_.FullName).AreAccessRulesProtected } catch { }   # unreadable = not a candidate
        @{ Path = $_.FullName; Protected = $prot } })
    $Sample = Select-SampleFolder $entries
    if (-not $Sample) { Stop-Script 'no top-level folder on D: inherits from D:\; the propagation check is impossible. No changes made.' }
    if (Test-DenySddl (Get-Sddl $Sample) $BrokerSid $true) { Stop-Script "sample $Sample already has an inherited broker deny; state unexpected" }
    Write-Check "sample folder for the inheritance check: $Sample ($($entries.Count) top-level folders listed)"

    # --- 3. Snapshot of D:\ULTRON -----------------------------------------------------
    $snap = @{}; foreach ($p in $SnapshotPaths) { $snap[$p] = Get-Sddl $p }
    Write-Check "SDDL snapshot taken of $($SnapshotPaths.Count) D:\ULTRON paths"

    # --- 4. Plan and confirmation -------------------------------------------------------
    Write-Host ''
    Write-Host 'Planned changes (in this order):'
    Write-Host "  backups: icacls /save of D:\ (root), $Recycle (tree), $ClaudePD (tree) into $BackupDir"
    Write-Host "  icacls D:\ /deny *${BrokerSid}:(OI)(CI)F /c   (inherited by D: except protected folders such as $Repo)"
    Write-Host "  icacls <p> /deny *${BrokerSid}:(OI)(CI)F   for $Recycle, $ClaudePD, $ClaudeLog"
    Write-Host "  nothing inside $Repo is changed; nothing is deleted"
    $answer = Read-Host 'Type YES (capitals) to continue, anything else to stop'
    if ($answer -cne 'YES') { Stop-Script 'not confirmed; no changes made' }

    # --- 5. Backups -------------------------------------------------------------------
    $sidFile = Join-Path $BackupDir "stage2b-$stamp-sids.txt"
    Write-Action "write account SIDs to $sidFile"
    "ultron-agent=$AgentSid`r`nultron-broker=$BrokerSid`r`nowner=$OwnerSid" | Set-Content -LiteralPath $sidFile -Encoding ASCII
    Invoke-Icacls @('D:\', '/save', (Join-Path $BackupDir "stage2b-$stamp-D-root.acl"))
    Invoke-Icacls @($Recycle, '/save', (Join-Path $BackupDir "stage2b-$stamp-RecycleBin.acl"), '/t', '/c')
    Invoke-Icacls @($ClaudePD, '/save', (Join-Path $BackupDir "stage2b-$stamp-ProgramData-Claude.acl"), '/t', '/c')

    # --- 6. Root deny -------------------------------------------------------------------
    Invoke-Icacls @('D:\', '/deny', "*${BrokerSid}:(OI)(CI)F", '/c') -TolerateKnown

    # --- 7. Check root and propagation --------------------------------------------------
    if (-not (Test-DenySddl (Get-Sddl 'D:\') $BrokerSid $false)) { Stop-Script 'explicit broker deny not found on D:\' }
    Write-Check 'explicit broker deny present on D:\'
    if (-not (Test-DenySddl (Get-Sddl $Sample) $BrokerSid $true)) { Stop-Script "inherited broker deny not found on $Sample; stop and review" }
    Write-Check "inherited broker deny present on $Sample"

    # --- 8. Explicit denies -------------------------------------------------------------
    foreach ($p in $Recycle, $ClaudePD, $ClaudeLog) {
        Invoke-Icacls @($p, '/deny', "*${BrokerSid}:(OI)(CI)F")
        if (-not (Test-DenySddl (Get-Sddl $p) $BrokerSid $false)) { Stop-Script "explicit broker deny not found on $p" }
        Write-Check "explicit broker deny present on $p"
    }

    # --- 9. D:\ULTRON untouched; engine check -----------------------------------------------
    $changed = @($SnapshotPaths | Where-Object { (Get-Sddl $_) -ne $snap[$_] })
    if ($changed.Count) { Stop-Script "ACL changed inside D:\ULTRON: $($changed -join ', ')" }
    foreach ($g in $brokerGrants) { if (-not (Test-ExplicitGrant $g $BrokerSid)) { Stop-Script "explicit broker grant missing on $g AFTER the deny" } }
    Write-Check "D:\ULTRON explicit grants untouched ($($SnapshotPaths.Count) SDDLs identical; broker grants present)"
    $after = Invoke-EngineCheck 'AFTER'
    if ($after -ne 0) { Stop-Script "check-engine-acls.ps1 is not clean after stage 2b (exit $after)" }

    Write-Host ''
    Write-Host 'Stage 2b done. NEXT: scripts\stage2-verify.ps1 -EffectTests (asks for the two account passwords).'
    Write-Host "Backups and SID file: $BackupDir\stage2b-$stamp-*"
}
catch {
    Write-Host $_.Exception.Message -ForegroundColor Red
    Write-Host 'Stopped on first error. Changes before this point remain; see the transcript. Undo: scripts\stage2b-rollback.ps1'
    throw
}
finally {
    Stop-Transcript | Out-Null
}
