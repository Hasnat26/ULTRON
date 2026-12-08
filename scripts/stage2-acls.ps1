#Requires -Version 5.1
#Requires -PSEdition Desktop
<#
ULTRON isolation, stage 2: ACLs + deny (docs/architecture/isolation-options-v1.md, sections 6.2 and 6.7).
NOT RUN YET. Owner runs it only after review (see section 6.11 "Run order").

Does ONLY this, in this order:
   1. pre-checks (elevated; stage 1 accounts and runtime copies exist; stage 2 not applied yet)
   2. icacls /save backups into D:\ULTRON\backups\ (D:\ root alone, D:\ tree, C:\ProgramData\Claude tree)
      and a file with the two account SIDs (needed by stage2-rollback.ps1)
   3. root deny:      icacls D:\ /deny ultron-agent:(OI)(CI)F          (no /t: inheritance propagates it)
   4. check that D:\ULTRON and D:\ULTRON\src now carry the inherited deny
   5. explicit denies: D:\$RECYCLE.BIN, C:\ProgramData\Claude, C:\ProgramData\Claude\Logs
   6. D:\ULTRON: explicit full control for the owner FIRST, then inheritance off (copy), then remove
      Authenticated Users and Users; check the agent deny is still on D:\ULTRON
      (order from section 6.2 item 3: the root deny exists before inheritance is turned off)
   7. create runtime\audit, runtime\approvals, runtime\kill and policy if missing
   8. explicit grants for the two accounts (section 6.7 stage 2)
Prints every command before running it. Requires typing YES. Stops on the first error.
No firewall rules, no scheduled tasks, no process is started as the ULTRON accounts.
Next: scripts\stage2-verify.ps1.  Undo: scripts\stage2-rollback.ps1.

UNVERIFIED (to be confirmed by stage2-verify.ps1 or by the owner while running):
  - icacls /save on a drive root with /t: whether D:\ itself is included, file size, run time;
    /restore behaviour on the drive root
  - that /deny (OI)(CI)F on D:\ without /t propagates as inherited deny ACEs to all existing children,
    and the exact icacls output wording for failures (used to tolerate "System Volume Information")
  - that an explicit allow on a child beats the inherited deny (Windows ACL ordering), and
    "Bypass traverse checking" lets the agent reach D:\ULTRON\src without list rights on D:\ / D:\ULTRON
  - that /remove:g on D:\ULTRON (after /inheritance:d) also removes the copies inherited by children
  - that the owner keeps working access to D:\ULTRON from an UNELEVATED session (explicit owner F is
    added before Users/Authenticated Users are removed; Administrators is deny-only when unelevated)
How to run (owner only): Windows PowerShell 5.1, "Run as administrator":
  powershell -NoProfile -ExecutionPolicy Bypass -File D:\ULTRON\scripts\stage2-acls.ps1
#>

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Repo      = 'D:\ULTRON'
$LogDir    = Join-Path $Repo 'logs'
$BackupDir = Join-Path $Repo 'backups'
$Recycle   = 'D:\$RECYCLE.BIN'
$ClaudePD  = 'C:\ProgramData\Claude'
$ClaudeLog = 'C:\ProgramData\Claude\Logs'
# Failures icacls may report that are expected and tolerated (stage 0: unreadable).
$TolerableFailurePaths = @('D:\System Volume Information')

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
function Test-AgentDeny([string]$Path, [bool]$ExpectInherited) {
    $acl = Get-Acl -LiteralPath $Path
    $hit = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) |
        Where-Object { $_.IdentityReference.Value -eq $script:AgentSid -and $_.AccessControlType -eq 'Deny' -and $_.IsInherited -eq $ExpectInherited })
    return ($hit.Count -gt 0)
}

if (-not (Test-Path $LogDir))    { New-Item -ItemType Directory -Path $LogDir | Out-Null }
if (-not (Test-Path $BackupDir)) { New-Item -ItemType Directory -Path $BackupDir | Out-Null }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
Start-Transcript -Path (Join-Path $LogDir "stage2-$stamp.transcript.log") | Out-Null

try {
    Write-Host 'ULTRON stage 2 - ACLs and deny'

    # --- 1. Pre-checks -----------------------------------------------------------
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Stop-Script 'not elevated. Open Windows PowerShell with "Run as administrator".'
    }
    $OwnerSid = $id.User.Value
    Write-Check "running elevated as $($id.Name) ($OwnerSid)"
    Write-Host "OWNER IDENTITY: $($id.Name.ToUpperInvariant())  (receives explicit Full control on $Repo)" -ForegroundColor Yellow
    if (-not $id.Name.EndsWith('\hasna', [StringComparison]::OrdinalIgnoreCase)) {
        Stop-Script 'elevated as a different account; owner F would go to the wrong SID'
    }

    $agent  = Get-LocalUser -Name 'ultron-agent'  -ErrorAction SilentlyContinue
    $broker = Get-LocalUser -Name 'ultron-broker' -ErrorAction SilentlyContinue
    if (-not $agent -or -not $broker) { Stop-Script 'stage 1 accounts ultron-agent and ultron-broker must exist; run stage 1 first' }
    $script:AgentSid = $agent.SID.Value
    $BrokerSid = $broker.SID.Value
    Write-Check "ultron-agent $AgentSid, ultron-broker $BrokerSid"

    foreach ($p in "$Repo\runtime\python-agent\python.exe", "$Repo\runtime\python-broker\python.exe", "$Repo\workspace", "$Repo\src", $ClaudePD, $ClaudeLog, $Recycle) {
        if (-not (Test-Path -LiteralPath $p)) { Stop-Script "required path missing: $p" }
    }
    Write-Check 'runtime copies, workspace, src and the C:/recycle-bin targets exist'

    if ((Get-Acl -LiteralPath $Repo).AreAccessRulesProtected) { Stop-Script "$Repo already has inheritance turned off; stage 2 may have run. Check manually." }
    if (Test-AgentDeny 'D:\' $false) { Stop-Script 'D:\ already has a deny for ultron-agent; stage 2 may have run. Check manually.' }
    Write-Check 'stage 2 not applied yet'

    # --- Plan and confirmation ---------------------------------------------------
    Write-Host ''
    Write-Host 'Planned changes (in this order):'
    Write-Host "  backups: icacls /save of D:\ (root), D:\ (tree), $ClaudePD (tree) into $BackupDir"
    Write-Host '  D:\                deny  ultron-agent (OI)(CI)F, inherited by everything on D:'
    Write-Host "  $Recycle, $ClaudePD, $ClaudeLog   explicit deny ultron-agent (OI)(CI)F"
    Write-Host "  $Repo        owner (OI)(CI)F; inheritance off (copy); remove Authenticated Users and Users"
    Write-Host '  create runtime\audit, runtime\approvals, runtime\kill, policy (if missing)'
    Write-Host '  grants: src agent+broker RX; runtime\python-agent agent RX; runtime\python-broker broker RX;'
    Write-Host '          workspace broker M; runtime\audit broker M; runtime\approvals, runtime\kill, policy broker R'
    Write-Host 'No firewall rules, no scheduled tasks, no process as the ULTRON accounts.'
    $answer = Read-Host 'Type YES (capitals) to continue, anything else to stop'
    if ($answer -cne 'YES') { Stop-Script 'not confirmed; no changes made' }

    # --- 2. Backups ----------------------------------------------------------------
    $sidFile = Join-Path $BackupDir "stage2-$stamp-sids.txt"
    Write-Action "write account SIDs to $sidFile"
    "ultron-agent=$AgentSid`r`nultron-broker=$BrokerSid`r`nowner=$OwnerSid" | Set-Content -LiteralPath $sidFile -Encoding ASCII
    Invoke-Icacls @('D:\', '/save', (Join-Path $BackupDir "stage2-$stamp-D-root.acl"))
    Invoke-Icacls @('D:\', '/save', (Join-Path $BackupDir "stage2-$stamp-D-tree.acl"), '/t', '/c') -TolerateKnown
    Invoke-Icacls @($ClaudePD, '/save', (Join-Path $BackupDir "stage2-$stamp-ProgramData-Claude.acl"), '/t', '/c')

    # --- 3. Root deny ---------------------------------------------------------------
    Invoke-Icacls @('D:\', '/deny', "*${AgentSid}:(OI)(CI)F", '/c') -TolerateKnown

    # --- 4. Check propagation -------------------------------------------------------
    foreach ($p in $Repo, "$Repo\src") {
        if (-not (Test-AgentDeny $p $true)) { Stop-Script "inherited deny for ultron-agent not found on $p (propagation UNVERIFIED); stop and review" }
        Write-Check "inherited deny for ultron-agent present on $p"
    }

    # --- 5. Explicit denies where inheritance does not reach or outside D: ---------
    foreach ($p in $Recycle, $ClaudePD, $ClaudeLog) {
        Invoke-Icacls @($p, '/deny', "*${AgentSid}:(OI)(CI)F")
    }

    # --- 6. D:\ULTRON: owner first, then inheritance off, then remove broad groups --
    Invoke-Icacls @($Repo, '/grant', "*${OwnerSid}:(OI)(CI)F")
    Invoke-Icacls @($Repo, '/inheritance:d')
    Invoke-Icacls @($Repo, '/remove:g', '*S-1-5-11', '*S-1-5-32-545')
    if (-not (Test-AgentDeny $Repo $false)) { Stop-Script "explicit deny for ultron-agent missing on $Repo after inheritance change" }
    Write-Check "deny for ultron-agent is explicit on $Repo; Authenticated Users and Users removed"

    # --- 7. Folders -------------------------------------------------------------------
    foreach ($d in "$Repo\runtime\audit", "$Repo\runtime\approvals", "$Repo\runtime\kill", "$Repo\policy") {
        if (-not (Test-Path -LiteralPath $d)) { Write-Action "New-Item -ItemType Directory $d"; New-Item -ItemType Directory -Path $d | Out-Null }
    }

    # --- 8. Grants --------------------------------------------------------------------
    Invoke-Icacls @("$Repo\src", '/grant', "*${AgentSid}:(OI)(CI)RX", "*${BrokerSid}:(OI)(CI)RX")
    Invoke-Icacls @("$Repo\runtime\python-agent", '/grant', "*${AgentSid}:(OI)(CI)RX")
    Invoke-Icacls @("$Repo\runtime\python-broker", '/grant', "*${BrokerSid}:(OI)(CI)RX")
    Invoke-Icacls @("$Repo\workspace", '/grant', "*${BrokerSid}:(OI)(CI)M")
    Invoke-Icacls @("$Repo\runtime\audit", '/grant', "*${BrokerSid}:(OI)(CI)M")
    Invoke-Icacls @("$Repo\runtime\approvals", '/grant', "*${BrokerSid}:(OI)(CI)R")
    Invoke-Icacls @("$Repo\runtime\kill", '/grant', "*${BrokerSid}:(OI)(CI)R")
    Invoke-Icacls @("$Repo\policy", '/grant', "*${BrokerSid}:(OI)(CI)R")

    Write-Host ''
    Write-Host 'Stage 2 ACL changes done. NEXT: run scripts\stage2-verify.ps1 (asks for the two account passwords).'
    Write-Host "Backups and SID file: $BackupDir\stage2-$stamp-*"
}
catch {
    Write-Host $_.Exception.Message -ForegroundColor Red
    Write-Host 'Stopped on first error. Changes before this point remain; see the transcript. Undo: scripts\stage2-rollback.ps1'
    throw
}
finally {
    Stop-Transcript | Out-Null
}
