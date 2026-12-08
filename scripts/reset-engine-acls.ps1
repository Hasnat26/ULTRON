#Requires -Version 5.1
#Requires -PSEdition Desktop
<#
ULTRON engine ACL reset (docs/architecture/isolation-options-v1.md, section 6.12 d). Elevated, owner only.
Purpose: repair files that keep a foreign ACL after being MOVED into the engine folders (limitation L1,
stage 2 verify A16b): re-applies inheritance on the CHILDREN of
  D:\ULTRON\src\*   D:\ULTRON\runtime\python-agent\*   D:\ULTRON\runtime\python-broker\*
with `icacls <root>\* /reset /t /c`. NEVER on the root folders themselves: a /reset on D:\ULTRON\src would
remove its explicit agent/broker RX grants. Deletes nothing. No firewall, no tasks, no accounts.

Order: elevated + owner checks; roots' explicit grants present; run scripts\check-engine-acls.ps1 and print
its result (may be NOT CLEAN; that is why this runs); print plan; YES; three icacls /reset calls (stop on
first error, any failed file = stop); roots' explicit grants still present; check-engine-acls.ps1 again,
which MUST exit 0.
Get-IcaclsVerdict / Invoke-Icacls are copied verbatim from scripts\stage2-acls.ps1 (same classification).

UNVERIFIED (tested only on a throwaway tree in .pytest_tmp, 2026-12-08): that `icacls <dir>\* /reset /t /c`
covers hidden items and items in moved-in subfolders on the real folders; that it never touches the root.
How to run: Windows PowerShell 5.1, "Run as administrator":
  powershell -NoProfile -ExecutionPolicy Bypass -File D:\ULTRON\scripts\reset-engine-acls.ps1
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Repo   = 'D:\ULTRON'
$LogDir = Join-Path $Repo 'logs'
$Check  = Join-Path $Repo 'scripts\check-engine-acls.ps1'
$TolerableFailurePaths = @()   # nothing tolerated: any failed file stops the script
$Roots  = @("$Repo\src", "$Repo\runtime\python-agent", "$Repo\runtime\python-broker")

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
function Test-ExplicitGrant([string]$Path, [string]$Sid) {
    @((Get-Acl -LiteralPath $Path).GetAccessRules($true, $false, [Security.Principal.SecurityIdentifier]) |
        Where-Object { $_.IdentityReference.Value -eq $Sid -and $_.AccessControlType -eq 'Allow' }).Count -gt 0
}

if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir | Out-Null }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
Start-Transcript -Path (Join-Path $LogDir "reset-engine-acls-$stamp.transcript.log") | Out-Null

try {
    Write-Host 'ULTRON engine ACL reset (children of src and runtime\python-*)'
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Stop-Script 'not elevated. Open Windows PowerShell with "Run as administrator".'
    }
    Write-Check "running elevated as $($id.Name)"
    Write-Host "OWNER IDENTITY: $($id.Name.ToUpperInvariant())" -ForegroundColor Yellow
    if (-not $id.Name.EndsWith('\hasna', [StringComparison]::OrdinalIgnoreCase)) { Stop-Script 'elevated as a different account; stop' }

    $agent  = Get-LocalUser -Name 'ultron-agent'  -ErrorAction SilentlyContinue
    $broker = Get-LocalUser -Name 'ultron-broker' -ErrorAction SilentlyContinue
    if (-not ($agent -and $broker)) { Stop-Script 'ultron-agent and/or ultron-broker do not exist' }
    $grants = @(@("$Repo\src", $agent.SID.Value, 'agent'), @("$Repo\src", $broker.SID.Value, 'broker'),
                @("$Repo\runtime\python-agent", $agent.SID.Value, 'agent'), @("$Repo\runtime\python-broker", $broker.SID.Value, 'broker'))
    foreach ($r in $Roots) { if (-not (Test-Path -LiteralPath $r)) { Stop-Script "$r does not exist" } }
    foreach ($g in $grants) { if (-not (Test-ExplicitGrant $g[0] $g[1])) { Stop-Script "explicit $($g[2]) grant missing on $($g[0]) BEFORE reset; stage 2 state unexpected, review manually" } }
    Write-Check 'roots exist and carry their explicit stage 2 grants'

    $before = Invoke-EngineCheck 'BEFORE'

    Write-Host ''
    Write-Host 'Planned changes (children only; roots untouched; nothing deleted):'
    foreach ($r in $Roots) { Write-Host "  icacls `"$r\*`" /reset /t /c" }
    $answer = Read-Host 'Type YES (capitals) to continue, anything else to stop'
    if ($answer -cne 'YES') { Stop-Script 'not confirmed; no changes made' }

    foreach ($r in $Roots) { Invoke-Icacls @("$r\*", '/reset', '/t', '/c') }

    foreach ($g in $grants) { if (-not (Test-ExplicitGrant $g[0] $g[1])) { Stop-Script "explicit $($g[2]) grant missing on $($g[0]) AFTER reset" } }
    Write-Check 'roots still carry their explicit stage 2 grants'

    $after = Invoke-EngineCheck 'AFTER'
    if ($after -ne 0) { Stop-Script "check-engine-acls.ps1 is not clean after the reset (exit $after)" }
    Write-Host "Engine ACL reset done. Check before: exit $before; after: exit 0 (CLEAN)."
}
catch {
    Write-Host $_.Exception.Message -ForegroundColor Red
    Write-Host 'Stopped on first error. See the transcript. Nothing was deleted.'
    throw
}
finally {
    Stop-Transcript | Out-Null
}
