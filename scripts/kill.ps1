#Requires -Version 5.1
<#
ULTRON kill switch (Stage 4, design: docs/architecture/stage4-kill-design-v1.md). Written 2026-12-11, NOT RUN, not yet reviewed by the owner.
Runs ELEVATED as hasna through the scheduled task ULTRON\KillSwitch (on demand only, created by stage4-kill-task.ps1).
Non-interactive on purpose: no prompt, no transcript, no git or hash check, no Python, no pipe, no dependence on the engine or the broker.
Order (every step runs even if an earlier one failed; exit code 1 if any step failed):
  0. harden: module autoloading off, NetSecurity imported by absolute path
  1. write the KILL flag D:\ULTRON\runtime\kill\KILL (never created folder, never deleted flag); the broker then answers E_KILLED
  1b. disable the scheduled tasks ULTRON\Broker and ULTRON\Engine if they exist (before the stop, so nothing restarts the processes)
  2. stop every process owned by <MACHINE>\ultron-agent or <MACHINE>\ultron-broker (the account is the ONLY selector), re-checked in rounds up to 4 s
  3. firewall: enable 'ULTRON kill: block broker outbound' if it exists; require ULTRON-S3-broker-block-out enabled and Block
  5. write D:\ULTRON\logs\kill-<stamp>.log (a log failure never undoes an action)
A failed log write also appends a 'LOG WRITE FAILED <time>' line to the KILL flag (Write-Host is invisible without a console).
Never deletes anything, never touches hasna's or SYSTEM's processes, never changes an ACL.
#>
$PSModuleAutoLoadingPreference = 'None'
$ErrorActionPreference = 'Continue'

# ---- pure functions (tests\scripts-offline\test23-s4kill-offline.ps1 loads these through the AST; never run the main below there) ----
function Select-KillTargets([object[]]$Procs, [string[]]$Accounts) {
    $want = @($Accounts | Where-Object { $_ } | ForEach-Object { $_.ToLowerInvariant() })
    $out = @()
    foreach ($p in @($Procs)) {
        if ($null -eq $p) { continue }
        $u = "$($p.UserName)"
        if ([string]::IsNullOrEmpty($u)) { continue }
        if ($want -contains $u.ToLowerInvariant()) { $out += $p }
    }
    return $out
}

function Write-KillFlag([string]$Path, [string]$Line) {
    try {
        if ([IO.Directory]::Exists($Path)) { return 'present' }
        $dir = [IO.Path]::GetDirectoryName($Path)
        if (-not [IO.Directory]::Exists($dir)) { return "FAIL: folder missing: $dir" }
        $existed = [IO.File]::Exists($Path)
        try {
            $fs = New-Object IO.FileStream($Path, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::Write, [IO.FileShare]::ReadWrite)
            try {
                [void]$fs.Seek(0, [IO.SeekOrigin]::End)
                $b = [Text.Encoding]::ASCII.GetBytes("$Line`n")
                $fs.Write($b, 0, $b.Length); $fs.Flush()
            } finally { $fs.Dispose() }
        } catch { if (-not $existed) { throw } }
        if ($existed) { return 'present' }
        return 'created'
    } catch { return "FAIL: $($_.Exception.Message)" }
}

function Test-OwnerResolution([object[]]$Procs) {
    # false when no process reports an owner: then 'no targets' proves nothing
    foreach ($p in @($Procs)) { if ($null -ne $p -and -not [string]::IsNullOrEmpty("$($p.UserName)")) { return $true } }
    return $false
}

function Get-FirewallPlan([object[]]$Rules) {
    $kn = 'ULTRON kill: block broker outbound'; $bn = 'ULTRON-S3-broker-block-out'
    $enable = @(); $fail = @()
    foreach ($r in @($Rules | Where-Object { $_ -and $_.DisplayName -ceq $kn })) { if ("$($r.Enabled)" -ne 'True') { $enable += $kn } }
    $b = @($Rules | Where-Object { $_ -and $_.DisplayName -ceq $bn })
    if ($b.Count -eq 0) { $fail += "rule missing: $bn" }
    foreach ($r in $b) {
        if ("$($r.Enabled)" -ne 'True') { $fail += "rule not enabled: $bn" }
        if ("$($r.Action)" -ne 'Block') { $fail += "rule action is not Block: $bn" }
    }
    return [pscustomobject]@{ Enable = @($enable | Select-Object -Unique); Fail = @($fail); Ok = ($fail.Count -eq 0) }
}

function Format-KillLog([hashtable]$I) {
    $l = @()
    $l += "ULTRON kill log $(Get-Date -Format 'yyyy-MM-ddTHH:mm:ssK')"
    $l += "flag=$($I.Flag)"
    $l += "targets=$(@($I.Targets).Count)"
    foreach ($t in @($I.Targets)) { $l += "  pid=$($t.Id) user=$($t.UserName) image=$($t.Path)" }
    $l += "survivors=$(@($I.Survivors).Count)"
    foreach ($t in @($I.Survivors)) { $l += "  SURVIVOR pid=$($t.Id) user=$($t.UserName) image=$($t.Path)" }
    $l += "firewall=$($I.Firewall)"
    $l += "elapsed_ms=$($I.ElapsedMs)"
    foreach ($e in @($I.Errors)) { $l += "ERROR: $e" }
    return ($l -join "`n") + "`n"
}
# ---- end of pure functions -----------------------------------------------------------------------------------------------

# ---- main ------------------------------------------------------------------------------------------------------------------
$sw = [Diagnostics.Stopwatch]::StartNew()
$debugNote = ''; $errors = @(); $flag = 'not run'; $fw = 'not run'; $seen = @{}; $survivors = @()
foreach ($m in 'Microsoft.PowerShell.Management', 'Microsoft.PowerShell.Utility', 'NetSecurity') {
    try { Import-Module -Name "C:\Windows\System32\WindowsPowerShell\v1.0\Modules\$m\$m.psd1" -ErrorAction Stop } catch { $errors += "import $($m): $($_.Exception.Message)" }
}
try { [Diagnostics.Process]::EnterDebugMode() } catch { $debugNote = "EnterDebugMode failed (ignored): $($_.Exception.Message)" }

# 1. flag first
$flag = Write-KillFlag 'D:\ULTRON\runtime\kill\KILL' ("killed " + [DateTime]::UtcNow.ToString('o'))
if ($flag -like 'FAIL*') { $errors += "flag: $flag" }

# 1b. disable the scheduled tasks first, so nothing restarts the processes
foreach ($tn in 'ULTRON\Broker', 'ULTRON\Engine') {
    try {
        & 'C:\Windows\System32\schtasks.exe' /query /tn $tn *> $null
        if ($LASTEXITCODE -eq 0) {
            & 'C:\Windows\System32\schtasks.exe' /change /tn $tn /disable *> $null
            if ($LASTEXITCODE -ne 0) { $errors += "could not disable task $tn" }
        }
    } catch { $errors += "task $($tn): $($_.Exception.Message)" }
}

# 2. stop the processes of the two ULTRON accounts (account is the only selector)
try {
    $mn = [Environment]::MachineName
    $accounts = @("$mn\ultron-agent", "$mn\ultron-broker")
    $t0 = $sw.ElapsedMilliseconds; $round = 0
    do {
        $round++
        $procs = @(Get-Process -IncludeUserName -ErrorAction SilentlyContinue)
        if ($round -eq 1 -and -not (Test-OwnerResolution $procs)) { $errors += 'owner resolution failed: no process reports a user name (not elevated?); NOT proof that nothing runs' }
        $targets = @(Select-KillTargets $procs $accounts)
        foreach ($p in $targets) {
            $seen[$p.Id] = $p
            try { Stop-Process -Id $p.Id -Force -ErrorAction Stop } catch { $errors += "stop pid $($p.Id): $($_.Exception.Message)" }
        }
        if ($targets.Count -gt 0) { Start-Sleep -Milliseconds 100 }
    } while ($targets.Count -gt 0 -and ($sw.ElapsedMilliseconds - $t0) -lt 4000 -and $round -lt 40)
    $survivors = @(Select-KillTargets @(Get-Process -IncludeUserName -ErrorAction SilentlyContinue) $accounts)
    if ($survivors.Count -gt 0) { $errors += "survivors: $($survivors.Count)" }
} catch { $errors += "process step: $($_.Exception.Message)" }

# 3. firewall
try {
    $rules = @(Get-NetFirewallRule -DisplayName 'ULTRON*' -ErrorAction SilentlyContinue)
    $plan = Get-FirewallPlan $rules
    foreach ($n in @($plan.Enable)) { Set-NetFirewallRule -DisplayName $n -Enabled True -ErrorAction Stop }
    if ($plan.Ok) { $fw = "OK (enabled: $(@($plan.Enable) -join ','))" } else { $fw = "FAIL: $(@($plan.Fail) -join '; ')"; $errors += "firewall: $fw" }
} catch { $fw = "FAIL: $($_.Exception.Message)"; $errors += "firewall: $fw" }

# 5. log (never undoes anything)
$sw.Stop()
$text = Format-KillLog @{ Flag = $flag; Targets = @($seen.Values); Survivors = $survivors; Firewall = $fw; ElapsedMs = $sw.ElapsedMilliseconds; Errors = $errors }
if ($debugNote) { $text += "$debugNote`n" }
$logFailed = $false
try { [IO.File]::WriteAllText(('D:\ULTRON\logs\kill-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.log'), $text) } catch { $logFailed = $true; $errors += "log: $($_.Exception.Message)" }
if ($logFailed) { Write-Host '*** LOG WRITE FAILED: the kill itself was NOT affected; only the log file is missing (exit code 1) ***' -ForegroundColor Red }
if ($logFailed) { [void](Write-KillFlag 'D:\ULTRON\runtime\kill\KILL' ('LOG WRITE FAILED ' + [DateTime]::UtcNow.ToString('o'))) }   # visible without a console: read KILL before removing it
Write-Output $text
if ($errors.Count -gt 0) { exit 1 }
exit 0
