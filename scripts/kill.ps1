#Requires -Version 5.1
<#
ULTRON kill switch (Stage 4, design: docs/architecture/stage4-kill-design-v1.md). Written 2026-12-11, NOT RUN, not yet reviewed by the owner.
Runs ELEVATED as hasna through the scheduled task ULTRON\KillSwitch (on demand only, created by stage4-kill-task.ps1).
Non-interactive on purpose: no prompt, no transcript, no git or hash check, no Python, no pipe, no dependence on the engine or the broker.
Order (every step runs even if an earlier one failed; exit code 1 if any step failed):
  0. harden: module autoloading off, NetSecurity imported by absolute path
  1. write the KILL flag D:\ULTRON\runtime\kill\KILL (never created folder, never deleted flag); the broker then answers E_KILLED
  1b. disable the scheduled tasks ULTRON\Broker and ULTRON\Engine if they exist (before the stop, so nothing restarts the processes)
  2. stop every process owned by <MACHINE>\ultron-agent or <MACHINE>\ultron-broker, re-checked in rounds up to 4 s. A process whose OWNER cannot be read
     (the hardened broker denies token access, DL-051; found by the owner run of 2026-12-11) is still a target when its kernel image path (Win32_Process)
     is EXACTLY runtime\python-broker\python.exe or runtime\python-agent\python.exe. A resolved owner that is not an ULTRON account (hasna, SYSTEM) is never
     a target, whatever the image. An unresolved python process on any other image is NOT killed but logged as UNRESOLVED and makes the exit code 1.
  3. firewall: enable 'ULTRON kill: block broker outbound' if it exists; require ULTRON-S3-broker-block-out enabled and Block
  5. write D:\ULTRON\logs\kill-<stamp>.log (a log failure never undoes an action)
A failed log write also appends a 'LOG WRITE FAILED <time>' line to the KILL flag (Write-Host is invisible without a console).
Never deletes anything, never touches hasna's or SYSTEM's processes, never changes an ACL.
#>
$PSModuleAutoLoadingPreference = 'None'
$ErrorActionPreference = 'Continue'

# ---- pure functions (tests\scripts-offline\test23-s4kill-offline.ps1 loads these through the AST; never run the main below there) ----
# The only two images an unresolved-owner process may be killed by (exact paths, nothing else).
function Get-KillImages([string]$Root) {
    return @("$Root\runtime\python-broker\python.exe", "$Root\runtime\python-agent\python.exe")
}
# lower-case path with a leading \\?\ or \??\ removed; no other normalisation (no 8.3 expansion, no .. resolution: such paths simply do not match)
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
# Targets: owner is an ULTRON account, OR the owner is unreadable AND the image is exactly an allowlisted ULTRON python. A resolved other owner is never a target.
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
# The image selector is only trusted when owner lookup works at all: if NO process reports an owner (not elevated, WMI trouble) every owner is empty and the
# image selector would hit hasna's or SYSTEM's processes on the same image, so it is switched off (the error 'owner resolution failed' then makes the exit code 1).
function Get-EffectiveImages([object[]]$Procs, [string[]]$Images) {
    if (Test-OwnerResolution $Procs) { return @($Images) }
    return @()
}
# Unreadable owner, python by name, and NOT a target: never killed (it may be anyone's), but reported loudly and the exit code becomes 1.
function Get-UnresolvedSuspects([object[]]$Procs, [string[]]$Accounts, [string[]]$Images = @()) {
    $tid = @(Select-KillTargets $Procs $Accounts $Images | ForEach-Object { $_.Id })
    $out = @()
    foreach ($p in @($Procs)) {
        if ($null -eq $p) { continue }
        if (-not [string]::IsNullOrEmpty("$($p.UserName)")) { continue }
        if ($tid -contains $p.Id) { continue }
        if ("$($p.Name)" -match '(?i)^pythonw?(\.exe)?$') { $out += $p }
    }
    return $out
}
# Survivors: whatever the selector still finds, plus any pid we already targeted that is still alive with the SAME start time (pid reuse is not a survivor).
function Get-KillSurvivors([hashtable]$Seen, [object[]]$Now, [string[]]$Accounts, [string[]]$Images = @()) {
    $out = @(Select-KillTargets $Now $Accounts $Images)
    $ids = @($out | ForEach-Object { $_.Id })
    foreach ($p in @($Now)) {
        if ($null -eq $p -or $ids -contains $p.Id) { continue }
        if ($Seen.ContainsKey($p.Id) -and "$($Seen[$p.Id].StartTime)" -ceq "$($p.StartTime)" -and -not [string]::IsNullOrEmpty("$($p.StartTime)")) { $out += $p; $ids += $p.Id }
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
    if ($I.ContainsKey('Unresolved')) { foreach ($t in @($I.Unresolved)) { $l += "  UNRESOLVED pid=$($t.Id) name=$($t.Name) image=$($t.Path)" } }
    $l += "firewall=$($I.Firewall)"
    $l += "elapsed_ms=$($I.ElapsedMs)"
    foreach ($e in @($I.Errors)) { $l += "ERROR: $e" }
    return ($l -join "`n") + "`n"
}
# ---- end of pure functions -----------------------------------------------------------------------------------------------

# ---- main ------------------------------------------------------------------------------------------------------------------
$sw = [Diagnostics.Stopwatch]::StartNew()
$debugNote = ''; $errors = @(); $flag = 'not run'; $fw = 'not run'; $seen = @{}; $survivors = @(); $unresolved = @()
# One snapshot of every process: owner from Get-Process (empty when the token cannot be opened), image and start time from Win32_Process (needs only QUERY_LIMITED).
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
foreach ($m in 'Microsoft.PowerShell.Management', 'Microsoft.PowerShell.Utility', 'NetSecurity', 'CimCmdlets') {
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

# 2. stop the processes of the two ULTRON accounts (owner, or exact ULTRON image when the owner is unreadable)
try {
    $mn = [Environment]::MachineName
    $accounts = @("$mn\ultron-agent", "$mn\ultron-broker")
    $images = @(Get-KillImages 'D:\ULTRON')
    $t0 = $sw.ElapsedMilliseconds; $round = 0
    do {
        $round++
        $procs = @(Get-ProcSnapshot)
        if ($round -eq 1 -and -not (Test-OwnerResolution $procs)) { $errors += 'owner resolution failed: no process reports a user name (not elevated?); NOT proof that nothing runs' }
        $targets = @(Select-KillTargets $procs $accounts @(Get-EffectiveImages $procs $images))
        foreach ($p in $targets) {
            $seen[$p.Id] = $p
            try { Stop-Process -Id $p.Id -Force -ErrorAction Stop } catch { $errors += "stop pid $($p.Id): $($_.Exception.Message)" }
        }
        if ($targets.Count -gt 0) { Start-Sleep -Milliseconds 100 }
    } while ($targets.Count -gt 0 -and ($sw.ElapsedMilliseconds - $t0) -lt 4000 -and $round -lt 40)
    $final = @(Get-ProcSnapshot)
    $fimg = @(Get-EffectiveImages $final $images)
    $survivors = @(Get-KillSurvivors $seen $final $accounts $fimg)
    $unresolved = @(Get-UnresolvedSuspects $final $accounts $fimg)
    if ($survivors.Count -gt 0) { $errors += "survivors: $($survivors.Count)" }
    if ($unresolved.Count -gt 0) { $errors += "unresolved python processes (owner unreadable, image not allowlisted; NOT killed): $($unresolved.Count)" }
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
$text = Format-KillLog @{ Flag = $flag; Targets = @($seen.Values); Survivors = $survivors; Unresolved = $unresolved; Firewall = $fw; ElapsedMs = $sw.ElapsedMilliseconds; Errors = $errors }
if ($debugNote) { $text += "$debugNote`n" }
$logFailed = $false
try { [IO.File]::WriteAllText(('D:\ULTRON\logs\kill-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.log'), $text) } catch { $logFailed = $true; $errors += "log: $($_.Exception.Message)" }
if ($logFailed) { Write-Host '*** LOG WRITE FAILED: the kill itself was NOT affected; only the log file is missing (exit code 1) ***' -ForegroundColor Red }
if ($logFailed) { [void](Write-KillFlag 'D:\ULTRON\runtime\kill\KILL' ('LOG WRITE FAILED ' + [DateTime]::UtcNow.ToString('o'))) }   # visible without a console: read KILL before removing it
Write-Output $text
if ($errors.Count -gt 0) { exit 1 }
exit 0
