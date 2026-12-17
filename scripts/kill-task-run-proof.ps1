#Requires -Version 5.1
#Requires -PSEdition Desktop
<#
ULTRON kill-task run proof (DL-087 follow-up, written 2026-12-17, NOT RUN). Run UNELEVATED as hasna, after kill-task-harden.ps1.
Proves that an unelevated hasna process can still RUN the hardened task ULTRON\KillSwitch (the probe only proves it cannot MODIFY it).
WARNING: this really executes the kill switch (scripts\kill.ps1 elevated). Effects, all of which need an ELEVATED prompt to undo:
  - the KILL flag D:\ULTRON\runtime\kill\KILL is written (the broker then answers E_KILLED)
  - the tasks ULTRON\Broker and ULTRON\Engine are disabled, if they exist
  - the firewall rule 'ULTRON kill: block broker outbound' is enabled, if it exists
  - every ULTRON process (owner ultron-agent / ultron-broker) is stopped; logs\kill-<stamp>.log is written
The script never undoes these itself. It prints the exact elevated commands. It never changes an ACL.
Steps: pre-check (unelevated hasna; task Ready and Enabled; KILL flag absent and readable: a flag already present is ABORT, never PASS), record the task
XML/SD/Enabled/LastRunTime, the ULTRON processes and the kill logs, schtasks /run /tn ULTRON\KillSwitch, wait (60 s) until LastRunTime advanced and the task is
not Running, read LastTaskResult, re-read everything.
PASS = run exit 0 AND LastRunTime advanced AND LastTaskResult 0 AND the KILL flag is present with a fresh 'killed <ISO>' line AND no ULTRON process left AND the
task XML, SD and Enabled are unchanged. PASS-VACUOUS = same, but no ULTRON process was running before, so the kill effect is not proven (only the run right is).
FAIL / INCONCLUSIVE / ABORT never pass. LastTaskResult 1 can also mean an UNRESOLVED python process (kill.ps1): read the new logs\kill-*.log.
Flag removal: attempted only after PASS / PASS-VACUOUS, after its content is logged. If hasna cannot remove it nothing is weakened: the exact elevated
command is printed. After any other verdict the flag stays (fail closed).
How to run (owner only), from an UNELEVATED prompt:
  powershell -NoProfile -ExecutionPolicy Bypass -File D:\ULTRON\scripts\kill-task-run-proof.ps1
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Repo = 'D:\ULTRON'
$LogDir = Join-Path $Repo 'logs'
$TaskName = 'ULTRON\KillSwitch'
$Schtasks = 'C:\Windows\System32\schtasks.exe'
$KillDir = 'D:\ULTRON\runtime\kill'
$KillFlag = 'D:\ULTRON\runtime\kill\KILL'
$WaitSeconds = 60

# ---- shared functions: copies of kill-task-probe.ps1 (test31 checks they are identical) -----------------------------------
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
function Read-KillTaskState {
    $qx = Invoke-Native $Schtasks @('/query', '/tn', $TaskName, '/xml')
    $svc = New-Object -ComObject Schedule.Service; $svc.Connect()
    $t = $svc.GetFolder('\ULTRON').GetTask('KillSwitch')
    return @{ Xml = $qx.Output; Sd = [string]$t.GetSecurityDescriptor(5); State = "$($t.State)/$($t.Enabled)"; Enabled = [bool]$t.Enabled }
}

# ---- pure functions (tests\scripts-offline\test31 loads these through the AST) ----------------------------------------------
function Get-KillRunProofPrecheck([hashtable]$F) {
    if ($F.Elevated) { return @{ Verdict = 'ABORT'; Detail = 'this token is elevated: run from an UNELEVATED prompt' } }
    if ("$($F.User)" -notmatch '\\hasna$') { return @{ Verdict = 'ABORT'; Detail = "user is $($F.User), not hasna" } }
    if (-not $F.TaskReadable) { return @{ Verdict = 'ABORT'; Detail = 'the task is not readable here (absent, or the SD gives hasna no read)' } }
    if ($F.State -ne 3 -or -not $F.Enabled) { return @{ Verdict = 'ABORT'; Detail = "the task is not Ready and Enabled (state $($F.State), enabled $($F.Enabled))" } }
    if ($null -eq $F.FlagBefore) { return @{ Verdict = 'INCONCLUSIVE'; Detail = 'the KILL flag state is unreadable for hasna: nothing was run' } }
    if ($F.FlagBefore) { return @{ Verdict = 'ABORT'; Detail = 'the KILL flag is already present: a pre-existing flag cannot prove this run; an owner must remove it first (elevated)' } }
    return @{ Verdict = 'OK'; Detail = 'pre-checks passed' }
}
function Get-KillRunTargets([object[]]$Procs, [string]$Root, [string]$Machine) {
    $norm = { param($p) $x = "$p".ToLowerInvariant(); if ($x.StartsWith('\\?\') -or $x.StartsWith('\??\')) { $x = $x.Substring(4) }; $x }
    $images = @("$Root\runtime\python-broker\python.exe", "$Root\runtime\python-agent\python.exe") | ForEach-Object { & $norm $_ }
    $owners = @("$Machine\ultron-agent", "$Machine\ultron-broker")
    $out = @()
    foreach ($p in $Procs) {
        $o = "$($p.Owner)"
        if ($o -ne '') { if ($owners -contains $o.ToLowerInvariant()) { $out += $p }; continue }
        if ($images -contains (& $norm $p.Image)) { $out += $p }
    }
    return $out
}
# python processes whose owner AND image are both unreadable: cannot be classified, so a clean "none left" must not be trusted (INCONCLUSIVE)
function Get-KillRunUnknown([object[]]$Procs) {
    return @($Procs | Where-Object { "$($_.Owner)" -eq '' -and "$($_.Image)" -eq '' -and "$($_.Name)" -ieq 'python.exe' })
}
function Test-KillFlagContent($Text, [DateTimeOffset]$RunStart) {
    foreach ($line in ("$Text" -split "`r?`n")) {
        if ($line -match '^killed (\S+)') {
            $o = [DateTimeOffset]::MinValue
            if ([DateTimeOffset]::TryParse($Matches[1], [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$o) -and $o -ge $RunStart) { return $true }
        }
    }
    return $false
}
function Get-KillFlagCleanup($Verdict) {
    if ($Verdict -ceq 'PASS' -or $Verdict -ceq 'PASS-VACUOUS') { return 'remove' }
    return 'keep'
}
function Get-KillRunProofVerdict([hashtable]$F) {
    if ($F.FlagBefore -ne $false) { return @{ Verdict = 'ABORT'; Detail = 'the KILL flag was already present or unknown before the run' } }
    if ($null -eq $F.RunExit) { return @{ Verdict = 'INCONCLUSIVE'; Detail = 'schtasks /run did not run' } }
    if ($F.RunExit -ne 0) { return @{ Verdict = 'FAIL'; Detail = "schtasks /run exit $($F.RunExit): unelevated hasna cannot run the task" } }
    if ($F.TimedOut) { return @{ Verdict = 'INCONCLUSIVE'; Detail = 'the task did not finish in time: check the task, the flag and the processes by hand' } }
    if (-not $F.LastRunAdvanced) { return @{ Verdict = 'INCONCLUSIVE'; Detail = 'LastRunTime did not advance: LastTaskResult may be left over from an earlier run' } }
    if ($F.LastResult -ne 0) { return @{ Verdict = 'FAIL'; Detail = "LastTaskResult $($F.LastResult) (not 0): read the new logs\kill-*.log; 1 can also mean an UNRESOLVED python process, not a task failure" } }
    if (-not ($F.XmlSame -and $F.SdSame -and $F.EnabledSame)) { return @{ Verdict = 'FAIL'; Detail = "the task changed (xml same $($F.XmlSame), sd same $($F.SdSame), enabled same $($F.EnabledSame))" } }
    if ($F.FlagAfter -ne $true) { return @{ Verdict = 'FAIL'; Detail = 'the task ran with result 0 but the KILL flag is absent or unreadable' } }
    if ($F.FlagFresh -ne $true) { return @{ Verdict = 'FAIL'; Detail = 'the KILL flag has no fresh "killed <ISO>" line from this run' } }
    if ($F.TargetsAfter -gt 0) { return @{ Verdict = 'FAIL'; Detail = "$($F.TargetsAfter) ULTRON process(es) still running after the kill" } }
    if ($F.UnknownAfter -gt 0) { return @{ Verdict = 'INCONCLUSIVE'; Detail = "$($F.UnknownAfter) python process(es) with unreadable owner and image remain: cannot tell whether they are ULTRON processes; check by hand (elevated)" } }
    if ($F.TargetsBefore -eq 0) { return @{ Verdict = 'PASS-VACUOUS'; Detail = 'VACUOUS: the unelevated run right is proven (exit 0, result 0, fresh flag) but no ULTRON process was running, so the kill effect is not proven' } }
    return @{ Verdict = 'PASS'; Detail = "run exit 0, LastTaskResult 0, fresh KILL flag, $($F.TargetsBefore) ULTRON process(es) stopped, none left, task XML/SD/Enabled unchanged" }
}

# ---- impure helpers (not loaded by the test) -----------------------------------------------------------------------------------
function Read-KillTaskRun {
    $svc = New-Object -ComObject Schedule.Service; $svc.Connect()
    $t = $svc.GetFolder('\ULTRON').GetTask('KillSwitch')
    return @{ State = [int]$t.State; Enabled = [bool]$t.Enabled; LastRun = [datetime]$t.LastRunTime; LastResult = [int]$t.LastTaskResult }
}
# Present is $null when the folder cannot be listed (unreadable), so "absent" and "cannot see" are never confused.
function Get-KillFlagState {
    try { $items = @(Get-ChildItem -LiteralPath $KillDir -Force -ErrorAction Stop) } catch { return @{ Present = $null; Text = $null } }
    if (-not ($items | Where-Object { $_.Name -ieq 'KILL' })) { return @{ Present = $false; Text = $null } }
    try { $t = Get-Content -LiteralPath $KillFlag -Raw -ErrorAction Stop } catch { $t = $null }
    return @{ Present = $true; Text = $t }
}
function Get-KillProcs {
    $res = @()
    foreach ($p in @(Get-CimInstance -ClassName Win32_Process)) {
        $o = $null
        try { $g = Invoke-CimMethod -InputObject $p -MethodName GetOwner -ErrorAction Stop; if ($g.ReturnValue -eq 0 -and $g.User) { $o = "$($g.Domain)\$($g.User)" } } catch { $o = $null }
        $res += @{ Pid = $p.ProcessId; Name = $p.Name; Owner = $o; Image = $p.ExecutablePath }
    }
    return $res
}
function Remove-KillFlag([string]$Path) {
    try {
        $i = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        if ($i.PSIsContainer -or ($i.Attributes -band [IO.FileAttributes]::ReparsePoint)) { return @{ Removed = $false; Detail = 'not a regular file: left alone' } }
        Remove-Item -LiteralPath $Path -ErrorAction Stop
        return @{ Removed = (-not (Test-Path -LiteralPath $Path)); Detail = 'removed by hasna (INFO: hasna can delete the flag)' }
    } catch { return @{ Removed = $false; Detail = "hasna cannot remove it: $($_.Exception.Message)" } }
}
function Write-UndoCommands([bool]$FlagStays) {
    Write-Host ''
    Write-Host 'The script never undoes the kill. To undo it, from an ELEVATED prompt (owner decision):'
    if ($FlagStays) { Write-Host "  Remove-Item -LiteralPath 'D:\ULTRON\runtime\kill\KILL'    # check the content first; the broker answers E_KILLED while it exists" }
    Write-Host '  schtasks /change /tn ULTRON\Broker /enable    # only if the task exists; kill.ps1 disables it'
    Write-Host '  schtasks /change /tn ULTRON\Engine /enable    # only if the task exists; kill.ps1 disables it'
    Write-Host "  Disable-NetFirewallRule -DisplayName 'ULTRON kill: block broker outbound'    # ASSUMPTION: the rule's DisplayName; only if you want the broker outbound block lifted"
}

# ---- main -----------------------------------------------------------------------------------------------------------------
if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir | Out-Null }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
Start-Transcript -Path (Join-Path $LogDir "kill-task-run-proof-$stamp.transcript.log") | Out-Null
$summary = 'S4 KILLTASK RUNPROOF RESULT: not reached (see the error above).'; $exit = 1; $ran = $false; $verdict = $null
try {
    Write-Host "ULTRON kill-task run proof (stamp $stamp). WARNING: this really runs the kill switch."
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $elevated = ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $exists = (-not $elevated) -and (Test-TaskExists $TaskName)
    $b = $null; $r0 = $null
    if ($exists) { $b = Read-KillTaskState; $r0 = Read-KillTaskRun }
    $fb = Get-KillFlagState
    $pre = Get-KillRunProofPrecheck @{ Elevated = $elevated; User = $id.Name; TaskReadable = $exists; State = $(if ($r0) { $r0.State } else { 0 }); Enabled = $(if ($r0) { $r0.Enabled } else { $false }); FlagBefore = $fb.Present }
    if ($pre.Verdict -cne 'OK') { $verdict = $pre.Verdict; $summary = "S4 KILLTASK RUNPROOF RESULT: $($pre.Verdict) ($($pre.Detail)); nothing was run"; throw "STOPPED: $($pre.Detail)" }
    $machine = $env:COMPUTERNAME
    $tb = @(Get-KillRunTargets (Get-KillProcs) $Repo $machine)
    $logsBefore = @(Get-ChildItem -LiteralPath $LogDir -Filter 'kill-*.log' -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
    Write-Host "before: task state/enabled $($b.State), LastRunTime $($r0.LastRun), LastTaskResult $($r0.LastResult); KILL flag present: $($fb.Present); ULTRON processes: $($tb.Count) ($(($tb | ForEach-Object { $_.Pid }) -join ','))"
    $start = [DateTimeOffset]::Now
    $ran = $true
    $r = Invoke-Native $Schtasks @('/run', '/tn', $TaskName)
    Write-Host "schtasks /run: exit $($r.ExitCode): $($r.Output)"
    $timedOut = $false; $r1 = $r0
    if ($r.ExitCode -eq 0) {
        $deadline = (Get-Date).AddSeconds($WaitSeconds)
        while ($true) {
            Start-Sleep -Milliseconds 500
            $r1 = Read-KillTaskRun
            if ($r1.LastRun -gt $r0.LastRun -and $r1.State -ne 4) { break }
            if ((Get-Date) -gt $deadline) { $timedOut = $true; break }
        }
    }
    $a = Read-KillTaskState
    $fa = Get-KillFlagState
    $pa = @(Get-KillProcs); $ta = @(Get-KillRunTargets $pa $Repo $machine); $ua = @(Get-KillRunUnknown $pa)
    $fresh = ($fa.Present -eq $true) -and (Test-KillFlagContent $fa.Text $start)
    $v = Get-KillRunProofVerdict @{
        FlagBefore = $fb.Present; RunExit = $r.ExitCode; TimedOut = $timedOut; LastRunAdvanced = ($r1.LastRun -gt $r0.LastRun); LastResult = $r1.LastResult
        FlagAfter = $fa.Present; FlagFresh = $fresh; TargetsBefore = $tb.Count; TargetsAfter = $ta.Count; UnknownAfter = $ua.Count
        XmlSame = ($a.Xml -ceq $b.Xml); SdSame = ($a.Sd -ceq $b.Sd); EnabledSame = ($a.Enabled -eq $b.Enabled)
    }
    $verdict = $v.Verdict
    Write-Host "after: LastRunTime $($r1.LastRun), LastTaskResult $($r1.LastResult), state $($r1.State); KILL flag present: $($fa.Present), fresh: $fresh; ULTRON processes left: $($ta.Count); SD now: $($a.Sd)"
    Write-Host "new kill logs (INFO): $((@(Get-ChildItem -LiteralPath $LogDir -Filter 'kill-*.log' -ErrorAction SilentlyContinue | ForEach-Object { $_.Name }) | Where-Object { $logsBefore -notcontains $_ }) -join ', ')"
    Write-Host "KILL flag content:`n$($fa.Text)"
    $summary = "S4 KILLTASK RUNPROOF RESULT: $verdict ($($v.Detail))"
    if ($verdict -ceq 'PASS' -or $verdict -ceq 'PASS-VACUOUS') { $exit = 0 }
} catch {
    Write-Host "$_" -ForegroundColor Red
} finally {
    if ($ran) {
        $flagStays = $true
        if ((Get-KillFlagCleanup $verdict) -ceq 'remove') {
            $rm = Remove-KillFlag $KillFlag
            $summary += " FLAG: $($rm.Detail)"; $flagStays = -not $rm.Removed
        } else { $summary += ' FLAG: left in place (fail closed)' }
        Write-UndoCommands $flagStays
    }
    Write-Host ''
    Write-Host $summary
    Stop-Transcript | Out-Null
}
exit $exit
