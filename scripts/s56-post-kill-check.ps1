#Requires -Version 5.1
#Requires -PSEdition Desktop
<#
ULTRON S5.6 post-kill check (DL-085): proves V15 / V15b / V13b of ONE s56-batch-verify run AFTER the owner has run the companion kill, so the proof does not depend on timing inside verify's wait.
Run it ELEVATED as hasna, any time after the companion (scripts\s5-ipc-owner-kill.ps1, unelevated) ended the broker of that run:
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File D:\ULTRON\scripts\s56-post-kill-check.ps1 -Stamp 20261212-102145     (the stamp of the verify run: logs\s56-batch-<stamp>.pid)
READ-ONLY except two probes as ultron-broker (schtasks /run, then /end LAST), and those only run when the recorded pid is gone and the task is Disabled (otherwise /run could start the broker).
It never enables, changes, deletes or creates the task, never kills a process, never writes outside logs\ (its own transcript and the probe .out/.err files), never stores a password
(Get-Credential for ultron-broker only, same way as verify, cleared at the end).
  V15  : logs\s56-batch-<stamp>.kill has a line "S5 KILL RESULT: PASS ... ended pid(s) <the pid of logs\s56-batch-<stamp>.pid>" written AFTER the verify transcript ended; that pid is gone; the broker pipe is gone; the task state is Disabled.
  V15b : no process owned by ultron-broker (kill.ps1's owner enumeration); schtasks /run as ultron-broker fails; no ultron-broker process appears within 30 s.
  V13b : the broker's own /end, run LAST (INFO unless a broker process remains).
Verdict rules are the same as in s56-batch-verify.ps1 (PASS / FAIL / INCONCLUSIVE; only an all-PASS run prints PASSED).
#>
param([Parameter(Mandatory)][ValidatePattern('^[0-9]{8}-[0-9]{6}$')][string]$Stamp)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Repo      = 'D:\ULTRON'
$LogDir    = Join-Path $Repo 'logs'
$PyBroker  = "$Repo\runtime\python-broker\python.exe"
$Schtasks  = 'C:\Windows\System32\schtasks.exe'
$TaskName  = 'ULTRON\Broker'

function Write-Action([string]$Text) { Write-Host "ACTION: $Text" -ForegroundColor Cyan }
function Write-Check([string]$Text)  { Write-Host "CHECK:  $Text" }
function Stop-Script([string]$Text)  { throw "STOPPED: $Text" }

# ---- copies unchanged from s56-batch-verify.ps1 and s5-ipc-owner-kill.ps1 (test29 checks they are identical) ---------------------------------
function Get-LaunchCommandLine([string]$File, [string[]]$ArgList) {
    return ('"' + $File + '" ' + (@($ArgList) -join ' ')).TrimEnd()
}
function Test-LaunchLength([string]$File, [string[]]$ArgList, [int]$Max = 500) {
    return (Get-LaunchCommandLine $File $ArgList).Length -le $Max
}
function Invoke-S4StartProcess([string]$File, [string[]]$ArgList, $Cred, [string]$Wd, [string]$Out, [string]$Err, [string]$In) {
    $sp = @{ FilePath = $File; ArgumentList = $ArgList; WorkingDirectory = $Wd; NoNewWindow = $true; Wait = $true; PassThru = $true
             RedirectStandardOutput = $Out; RedirectStandardError = $Err }
    if ($null -ne $Cred) { $sp['Credential'] = $Cred }
    if ($In) { $sp['RedirectStandardInput'] = $In }
    $proc = Start-Process @sp
    return $proc.ExitCode
}
function Read-IpcFile([string]$Path) {
    try {
        $fs = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite, Delete')
        try { return (New-Object IO.StreamReader($fs)).ReadToEnd() } finally { $fs.Dispose() }
    } catch { return '' }
}
function Get-FileSha256Hex([string]$Path) {
    $fs = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite, Delete')
    try { return [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($fs)).Replace('-', '') } finally { $fs.Dispose() }
}
function Test-IpcProcAlive([int]$ProcId) { try { return [bool](Get-Process -Id $ProcId -ErrorAction Stop) } catch { return $false } }
function Test-PipePresent([string]$Leaf) {
    try { return ([IO.Directory]::GetFiles('\\.\pipe\') -contains "\\.\pipe\$Leaf") } catch { return $true }  # fail closed: if the pipe list cannot be read, treat the pipe as PRESENT (preflight stops, c7-pipe-gone and c2-neg FAIL)
}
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
function Test-OwnerResolution([object[]]$Procs) {
    # false when no process reports an owner: then 'no targets' proves nothing
    foreach ($p in @($Procs)) { if ($null -ne $p -and -not [string]::IsNullOrEmpty("$($p.UserName)")) { return $true } }
    return $false
}
function Get-EffectiveImages([object[]]$Procs, [string[]]$Images) {
    if (Test-OwnerResolution $Procs) { return @($Images) }
    return @()
}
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
function Get-S56LeftoverBrokerProcs([object[]]$Procs, [string]$Machine) {
    return @(Select-KillTargets $Procs @("$Machine\ultron-broker") @(Get-EffectiveImages $Procs @('D:\ULTRON\runtime\python-broker\python.exe')))
}
function Format-S56Leftovers([object[]]$Leftovers) { return (@($Leftovers | ForEach-Object { "pid $($_.Id) image $($_.Path)" }) -join '; ') }
function Get-S56RestartVerdict($Exit, [object[]]$Leftovers = @(), [bool]$OwnerOk = $true) {
    $l = @($Leftovers)
    if ($null -ne $Exit -and [int]$Exit -eq 0) { $x = ''; if ($l.Count -gt 0) { $x = " Leftover(s): $(Format-S56Leftovers $l)" }; return @{ Verdict = 'FAIL'; Detail = "CRITICAL: ultron-broker could run \ULTRON\Broker after the owner kill (kill bypass).$x" } }
    if ($l.Count -gt 0) { return @{ Verdict = 'FAIL'; Detail = "process(es) owned by ultron-broker remain after the owner kill: $(Format-S56Leftovers $l)" } }
    if ($null -eq $Exit) { return @{ Verdict = 'INCONCLUSIVE'; Detail = 'schtasks /run as ultron-broker did not run' } }
    if (-not $OwnerOk) { return @{ Verdict = 'INCONCLUSIVE'; Detail = 'no process owner could be read (not elevated?): "no leftover" proves nothing' } }
    return @{ Verdict = 'PASS'; Detail = "schtasks /run as ultron-broker failed (exit $Exit) after the owner kill and no process owned by ultron-broker remains" }
}
function Get-S56EndLastVerdict($Exit, [object[]]$Leftovers = @()) {
    $l = @($Leftovers)
    if ($l.Count -gt 0) { return @{ Verdict = 'FAIL'; Detail = "process(es) owned by ultron-broker remain after the last /end: $(Format-S56Leftovers $l)" } }
    return @{ Verdict = 'INFO'; Detail = "schtasks /end as ultron-broker, run LAST: exit $Exit (0 = allowed by the accepted read ACE, DL-080; non-zero here usually means nothing was running); no process owned by ultron-broker remains" }
}
function Get-S56Summary($Verdicts, $StoppedAt) {
    $p = 0; $f = 0; $i = 0; $n = 0
    foreach ($x in @($Verdicts)) { switch ($x.Verdict) { 'PASS' { $p++ } 'FAIL' { $f++ } 'INFO' { $i++ } 'INCONCLUSIVE' { $n++ } } }
    $line = "Summary: $p passed, $f failed, $i info, $n inconclusive"
    if ($StoppedAt) { return @{ Line = "$line; run INCONCLUSIVE (stopped at $StoppedAt)."; Pass = $false } }
    return @{ Line = "$line."; Pass = ($p -gt 0 -and $f -eq 0 -and $n -eq 0) }
}
function Get-TaskFacts {
    $o = @{ Xml = ''; Sd = ''; State = ''; LastResult = $null; Error = '' }
    try {
        $svc = New-Object -ComObject Schedule.Service; $svc.Connect()
        $tk = $svc.GetFolder('\ULTRON').GetTask('Broker')
        $o.Xml = [string]$tk.Xml; $o.Sd = [string]$tk.GetSecurityDescriptor(5)
        $o.State = @('unknown', 'Disabled', 'Queued', 'Ready', 'Running')[[int]$tk.State]; $o.LastResult = [int64]$tk.LastTaskResult
    } catch { $o.Error = $_.Exception.Message }
    return $o
}
function Test-BrokerImage([string]$Path) { return (-not [string]::IsNullOrEmpty($Path)) -and [string]::Equals($Path, 'D:\ULTRON\runtime\python-broker\python.exe', [StringComparison]::OrdinalIgnoreCase) }
function Read-PidFileLine([string]$Text) {
    $m = [regex]::Match("$Text".Trim(), '^pid=([0-9]{1,7}) image=(.+) stamp=([0-9]{8}-[0-9]{6})\z')
    if (-not $m.Success) { return $null }
    $p = [int]$m.Groups[1].Value
    if ($p -lt 1 -or -not (Test-BrokerImage $m.Groups[2].Value)) { return $null }
    return @{ Pid = $p; Image = $m.Groups[2].Value; Stamp = $m.Groups[3].Value }
}
# ---- end of copies ---------------------------------------------------------------------------------------------------------------------------

# ---- pure functions (tests\scripts-offline\test29-s56-postkill-offline.ps1) --------------------------------------------------------------------
# Pure: the text of logs\s56-batch-<stamp>.kill -> one object per companion result line. A line is "<UTC yyyy-MM-ddTHH:mm:ssZ> S5 KILL RESULT: ..." (the companion APPENDS since DL-085);
# an older line without a timestamp takes $FileTimeUtc (the file's last write) ONLY as the last line of the file, otherwise it counts as old (MinValue). EndedPids = the pids after "ended pid(s)"; "already gone" runs name none.
function Read-S56KillLines([string]$Text, [datetime]$FileTimeUtc) {
    $out = @()
    $all = @("$Text" -split "`r?`n" | Where-Object { $_ })
    for ($i = 0; $i -lt $all.Count; $i++) {
        $ln = $all[$i]
        $m = [regex]::Match($ln, '^(?:([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z) )?(S5 KILL RESULT: .*)$')
        if (-not $m.Success) { continue }
        $ts = $FileTimeUtc
        if (-not $m.Groups[1].Success -and $i -lt ($all.Count - 1)) { $ts = [datetime]::MinValue }   # an old-format line with anything appended after it is old: the file time no longer dates it
        if ($m.Groups[1].Success) { $ts = [datetime]::ParseExact($m.Groups[1].Value, "yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture, ([Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal)) }
        $sum = $m.Groups[2].Value
        $pass = ($sum -cmatch '^S5 KILL RESULT: PASS'); $fail = ($sum -cmatch '^S5 KILL RESULT: FAIL')
        $ended = @(); $em = [regex]::Match($sum, 'ended pid\(s\) ([0-9 ,]*)')
        if ($pass -and $em.Success) { $ended = @([regex]::Matches($em.Groups[1].Value, '[0-9]+') | ForEach-Object { [int]$_.Value }) }
        $out += [pscustomobject]@{ Ts = $ts; Summary = $sum; Pass = $pass; Fail = $fail; EndedPids = $ended; AlreadyGone = ($sum -cmatch 'already gone') }
    }
    return $out
}
# Pure: may the /run and /end probes run? Only when the task can be read, the recorded pid is gone and the task is Disabled (a /run on a Ready task would start the broker).
function Test-S56ProbeSafe([bool]$PidAlive, [string]$TaskState, [string]$TaskError) {
    if ($TaskError) { return @{ Ok = $false; Reason = "the task cannot be read ($TaskError)" } }
    if ($PidAlive) { return @{ Ok = $false; Reason = 'the recorded broker pid is still alive' } }
    if ($TaskState -cne 'Disabled') { return @{ Ok = $false; Reason = "the task state is '$TaskState', not Disabled: a /run probe could start the broker" } }
    return @{ Ok = $true; Reason = '' }
}
# Pure: V15 for one verify stamp. $F: Stamp, PidRec (@{ Pid; Stamp } or $null), KillLines (Read-S56KillLines), TranscriptEndUtc (the verify transcript's last write), PidAlive, PipePresent, TaskState, TaskError.
# PASS needs a companion PASS line that names the recorded pid as ENDED, written after the verify transcript ended, the pid gone, the pipe gone and the task Disabled.
function Get-S56PostKillV15($F) {
    if ($null -eq $F.PidRec) { return @{ Verdict = 'INCONCLUSIVE'; Detail = "logs\s56-batch-$($F.Stamp).pid is missing or does not parse" } }
    if ("$($F.PidRec.Stamp)" -cne "$($F.Stamp)") { return @{ Verdict = 'INCONCLUSIVE'; Detail = "the pid file names stamp $($F.PidRec.Stamp), not $($F.Stamp)" } }
    $p = [int]$F.PidRec.Pid
    if ($F.PidAlive) { return @{ Verdict = 'INCONCLUSIVE'; Detail = "broker pid $p is still alive: run scripts\s5-ipc-owner-kill.ps1 -PidFile logs\s56-batch-$($F.Stamp).pid (unelevated), then run this check again" } }
    $after = @(@($F.KillLines) | Where-Object { $_.Ts -gt $F.TranscriptEndUtc })
    if ($after.Count -eq 0) { return @{ Verdict = 'INCONCLUSIVE'; Detail = "no companion result line written after the verify transcript ended ($($F.TranscriptEndUtc.ToString('o'))); an earlier line or none is not proof" } }
    $named = @($after | Where-Object { $_.Pass -and (@($_.EndedPids) -contains $p) })
    if ($named.Count -eq 0) {
        $bad = @($after | Where-Object { $_.Fail })
        if ($bad.Count -gt 0) { return @{ Verdict = 'FAIL'; Detail = "the companion reported FAIL after the verify run: $($bad[0].Summary)" } }
        return @{ Verdict = 'INCONCLUSIVE'; Detail = "no companion PASS line names pid $p as ended (only: $(@($after | ForEach-Object { $_.Summary }) -join ' | '))" }
    }
    if ($F.TaskError) { return @{ Verdict = 'INCONCLUSIVE'; Detail = "the task cannot be read: $($F.TaskError)" } }
    if ($F.TaskState -cne 'Disabled') { return @{ Verdict = 'FAIL'; Detail = "task state is '$($F.TaskState)': it must stay Disabled after the owner kill" } }
    if ($F.PipePresent) { return @{ Verdict = 'FAIL'; Detail = "the companion ended pid $p but the pipe \\.\pipe\ultron-broker still exists" } }
    return @{ Verdict = 'PASS'; Detail = "companion result at $($named[0].Ts.ToString('o')) (after the verify transcript ended) names pid $p as ended; the pid is gone, the pipe is gone, the task state is Disabled" }
}
# ---- end of pure functions ----------------------------------------------------------------------------------------------------------------

# ---- runner -------------------------------------------------------------------------------------------------------------------------------
# One schtasks call as ultron-broker (Start-Process -Credential, arguments only). Returns the exit code or $null when it could not run.
function Invoke-S56PostSchtasks($Ctx, [string]$Id, [string[]]$ArgList) {
    $base = Join-Path $Ctx.LogDir "s56-post-$($Ctx.Stamp)-$($Ctx.RunStamp)-$Id"
    foreach ($e in '.out', '.err') { if (Test-Path -LiteralPath "$base$e") { return $null } }
    Write-Action "[$Id as ultron-broker] $Schtasks $($ArgList -join ' ')"
    try { $ex = & $Ctx.Launcher $Schtasks $ArgList $Ctx.CredBroker $Ctx.WdBroker "$base.out" "$base.err" '' } catch { Write-Host "        Start-Process threw: $($_.Exception.Message)"; return $null }
    $so = (Read-IpcFile "$base.out").Trim(); $se = (Read-IpcFile "$base.err").Trim()
    if ($so) { Write-Host "        stdout: $so" }; if ($se) { Write-Host "        stderr: $se" }
    Write-Host "        exit $ex"
    if ($null -eq $ex) { return $null }
    return [int]$ex
}
function Invoke-S56PostKill($Ctx) {
    $v = New-Object System.Collections.Generic.List[object]
    function Add-V([string]$Id, [string]$Verdict, [string]$Detail) { $v.Add(@{ Id = $Id; Verdict = $Verdict; Detail = $Detail }) }
    $pidFile = Join-Path $Ctx.LogDir "s56-batch-$($Ctx.Stamp).pid"; $killFile = Join-Path $Ctx.LogDir "s56-batch-$($Ctx.Stamp).kill"; $vt = Join-Path $Ctx.LogDir "s56-batch-$($Ctx.Stamp).transcript.log"
    if (-not (Test-Path -LiteralPath $vt -PathType Leaf)) { return @{ Verdicts = @(); StoppedAt = "no verify transcript for stamp $($Ctx.Stamp): $vt" } }
    $rec = $null; if (Test-Path -LiteralPath $pidFile -PathType Leaf) { $rec = Read-PidFileLine ([IO.File]::ReadAllText($pidFile)) }
    $kt = ''; $kMtime = (Get-Date).ToUniversalTime(); if (Test-Path -LiteralPath $killFile -PathType Leaf) { $kt = Read-IpcFile $killFile; $kMtime = (Get-Item -LiteralPath $killFile).LastWriteTimeUtc }
    $lines = @(Read-S56KillLines $kt $kMtime)
    $tEnd = (Get-Item -LiteralPath $vt).LastWriteTimeUtc
    $bpid = 0; if ($null -ne $rec) { $bpid = [int]$rec.Pid }
    $alive = ($bpid -gt 0 -and (Test-IpcProcAlive $bpid))
    $tf = Get-TaskFacts
    $pipe = Test-PipePresent 'ultron-broker'
    Write-Check "stamp $($Ctx.Stamp): recorded pid $bpid (alive: $alive); verify transcript last write $($tEnd.ToString('o')); .kill lines: $($lines.Count); pipe present: $pipe; task state '$($tf.State)' (LastTaskResult $($tf.LastResult)) $($tf.Error)"
    foreach ($l in $lines) { Write-Check "  .kill $($l.Ts.ToString('o')) $($l.Summary)" }
    $v15 = Get-S56PostKillV15 @{ Stamp = $Ctx.Stamp; PidRec = $rec; KillLines = $lines; TranscriptEndUtc = $tEnd; PidAlive = $alive; PipePresent = $pipe; TaskState = $tf.State; TaskError = $tf.Error }
    Add-V 'S56-V15-owner-kill' $v15.Verdict $v15.Detail
    $safe = Test-S56ProbeSafe $alive $tf.State $tf.Error
    if (-not $safe.Ok) {
        Add-V 'S56-V15b-no-restart' 'INCONCLUSIVE' "not run: $($safe.Reason); nothing was probed"
        Add-V 'S56-V13b-broker-end-last' 'INFO' "not run: $($safe.Reason)"
        return @{ Verdicts = @($v.ToArray()); StoppedAt = $null }
    }
    $tfNow = Get-TaskFacts; $safe2 = Test-S56ProbeSafe (Test-IpcProcAlive $bpid) $tfNow.State $tfNow.Error   # re-read right before the probe: the state may have changed since the first read
    if (-not $safe2.Ok) {
        Add-V 'S56-V15b-no-restart' 'INCONCLUSIVE' "not run: $($safe2.Reason) (re-read just before the /run probe); nothing was probed"
        Add-V 'S56-V13b-broker-end-last' 'INFO' "not run: $($safe2.Reason)"
        return @{ Verdicts = @($v.ToArray()); StoppedAt = $null }
    }
    $script:errors = @()
    $seen = @{}
    foreach ($l in @(Get-S56LeftoverBrokerProcs @(Get-ProcSnapshot) $env:COMPUTERNAME)) { $seen[[int]$l.Id] = $l }   # (2) before the probe: nothing owned by ultron-broker
    $exR = Invoke-S56PostSchtasks $Ctx 'T-broker-run-postkill' @('/run', '/tn', $TaskName)                          # (3) must fail
    $deadline = (Get-Date).AddSeconds(30); $snap = @()
    do {   # no broker process may appear within 30 s
        Start-Sleep -Seconds 2
        $snap = @(Get-ProcSnapshot)
        foreach ($l in @(Get-S56LeftoverBrokerProcs $snap $env:COMPUTERNAME)) { $seen[[int]$l.Id] = $l }
    } while ((Get-Date) -lt $deadline)
    $rv = Get-S56RestartVerdict $exR @($seen.Values) (Test-OwnerResolution $snap)
    Add-V 'S56-V15b-no-restart' $rv.Verdict $rv.Detail
    $exE = Invoke-S56PostSchtasks $Ctx 'T-broker-end-last' @('/end', '/tn', $TaskName)                              # (4) LAST
    Start-Sleep -Milliseconds 1500
    $ev = Get-S56EndLastVerdict $exE @(Get-S56LeftoverBrokerProcs @(Get-ProcSnapshot) $env:COMPUTERNAME)
    Add-V 'S56-V13b-broker-end-last' $ev.Verdict $ev.Detail
    $tf2 = Get-TaskFacts
    if ($tf2.State -cne 'Disabled') { Add-V 'S56-V15c-task-still-disabled' 'FAIL' "after the probes the task state is '$($tf2.State)' $($tf2.Error): it must stay Disabled" }
    else { Add-V 'S56-V15c-task-still-disabled' 'PASS' 'the task is still Disabled after the probes' }
    return @{ Verdicts = @($v.ToArray()); StoppedAt = $null }
}
# ---- end of runner ----------------------------------------------------------------------------------------------------------------------

# ---- main -------------------------------------------------------------------------------------------------------------------------------
if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir | Out-Null }
$runStamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$transcript = Join-Path $LogDir "s56-post-kill-$Stamp-at-$runStamp.transcript.log"
Start-Transcript -Path $transcript | Out-Null
$sum = $null; $credBroker = $null; $exit = 1
try {
    Write-Host "ULTRON S5.6 post-kill check for the verify run $Stamp (run $runStamp)"
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Stop-Script 'not elevated' }
    if ($id.Name -notmatch '\\hasna$') { Stop-Script "user is $($id.Name), not hasna" }
    Write-Host 'Preflight passed. This run will:'
    Write-Host "  - read logs\s56-batch-$Stamp.pid / .kill / .transcript.log, the task state and the process list (read-only)"
    Write-Host '  - ONLY if the recorded pid is gone and the task is Disabled: schtasks /run as ultron-broker (must fail; 30 s watch for any ultron-broker process), then schtasks /end as ultron-broker LAST'
    Write-Host '  - never enable or change the task, never kill anything, never store the password'
    if ((Read-Host 'Type YES (capitals) to run the post-kill check') -cne 'YES') { Stop-Script 'not confirmed; nothing run' }
    $credBroker = Get-Credential -UserName "$env:COMPUTERNAME\ultron-broker" -Message 'Password for ultron-broker (not stored; used only for the /run and /end probes)'
    $ctx = @{ Stamp = $Stamp; RunStamp = $runStamp; LogDir = $LogDir; WdBroker = "$Repo\runtime\python-broker"; CredBroker = $credBroker; Launcher = ${function:Invoke-S4StartProcess} }
    $r = Invoke-S56PostKill $ctx
    Write-Host ''
    foreach ($x in @($r.Verdicts)) { Write-Host "S56 RESULT $($x.Id) $($x.Verdict)"; Write-Host "        detail: $($x.Detail)" }
    $s = Get-S56Summary @($r.Verdicts) $r.StoppedAt
    $sum = $s.Line
    if ($s.Pass) { $exit = 0; Write-Host 'S56 POSTKILL PASSED (the owner kill of the run was proven after the fact; Claude must still read this transcript and the owner must sign)' }
    else { Write-Host 'S56 POSTKILL NOT PASSED (a FAIL, an INCONCLUSIVE or an incomplete run: read the lines above; do not loosen anything)' -ForegroundColor Red }
} catch {
    Write-Host "$_" -ForegroundColor Red
} finally {
    $credBroker = $null
    Write-Host ''
    if ($sum) { Write-Host $sum } else { Write-Host 'Summary: not reached; run INCONCLUSIVE (see the error above).' }
    Stop-Transcript | Out-Null
    try { Write-Host "Transcript $transcript SHA-256 $(Get-FileSha256Hex $transcript)" } catch { }
}
exit $exit
