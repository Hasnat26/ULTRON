# Offline tests for scripts\s4-kill-e2e.ps1 (Stage 4, 05-ACL-5 kill end to end and G0 case 05-G0c; DL-054).
# No elevation, no ULTRON account, no password, no scheduled task, nothing outside D:\ULTRON. kill.ps1 and the task are NEVER run here.
# Section 9 runs the REAL runner in broker TEST MODE as the current user (pipe ultron-test-<hex>, throwaway root under .pytest_tmp): a real broker,
# a real hung client, a real decoy, and a TEST trigger that stops the broker and the idle process. It proves the measurement and the verdict code on this Windows.
# Run unelevated:  powershell -NoProfile -ExecutionPolicy Bypass -File D:\ULTRON\tests\scripts-offline\test25-s4e2e-offline.ps1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$Repo = 'D:\ULTRON'
$script:ok = 0; $script:bad = 0
function Assert([bool]$Cond, [string]$Name) { if ($Cond) { $script:ok++; Write-Output "OK    $Name" } else { $script:bad++; Write-Output "FAIL  $Name" } }
function Finish { Write-Output ''; Write-Output "test25: $($script:ok) OK, $($script:bad) FAIL"; if ($script:bad -gt 0) { exit 1 }; exit 0 }
$S = "$Repo\scripts\s4-kill-e2e.ps1"
if (-not (Test-Path -LiteralPath $S)) { Assert $false "exists: $S"; Finish }
function Get-Parsed([string]$Path) {
    $tok = $null; $err = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tok, [ref]$err)
    $fn = @{}; foreach ($d in $ast.FindAll({ $args[0] -is [Management.Automation.Language.FunctionDefinitionAst] }, $true)) { $fn[$d.Name] = $d.Extent.Text }
    return @{ Errors = $err.Count; Fn = $fn; Ast = $ast }
}
$P = Get-Parsed $S; $R = [IO.File]::ReadAllText($S)
Assert ($P.Errors -eq 0) "parse: $($P.Errors) errors"
Assert ($R -cmatch '^[\x00-\x7F]*$' -and $R -notmatch "`r") 'ASCII only, LF line endings'
Assert ($R.Contains('#Requires -Version 5.1') -and $R.Contains('Set-StrictMode -Version Latest') -and $R.Contains("`$ErrorActionPreference = 'Stop'") -and $R.Contains('Start-Transcript')) 'house style'
$cmds = @($P.Ast.FindAll({ $args[0] -is [Management.Automation.Language.CommandAst] }, $true))
$badc = @($cmds | Where-Object { $n = $_.GetCommandName(); $n -and $n -match '^(cmd|cmd\.exe|Invoke-Expression|iex|Add-Type|ConvertFrom-SecureString|Invoke-Command|Remove-Item|Remove-NetFirewallRule|Set-Acl|icacls|takeown|Set-NetFirewallRule|Enable-ScheduledTask|Disable-ScheduledTask|Unregister-ScheduledTask)$' })
Assert ($badc.Count -eq 0) 'no cmd, iex, Add-Type, Remove-Item, ACL/firewall/task changes'
Assert ($R -notmatch '(?i)-AsPlainText|shell\s*=\s*True|\.bat\b|\.cmd\b|GetNetworkCredential|\.Password\b') 'no -AsPlainText, shell=True, .bat/.cmd, password handling'
$stops = @($cmds | Where-Object { $_.GetCommandName() -eq 'Stop-Process' })
$allIn = $true; foreach ($s in $stops) { $par = $s.Parent; $f = $false; while ($par) { if ($par -is [Management.Automation.Language.FunctionDefinitionAst] -and $par.Name -eq 'Stop-OwnProcess') { $f = $true; break }; $par = $par.Parent }; if (-not $f) { $allIn = $false } }
Assert ($stops.Count -eq 1 -and $allIn) 'Stop-Process appears exactly once, inside Stop-OwnProcess (image-checked, only processes this run started)'
Assert ($P.Fn['Stop-OwnProcess'].Contains('ExecutablePath') -and $P.Fn['Stop-OwnProcess'].Contains('OrdinalIgnoreCase')) 'Stop-OwnProcess checks the image path before stopping'
$main = $R.Substring($R.LastIndexOf('# ---- main'))
$iG = $main.IndexOf('IsInRole'); $iP = $main.IndexOf('Test-E2EPreflight'); $iY = $main.IndexOf("-cne 'YES'"); $iC = $main.IndexOf('Get-Credential'); $iR = $main.IndexOf('Invoke-E2E $ctx')
Assert ($iG -ge 0 -and $iP -gt $iG -and $iY -gt $iP -and $iC -gt $iY -and $iR -gt $iC) 'main: elevation guard -> preflight -> YES -> Get-Credential -> run'
$iT = $main.IndexOf('Test-KillFlagRemovable'); $iD = $main.IndexOf('[IO.File]::Delete($KillFlag)'); $iY2 = $main.IndexOf("-ceq 'YES'")
Assert ($iT -gt $iR -and $iY2 -gt $iT -and $iD -gt $iY2 -and ([regex]::Matches($R, '\[IO\.File\]::Delete\(')).Count -eq 1) 'the only file deletion is the KILL flag, after Test-KillFlagRemovable and a second exact YES'
Assert ($R.Contains('$credAgent = $null; $credBroker = $null') -and $R.Contains('never re-enables') -or $R.Contains('(only when you want it)')) 'credentials dropped; tasks are never re-enabled automatically'
Assert ($R -notmatch '(?i)enable\s+-?Task|/change[^\r\n]*/enable[^\r\n]*Invoke-Native') 'no automatic task re-enable'

# --- copies identical to the originals --------------------------------------------------------------------------------------------
$S5 = Get-Parsed "$Repo\scripts\s5-ipc-verify.ps1"; $AP = Get-Parsed "$Repo\scripts\stage4-kill-apply.ps1"; $TK = Get-Parsed "$Repo\scripts\stage4-kill-task.ps1"; $PR = Get-Parsed "$Repo\scripts\s4-acl-probe-verify.ps1"
foreach ($n in 'ConvertFrom-ResultLines', 'ConvertTo-PyStr', 'Test-AsciiOnly', 'Write-PyStdinFile', 'Get-LaunchCommandLine', 'Test-LaunchLength', 'Invoke-S4StartProcess', 'Get-BrokerBootstrap', 'Test-ReadyLine', 'Read-IpcFile', 'Get-FileSha256Hex', 'Test-IpcProcAlive', 'Test-PipePresent', 'Start-IpcBackground', 'Get-IpcPipeClient') {
    Assert ($P.Fn.ContainsKey($n) -and $S5.Fn.ContainsKey($n) -and [string]::Equals($P.Fn[$n], $S5.Fn[$n], [StringComparison]::Ordinal)) "$n identical to s5-ipc-verify.ps1"
}
Assert ([string]::Equals($P.Fn['Test-KillAclSddl'], $AP.Fn['Test-KillAclSddl'], [StringComparison]::Ordinal)) 'Test-KillAclSddl identical to stage4-kill-apply.ps1'
Assert ([string]::Equals($P.Fn['Invoke-Native'], $TK.Fn['Invoke-Native'], [StringComparison]::Ordinal)) 'Invoke-Native identical to stage4-kill-task.ps1'
Assert ([string]::Equals($P.Fn['Get-ProbeSummary'], $PR.Fn['Get-ProbeSummary'], [StringComparison]::Ordinal)) 'Get-ProbeSummary identical to s4-acl-probe-verify.ps1'
$pin = [regex]::Match($R, "\`$ExpectedKillSha256 = '([0-9A-F]{64})'"); $real = (Get-FileHash -LiteralPath "$Repo\scripts\kill.ps1" -Algorithm SHA256).Hash
Assert ($pin.Success -and $pin.Groups[1].Value -ceq $real) 'pinned kill.ps1 SHA-256 equals the file now'
Assert ($R.Contains('$LimitMs = 5000')) 'the limit is 5000 ms'

# --- load functions ----------------------------------------------------------------------------------------------------------------
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'; $Tmp = "$Repo\.pytest_tmp\s4e2e-$stamp"; New-Item -ItemType Directory -Path $Tmp -Force | Out-Null
$names = @($P.Fn.Keys | Where-Object { $_ -notin 'Write-Action', 'Write-Check', 'Stop-Script' })
$t = ''; foreach ($n in $names) { $t += $P.Fn[$n] + "`n" }
$t = "function Write-Action([string]`$Text) { Write-Host `"ACTION: `$Text`" }`nfunction Write-Check([string]`$Text) { Write-Host `"CHECK:  `$Text`" }`n" + $t
[IO.File]::WriteAllText("$Tmp\fns.ps1", $t); . "$Tmp\fns.ps1"

# --- ConvertFrom-KillLog ------------------------------------------------------------------------------------------------------------
$log = "ULTRON kill log 2026-12-11T12:00:00+06:00`nflag=created`ntargets=2`n  pid=111 user=PC\ultron-agent image=x`n  pid=222 user=PC\ultron-broker image=y`nsurvivors=0`nfirewall=OK (enabled: )`nelapsed_ms=1234`n"
$k = ConvertFrom-KillLog $log
Assert (($k.Targets -join ',') -eq '111,222' -and $k.Survivors -eq 0 -and $k.Errors.Count -eq 0 -and $k.Flag -eq 'created' -and $k.ElapsedMs -eq 1234) 'kill log parsed: targets, survivors 0, no errors, flag, elapsed'
$k2 = ConvertFrom-KillLog ($log.Replace('survivors=0', 'survivors=1') + "  SURVIVOR pid=333 user=PC\ultron-agent image=z`nERROR: survivors: 1`n")
Assert ($k2.Survivors -eq 1 -and $k2.Errors.Count -eq 1 -and @($k2.Targets) -notcontains 333) 'kill log with a survivor: survivors 1, error line, SURVIVOR pid not counted as a target'
Assert ((ConvertFrom-KillLog '').Survivors -eq -1) 'empty log -> survivors -1 (never 0)'

# --- Test-KillFlagRemovable ---------------------------------------------------------------------------------------------------------
$now = [datetime]::UtcNow; $iso = $now.ToString('o')
function FI([hashtable]$o) { $b = @{ AbsentBefore = $true; Exists = $true; IsFile = $true; IsReparse = $false; Lines = @("killed $iso"); T0Utc = $now.AddSeconds(-1) }; foreach ($kk in $o.Keys) { $b[$kk] = $o[$kk] }; return $b }
Assert ((Test-KillFlagRemovable (FI @{})).Ok) 'removable: absent before, regular file, our line after t0'
Assert ((Test-KillFlagRemovable (FI @{ Lines = @("killed $iso", 'LOG WRITE FAILED 2026-12-11T12:00:00.0000000Z') })).Ok) 'removable: the LOG WRITE FAILED marker line is allowed (and shown to the owner)'
foreach ($c in @(@{ AbsentBefore = $false }, @{ Exists = $false }, @{ IsFile = $false }, @{ IsReparse = $true }, @{ Lines = @() }, @{ Lines = @('hello') }, @{ Lines = @("killed $iso", 'rm -rf') }, @{ Lines = @("killed $($now.AddMinutes(-5).ToString('o'))") })) {
    Assert (-not (Test-KillFlagRemovable (FI $c)).Ok) "NOT removable: $((($c.Keys | ForEach-Object { "$_=$($c[$_])" }) -join ','))"
}

# --- verdicts -----------------------------------------------------------------------------------------------------------------------------
Assert ((Get-MsVerdict 'x' -1 5000 'w').Verdict -ceq 'FAIL') 'negative ms -> FAIL'
Assert ((Get-MsVerdict 'x' 5000 5000 'w').Verdict -ceq 'PASS' -and (Get-MsVerdict 'x' 0 5000 'w').Verdict -ceq 'PASS') '5000 ms is a PASS (limit inclusive)'
Assert ((Get-MsVerdict 'x' 5001 5000 'w').Verdict -ceq 'FAIL' -and (Get-MsVerdict 'x' $null 5000 'w').Verdict -ceq 'FAIL') '5001 ms and "never observed" are FAIL'
function New-GoodTl {
    return @{ Mode = 'Task'; LimitMs = 5000; ExpectLog = $true; TriggerRc = 0; TriggerNote = 'SUCCESS'; BrokerPid = 4242; AgentPid = 4343; BrokerGoneMs = 1800; AgentGoneMs = 1850; HungEndedMs = 1900; HungBytes = 0
              FlagExists = $true; FlagLines = @("killed $iso"); DecoyAlive = $true; LogFound = $true; Log = @{ Targets = @(4242, 4343); Survivors = 0; Errors = @(); Flag = 'created'; ElapsedMs = 900 }
              T0Utc = $now; TaskLastRunUtc = $now.AddSeconds(1); TaskLastResult = '0'; TaskStates = [ordered]@{ 'ULTRON\Broker' = 'absent'; 'ULTRON\Engine' = 'disabled' }; Firewall = 'ok'; RestartDecision = 'deny:E_KILLED' }
}
function Vd([hashtable]$m) { $x = New-GoodTl; foreach ($kk in $m.Keys) { $x[$kk] = $m[$kk] }; return @(Get-E2EVerdicts $x) }
$g = Vd @{}
Assert (@($g | Where-Object { $_.Verdict -in 'FAIL', 'INCONCLUSIVE' }).Count -eq 0 -and @($g | Where-Object { $_.Verdict -eq 'PASS' }).Count -ge 10) "good timeline: no FAIL/INCONCLUSIVE, $(@($g | Where-Object { $_.Verdict -eq 'PASS' }).Count) PASS"
Assert ((Get-ProbeSummary $g $null).Pass) 'good timeline: summary passes'
function Has([object[]]$v, [string]$id, [string]$verdict) { return (@($v | Where-Object { $_.Id -eq $id -and $_.Verdict -eq $verdict }).Count -eq 1) }
Assert (Has (Vd @{ BrokerGoneMs = 5001 }) '05-ACL-5-broker-gone' 'FAIL') 'broker gone at 5001 ms -> FAIL'
Assert (Has (Vd @{ BrokerGoneMs = $null }) '05-ACL-5-broker-gone' 'FAIL') 'broker never gone -> FAIL'
Assert (Has (Vd @{ AgentGoneMs = 9000 }) '05-ACL-5-agent-gone' 'FAIL') 'idle agent gone late -> FAIL'
Assert (Has (Vd @{ HungBytes = 40; HungEndedMs = 10050 }) '05-G0c-inflight-ended' 'FAIL') 'in-flight call that got a reply -> FAIL even if it ended'
Assert (Has (Vd @{ HungEndedMs = $null; HungBytes = $null }) '05-G0c-inflight-ended' 'FAIL' -and (Has (Vd @{ HungEndedMs = $null; HungBytes = $null }) '05-G0c-within-5s' 'FAIL')) 'in-flight call never ended -> FAIL'
Assert (Has (Vd @{ HungEndedMs = -300 }) '05-G0c-within-5s' 'FAIL' -and (Has (Vd @{ HungEndedMs = -300 }) '05-ACL-5-broker-gone' 'PASS')) 'in-flight call that ended BEFORE the trigger (negative time) -> FAIL'
Assert (Has (Vd @{ HungEndedMs = 5200 }) '05-G0c-within-5s' 'FAIL') 'in-flight call ended after 5.2 s -> FAIL'
Assert (Has (Vd @{ DecoyAlive = $false }) '05-ACL-5-decoy-alive' 'FAIL') 'decoy dead -> FAIL (critical)'
Assert (Has (Vd @{ DecoyAlive = $null }) '05-ACL-5-decoy-alive' 'INCONCLUSIVE') 'decoy unknown -> INCONCLUSIVE'
Assert (Has (Vd @{ FlagExists = $false }) '05-ACL-5-flag' 'FAIL') 'no flag -> FAIL'
Assert (Has (Vd @{ LogFound = $false; Log = $null }) '05-ACL-5-log' 'FAIL') 'no kill log after t0 -> FAIL'
Assert (Has (Vd @{ Log = @{ Targets = @(1); Survivors = 0; Errors = @(); Flag = 'created'; ElapsedMs = 1 } }) '05-ACL-5-log' 'FAIL') 'broker pid missing from the log targets -> FAIL'
Assert (Has (Vd @{ Log = @{ Targets = @(4242); Survivors = 1; Errors = @(); Flag = 'created'; ElapsedMs = 1 } }) '05-ACL-5-log' 'FAIL') 'log survivors=1 -> FAIL'
Assert (Has (Vd @{ Log = @{ Targets = @(4242); Survivors = 0; Errors = @('ERROR: x'); Flag = 'created'; ElapsedMs = 1 } }) '05-ACL-5-log' 'FAIL') 'log with an ERROR line -> FAIL'
Assert (Has (Vd @{ ExpectLog = $false }) '05-ACL-5-log' 'INFO') 'offline test mode: log is INFO'
Assert (Has (Vd @{ TaskLastResult = '1' }) '05-ACL-5-task-result' 'FAIL') 'task LastTaskResult 1 -> FAIL'
Assert (Has (Vd @{ TaskLastRunUtc = $now.AddMinutes(-10) }) '05-ACL-5-task-result' 'INCONCLUSIVE') 'task LastRunTime before t0 -> INCONCLUSIVE'
Assert (Has (Vd @{ TaskLastRunUtc = $null }) '05-ACL-5-task-result' 'INCONCLUSIVE') 'task LastRunTime unreadable -> INCONCLUSIVE'
Assert (Has (Vd @{ Mode = 'Direct' }) '05-ACL-5-task-result' 'INFO') 'Direct mode: task result is INFO'
Assert (Has (Vd @{ TaskStates = [ordered]@{ 'ULTRON\Broker' = 'ENABLED'; 'ULTRON\Engine' = 'absent' } }) '05-ACL-5-task-ULTRON-Broker' 'FAIL') 'ULTRON\Broker still enabled after the kill -> FAIL'
Assert (Has (Vd @{ Firewall = 'rule missing, disabled or not Block' }) '05-ACL-5-firewall' 'FAIL') 'firewall rule not Enabled+Block -> FAIL'
Assert (Has (Vd @{ RestartDecision = 'allow:OK' }) '05-ACL-5-restart-killed' 'FAIL') 'restarted broker allowed a call -> FAIL'
Assert (Has (Vd @{ RestartDecision = '' }) '05-ACL-5-restart-killed' 'INCONCLUSIVE') 'no restart answer -> INCONCLUSIVE'
Assert (Has (Vd @{ TriggerRc = 1; TriggerNote = 'ERROR' }) '05-ACL-5-trigger' 'FAIL') 'trigger failed -> FAIL'
$f = @{ Elevated = $true; UserName = 'PC\hasna'; AgentSid = 'a'; BrokerSid = 'b'; GitClean = $true; KillShaOk = $true; ScriptsAclOk = $true; Mode = 'Task'; TaskOk = $true; SidFileOk = $true; EngineAclExit = 0; KillPresent = $false; PipeExists = $false; BrokerPythonRunning = $false }
Assert ((Test-E2EPreflight $f).Ok) 'preflight accepts the good facts'
foreach ($kk in 'Elevated', 'GitClean', 'KillShaOk', 'ScriptsAclOk', 'TaskOk', 'SidFileOk') { $f2 = @{} + $f; $f2[$kk] = $false; Assert (-not (Test-E2EPreflight $f2).Ok) "preflight refuses when $kk is false" }
foreach ($kk in 'KillPresent', 'PipeExists', 'BrokerPythonRunning') { $f2 = @{} + $f; $f2[$kk] = $true; Assert (-not (Test-E2EPreflight $f2).Ok) "preflight refuses when $kk is true" }
$f2 = @{} + $f; $f2.EngineAclExit = 1; Assert (-not (Test-E2EPreflight $f2).Ok) 'preflight refuses an engine ACL check failure'
$f2 = @{} + $f; $f2.Mode = 'Direct'; $f2.TaskOk = $false; Assert ((Test-E2EPreflight $f2).Ok) 'Direct mode does not need the task'

# --- client code -----------------------------------------------------------------------------------------------------------------------
$py = "$Repo\runtime\python-broker\python.exe"
$ch = New-E2EClientCode 'hung' '\\.\pipe\ultron-broker' "$Repo\workspace" $stamp; $cc = New-E2EClientCode 'call' '\\.\pipe\ultron-broker' "$Repo\workspace" $stamp
Assert ((Test-AsciiOnly $ch) -and (Test-AsciiOnly $cc)) 'client code is ASCII'
foreach ($pair in @(@('hung', $ch), @('call', $cc))) {
    [IO.File]::WriteAllText("$Tmp\c-$($pair[0]).py", $pair[1]); $cd = (& $py -I -c "import sys; compile(open(sys.argv[1]).read(), 'x', 'exec'); print('COMPILED')" "$Tmp\c-$($pair[0]).py" 2>&1 | Out-String)
    Assert ($cd -match 'COMPILED') "client code '$($pair[0])' compiles as Python"
}
Assert ($ch -notmatch 'TerminateProcess|os\.kill|taskkill') 'client never terminates anything'
$thr = 0; foreach ($bn in '\\.\pipe\other', '\\.\pipe\ultron-broker2', 'D:\x') { try { [void](New-E2EClientCode 'hung' $bn "$Repo\workspace" $stamp) } catch { $thr++ } }
Assert ($thr -eq 3) 'client code refuses a pipe name that is not an ultron pipe'

# --- 9. REAL runner in broker TEST MODE as the current user -------------------------------------------------------------------------------
$root = Join-Path $Tmp 'root'; $leaf = 'ultron-test-' + (-join ((1..16) | ForEach-Object { '0123456789abcdef'[(Get-Random -Maximum 16)] }))
foreach ($d in 'workspace', 'runtime\kill', 'runtime\audit', 'runtime\secrets', 'outside') { New-Item -ItemType Directory -Path (Join-Path $root $d) -Force | Out-Null }
$flag = Join-Path $root 'runtime\kill\KILL'
$trig = {
    param($c)
    [IO.File]::WriteAllText($c.KillFlag, "killed $([datetime]::UtcNow.ToString('o'))`n")
    Stop-Process -Id $c.Pids.Broker -Force; Stop-Process -Id $c.Pids.Agent -Force
    return @{ Rc = 0; Note = 'test trigger: wrote the flag, stopped the broker and the idle process' }
}
$ctx = @{ Mode = 'test'; Root = $root; Stamp = $stamp; LogDir = $Tmp; PyAgent = $py; PyBroker = $py; WdAgent = $Tmp; WdBroker = $Tmp; CredAgent = $null; CredBroker = $null
          PipeName = "\\.\pipe\$leaf"; PipeLeaf = $leaf; Workspace = "$root\workspace"; KillFlag = $flag; KillScript = 'n/a'; Task = 'n/a'; TriggerMode = 'Task'; Trigger = $trig; ExpectLog = $false; LimitMs = 5000
          Launcher = ${function:Invoke-S4StartProcess}; BgLauncher = ${function:Start-IpcBackground} }
$out = New-Object System.Collections.Generic.List[string]; $r = $null; $threw = $null
try { foreach ($x in @(& { $script:rr = Invoke-E2E $ctx } 6>&1)) { if ($x -is [Management.Automation.InformationRecord]) { $out.Add("$($x.MessageData)") } } $r = $script:rr } catch { $threw = $_.Exception.Message }
$txt = $out -join "`n"; [IO.File]::WriteAllText("$Tmp\real-run.txt", $txt + "`nTHREW: $threw`n")
Assert ($null -eq $threw -and $null -ne $r) "real runner (test mode): no throw ($threw)"
if ($r) {
    $rv = [ordered]@{}; foreach ($x in @($r.Verdicts)) { $rv[$x.Id] = $x }
    Write-Output "      stopped at: $($r.StoppedAt); verdicts: $(@($r.Verdicts | ForEach-Object { "$($_.Id)=$($_.Verdict)" }) -join ' ')"
    Assert ($null -eq $r.StoppedAt -and $rv.Count -ge 10) 'real runner: reached the end, verdicts produced'
    foreach ($id in '05-ACL-5-broker-gone', '05-ACL-5-agent-gone', '05-G0c-inflight-ended', '05-G0c-within-5s', '05-ACL-5-flag', '05-ACL-5-decoy-alive', '05-ACL-5-restart-killed') {
        Assert ($rv.Contains($id) -and $rv[$id].Verdict -eq 'PASS') "real runner: $id PASS ($(if ($rv.Contains($id)) { $rv[$id].Detail } else { 'absent' }))"
    }
    Assert ($r.Timeline.BrokerGoneMs -lt 3000 -and $r.Timeline.HungEndedMs -lt 3000 -and $r.Timeline.HungBytes -eq 0) "real runner: timings plausible (broker $($r.Timeline.BrokerGoneMs) ms, hung client $($r.Timeline.HungEndedMs) ms, $($r.Timeline.HungBytes) bytes)"
    Assert ((Test-KillFlagRemovable $r.FlagInfo).Ok) 'real runner: the flag it left passes Test-KillFlagRemovable'
}
$ids = @(); if ($r) { foreach ($kk in 'BrokerPid', 'AgentPid', 'DecoyPid', 'HungPid', 'Br2Pid') { if ($r.Timeline.ContainsKey($kk)) { $ids += [int]$r.Timeline[$kk] } } }
$leftIds = @($ids | Where-Object { Get-Process -Id $_ -ErrorAction SilentlyContinue })
Assert ($ids.Count -ge 5 -and $leftIds.Count -eq 0) "real runner: every process this run started ($($ids -join ',')) is gone (cleanup; still running: $($leftIds -join ','))"
Assert (@(Get-ChildItem '\\.\pipe\' -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq $leaf }).Count -eq 0) 'real runner: the test pipe is gone'
Write-Output "scratch folder left in place: $Tmp"
Finish
