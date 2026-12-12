# Offline tests for scripts\s56-post-kill-check.ps1 (DL-085: V15 / V15b / V13b decoupled from the verify run) and for the append-only .kill file of scripts\s5-ipc-owner-kill.ps1.
# No elevation, no ULTRON account, no password, no scheduled task, no broker. Static (AST/text) checks, pure functions, and two real runs of the unelevated companion on a temp pid path.
# NOT owner evidence: the real run (elevated, ultron-broker password, schtasks /run + /end as the broker) happens only when the owner starts the script.
# Run unelevated:  powershell -NoProfile -ExecutionPolicy Bypass -File D:\ULTRON\tests\scripts-offline\test29-s56-postkill-offline.ps1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$Repo = 'D:\ULTRON'
$script:ok = 0; $script:bad = 0
function Assert([bool]$Cond, [string]$Name) { if ($Cond) { $script:ok++; Write-Output "OK    $Name" } else { $script:bad++; Write-Output "FAIL  $Name" } }
function Finish { Write-Output ''; Write-Output "test29: $($script:ok) OK, $($script:bad) FAIL"; if ($script:bad -gt 0) { exit 1 }; exit 0 }
$SP = "$Repo\scripts\s56-post-kill-check.ps1"; $SV = "$Repo\scripts\s56-batch-verify.ps1"; $SK = "$Repo\scripts\s5-ipc-owner-kill.ps1"
foreach ($p in $SP, $SV, $SK) { if (-not (Test-Path -LiteralPath $p)) { Assert $false "exists: $p" } }
if ($script:bad -gt 0) { Finish }
function Get-Parsed([string]$Path) {
    $tok = $null; $err = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tok, [ref]$err)
    $fn = @{}; foreach ($d in $ast.FindAll({ $args[0] -is [Management.Automation.Language.FunctionDefinitionAst] }, $true)) { $fn[$d.Name] = $d.Extent.Text }
    return @{ Errors = $err.Count; Fn = $fn; Ast = $ast }
}
function Same($P, $Src, [string]$n) { return ($P.Fn.ContainsKey($n) -and $Src.Fn.ContainsKey($n) -and [string]::Equals($P.Fn[$n], $Src.Fn[$n], [StringComparison]::Ordinal)) }
$PP = Get-Parsed $SP; $PV = Get-Parsed $SV; $PK = Get-Parsed $SK
$TP = [IO.File]::ReadAllText($SP); $TK = [IO.File]::ReadAllText($SK)

# --- 1. static checks ------------------------------------------------------------------------------------------------------------------
Assert ($PP.Errors -eq 0) "post-kill parse: $($PP.Errors) errors"
Assert ($TP -cmatch '^[\x00-\x7F]*$' -and $TP -notmatch "`r") 'post-kill: ASCII only, LF line endings'
Assert ($TP.Contains('#Requires -Version 5.1') -and $TP.Contains('#Requires -PSEdition Desktop') -and $TP.Contains('Set-StrictMode -Version Latest') -and $TP.Contains("`$ErrorActionPreference = 'Stop'")) 'post-kill: Requires 5.1 Desktop, StrictMode Latest, ErrorActionPreference Stop'
Assert ($TP -match '\[ValidatePattern\(''\^\[0-9\]\{8\}-\[0-9\]\{6\}\$''\)\]' -and $TP -match 'Mandatory') 'post-kill: -Stamp is mandatory and must be yyyyMMdd-HHmmss (no path injection)'
$main = $TP.Substring($TP.LastIndexOf('# ---- main'))
Assert ($main.IndexOf('IsInRole') -ge 0 -and $main.IndexOf('YES') -gt $main.IndexOf('IsInRole') -and $TP.Contains('\hasna$')) 'post-kill main: elevation guard and hasna check before the YES'
$badCmd = '^(cmd|cmd\.exe|Invoke-Expression|iex|Add-Type|ConvertFrom-SecureString|Invoke-Command|Remove-Item|Set-Acl|icacls|takeown|python|python\.exe|Stop-Process|Register-ScheduledTask|Set-ScheduledTask|Enable-ScheduledTask|Disable-ScheduledTask|Unregister-ScheduledTask|Start-ScheduledTask|Stop-ScheduledTask|secedit|Set-Content|Out-File|Add-Content)$'
$bd = @($PP.Ast.FindAll({ $args[0] -is [Management.Automation.Language.CommandAst] }, $true) | Where-Object { $c = $_.GetCommandName(); $c -and $c -match $badCmd })
Assert ($bd.Count -eq 0) 'post-kill: no cmd, iex, Add-Type, Remove-Item, ACL command, Stop-Process or scheduled-task cmdlet'
Assert ($TP -notmatch '(?i)-AsPlainText|GetNetworkCredential|shell\s*=\s*True|\.bat\b|\.cmd\b|ConvertFrom-SecureString|SetOwner|SetAccessControl|-Recurse') 'post-kill: no plaintext password, no ACL/owner change, no recursion'
Assert (($TP -match "'/run'") -and ($TP -match "'/end'") -and $TP -notmatch "'/(enable|change|delete|create)'" -and $TP -notmatch '/enable|/change|/delete|/create') 'post-kill: schtasks is only ever called with /run and /end (never /enable, /change, /delete, /create); the task stays Disabled'
Assert ($TP.Contains('Get-Credential') -and $TP.Contains('ultron-broker') -and -not $TP.Contains('ultron-agent') -and $TP -match '\$credBroker = \$null') 'post-kill: asks for the ultron-broker password with Get-Credential only (same way as verify), never the agent, clears it in finally'
Assert ($TP.Contains('Start-Transcript') -and $TP.Contains('Stop-Transcript') -and $TP.Contains('S56 RESULT') -and $TP.Contains('S56 POSTKILL PASSED') -and $TP.Contains('Summary:')) 'post-kill: transcript, S56 RESULT lines, Summary and the PASSED line'
Assert (@('S56-V15-owner-kill', 'S56-V15b-no-restart', 'S56-V13b-broker-end-last' | Where-Object { $TP.Contains("'$_'") }).Count -eq 3) 'post-kill reports the same ids as verify: V15, V15b, V13b'
# --- 2. functions copied unchanged from verify -------------------------------------------------------------------------------------------
foreach ($n in 'Invoke-S4StartProcess', 'Test-LaunchLength', 'Get-LaunchCommandLine', 'Read-IpcFile', 'Get-FileSha256Hex', 'Test-IpcProcAlive', 'Test-PipePresent', 'ConvertTo-KillImagePath', 'Test-KillImage', 'Select-KillTargets', 'Test-OwnerResolution', 'Get-EffectiveImages', 'Get-ProcSnapshot', 'Get-S56LeftoverBrokerProcs', 'Format-S56Leftovers', 'Get-S56RestartVerdict', 'Get-S56EndLastVerdict', 'Get-S56Summary', 'Get-TaskFacts', 'Read-PidFileLine', 'Test-BrokerImage') {
    $src = $PV; if ($n -ceq 'Read-PidFileLine' -or $n -ceq 'Test-BrokerImage') { $src = $PK }
    Assert (Same $PP $src $n) "$n identical to the original"
}
Assert (-not $TP.Contains('Start-Process -Verb') -and $TP.Contains('Invoke-S4StartProcess')) 'post-kill runs ultron-broker only through the copied Invoke-S4StartProcess (Start-Process -Credential), like verify'
Assert ($TP.IndexOf('Get-S56RestartVerdict') -gt 0 -and $TP.IndexOf("'/run'") -lt $TP.IndexOf("'/end'")) 'post-kill: /run probe first, /end last'
Assert ($TP -match '30' -and $TP.Contains('Test-S56ProbeSafe') -and $TP.IndexOf('Test-S56ProbeSafe') -lt $TP.IndexOf("'/run'")) 'post-kill: the /run probe only runs after Test-S56ProbeSafe (task Disabled, pid gone); the appearance window is 30 s'

# load the pure functions under test (functions only, nothing of the main runs)
foreach ($n in 'Read-S56KillLines', 'Get-S56PostKillV15', 'Test-S56ProbeSafe') { if ($PP.Fn.ContainsKey($n)) { . ([scriptblock]::Create($PP.Fn[$n])) } else { Assert $false "post-kill defines $n" } }
if ($PK.Fn.ContainsKey('Format-S5KillLogLine')) { . ([scriptblock]::Create($PK.Fn['Format-S5KillLogLine'])) } else { Assert $false 'companion defines Format-S5KillLogLine' }
if ($script:bad -gt 0) { Finish }

# --- 3. the .kill file is append-only, one timestamped line per companion run ---------------------------------------------------------
Assert ($TK -notmatch '\.kill''?\)?, "\$summary`n"\)' -and $TK.Contains('AppendAllText') -and $TK -notmatch 'WriteAllText\(\(\$PidFile') 'companion: the .kill file is written with AppendAllText, never WriteAllText'
$ts = [datetime]::SpecifyKind([datetime]'2026-12-12 10:34:05', 'Utc')
$ln = Format-S5KillLogLine $ts 'S5 KILL RESULT: PASS (task disabled; ended pid(s) 22388; no process with the broker image remains)'
Assert ($ln -ceq ("2026-12-12T10:34:05Z S5 KILL RESULT: PASS (task disabled; ended pid(s) 22388; no process with the broker image remains)" + "`n")) 'companion: Format-S5KillLogLine = UTC timestamp, space, the result line'
$tmp = Join-Path $Repo ('.pytest_tmp\test29-' + [guid]::NewGuid().ToString('N').Substring(0, 8)); [void](New-Item -ItemType Directory -Path $tmp -Force)
$pf = Join-Path $tmp 'x.pid'
foreach ($i in 1, 2) { [void](& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $SK -PidFile $pf 2>&1) }
$kt = @([IO.File]::ReadAllText((Join-Path $tmp 'x.kill')) -split "`n" | Where-Object { $_ })
Assert ($kt.Count -eq 2 -and ($kt | Where-Object { $_ -cmatch '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}Z S5 KILL RESULT: ' }).Count -eq 2) 'companion, real run twice on a temp pid path: the .kill file keeps BOTH lines, each timestamped (the second run never overwrites the first)'
Remove-Item -LiteralPath $tmp -Recurse -Force

# --- 4. Read-S56KillLines -----------------------------------------------------------------------------------------------------------------
$mt = [datetime]::SpecifyKind([datetime]'2026-12-12 10:34:10', 'Utc')
$kl = @(Read-S56KillLines "2026-12-12T10:34:05Z S5 KILL RESULT: PASS (task disabled; ended pid(s) 22388; no process with the broker image remains)`n2026-12-12T10:36:00Z S5 KILL RESULT: PASS (task disabled; ended pid(s)  (the recorded pid was already gone); no process with the broker image remains)`n" $mt)
Assert ($kl.Count -eq 2 -and $kl[0].Pass -and (@($kl[0].EndedPids) -join ',') -ceq '22388' -and $kl[0].Ts -eq $ts -and $kl[1].Pass -and @($kl[1].EndedPids).Count -eq 0 -and $kl[1].AlreadyGone) 'Read-S56KillLines: timestamped lines -> ts, PASS, ended pids; an "already gone" PASS names no pid'
$ko = @(Read-S56KillLines "S5 KILL RESULT: PASS (task disabled; ended pid(s) 22388,22390; no process with the broker image remains)`n" $mt)
Assert ($ko.Count -eq 1 -and $ko[0].Ts -eq $mt -and (@($ko[0].EndedPids) -join ',') -ceq '22388,22390') 'Read-S56KillLines: an old-format line (no timestamp) takes the file time; several ended pids are listed'
$kf = @(Read-S56KillLines "2026-12-12T10:34:05Z S5 KILL RESULT: FAIL the task \ULTRON\Broker was not disabled (FAIL: x); a leftover broker could restart it; pids ended: 5`njunk line`n2026-12-12T10:35:00Z S5 KILL RESULT: not reached (see the error above).`n" $mt)
Assert ($kf.Count -eq 2 -and -not $kf[0].Pass -and $kf[0].Fail -and -not $kf[1].Pass -and -not $kf[1].Fail) 'Read-S56KillLines: FAIL and "not reached" are not PASS; junk lines are ignored'
# stale-line hole (verifier, DL-085): an untimestamped line takes the file time ONLY as the last line of the file; once anything is appended after it, it is old
$stale = @(Read-S56KillLines "S5 KILL RESULT: PASS (task disabled; ended pid(s) 22388; x)`n2026-12-12T10:36:00Z S5 KILL RESULT: PASS (task disabled; ended pid(s)  (the recorded pid was already gone); x)`n" $mt)
Assert ($stale.Count -eq 2 -and $stale[0].Ts -eq [datetime]::MinValue -and $stale[1].Ts -gt $mt.AddMinutes(-1)) 'Read-S56KillLines: an untimestamped line that is NOT the last line is old (MinValue), never refreshed by a later append'
$lastOnly = @(Read-S56KillLines "S5 KILL RESULT: PASS (task disabled; ended pid(s) 22388; x)`n`n" $mt)
Assert ($lastOnly.Count -eq 1 -and $lastOnly[0].Ts -eq $mt) 'Read-S56KillLines: a single untimestamped line (trailing blank lines ignored) still takes the file time'
Assert (@(Read-S56KillLines '' $mt).Count -eq 0 -and @(Read-S56KillLines $null $mt).Count -eq 0) 'Read-S56KillLines: empty or missing text -> no lines'
Assert ((@(Read-S56KillLines "S5 KILL RESULT: PASS (task disabled; ended pid(s) 5872 22388; x)`n" $mt)[0].EndedPids).Count -eq 2) 'Read-S56KillLines: pids separated by commas or spaces'

# --- 5. Get-S56PostKillV15 ----------------------------------------------------------------------------------------------------------------
$tEnd = [datetime]::SpecifyKind([datetime]'2026-12-12 10:30:00', 'Utc')
$good = @{ Stamp = '20261212-102145'; PidRec = @{ Pid = 22388; Stamp = '20261212-102145' }; KillLines = @(Read-S56KillLines "2026-12-12T10:34:05Z S5 KILL RESULT: PASS (task disabled; ended pid(s) 22388; no process with the broker image remains)`n" $mt)
           TranscriptEndUtc = $tEnd; PidAlive = $false; PipePresent = $false; TaskState = 'Disabled'; TaskError = '' }
function V15([hashtable]$m) { $x = @{} + $good; foreach ($k in $m.Keys) { $x[$k] = $m[$k] }; return (Get-S56PostKillV15 $x) }
Assert ((V15 @{}).Verdict -ceq 'PASS') 'V15: PASS line naming the pid, written after verify ended, pid gone, pipe gone, task Disabled -> PASS'
Assert ((V15 @{ PidRec = $null }).Verdict -ceq 'INCONCLUSIVE' -and (V15 @{ PidRec = @{ Pid = 22388; Stamp = '20261212-999999' } }).Verdict -ceq 'INCONCLUSIVE') 'V15: no or wrong-stamp pid file -> INCONCLUSIVE'
Assert ((V15 @{ KillLines = @() }).Verdict -ceq 'INCONCLUSIVE' -and (V15 @{ KillLines = @() }).Detail -match 'companion') 'V15: no companion result -> INCONCLUSIVE'
$before = @(Read-S56KillLines "2026-12-12T10:20:00Z S5 KILL RESULT: PASS (task disabled; ended pid(s) 22388; x)`n" $mt)
Assert ((V15 @{ KillLines = $before }).Verdict -ceq 'INCONCLUSIVE' -and (V15 @{ KillLines = $before }).Detail -match 'after') 'V15: a PASS written BEFORE the verify transcript ended does not count -> INCONCLUSIVE'
$other = @(Read-S56KillLines "2026-12-12T10:34:05Z S5 KILL RESULT: PASS (task disabled; ended pid(s) 4242; x)`n" $mt)
Assert ((V15 @{ KillLines = $other }).Verdict -ceq 'INCONCLUSIVE') 'V15: a PASS that names another pid is not the proof for this stamp -> INCONCLUSIVE'
$gone2 = @(Read-S56KillLines "2026-12-12T10:36:00Z S5 KILL RESULT: PASS (task disabled; ended pid(s)  (the recorded pid was already gone); x)`n" $mt)
Assert ((V15 @{ KillLines = $gone2 }).Verdict -ceq 'INCONCLUSIVE') 'V15: only an "already gone" PASS (a later second run) -> INCONCLUSIVE (never proof of who ended it)'
$both = @($good.KillLines) + @($gone2)
Assert ((V15 @{ KillLines = $both }).Verdict -ceq 'PASS') 'V15: the first run line is kept next to a later "already gone" line -> PASS'
Assert ((V15 @{ KillLines = $stale }).Verdict -ceq 'INCONCLUSIVE') 'V15: an old untimestamped PASS followed by a later "already gone" append is NOT proof (INCONCLUSIVE)'
$fl = @(Read-S56KillLines "2026-12-12T10:34:05Z S5 KILL RESULT: FAIL process(es) with the broker image still running: pid 7`n" $mt)
Assert ((V15 @{ KillLines = $fl }).Verdict -ceq 'FAIL') 'V15: a companion FAIL line after verify and no PASS naming the pid -> FAIL'
Assert ((V15 @{ PidAlive = $true }).Verdict -ceq 'INCONCLUSIVE') 'V15: the recorded pid is still alive -> INCONCLUSIVE (the kill did not happen)'
Assert ((V15 @{ PipePresent = $true }).Verdict -ceq 'FAIL') 'V15: the broker pipe still exists -> FAIL'
foreach ($st in 'Ready', 'Running', 'Queued') { Assert ((V15 @{ TaskState = $st }).Verdict -ceq 'FAIL') "V15: the task is $st, it must stay Disabled -> FAIL" }
Assert ((V15 @{ TaskError = 'x'; TaskState = '' }).Verdict -ceq 'INCONCLUSIVE') 'V15: the task cannot be read -> INCONCLUSIVE'
# --- 6. Test-S56ProbeSafe ----------------------------------------------------------------------------------------------------------------
Assert ((Test-S56ProbeSafe $false 'Disabled' '').Ok -and -not (Test-S56ProbeSafe $true 'Disabled' '').Ok -and -not (Test-S56ProbeSafe $false 'Ready' '').Ok -and -not (Test-S56ProbeSafe $false 'Running' '').Ok -and -not (Test-S56ProbeSafe $false 'Disabled' 'err').Ok -and -not (Test-S56ProbeSafe $false '' '').Ok) 'probe gate: the /run and /end probes are only allowed when the pid is gone and the task is Disabled and readable'
Assert ((Test-S56ProbeSafe $false 'Ready' '').Reason -match 'Disabled' -and (Test-S56ProbeSafe $true 'Disabled' '').Reason -match 'alive') 'probe gate: the refusal says why (task not Disabled / pid alive)'
Assert ($TP.IndexOf('$tfNow = Get-TaskFacts') -gt 0 -and $TP.IndexOf('$tfNow = Get-TaskFacts') -lt $TP.IndexOf("'/run'")) 'post-kill: the task state is re-read and the gate re-checked right before the /run probe'
Finish
