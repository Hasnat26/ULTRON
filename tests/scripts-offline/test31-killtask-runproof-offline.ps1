# Offline tests for scripts\kill-task-run-proof.ps1 (DL-087 follow-up: an UNELEVATED hasna can RUN the hardened task ULTRON\KillSwitch).
# No elevation, no scheduled task is run or touched, nothing outside D:\ULTRON is written. Static (AST/text) checks and pure functions only.
# NOT owner evidence: the real run (Task Scheduler, the SD Windows applies, the kill effect) can only be proven by the owner running the script.
# Run unelevated:  powershell -NoProfile -ExecutionPolicy Bypass -File D:\ULTRON\tests\scripts-offline\test31-killtask-runproof-offline.ps1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$Repo = 'D:\ULTRON'
$script:ok = 0; $script:bad = 0
function Assert([bool]$Cond, [string]$Name) { if ($Cond) { $script:ok++; Write-Output "OK    $Name" } else { $script:bad++; Write-Output "FAIL  $Name" } }
function Finish { Write-Output ''; Write-Output "test31: $($script:ok) OK, $($script:bad) FAIL"; if ($script:bad -gt 0) { exit 1 }; exit 0 }
$SR = "$Repo\scripts\kill-task-run-proof.ps1"; $SPR = "$Repo\scripts\kill-task-probe.ps1"
foreach ($p in $SR, $SPR) { if (-not (Test-Path -LiteralPath $p)) { Assert $false "exists: $p" } }
if ($script:bad -gt 0) { Finish }
function Get-Parsed([string]$Path) {
    $tok = $null; $err = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tok, [ref]$err)
    $fn = @{}; foreach ($d in $ast.FindAll({ $args[0] -is [Management.Automation.Language.FunctionDefinitionAst] }, $true)) { $fn[$d.Name] = $d.Extent.Text }
    return @{ Errors = $err.Count; Fn = $fn; Ast = $ast }
}
function Same($P, $Src, [string]$n) { return ($P.Fn.ContainsKey($n) -and $Src.Fn.ContainsKey($n) -and [string]::Equals($P.Fn[$n], $Src.Fn[$n], [StringComparison]::Ordinal)) }
$PR = Get-Parsed $SR; $PPR = Get-Parsed $SPR
$TR = [IO.File]::ReadAllText($SR)

# --- 1. static checks ------------------------------------------------------------------------------------------------------------------
Assert ($PR.Errors -eq 0) "parse: $($PR.Errors) errors"
Assert ($TR -cmatch '^[\x00-\x7F]*$' -and $TR -notmatch "`r") 'ASCII only, LF line endings'
Assert ($TR.Contains('#Requires -Version 5.1') -and $TR.Contains('#Requires -PSEdition Desktop') -and $TR.Contains('Set-StrictMode -Version Latest') -and $TR.Contains("`$ErrorActionPreference = 'Stop'")) 'Requires 5.1 Desktop, StrictMode Latest, ErrorActionPreference Stop'
$badCmd = '^(cmd|cmd\.exe|Invoke-Expression|iex|Add-Type|ConvertFrom-SecureString|Invoke-Command|Set-Acl|icacls|takeown|python|python\.exe|Stop-Process|Register-ScheduledTask|Set-ScheduledTask|Enable-ScheduledTask|Disable-ScheduledTask|Unregister-ScheduledTask|Start-ScheduledTask|Stop-ScheduledTask|secedit|Get-Credential|Read-Host|Enable-NetFirewallRule|Disable-NetFirewallRule|Set-NetFirewallRule)$'
$b = @($PR.Ast.FindAll({ $args[0] -is [Management.Automation.Language.CommandAst] }, $true) | Where-Object { $c = $_.GetCommandName(); $c -and $c -match $badCmd })
Assert ($b.Count -eq 0) 'no cmd, iex, Add-Type, ACL command, Stop-Process, scheduled-task or firewall cmdlet, password prompt'
Assert ($TR -notmatch '(?i)-AsPlainText|GetNetworkCredential|SetOwner|SetAccessControl|-Recurse|-Force\b.*Remove-Item') 'no plaintext password, no ACL/owner change, no recursive or forced delete'
$rm = @($PR.Ast.FindAll({ $args[0] -is [Management.Automation.Language.CommandAst] }, $true) | Where-Object { $_.GetCommandName() -ceq 'Remove-Item' })
$rmFn = @($rm | ForEach-Object { $p = $_.Parent; while ($p -and $p -isnot [Management.Automation.Language.FunctionDefinitionAst]) { $p = $p.Parent }; if ($p) { $p.Name } else { '' } } | Sort-Object -Unique)
Assert ($rm.Count -eq 1 -and $rmFn.Count -eq 1 -and $rmFn[0] -ceq 'Remove-KillFlag' -and $rm[0].Extent.Text -match '-LiteralPath') 'the only Remove-Item is one -LiteralPath call inside Remove-KillFlag'
Assert ($TR -match "'/query'" -and $TR -match "'/run'" -and $TR -notmatch "'/(change|create|delete|end|disable|enable|tr)'" -and $TR -notmatch '(?i)Register-|/tr\b') 'schtasks verbs are only /query and /run (never /change, /create, /delete, /end, /disable, /enable)'
$main = $TR.Substring($TR.LastIndexOf('# ---- main'))
Assert ($main.IndexOf('IsInRole') -ge 0 -and $TR.Contains('\hasna$') -and $TR -match 'elevated') 'main: refuses to run ELEVATED and checks hasna'
Assert ($main.IndexOf('Get-KillRunProofPrecheck') -ge 0 -and $main.IndexOf('Get-KillRunProofPrecheck') -lt $main.IndexOf("'/run'")) 'main: the pre-check (incl. flag already present) comes before the /run'
Assert ($TR.Contains("'D:\ULTRON\runtime\kill\KILL'") -or $TR.Contains('D:\ULTRON\runtime\kill\KILL')) 'names the KILL flag D:\ULTRON\runtime\kill\KILL'
Assert ($TR.Contains("Remove-Item -LiteralPath 'D:\ULTRON\runtime\kill\KILL'") -and $TR -match '(?i)elevated') 'prints the exact elevated Remove-Item command for the flag when hasna cannot remove it'
Assert ($TR -match 'ULTRON\\Broker' -and $TR -match 'ULTRON\\Engine' -and $TR -match 'ULTRON kill: block broker outbound') 'prints (never runs) how to undo the side effects: Broker/Engine tasks disabled, firewall rule enabled'
Assert ($TR.Contains('LOG WRITE FAILED') -or $TR.Contains('flag content')) 'logs the KILL flag content before any removal'
Assert ($TR.Contains('S4 KILLTASK RUNPROOF RESULT:')) 'prints a result line'
Assert ($TR.Contains('Start-Transcript') -and $TR.Contains('kill-task-run-proof-')) 'writes a stamped transcript'

# --- 2. copies identical to the probe --------------------------------------------------------------------------------------------------
foreach ($n in 'Invoke-Native', 'Test-TaskExists', 'Read-KillTaskState') { Assert (Same $PR $PPR $n) "$n identical to kill-task-probe.ps1" }

# --- load the functions under test -----------------------------------------------------------------------------------------------------
foreach ($n in 'Get-KillRunProofPrecheck', 'Get-KillRunTargets', 'Get-KillRunProofVerdict', 'Test-KillFlagContent', 'Get-KillFlagCleanup', 'Get-KillRunUnknown') { if ($PR.Fn.ContainsKey($n)) { . ([scriptblock]::Create($PR.Fn[$n])) } else { Assert $false "defines $n" } }
if ($script:bad -gt 0) { Finish }

# --- 3. pre-check ------------------------------------------------------------------------------------------------------------------------
function Pc([hashtable]$m) { $f = @{ Elevated = $false; User = 'PC\hasna'; TaskReadable = $true; State = 3; Enabled = $true; FlagBefore = $false }; foreach ($k in $m.Keys) { $f[$k] = $m[$k] }; return (Get-KillRunProofPrecheck $f) }
Assert ((Pc @{}).Verdict -ceq 'OK') 'precheck: unelevated hasna, task Ready+Enabled, flag absent -> OK'
Assert ((Pc @{ Elevated = $true }).Verdict -ceq 'ABORT') 'precheck: elevated -> ABORT'
Assert ((Pc @{ User = 'PC\ultron-agent' }).Verdict -ceq 'ABORT' -and (Pc @{ User = 'PC\hasnax' }).Verdict -ceq 'ABORT') 'precheck: not hasna -> ABORT'
Assert ((Pc @{ TaskReadable = $false }).Verdict -ceq 'ABORT') 'precheck: task unreadable -> ABORT'
Assert ((Pc @{ State = 4 }).Verdict -ceq 'ABORT' -and (Pc @{ State = 1; Enabled = $false }).Verdict -ceq 'ABORT' -and (Pc @{ Enabled = $false }).Verdict -ceq 'ABORT') 'precheck: task Running, Disabled or not Enabled -> ABORT'
Assert ((Pc @{ FlagBefore = $true }).Verdict -ceq 'ABORT' -and (Pc @{ FlagBefore = $true }).Detail -match 'already') 'precheck: KILL flag already present -> ABORT (never PASS)'
Assert ((Pc @{ FlagBefore = $null }).Verdict -ceq 'INCONCLUSIVE') 'precheck: flag state unreadable -> INCONCLUSIVE (nothing is run)'

# --- 4. ULTRON targets ---------------------------------------------------------------------------------------------------------------------
$R = 'D:\ULTRON'
function T([object[]]$p) { return @(Get-KillRunTargets $p $R 'PC').Count }
Assert ((T @(@{ Pid = 1; Owner = 'PC\ultron-agent'; Image = 'C:\x\a.exe' })) -eq 1 -and (T @(@{ Pid = 2; Owner = 'pc\ULTRON-BROKER'; Image = 'C:\x\a.exe' })) -eq 1) 'targets: owner PC\ultron-agent or PC\ultron-broker (case-insensitive)'
Assert ((T @(@{ Pid = 3; Owner = $null; Image = 'D:\ULTRON\runtime\python-broker\python.exe' })) -eq 1 -and (T @(@{ Pid = 4; Owner = ''; Image = '\\?\D:\ULTRON\Runtime\Python-Agent\python.exe' })) -eq 1) 'targets: unreadable owner + exact broker/agent image (case and \\?\ prefix ignored)'
Assert ((T @(@{ Pid = 5; Owner = $null; Image = 'D:\ULTRON\runtime\python-broker\python.exe.bak' })) -eq 0 -and (T @(@{ Pid = 6; Owner = $null; Image = 'C:\Python\python.exe' })) -eq 0 -and (T @(@{ Pid = 7; Owner = $null; Image = 'D:\ULTRON\runtime\python-broker\..\python-broker\python.exe' })) -eq 0) 'targets: unreadable owner + any other image (suffix, other python, .. path) is NOT a target'
Assert ((T @(@{ Pid = 8; Owner = 'PC\hasna'; Image = 'D:\ULTRON\runtime\python-agent\python.exe' })) -eq 0 -and (T @(@{ Pid = 9; Owner = 'NT AUTHORITY\SYSTEM'; Image = 'D:\ULTRON\runtime\python-broker\python.exe' })) -eq 0) 'targets: a resolved non-ULTRON owner (hasna decoy, SYSTEM) is never a target, whatever the image'
Assert ((T @(@{ Pid = 10; Owner = 'PC\ultron-agentx'; Image = 'C:\x\a.exe' })) -eq 0 -and (T @(@{ Pid = 11; Owner = 'EVIL\ultron-agent'; Image = 'C:\x\a.exe' })) -eq 0) 'targets: owner match is anchored (suffix and other machine name are not targets)'
Assert ((T @()) -eq 0) 'targets: no processes -> none'

# --- 5. verdict --------------------------------------------------------------------------------------------------------------------------------
function Vd([hashtable]$m) { $f = @{ FlagBefore = $false; RunExit = 0; TimedOut = $false; LastRunAdvanced = $true; LastResult = 0; FlagAfter = $true; FlagFresh = $true; TargetsBefore = 2; TargetsAfter = 0; UnknownAfter = 0; XmlSame = $true; SdSame = $true; EnabledSame = $true }; foreach ($k in $m.Keys) { $f[$k] = $m[$k] }; return (Get-KillRunProofVerdict $f) }
Assert ((Vd @{}).Verdict -ceq 'PASS' -and (Vd @{}).Detail -notmatch 'VACUOUS') 'verdict: run 0, LastResult 0, flag set, no targets left, task unchanged -> PASS'
Assert ((Vd @{ TargetsBefore = 0 }).Verdict -ceq 'PASS-VACUOUS' -and (Vd @{ TargetsBefore = 0 }).Detail -match 'VACUOUS') 'verdict: no ULTRON process ran before -> PASS-VACUOUS in the verdict token itself (run right proven, kill effect not)'
Assert ((Vd @{ FlagFresh = $false }).Verdict -ceq 'FAIL' -and (Vd @{ FlagFresh = $null }).Verdict -ceq 'FAIL') 'verdict: flag present but not fresh (not our killed line after the run start) -> FAIL'
Assert ((Vd @{ LastResult = 1 }).Detail -match 'kill-\*\.log') 'verdict: a LastResult 1 FAIL points to the new kill-*.log (it can be an UNRESOLVED python, not a task failure)'
Assert ((Vd @{ FlagBefore = $true }).Verdict -ceq 'ABORT' -and (Vd @{ FlagBefore = $true }).Verdict -cne 'PASS') 'verdict: a pre-existing flag is ABORT, never PASS (matches the script)'
Assert ((Vd @{ FlagBefore = $null }).Verdict -cne 'PASS') 'verdict: unknown flag state before is never PASS'
Assert ((Vd @{ UnknownAfter = 1 }).Verdict -ceq 'INCONCLUSIVE' -and (Vd @{ UnknownAfter = 1 }).Verdict -cne 'PASS' -and (Vd @{ UnknownAfter = 1; TargetsAfter = 1 }).Verdict -ceq 'FAIL') 'verdict: an unclassifiable python (owner and image unreadable) left over is INCONCLUSIVE, never PASS; a known survivor is still FAIL'
Assert (@(Get-KillRunUnknown @(@{ Name = 'python.exe'; Owner = $null; Image = $null }, @{ Name = 'PYTHON.EXE'; Owner = ''; Image = '' })).Count -eq 2 -and @(Get-KillRunUnknown @(@{ Name = 'python.exe'; Owner = 'PC\hasna'; Image = $null }, @{ Name = 'python.exe'; Owner = $null; Image = 'C:\x\python.exe' }, @{ Name = 'notepad.exe'; Owner = $null; Image = $null })).Count -eq 0) 'unknown: only a python.exe with BOTH owner and image unreadable counts'
Assert ($main -match 'throw "STOPPED' -and $main -notmatch '(?m)^\s*(if .*\{.*)?;?\s*return\s*\}?\s*$') 'main: the pre-check stop ends through throw (exit code 1), not a bare return that would skip exit'
$t0 = [DateTimeOffset]'2026-12-17T16:50:00+06:00'
Assert (Test-KillFlagContent "killed 2026-12-17T16:50:03.1234567+06:00`r`n" $t0) 'flag content: a killed <ISO> line at or after the run start is fresh'
Assert (-not (Test-KillFlagContent "killed 2026-12-17T16:40:00+06:00`n" $t0) -and -not (Test-KillFlagContent "something else`n" $t0) -and -not (Test-KillFlagContent '' $t0) -and -not (Test-KillFlagContent $null $t0)) 'flag content: an old killed line, foreign text, empty or unreadable content is not fresh'
Assert (Test-KillFlagContent "killed 2026-12-17T10:50:03Z`nLOG WRITE FAILED 2026-12-17T16:50:04" $t0) 'flag content: extra lines (LOG WRITE FAILED append) do not break freshness'
Assert ((Get-KillFlagCleanup 'PASS') -ceq 'remove' -and (Get-KillFlagCleanup 'PASS-VACUOUS') -ceq 'remove') 'cleanup: flag removal is attempted only after PASS / PASS-VACUOUS'
Assert ((Get-KillFlagCleanup 'FAIL') -ceq 'keep' -and (Get-KillFlagCleanup 'INCONCLUSIVE') -ceq 'keep' -and (Get-KillFlagCleanup 'ABORT') -ceq 'keep' -and (Get-KillFlagCleanup $null) -ceq 'keep') 'cleanup: after FAIL, INCONCLUSIVE, ABORT or unknown the flag stays (fail closed) and the commands are printed'
Assert ((Vd @{ RunExit = 1 }).Verdict -ceq 'FAIL' -and (Vd @{ RunExit = 1 }).Detail -match 'cannot run') 'verdict: schtasks /run failed -> FAIL (hasna cannot run the task)'
Assert ((Vd @{ LastResult = 1 }).Verdict -ceq 'FAIL' -and (Vd @{ LastResult = 267011 }).Verdict -ceq 'FAIL') 'verdict: LastResult not 0 -> FAIL'
Assert ((Vd @{ FlagAfter = $false }).Verdict -ceq 'FAIL' -and (Vd @{ FlagAfter = $null }).Verdict -ceq 'FAIL') 'verdict: flag not set after the run (or unreadable) -> FAIL'
Assert ((Vd @{ TargetsAfter = 1 }).Verdict -ceq 'FAIL') 'verdict: an ULTRON process survived -> FAIL'
Assert ((Vd @{ XmlSame = $false }).Verdict -ceq 'FAIL' -and (Vd @{ SdSame = $false }).Verdict -ceq 'FAIL' -and (Vd @{ EnabledSame = $false }).Verdict -ceq 'FAIL') 'verdict: task XML, SD or Enabled changed -> FAIL'
Assert ((Vd @{ RunExit = $null }).Verdict -ceq 'INCONCLUSIVE' -and (Vd @{ TimedOut = $true }).Verdict -ceq 'INCONCLUSIVE' -and (Vd @{ LastRunAdvanced = $false }).Verdict -ceq 'INCONCLUSIVE') 'verdict: no run, timeout or LastRunTime not advanced (stale LastResult) -> INCONCLUSIVE'
Assert ((Vd @{ RunExit = 0; LastResult = 0; FlagAfter = $false; TimedOut = $true }).Verdict -cne 'PASS') 'verdict: a timeout never passes'
Finish
