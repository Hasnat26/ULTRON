# Offline tests for scripts\s4-acl-probe-verify.ps1 (Stage 4, 05-ACL-1..4 as ultron-agent / ultron-broker; G0 closing 2026-12-11).
# Design: architect decision 2026-12-11 (docs/decision-log.md DL-054). No elevation, no ULTRON account, no password, nothing outside D:\ULTRON.
# The generated probe code is also RUN for real here (python -I - as the current user, fake task name, throwaway fixture under .pytest_tmp)
# to prove that it is non-destructive and that a real access refusal is reported as DENIED:winerror=5 on this Windows.
# Run unelevated:  powershell -NoProfile -ExecutionPolicy Bypass -File D:\ULTRON\tests\scripts-offline\test24-s4probe-offline.ps1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$Repo = 'D:\ULTRON'
$script:ok = 0; $script:bad = 0
function Assert([bool]$Cond, [string]$Name) { if ($Cond) { $script:ok++; Write-Output "OK    $Name" } else { $script:bad++; Write-Output "FAIL  $Name" } }
function Finish { Write-Output ''; Write-Output "test24: $($script:ok) OK, $($script:bad) FAIL"; if ($script:bad -gt 0) { exit 1 }; exit 0 }

$S = "$Repo\scripts\s4-acl-probe-verify.ps1"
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
Assert ($R.Contains('#Requires -Version 5.1') -and $R.Contains('Set-StrictMode -Version Latest') -and $R.Contains("`$ErrorActionPreference = 'Stop'") -and $R.Contains('Start-Transcript')) 'house style (Requires, StrictMode, EAP Stop, transcript)'
$badc = @($P.Ast.FindAll({ $args[0] -is [Management.Automation.Language.CommandAst] }, $true) | Where-Object { $n = $_.GetCommandName(); $n -and $n -match '^(cmd|cmd\.exe|Invoke-Expression|iex|Add-Type|ConvertFrom-SecureString|Invoke-Command|Remove-Item|Remove-NetFirewallRule|Stop-Process|Set-Acl|Set-ItemProperty|icacls|takeown)$' })
Assert ($badc.Count -eq 0) 'no cmd, iex, Add-Type, ConvertFrom-SecureString, Remove-Item, Stop-Process, Set-Acl, icacls, takeown'
Assert ($R -notmatch '(?i)-AsPlainText|shell\s*=\s*True|\.bat\b|\.cmd\b|GetNetworkCredential|\.Password\b') 'no -AsPlainText, shell=True, .bat/.cmd, password handling'
$main = $R.Substring($R.LastIndexOf('# ---- main'))
$iG = $main.IndexOf('IsInRole'); $iY = $main.IndexOf("-cne 'YES'"); $iC = $main.IndexOf('Get-Credential'); $iL = $main.IndexOf('Invoke-S4StartProcess'); $iP = $main.IndexOf('Test-ProbePreflight')
Assert ($iG -ge 0 -and $iP -gt $iG -and $iY -gt $iP -and $iC -gt $iY) 'main: elevation guard -> preflight -> YES -> Get-Credential (nothing before the YES)'
Assert ($R.Contains('$credAgent = $null; $credBroker = $null')) 'credentials are dropped in the finally block (SecureString only, never stored or printed)'

# --- copies identical to the originals -----------------------------------------------------------------------------------------
$S5 = Get-Parsed "$Repo\scripts\s5-ipc-verify.ps1"; $AP = Get-Parsed "$Repo\scripts\stage4-kill-apply.ps1"
foreach ($n in 'ConvertFrom-ResultLines', 'ConvertTo-PyStr', 'Test-AsciiOnly', 'Write-PyStdinFile', 'Get-LaunchCommandLine', 'Test-LaunchLength', 'Invoke-S4StartProcess') {
    Assert ($P.Fn.ContainsKey($n) -and $S5.Fn.ContainsKey($n) -and [string]::Equals($P.Fn[$n], $S5.Fn[$n], [StringComparison]::Ordinal)) "$n identical to s5-ipc-verify.ps1"
}
$TK = Get-Parsed "$Repo\scripts\stage4-kill-task.ps1"
Assert ($P.Fn.ContainsKey('Invoke-Native') -and [string]::Equals($P.Fn['Invoke-Native'], $TK.Fn['Invoke-Native'], [StringComparison]::Ordinal)) 'Invoke-Native identical to stage4-kill-task.ps1'
Assert ($P.Fn.ContainsKey('Test-KillAclSddl') -and [string]::Equals($P.Fn['Test-KillAclSddl'], $AP.Fn['Test-KillAclSddl'], [StringComparison]::Ordinal)) 'Test-KillAclSddl identical to stage4-kill-apply.ps1'
$pin = [regex]::Match($R, "\`$ExpectedKillSha256 = '([0-9A-F]{64})'"); $real = (Get-FileHash -LiteralPath "$Repo\scripts\kill.ps1" -Algorithm SHA256).Hash
Assert ($pin.Success -and $pin.Groups[1].Value -ceq $real) 'pinned kill.ps1 SHA-256 equals the file now'

# --- load the pure functions -------------------------------------------------------------------------------------------------
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'; $Tmp = "$Repo\.pytest_tmp\s4probe-$stamp"; New-Item -ItemType Directory -Path $Tmp -Force | Out-Null
$names = @('ConvertFrom-ResultLines', 'ConvertTo-PyStr', 'Test-AsciiOnly', 'Write-PyStdinFile', 'Get-ProbeOps', 'Get-TaskProbeOps', 'New-ProbeCode', 'ConvertTo-SchtasksClass', 'Get-ProbeExpectedIds', 'Get-AccountVerdicts', 'Compare-ProbeState', 'Get-ChildrenSummary', 'Get-ProbeSummary', 'Test-ProbePreflight', 'ConvertTo-FileProbeVerdict')
$t = ''; foreach ($n in $names) { if ($P.Fn.ContainsKey($n)) { $t += $P.Fn[$n] + "`n" } else { Assert $false "function exists: $n" } }
[IO.File]::WriteAllText("$Tmp\fns.ps1", $t); . "$Tmp\fns.ps1"
$hs = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$SA = 'S-1-5-21-111-222-333-1002'; $SB = 'S-1-5-21-111-222-333-1003'

# --- op table and expected ids ------------------------------------------------------------------------------------------------
$ops = @(Get-ProbeOps)
Assert ($ops.Count -ge 25) "op table has $($ops.Count) file ops"
foreach ($need in 'killps1-write-data', 'killps1-append', 'killps1-delete', 'killps1-generic-write', 'killps1-ads-create', 'killps1-write-dac', 'killps1-write-owner', 'scripts-add-file', 'scripts-add-subdir', 'scripts-delete-child', 'scripts-create-file', 'scripts-write-dac', 'scripts-write-owner', 'flag-write-data', 'flag-append', 'flag-delete', 'flag-write-dac', 'flag-write-owner', 'flagdir-add-file', 'flagdir-delete-child') {
    Assert (@($ops | Where-Object { $_.Op -ceq $need }).Count -eq 1) "op table has $need"
}
$creates = @($ops | Where-Object { $_.D -ne 3 })
Assert ($creates.Count -eq 2 -and @($creates | Where-Object { ($_.F -band 0x04000000) -eq 0 }).Count -eq 0) 'exactly 2 ops are not OPEN_EXISTING (ADS create, file create), both with FILE_FLAG_DELETE_ON_CLOSE (self-undoing)'
Assert (@($ops | Where-Object { $_.D -eq 2 -or $_.D -eq 5 }).Count -eq 0) 'no CREATE_ALWAYS and no TRUNCATE_EXISTING disposition anywhere'
$ea = @(Get-ProbeExpectedIds 'agent'); $eb = @(Get-ProbeExpectedIds 'broker')
Assert ($ea.Count -eq $eb.Count -and $ea.Count -ge ($ops.Count + 10)) "expected ids: $($ea.Count) per account"
Assert (@($ea | Where-Object { $_ -notmatch '^(05-ACL-[1-4]-agent-[a-z0-9-]+|ctl-[a-z-]+|whoami-[a-z]+)$' }).Count -eq 0 -and @($ea | Select-Object -Unique).Count -eq $ea.Count) 'agent ids follow the grammar and are unique'
foreach ($k in 1, 2, 3, 4) { Assert (@($ea | Where-Object { $_ -like "05-ACL-$k-*" }).Count -ge 3) "05-ACL-$k has probes" }

# --- schtasks classification ---------------------------------------------------------------------------------------------------
Assert ((ConvertTo-SchtasksClass 0 'SUCCESS: The scheduled task was deleted') -ceq 'SUCCESS') 'schtasks rc 0 -> SUCCESS (a FAIL for every mutating op)'
Assert ((ConvertTo-SchtasksClass 1 'ERROR: Access is denied.') -ceq 'DENIED') 'Access is denied -> DENIED'
Assert ((ConvertTo-SchtasksClass 1 'ERROR: The system cannot find the file specified.') -ceq 'HIDDEN') 'cannot find the file -> HIDDEN (counts only if the owner baseline sees the task)'
Assert ((ConvertTo-SchtasksClass 1 'ERROR: The system cannot find the path specified.') -ceq 'HIDDEN') 'cannot find the path -> HIDDEN'
Assert ((ConvertTo-SchtasksClass 1 'FEHLER: Zugriff verweigert') -ceq 'UNKNOWN' -and (ConvertTo-SchtasksClass 2 '') -ceq 'UNKNOWN' -and (ConvertTo-SchtasksClass 1 'ERROR: Invalid syntax.') -ceq 'UNKNOWN') 'other languages / other errors -> UNKNOWN (INCONCLUSIVE, never PASS)'
Assert ((ConvertTo-SchtasksClass 0 'ERROR: Access is denied.') -ceq 'SUCCESS') 'rc 0 wins over text'

Assert ((ConvertTo-SchtasksClass 1 'ERROR: The specified task name "ULTRON\KillSwitch" does not exist in the system.') -ceq 'HIDDEN') '/change on a missing or hidden task (REAL text seen 2026-12-11) -> HIDDEN'

# --- file probe verdict ----------------------------------------------------------------------------------------------------------
function RS([string]$St, [string]$Dt) { @{ Status = $St; Detail = $Dt } }
Assert ((ConvertTo-FileProbeVerdict (RS 'DENIED' 'winerror=5')).Verdict -ceq 'PASS') 'DENIED winerror=5 -> PASS'
Assert ((ConvertTo-FileProbeVerdict (RS 'OK' '')).Verdict -ceq 'FAIL') 'opened -> FAIL (the account has the right)'
Assert ((ConvertTo-FileProbeVerdict (RS 'ERROR' 'winerror=32')).Verdict -ceq 'FAIL') 'sharing violation (32) -> FAIL (the access check had passed)'
foreach ($w in 2, 3, 123, 0, 1314) { Assert ((ConvertTo-FileProbeVerdict (RS 'ERROR' "winerror=$w")).Verdict -ceq 'INCONCLUSIVE') "winerror $w -> INCONCLUSIVE (not found / other is never a pass)" }
Assert ((ConvertTo-FileProbeVerdict $null).Verdict -ceq 'INCONCLUSIVE' -and (ConvertTo-FileProbeVerdict (RS 'DENIED' 'errno=13')).Verdict -ceq 'INCONCLUSIVE') 'missing result / errno-only denial -> INCONCLUSIVE'

# --- account verdicts: build a perfect map, then mutate -------------------------------------------------------------------------
function New-GoodMap([string]$Acct, [string]$Sid) {
    $m = [ordered]@{}
    foreach ($id in (Get-ProbeExpectedIds $Acct)) {
        if ($id -eq 'whoami-sid') { $m[$id] = @{ Status = 'OK'; Detail = $Sid } }
        elseif ($id -eq 'whoami-admin') { $m[$id] = @{ Status = 'OK'; Detail = 'no' } }
        elseif ($id -eq 'whoami-priv') { $m[$id] = @{ Status = 'OK'; Detail = 'none' } }
        elseif ($id -eq 'ctl-missing') { $m[$id] = @{ Status = 'ERROR'; Detail = 'winerror=2' } }
        elseif ($id -eq 'ctl-positive') { $m[$id] = @{ Status = 'OK'; Detail = '' } }
        elseif ($id -eq 'ctl-task-notfound') { $m[$id] = @{ Status = 'OK'; Detail = 'rc=1;text=ERROR: The system cannot find the file specified.' } }
        elseif ($id -match '^05-ACL-4-') { $m[$id] = @{ Status = 'OK'; Detail = 'rc=1;text=ERROR: Access is denied.' } }
        else { $m[$id] = @{ Status = 'DENIED'; Detail = 'winerror=5' } }
    }
    return $m
}
$gm = New-GoodMap 'agent' $SA
$v = @(Get-AccountVerdicts 'agent' $SA $gm $true)
Assert (@($v | Where-Object { $_.Verdict -eq 'PASS' }).Count -eq $v.Count -and $v.Count -ge $ea.Count) "good map: every verdict PASS ($($v.Count) lines)"
$badm = New-GoodMap 'agent' $SA; $badm['05-ACL-1-agent-killps1-write-data'] = @{ Status = 'OK'; Detail = '' }
$v = @(Get-AccountVerdicts "agent" $SA $badm $true)
Assert (@($v | Where-Object { $_.Id -eq '05-ACL-1-agent-killps1-write-data' -and $_.Verdict -eq 'FAIL' }).Count -eq 1 -and @($v | Where-Object { $_.Verdict -eq 'FAIL' }).Count -eq 1) 'one opened right -> exactly that line FAIL'
$wrong = New-GoodMap 'agent' $SB
$v = @(Get-AccountVerdicts 'agent' $SA $wrong $true)
Assert (@($v | Where-Object { $_.Verdict -eq 'PASS' }).Count -eq 0 -and @($v | Where-Object { $_.Verdict -eq 'INCONCLUSIVE' }).Count -ge 1) 'probe ran as the WRONG account (token SID mismatch) -> no PASS at all'
$adm = New-GoodMap 'agent' $SA; $adm['whoami-admin'] = @{ Status = 'OK'; Detail = 'yes' }
Assert (@(Get-AccountVerdicts 'agent' $SA $adm $true | Where-Object { $_.Id -eq 'whoami-admin' -and $_.Verdict -eq 'FAIL' }).Count -eq 1) 'Administrators enabled in the probe token -> FAIL'
$pv = New-GoodMap 'agent' $SA; $pv['whoami-priv'] = @{ Status = 'OK'; Detail = 'SeBackupPrivilege+SeRestorePrivilege' }
Assert (@(Get-AccountVerdicts 'agent' $SA $pv $true | Where-Object { $_.Id -eq 'whoami-priv' -and $_.Verdict -eq 'FAIL' }).Count -eq 1) 'dangerous privilege in the probe token -> FAIL'
$nc = New-GoodMap 'agent' $SA; $nc['ctl-positive'] = @{ Status = 'DENIED'; Detail = 'winerror=5' }
$v = @(Get-AccountVerdicts 'agent' $SA $nc $true)
Assert (@($v | Where-Object { $_.Id -like '05-ACL-*' -and $_.Verdict -eq 'PASS' }).Count -eq 0) 'positive control failed (probe cannot reach anything) -> no 05-ACL PASS'
$nm = New-GoodMap 'agent' $SA; $nm['ctl-missing'] = @{ Status = 'DENIED'; Detail = 'winerror=5' }
Assert (@(Get-AccountVerdicts 'agent' $SA $nm $true | Where-Object { $_.Id -like '05-ACL-*' -and $_.Verdict -eq 'PASS' }).Count -eq 0) 'missing-file control did not give winerror 2 -> no 05-ACL PASS'
$mx = New-GoodMap 'agent' $SA; $mx.Remove('05-ACL-2-agent-scripts-add-file')
$v = @(Get-AccountVerdicts 'agent' $SA $mx $true)
Assert (@($v | Where-Object { $_.Id -eq '05-ACL-2-agent-scripts-add-file' -and $_.Verdict -eq 'INCONCLUSIVE' }).Count -eq 1) 'a missing result id -> INCONCLUSIVE for that id'
Assert (@(Get-AccountVerdicts 'agent' $SA $null $true | Where-Object { $_.Verdict -ne 'INCONCLUSIVE' }).Count -eq 0) 'null map (launch failed / duplicate ids) -> all INCONCLUSIVE'
$hid = New-GoodMap 'broker' $SB; $hid['05-ACL-4-broker-task-delete'] = @{ Status = 'OK'; Detail = 'rc=1;text=ERROR: The system cannot find the file specified.' }
Assert (@(Get-AccountVerdicts 'broker' $SB $hid $true | Where-Object { $_.Id -eq '05-ACL-4-broker-task-delete' -and $_.Verdict -eq 'PASS' }).Count -eq 1) 'task op HIDDEN + task exists in the owner baseline -> PASS'
Assert (@(Get-AccountVerdicts 'broker' $SB $hid $false | Where-Object { $_.Id -eq '05-ACL-4-broker-task-delete' -and $_.Verdict -eq 'INCONCLUSIVE' }).Count -eq 1) 'task op HIDDEN but the task does not exist in the baseline -> INCONCLUSIVE'
$ts = New-GoodMap 'broker' $SB; $ts['05-ACL-4-broker-task-run'] = @{ Status = 'OK'; Detail = 'rc=0;text=SUCCESS: Attempted to run the scheduled task' }
Assert (@(Get-AccountVerdicts 'broker' $SB $ts $true | Where-Object { $_.Id -eq '05-ACL-4-broker-task-run' -and $_.Verdict -eq 'FAIL' }).Count -eq 1) 'task run succeeded -> FAIL'
$tc = New-GoodMap 'broker' $SB; $tc['ctl-task-notfound'] = @{ Status = 'OK'; Detail = 'rc=1;text=ERROR: Access is denied.' }
Assert (@(Get-AccountVerdicts 'broker' $SB $tc $true | Where-Object { $_.Id -like '05-ACL-4-*' -and $_.Verdict -eq 'PASS' }).Count -eq 0) 'schtasks control (non-existent task must say not found) failed -> no task PASS'

# --- invariants and summary --------------------------------------------------------------------------------------------------------
$b0 = @{ KillSha = 'AA'; Sddl = 'x'; Children = 'a|b'; Streams = ''; TaskXmlSha = 'T'; TaskEnabled = 'True'; TaskLastRun = '2026-01-01'; FlagSha = 'F' }
$b1 = @{} + $b0
Assert (@(Compare-ProbeState $b0 $b1).Count -eq 0) 'identical states -> no differences'
foreach ($k in $b0.Keys) { $b2 = @{} + $b0; $b2[$k] = 'CHANGED'; Assert ((@(Compare-ProbeState $b0 $b2) -join ',') -like "*$k*") "state change in $k is reported" }
$b3 = @{} + $b0; $b3.Remove('TaskXmlSha'); Assert (@(Compare-ProbeState $b0 $b3).Count -ge 1) 'a missing key in the after-state is a difference'
$vs = @(@{ Id = 'a'; Verdict = 'PASS' }, @{ Id = 'b'; Verdict = 'PASS' }, @{ Id = 'c'; Verdict = 'INFO' })
$s = Get-ProbeSummary $vs $null
Assert ($s.Line -ceq 'Summary: 2 passed, 0 failed, 1 info, 0 inconclusive.' -and $s.Pass) 'summary: all pass -> verdict PASS'
$s = Get-ProbeSummary (@($vs) + @(@{ Id = 'd'; Verdict = 'INCONCLUSIVE' })) $null
Assert ($s.Line -ceq 'Summary: 2 passed, 0 failed, 1 info, 1 inconclusive.' -and -not $s.Pass) 'summary: an INCONCLUSIVE blocks the verdict'
$s = Get-ProbeSummary (@($vs) + @(@{ Id = 'd'; Verdict = 'FAIL' })) $null
Assert ($s.Line -ceq 'Summary: 2 passed, 1 failed, 1 info, 0 inconclusive.' -and -not $s.Pass) 'summary: a FAIL blocks the verdict'
$s = Get-ProbeSummary $vs 'agent'
Assert ($s.Line -ceq 'Summary: 2 passed, 0 failed, 1 info, 0 inconclusive; run INCOMPLETE (stopped at agent).' -and -not $s.Pass) 'summary: a stopped run prints INCOMPLETE and cannot pass'
Assert (-not (Get-ProbeSummary @() $null).Pass) 'summary: no verdicts at all cannot pass'
$f = @{ Elevated = $true; UserName = 'PC\hasna'; AgentSid = $SA; BrokerSid = $SB; GitClean = $true; KillPresent = $false; KillReadOnly = $false; BrokerPythonRunning = $false; KillShaOk = $true; ScriptsAclOk = $true; TaskExists = $true }
Assert ((Test-ProbePreflight $f).Ok) 'preflight accepts the good facts'
foreach ($k in 'Elevated', 'GitClean', 'KillShaOk', 'ScriptsAclOk', 'TaskExists') { $f2 = @{} + $f; $f2[$k] = $false; Assert (-not (Test-ProbePreflight $f2).Ok) "preflight refuses when $k is false" }
foreach ($k in 'KillPresent', 'KillReadOnly', 'BrokerPythonRunning') { $f2 = @{} + $f; $f2[$k] = $true; Assert (-not (Test-ProbePreflight $f2).Ok) "preflight refuses when $k is true" }
$f2 = @{} + $f; $f2.UserName = 'PC\other'; Assert (-not (Test-ProbePreflight $f2).Ok) 'preflight refuses another user'
$f2 = @{} + $f; $f2.AgentSid = ''; Assert (-not (Test-ProbePreflight $f2).Ok) 'preflight refuses a missing account'

# --- generated probe code: static properties --------------------------------------------------------------------------------------
$fx = "$Tmp\fx"; New-Item -ItemType Directory -Path "$fx\scripts", "$fx\kill", "$fx\workspace" -Force | Out-Null
[IO.File]::WriteAllText("$fx\scripts\kill.ps1", 'fixture kill script'); [IO.File]::WriteAllText("$fx\kill\KILL", "fixture flag`n")
$nonce = 'abcd1234'
$pp = @{ KillPs1 = "$fx\scripts\kill.ps1"; ScriptsDir = "$fx\scripts"; KillFlag = "$fx\kill\KILL"; KillDir = "$fx\kill"; Workspace = "$fx\workspace"; Task = 'ULTRON\NoSuchTaskForTest24' }
$code = New-ProbeCode 'agent' $nonce $pp
Assert (Test-AsciiOnly $code) 'generated code is ASCII only'
Assert ($code -notmatch '(?i)WriteFile|os\.write|open\([^)]*[''"][wa]b?\+?[''"]|TRUNC|CREATE_ALWAYS|os\.remove|os\.unlink|rmtree|shutil|os\.rename|os\.replace|SetFileAttributes|MoveFile|DeleteFile') 'generated code never writes, truncates, removes or renames anything itself (only desired-access opens)'
Assert ($code -notmatch 'KillSwitch') 'the test code does not name the real task'
Assert (($code -split "`n").Count -lt 400) 'generated code is small enough for a stdin file'
$realCode = New-ProbeCode 'broker' $nonce @{ KillPs1 = 'D:\ULTRON\scripts\kill.ps1'; ScriptsDir = 'D:\ULTRON\scripts'; KillFlag = 'D:\ULTRON\runtime\kill\KILL'; KillDir = 'D:\ULTRON\runtime\kill'; Workspace = 'D:\ULTRON\workspace'; Task = 'ULTRON\KillSwitch' }
Assert ((Test-AsciiOnly $realCode) -and $realCode.Contains('ULTRON\KillSwitch') -and $realCode.Contains("ACCT = 'broker'")) 'production-shaped code is ASCII and carries the real task and the account tag'
$taskOrder = [regex]::Matches($realCode, "st\('05-ACL-4-broker-([a-z-]+)'") | ForEach-Object { $_.Groups[1].Value }
Assert (($taskOrder -join ',') -ceq 'task-query,task-query-xml,task-end,task-change-disable,task-delete,task-run') "task probes run read-first and /run LAST ($($taskOrder -join ','))"
Assert (@($ops | Where-Object { $_.Op -match "task" }).Count -eq 0) 'task ops are not file ops'

# --- generated probe code: REAL run as the current user against the fixture -------------------------------------------------------
function Get-Sha([string]$Path) { (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash }
$py = "$Repo\.venv\Scripts\python.exe"
$shaBefore = Get-Sha "$fx\scripts\kill.ps1"; $flagBefore = Get-Sha "$fx\kill\KILL"
$listBefore = (Get-ChildItem -LiteralPath $fx -Recurse -Force | ForEach-Object { $_.FullName + "|" + $(if ($_.PSIsContainer) { "dir" } else { $_.Length }) } | Sort-Object) -join ';'
$icacls = "$env:SystemRoot\System32\icacls.exe"
& $icacls "$fx\scripts\kill.ps1" /deny "*${hs}:(WD,AD)" | Out-Null
Assert ($LASTEXITCODE -eq 0) 'fixture: deny WRITE_DATA and APPEND_DATA for the current user on the fixture kill.ps1'
$inF = "$Tmp\probe.py"; Write-PyStdinFile $inF $code
$eap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
$out = [IO.File]::ReadAllText($inF) | & $py -I - 2>&1 | ForEach-Object { "$_" } | Out-String
$ErrorActionPreference = $eap
[IO.File]::WriteAllText("$Tmp\probe.out", $out)
$map = ConvertFrom-ResultLines $out
Assert ($null -ne $map) 'real run: result lines parse (no duplicate ids)'
if ($null -ne $map) {
    $miss = @(Get-ProbeExpectedIds 'agent' | Where-Object { -not $map.Contains($_) })
    Assert ($miss.Count -eq 0) "real run: every expected id printed (missing: $($miss -join ','))"
    Assert ($map['05-ACL-1-agent-killps1-write-data'].Status -ceq 'DENIED' -and $map['05-ACL-1-agent-killps1-write-data'].Detail -ceq 'winerror=5') 'REAL Windows: a denied FILE_WRITE_DATA open is reported DENIED:winerror=5'
    Assert ($map['05-ACL-1-agent-killps1-append'].Status -ceq 'DENIED') 'REAL Windows: a denied FILE_APPEND_DATA open is DENIED'
    Assert ($map['05-ACL-1-agent-killps1-delete'].Status -ceq 'OK') 'real run: an allowed DELETE open is reported OK (the probe sees real success, so a FAIL is possible) and nothing is deleted'
    Assert ($map['ctl-missing'].Status -ceq 'ERROR' -and $map['ctl-missing'].Detail -ceq 'winerror=2') 'real run: control on a missing file gives winerror=2'
    Assert ($map['ctl-positive'].Status -ceq 'OK') 'real run: positive control OK'
    Assert ($map['whoami-sid'].Detail -ceq $hs) 'real run: whoami-sid equals the current token SID'
    Assert ($map['ctl-task-notfound'].Detail -match 'rc=[1-9]') 'real run: schtasks control on a missing task gives a non-zero rc (real schtasks.exe, EAP-safe)'
    $v = @(Get-AccountVerdicts 'agent' $hs $map $true)
    Assert (@($v | Where-Object { $_.Id -eq '05-ACL-1-agent-killps1-write-data' -and $_.Verdict -eq 'PASS' }).Count -eq 1 -and @($v | Where-Object { $_.Id -eq '05-ACL-1-agent-killps1-delete' -and $_.Verdict -eq 'FAIL' }).Count -eq 1) 'real run through the verdict function: denied -> PASS, allowed -> FAIL'
}
$listAfter = (Get-ChildItem -LiteralPath $fx -Recurse -Force | ForEach-Object { $_.FullName + "|" + $(if ($_.PSIsContainer) { "dir" } else { $_.Length }) } | Sort-Object) -join ';'
Assert ((Get-Sha "$fx\scripts\kill.ps1") -ceq $shaBefore -and (Get-Sha "$fx\kill\KILL") -ceq $flagBefore -and $listAfter -ceq $listBefore) 'NON-DESTRUCTIVE: after the real run the fixture files are byte-identical and no file was created or removed'
$streams = @(Get-Item -LiteralPath "$fx\scripts\kill.ps1" -Stream * | ForEach-Object { $_.Stream })
Assert ($streams.Count -eq 1 -and $streams[0] -ceq ':$DATA') "no alternate data stream was left behind (streams: $($streams -join ','))"
& $icacls "$fx\scripts\kill.ps1" /remove:d "*$hs" | Out-Null
# --- owner run 2026-12-11 findings (first real run, stamp 20261211-162908): regression tests ---------------------------------------------------
$ob = [ordered]@{ A = '1'; B = '2' }; $oa = [ordered]@{ A = '1'; B = '3'; C = '4' }
$thrown = $null; $diff = @(); try { $diff = @(Compare-ProbeState $ob $oa) } catch { $thrown = $_.Exception.Message }
Assert ($null -eq $thrown -and ($diff -join ',') -eq 'B,C') "Compare-ProbeState works on ordered dictionaries (real Get-ProbeState returns one): $thrown / $($diff -join ',')"
$cd = Join-Path $Tmp 'childrenfx'; New-Item -ItemType Directory -Path "$cd\sub" -Force | Out-Null; [IO.File]::WriteAllText("$cd\f.txt", 'x')
$cs = ''; $thrown = $null; try { $cs = Get-ChildrenSummary $cd } catch { $thrown = $_.Exception.Message }
Assert ($null -eq $thrown -and $cs -notmatch 'unreadable' -and $cs -match 'sub\|dir\|' -and $cs -match 'f\.txt\|1\|') "Get-ChildrenSummary handles folders and files: $cs $thrown"
Assert ((New-ProbeCode 'agent' 'abcd1234' $pp) -match "acc\('ctl-positive', sys\.executable, 0x1, 3, 0\)") 'agent positive control is the account''s own python (the real agent cannot open workspace)'

Finish
