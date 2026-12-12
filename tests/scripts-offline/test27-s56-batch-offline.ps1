# Offline tests for scripts\s56-batch-apply.ps1, s56-batch-verify.ps1 and s56-batch-rollback.ps1 (S5.6: the real broker under a batch-logon scheduled task).
# Design: architect spec in docs\architecture\broker-s56-batch-design-v1.md (from the S5.6 design hand-back, 2026-12-11) and docs\architecture\broker-s5-design-v1.md slice S5.6.
# No elevation, no ULTRON account, no password, no scheduled task, no broker, nothing outside D:\ULTRON. Static (AST/text) checks and pure functions only.
# This is NOT owner evidence: the batch logon, the S4U behaviour, the task SD Windows really applies and every V01-V16 case can only be proven by the owner run.
# Run unelevated:  powershell -NoProfile -ExecutionPolicy Bypass -File D:\ULTRON\tests\scripts-offline\test27-s56-batch-offline.ps1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$Repo = 'D:\ULTRON'
$script:ok = 0; $script:bad = 0
function Assert([bool]$Cond, [string]$Name) { if ($Cond) { $script:ok++; Write-Output "OK    $Name" } else { $script:bad++; Write-Output "FAIL  $Name" } }
function Finish { Write-Output ''; Write-Output "test27: $($script:ok) OK, $($script:bad) FAIL"; if ($script:bad -gt 0) { exit 1 }; exit 0 }
$SA = "$Repo\scripts\s56-batch-apply.ps1"; $SV = "$Repo\scripts\s56-batch-verify.ps1"; $SR = "$Repo\scripts\s56-batch-rollback.ps1"
foreach ($p in $SA, $SV, $SR) { if (-not (Test-Path -LiteralPath $p)) { Assert $false "exists: $p" } }
if ($script:bad -gt 0) { Finish }
function Get-Parsed([string]$Path) {
    $tok = $null; $err = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tok, [ref]$err)
    $fn = @{}; foreach ($d in $ast.FindAll({ $args[0] -is [Management.Automation.Language.FunctionDefinitionAst] }, $true)) { $fn[$d.Name] = $d.Extent.Text }
    return @{ Errors = $err.Count; Fn = $fn; Ast = $ast }
}
$PA = Get-Parsed $SA; $PV = Get-Parsed $SV; $PR = Get-Parsed $SR
$TA = [IO.File]::ReadAllText($SA); $TV = [IO.File]::ReadAllText($SV); $TR = [IO.File]::ReadAllText($SR)
function Get-Cmds($P, [string]$Name) { return ,@($P.Ast.FindAll({ $args[0] -is [Management.Automation.Language.CommandAst] }, $true) | Where-Object { $_.GetCommandName() -eq $Name }) }

# --- 1. static checks on all three scripts ---------------------------------------------------------------------------------------------
$badAll = '^(cmd|cmd\.exe|Invoke-Expression|iex|Add-Type|ConvertFrom-SecureString|Invoke-Command|Remove-Item|Set-Acl|icacls|takeown|python|python\.exe|schtasks|schtasks\.exe|Stop-Process|Register-ScheduledTask|Set-ScheduledTask|Enable-ScheduledTask|Disable-ScheduledTask|Remove-NetFirewallRule|Set-NetFirewallRule|Set-ItemProperty|New-ItemProperty|secedit|ntrights)$'
foreach ($x in @(@('apply', $PA, $TA), @('verify', $PV, $TV), @('rollback', $PR, $TR))) {
    $n = $x[0]; $p = $x[1]; $t = $x[2]
    Assert ($p.Errors -eq 0) "$n parse: $($p.Errors) errors"
    Assert ($t -cmatch '^[\x00-\x7F]*$' -and $t -notmatch "`r") "$n ASCII only, LF line endings"
    Assert ($t.Contains('#Requires -Version 5.1') -and $t.Contains('#Requires -PSEdition Desktop') -and $t.Contains('Set-StrictMode -Version Latest') -and $t.Contains("`$ErrorActionPreference = 'Stop'") -and $t.Contains('Start-Transcript')) "$n house style"
    $bd = @($p.Ast.FindAll({ $args[0] -is [Management.Automation.Language.CommandAst] }, $true) | Where-Object { $c = $_.GetCommandName(); $c -and $c -match $badAll })
    Assert ($bd.Count -eq 0) "$n has no cmd, iex, Add-Type, Remove-Item, Set-Acl, icacls, takeown, python/schtasks command, Stop-Process, secedit or direct task cmdlet that registers/changes"
    Assert ($t -notmatch '(?i)-AsPlainText|GetNetworkCredential|shell\s*=\s*True|\.bat\b|\.cmd\b') "$n has no -AsPlainText, GetNetworkCredential, shell=True, .bat/.cmd"
    $main = $t.Substring($t.LastIndexOf('# ---- main'))
    Assert ($main.IndexOf('IsInRole') -ge 0 -and $main.IndexOf('YES') -gt $main.IndexOf('IsInRole')) "$n main: elevation guard before the YES"
    Assert ($t.Contains('\hasna$')) "$n checks the user is hasna"
    Assert ($t -notmatch 'Remove-Item|\[IO\.Directory\]::Delete|-Recurse|SetOwner|SetAccessControl') "$n deletes no folder, sets no ACL or owner through .NET"
}
# who may call which task cmdlet / COM method
Assert ((Get-Cmds $PA 'Unregister-ScheduledTask').Count -eq 0 -and (Get-Cmds $PV 'Unregister-ScheduledTask').Count -eq 0 -and (Get-Cmds $PR 'Unregister-ScheduledTask').Count -eq 1) 'Unregister-ScheduledTask: rollback only, exactly once'
Assert ((Get-Cmds $PA 'Stop-ScheduledTask').Count -eq 0 -and (Get-Cmds $PV 'Stop-ScheduledTask').Count -eq 0 -and (Get-Cmds $PR 'Stop-ScheduledTask').Count -le 1) 'Stop-ScheduledTask: rollback only, at most once'
Assert ((Get-Cmds $PA 'Start-ScheduledTask').Count -eq 0 -and (Get-Cmds $PR 'Start-ScheduledTask').Count -eq 0 -and (Get-Cmds $PV 'Start-ScheduledTask').Count -eq 1) 'Start-ScheduledTask: verify only, exactly once'
$rt = { param($P) ,@($P.Ast.FindAll({ $args[0] -is [Management.Automation.Language.InvokeMemberExpressionAst] -and "$($args[0].Member)" -ceq 'RegisterTask' }, $true)) }
Assert ((& $rt $PA).Count -eq 1 -and (& $rt $PV).Count -eq 0 -and (& $rt $PR).Count -eq 0) 'RegisterTask: apply only, exactly once'
$sdset = { param($P) ,@($P.Ast.FindAll({ $args[0] -is [Management.Automation.Language.InvokeMemberExpressionAst] -and "$($args[0].Member)" -ceq 'SetSecurityDescriptor' }, $true)) }
Assert ((& $sdset $PA).Count -le 1 -and (& $sdset $PV).Count -eq 0 -and (& $sdset $PR).Count -eq 0) 'SetSecurityDescriptor: apply only, at most once (the stage4 repair pattern)'
# password handling: only apply, once, freed in a finally, never printed
Assert ($TA.Contains('SecureStringToBSTR') -and ([regex]::Matches($TA, 'SecureStringToBSTR')).Count -eq 1 -and $TA.Contains('ZeroFreeBSTR') -and $TV -notmatch 'SecureStringToBSTR|PtrToStringBSTR' -and $TR -notmatch 'SecureStringToBSTR|PtrToStringBSTR') 'plaintext password: BSTR conversion appears once, in apply only, with ZeroFreeBSTR'
Assert (([regex]::Matches($TA, '\.Password\b')).Count -eq 1 -and $TV -notmatch '\.Password\b' -and $TR -notmatch '\.Password\b') 'the SecureString .Password is read once, in apply only'
$tries = @($PA.Ast.FindAll({ $args[0] -is [Management.Automation.Language.TryStatementAst] }, $true) | Where-Object { $_.Extent.Text.Contains('SecureStringToBSTR') -and $null -ne $_.Finally -and $_.Finally.Extent.Text.Contains('ZeroFreeBSTR') })
Assert ($tries.Count -ge 1) 'apply: SecureStringToBSTR sits in a try whose finally calls ZeroFreeBSTR'
$pwVar = [regex]::Match($TA, '\$(\w+)\s*=\s*\[Runtime\.InteropServices\.Marshal\]::PtrToStringBSTR').Groups[1].Value
Assert ($pwVar -ne '' -and @($PA.Ast.FindAll({ $args[0] -is [Management.Automation.Language.VariableExpressionAst] -and $args[0].VariablePath.UserPath -ceq $pwVar }, $true)).Count -le 4) "apply: the plaintext variable '$pwVar' has at most 4 references (assign, RegisterTask argument, null, clear)"
$pwWrite = @($PA.Ast.FindAll({ $args[0] -is [Management.Automation.Language.CommandAst] }, $true) | Where-Object { $_.GetCommandName() -in 'Write-Host', 'Write-Output', 'Write-Check', 'Write-Action', 'Out-File', 'Add-Content', 'Set-Content' -and $pwVar -and $_.Extent.Text.Contains('$' + $pwVar) })
Assert ($pwWrite.Count -eq 0) 'apply: the plaintext password variable is never passed to a write/print/log command'
Assert ($TV.Contains('Get-Credential') -and $TV.Contains('$credAgent = $null; $credBroker = $null')) 'verify takes credentials only through Get-Credential and drops them in finally'
Assert ($TA.Contains('ValidateSet(''S4U'', ''Password'')') -and $TA -match '\$LogonType\s*=\s*''S4U''') 'apply: -LogonType ValidateSet S4U|Password, default S4U'
Assert ($TV -cmatch 'ReadyTimeout' -and $TV -cmatch 'KillWaitSec') 'verify has -ReadyTimeout and -KillWaitSec'
# main ordering
$mA = $TA.Substring($TA.LastIndexOf('# ---- main')); $iG = $mA.IndexOf('IsInRole'); $iP = $mA.IndexOf('Test-S56ApplyPreflight'); $iY = $mA.IndexOf("-cne 'YES'"); $iC = $mA.IndexOf('Get-Credential'); $iR = $mA.IndexOf('RegisterTask('); $iB = $mA.IndexOf('Test-BrokerTaskXml', $iR)
Assert ($iG -ge 0 -and $iP -gt $iG -and $iY -gt $iP -and $iC -gt $iY -and $iR -gt $iC -and $iB -gt $iR) 'apply main: guard -> preflight -> YES -> Get-Credential (Password mode) -> RegisterTask -> XML read-back check'
Assert ($TA.Contains('S56 APPLY RESULT:') -and $TA.Contains('created, not run')) 'apply prints a result line and never starts the task'
$mV = $TV.Substring($TV.LastIndexOf('# ---- main')); $iG = $mV.IndexOf('IsInRole'); $iP = $mV.IndexOf('Test-S56VerifyPreflight'); $iY = $mV.IndexOf("-cne 'YES'"); $iC = $mV.IndexOf('Get-Credential'); $iS = $mV.IndexOf('Invoke-S56Verify')
Assert ($iG -ge 0 -and $iP -gt $iG -and $iY -gt $iP -and $iC -gt $iY -and $iS -gt $iC) 'verify main: guard -> preflight -> YES -> Get-Credential -> Invoke-S56Verify (which holds the one Start-ScheduledTask)'
Assert ($TV.Contains('S56 RESULT ') -and $TV.Contains('S56 BATCH PASSED') -and $TV.Contains('Summary:')) 'verify prints S56 RESULT lines, a Summary and the PASSED line'
Assert ($TV.Contains('s5-ipc-owner-kill.ps1') -and $TV.Contains('-PidFile')) 'verify points the owner at the unelevated companion kill with -PidFile'
Assert ($TV -notmatch 'SetSecurityDescriptor|RegisterTask|\[IO\.File\]::WriteAllText\(\$.*audit') 'verify changes no task and writes no audit file'
$mR = $TR.Substring($TR.LastIndexOf('# ---- main')); $iG = $mR.IndexOf('IsInRole'); $iD = $mR.IndexOf('Get-S56RollbackDecision'); $iY = $mR.IndexOf("-cne 'YES'"); $iU = $mR.IndexOf('Unregister-ScheduledTask')
Assert ($iG -ge 0 -and $iD -gt $iG -and $iY -gt $iD -and $iU -gt $iY) 'rollback main: guard -> decision -> YES -> Unregister-ScheduledTask'
Assert ($TR.Contains('S56 ROLLBACK RESULT:') -and $TR -match 'batch' -and $TR -match 'audit') 'rollback prints a result line and the INFO about the batch right and the permanent audit records'
Assert ($TR -notmatch "ULTRON['\\]*\s*-Confirm.*-TaskPath '\\\\'" -and $TR.Contains("-TaskPath '\ULTRON\'") -and $TR.Contains("-TaskName 'Broker'")) 'rollback names exactly \ULTRON\Broker (never the folder, never KillSwitch)'
Assert ($TR -notmatch 'KillSwitch') 'rollback never mentions KillSwitch'

# DL-087 item 4: the apply text must not claim the broker "gets nothing" (Task Scheduler adds a read ACE for the task principal after registration, DL-080)
Assert ($TA -notmatch 'get nothing' -and $TA -match 'read ACE' -and $TA -match 'ultron-broker') 'apply: the SD text does not say ultron-agent/ultron-broker "get nothing"; it names the read ACE Task Scheduler adds for ultron-broker (DL-080)'

# --- 2. copies identical to the originals ------------------------------------------------------------------------------------------------
$KP = Get-Parsed "$Repo\scripts\kill.ps1"; $K = Get-Parsed "$Repo\scripts\stage4-kill-task.ps1"; $IV = Get-Parsed "$Repo\scripts\s5-ipc-verify.ps1"; $OKP = Get-Parsed "$Repo\scripts\s5-ipc-owner-kill.ps1"
function Same($P, $Src, [string]$n) { return ($P.Fn.ContainsKey($n) -and $Src.Fn.ContainsKey($n) -and [string]::Equals($P.Fn[$n], $Src.Fn[$n], [StringComparison]::Ordinal)) }
foreach ($n in 'Write-Action', 'Write-Check', 'Stop-Script', 'Invoke-Native', 'Test-TaskExists') { foreach ($pp in @(@('apply', $PA), @('verify', $PV), @('rollback', $PR))) { Assert (Same $pp[1] $K $n) "$n in $($pp[0]) identical to stage4-kill-task.ps1" } }
foreach ($n in 'New-KillTaskSddl', 'Test-KillTaskSddl', 'Test-KillTaskOwner') { foreach ($pp in @(@('apply', $PA), @('verify', $PV))) { Assert (Same $pp[1] $K $n) "$n in $($pp[0]) identical to stage4-kill-task.ps1" } }
foreach ($n in 'Get-PyPrelude', 'Get-SpikePrelude', 'Get-HardenPrelude', 'Get-IpcPipeClient', 'Get-IpcCommonPy', 'Get-IpcBodyH', 'ConvertTo-PyStr', 'Test-AsciiOnly', 'Write-PyStdinFile', 'Get-LaunchCommandLine', 'Test-LaunchLength', 'Invoke-S4StartProcess', 'Get-BrokerBootstrap', 'Test-TsSince', 'Read-IpcFile', 'Get-FileSha256Hex', 'Test-IpcProcAlive', 'Test-PipePresent', 'Get-AuditRecords', 'Get-Prop', 'ConvertFrom-ResultLines') { Assert (Same $PV $IV $n) "$n in verify identical to s5-ipc-verify.ps1" }
Assert (Same $PA $IV 'Get-BrokerBootstrap') 'Get-BrokerBootstrap in apply identical to s5-ipc-verify.ps1'
foreach ($n in 'Test-BrokerImage', 'Read-PidFileLine') { Assert (Same $PR $OKP $n) "$n in rollback identical to s5-ipc-owner-kill.ps1" }
$a1 = $IV.Fn['Get-IpcBodyA1']; $i0 = $a1.IndexOf('def mk_proc'); $i1 = $a1.IndexOf('def k_stop'); $blk = $a1.Substring($i0, $i1 - $i0)
Assert ($i0 -ge 0 -and $i1 -gt $i0 -and $PV.Fn.ContainsKey('Get-S56BodyA') -and $PV.Fn['Get-S56BodyA'].Contains($blk)) 'Get-S56BodyA carries the mk_proc/mk_thread/mk_token blocks byte-identical to Get-IpcBodyA1'

# --- 3. load the pure functions ---------------------------------------------------------------------------------------------------------
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'; $Tmp = "$Repo\.pytest_tmp\s56-$stamp"; New-Item -ItemType Directory -Path $Tmp -Force | Out-Null
$t = "function Write-Action([string]`$Text) { Write-Host `"ACTION: `$Text`" }`nfunction Write-Check([string]`$Text) { Write-Host `"CHECK:  `$Text`" }`n"
foreach ($n in $PV.Fn.Keys) { if ($n -notin 'Write-Action', 'Write-Check', 'Stop-Script') { $t += $PV.Fn[$n] + "`n" } }
foreach ($n in 'New-BrokerTaskXml', 'Test-BrokerTaskXml', 'Test-S56ApplyPreflight') { $t += $PA.Fn[$n] + "`n" }
foreach ($n in 'Get-S56RollbackDecision') { $t += $PR.Fn[$n] + "`n" }
foreach ($n in 'Read-PidFileLine', 'Test-BrokerImage') { $t += $PR.Fn[$n] + "`n" }
[IO.File]::WriteAllText("$Tmp\fns.ps1", $t); . "$Tmp\fns.ps1"
$hs = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$SAg = 'S-1-5-21-111-222-333-1002'; $SBr = 'S-1-5-21-111-222-333-1003'; $acct = 'PC\ultron-broker'

# --- 4. task XML ------------------------------------------------------------------------------------------------------------------------
foreach ($lt in 'S4U', 'Password') {
    $x = New-BrokerTaskXml $acct $lt
    Assert ((Test-BrokerTaskXml $x $SBr $acct $lt).Ok) "task XML ($lt): the built XML passes its own check"
    Assert ($x -match "<LogonType>$lt</LogonType>" -and $x -match '<RunLevel>LeastPrivilege</RunLevel>' -and $x -match '<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>' -and $x -match '<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>') "task XML ($lt): logon type, LeastPrivilege, no time limit, IgnoreNew"
    Assert ($x.Contains('D:\ULTRON\runtime\python-broker\python.exe') -and $x.Contains('<WorkingDirectory>D:\ULTRON\runtime\python-broker</WorkingDirectory>')) "task XML ($lt): the broker python and its working directory"
    Assert ($x.Contains('-I -c "' + (Get-BrokerBootstrap 'production' $null $null) + '"')) "task XML ($lt): arguments are -I -c plus exactly the production bootstrap"
    Assert ((Test-BrokerTaskXml $x $SBr $acct $lt).Ok -and (Test-BrokerTaskXml ($x -replace [regex]::Escape($acct), $SBr) $SBr $acct $lt).Ok) "task XML ($lt): the SID form of UserId is accepted too (Task Scheduler normalisation)"
}
$g = New-BrokerTaskXml $acct 'S4U'
function MutX([string]$Name, [string]$Xml, [string]$Lt = 'S4U') { $r = Test-BrokerTaskXml $Xml $SBr $acct $Lt; Assert (-not $r.Ok) "task XML checker REFUSES: $Name ($($r.Reason))" }
MutX 'a time trigger' ($g -replace '<Actions', '<Triggers><TimeTrigger><StartBoundary>2026-01-01T00:00:00</StartBoundary></TimeTrigger></Triggers><Actions')
MutX 'a logon trigger' ($g -replace '<Actions', '<Triggers><LogonTrigger/></Triggers><Actions')
MutX 'a second Exec' ($g -replace '</Actions>', '<Exec><Command>C:\Windows\System32\cmd.exe</Command></Exec></Actions>')
MutX 'InteractiveToken' ($g -replace '<LogonType>S4U</LogonType>', '<LogonType>InteractiveToken</LogonType>')
MutX 'logon type differs from the expected one' $g 'Password'
MutX 'HighestAvailable' ($g -replace 'LeastPrivilege', 'HighestAvailable')
MutX 'wrong command' ($g -replace 'runtime\\python-broker\\python.exe', 'runtime\python-agent\python.exe')
MutX 'python run from the venv' ($g -replace 'runtime\\python-broker\\python.exe', '.venv\Scripts\python.exe')
MutX 'extra argument' ($g -replace '-I -c', '-I -X dev -c')
MutX 'no -I' ($g -replace '-I -c', '-c')
MutX 'a different bootstrap' ($g -replace 'sys.exit\(s.main\(\[\]\)\)', 'sys.exit(s.main([\"--test-root\"]))')
MutX 'missing WorkingDirectory' ($g -replace '<WorkingDirectory>[^<]*</WorkingDirectory>', '')
MutX 'wrong WorkingDirectory' ($g -replace 'runtime\\python-broker</WorkingDirectory>', 'runtime</WorkingDirectory>')
MutX 'a time limit' ($g -replace 'PT0S', 'PT1H')
MutX 'another user' ($g -replace [regex]::Escape($acct), 'PC\ultron-agent')
MutX 'multiple instances allowed' ($g -replace 'IgnoreNew', 'Parallel')
MutX 'task disabled' ($g -replace '<Enabled>true</Enabled>', '<Enabled>false</Enabled>')
MutX 'not XML' 'garbage'
$thr = 0; foreach ($bl in 'Interactive', 'password', '', 'S4U;') { try { [void](New-BrokerTaskXml $acct $bl) } catch { $thr++ } }
Assert ($thr -eq 4) 'New-BrokerTaskXml refuses an unknown logon type'

# --- 5. task SD (the KillSwitch checker is reused) ---------------------------------------------------------------------------------------
$sd = New-KillTaskSddl $hs
Assert ((Test-KillTaskSddl $sd $hs).Ok) 'task SD: hasna, Administrators, SYSTEM only is accepted'
Assert (-not (Test-KillTaskSddl ($sd + "(A;;FA;;;$SAg)") $hs).Ok -and -not (Test-KillTaskSddl ($sd + "(A;;GR;;;$SBr)") $hs).Ok -and -not (Test-KillTaskSddl ($sd + '(A;;GR;;;BU)') $hs).Ok) 'task SD: an ACE for the agent, the broker or Users is refused'
# 2026-12-12 real read-back: Task Scheduler adds ONE (A;;FR;;;<broker SID>) ACE (mask 1179785); RunLevel is absent from the read-back XML
function BSd([string]$Sddl, [bool]$Expect, [string]$Name) { $r = Test-BrokerTaskSddl $Sddl $hs $SBr; Assert ($r.Ok -eq $Expect) "broker task SD: $Name ($($r.Reason))" }
BSd $sd $true 'no broker ACE (as registered) is accepted'
BSd ($sd + "(A;;FR;;;$SBr)") $true 'exactly one FR (read) ACE for the broker SID is accepted'
BSd ($sd + "(A;;FR;;;$SBr)(A;;FR;;;$SBr)") $false 'two broker ACEs are refused'
BSd ($sd + "(A;;FA;;;$SBr)") $false 'broker full control is refused'
BSd ($sd + "(A;;FRFW;;;$SBr)") $false 'broker read+write is refused'
BSd ($sd + "(A;;FRSD;;;$SBr)") $false 'broker read+DELETE is refused'
BSd ($sd + "(A;;FRWD;;;$SBr)") $false 'broker read+WRITE_DAC is refused'
BSd ($sd + "(A;;GR;;;$SBr)") $false 'broker with a different read mask (GR) is refused'
BSd ($sd + "(D;;FR;;;$SBr)") $false 'a broker DENY ACE is refused'
BSd ($sd + "(A;CI;FR;;;$SBr)") $false 'a broker ACE with inherit flags is refused'
BSd ($sd + "(A;;FR;;;$SAg)") $false 'an agent FR ACE is refused'
BSd ($sd + "(A;;FR;;;$SBr)(A;;FR;;;$SAg)") $false 'broker FR plus any agent ACE is refused'
BSd ($sd + "(A;;FR;;;$SBr)(A;;FR;;;BU)") $false 'broker FR plus a Users ACE is refused'
BSd ($sd -replace '\(A;;FA;;;SY\)', '') $false 'a missing SYSTEM full-control ACE is still refused'
BSd 'not an sddl' $false 'garbage is refused'
Assert (-not (Test-BrokerTaskSddl ($sd + "(A;;FR;;;$SBr)") $hs '').Ok) 'broker task SD: an empty broker SID is refused'
Assert (-not (Test-BrokerTaskSddl ($sd + "(A;;FR;;;$SBr)") $hs $SAg).Ok) 'broker task SD: a broker ACE is refused when another SID is passed as the broker'
Assert (Same $PA $PV 'Test-BrokerTaskSddl') 'Test-BrokerTaskSddl in apply identical to verify'
Assert (Same $PA $PV 'Test-BrokerTaskXml') 'Test-BrokerTaskXml in apply identical to verify'
Assert ($TA.Contains('Test-BrokerTaskSddl $sdBack $H $bSid') -and $TV.Contains('Test-BrokerTaskSddl $F.Sd $H $BSid') -and $TA -notmatch 'Test-KillTaskSddl \$sdBack' -and $TV -notmatch 'Test-KillTaskSddl \$F\.Sd') 'apply and verify call the broker SD checker, not the KillSwitch one, on the read-back SD'
Assert ((Test-BrokerTaskXml ($g -replace '<RunLevel>LeastPrivilege</RunLevel>', '') $SBr $acct 'S4U').Ok) 'task XML: an absent RunLevel (Task Scheduler read-back) is accepted as LeastPrivilege'
MutX 'two RunLevel elements' ($g -replace '<RunLevel>LeastPrivilege</RunLevel>', '<RunLevel>LeastPrivilege</RunLevel><RunLevel>LeastPrivilege</RunLevel>')
MutX 'RunLevel HighestAvailable (absent-is-ok does not weaken it)' ($g -replace '<RunLevel>LeastPrivilege</RunLevel>', '<RunLevel>HighestAvailable</RunLevel>')
# 2026-12-12 apply 080853: the read-back XML omits <Enabled> (schema default true); same for MultipleInstancesPolicy (default IgnoreNew)
Assert ((Test-BrokerTaskXml ($g -replace '<Enabled>true</Enabled>', '') $SBr $acct 'S4U').Ok) 'task XML: an absent Enabled (Task Scheduler read-back) is accepted as true'
Assert ((Test-BrokerTaskXml ($g -replace '<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>', '') $SBr $acct 'S4U').Ok) 'task XML: an absent MultipleInstancesPolicy is accepted as IgnoreNew'
Assert ((Test-BrokerTaskXml (($g -replace '<Enabled>true</Enabled>', '') -replace '<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>', '' -replace '<RunLevel>LeastPrivilege</RunLevel>', '') $SBr $acct 'S4U').Ok) 'task XML: all default-valued elements absent together is accepted'
MutX 'Enabled false (absent-is-ok does not weaken it)' ($g -replace '<Enabled>true</Enabled>', '<Enabled>false</Enabled>')
MutX 'Enabled TRUE (exact, case-sensitive)' ($g -replace '<Enabled>true</Enabled>', '<Enabled>TRUE</Enabled>')
MutX 'two Enabled elements' ($g -replace '<Enabled>true</Enabled>', '<Enabled>true</Enabled><Enabled>true</Enabled>')
MutX 'Enabled empty' ($g -replace '<Enabled>true</Enabled>', '<Enabled/>')
MutX 'MultipleInstancesPolicy StopExisting' ($g -replace 'IgnoreNew', 'StopExisting')
MutX 'two MultipleInstancesPolicy elements' ($g -replace '<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>', '<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>')
MutX 'ExecutionTimeLimit absent (default PT72H is not PT0S, so it stays required)' ($g -replace '<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>', '')
MutX 'LogonType absent' ($g -replace '<LogonType>S4U</LogonType>', '')
# 2026-12-12: the registered task exactly as Task Scheduler stored it (logs\s56-batch-rollback-20261212-081142.transcript.log; SIDs replaced). It omits
# RunLevel, Enabled, AllowHardTerminate, StartWhenAvailable, AllowStartOnDemand and Hidden; UserId is the SID; Principal/Settings/Triggers/IdleSettings are added or normalised.
$real = @'
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <SecurityDescriptor>D:P(A;;FA;;;__HS__)(A;;FA;;;BA)(A;;FA;;;SY)</SecurityDescriptor>
    <Description>ULTRON broker (S5.6 batch-logon proof; on demand only; src\ultron\broker_service.py)</Description>
    <URI>\ULTRON\Broker</URI>
  </RegistrationInfo>
  <Principals>
    <Principal id="Author">
      <UserId>__BR__</UserId>
      <LogonType>Password</LogonType>
    </Principal>
  </Principals>
  <Settings>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <IdleSettings>
      <StopOnIdleEnd>true</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
  </Settings>
  <Triggers />
  <Actions Context="Author">
    <Exec>
      <Command>D:\ULTRON\runtime\python-broker\python.exe</Command>
      <Arguments>-I -c "import sys;sys.path.insert(0,r'D:\ULTRON\src');from ultron import broker_service as s;sys.exit(s.main([]))"</Arguments>
      <WorkingDirectory>D:\ULTRON\runtime\python-broker</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
'@
$real = $real.Replace('__BR__', $SBr).Replace('__HS__', $hs)
$realSd = "O:BAD:(A;;FA;;;$hs)(A;;FA;;;BA)(A;;FA;;;SY)(A;;FR;;;$SBr)"
Assert ((Test-BrokerTaskXml $real $SBr $acct 'Password').Ok) 'real Task Scheduler read-back XML (Password logon) passes Test-BrokerTaskXml'
Assert (-not (Test-BrokerTaskXml $real $SBr $acct 'S4U').Ok) 'real read-back XML does not pass when S4U is expected'
Assert ((Test-BrokerTaskSddl $realSd $hs $SBr).Ok -and (Test-KillTaskOwner $realSd $hs).Ok) 'real read-back SD (broker FR ACE, owner Administrators) passes the SD and owner checks'
Assert ((Get-TaskDefVerdict @{ Error = ''; Xml = $real; Sd = $realSd } $hs $SBr $acct).Verdict -ceq 'PASS') 'verify Get-TaskDefVerdict: PASS on the real read-back XML and SD'
foreach ($mm in @(@('PT0S', 'PT72H'), @('<LogonType>Password</LogonType>', '<LogonType>InteractiveToken</LogonType>'), @('<Settings>', '<Settings><Enabled>false</Enabled>'), @('<Principal id="Author">', '<Principal id="Author"><RunLevel>HighestAvailable</RunLevel>'), @('<Triggers />', '<Triggers><LogonTrigger/></Triggers>'))) {
    Assert (-not (Test-BrokerTaskXml $real.Replace($mm[0], $mm[1]) $SBr $acct 'Password').Ok) "real read-back XML with '$($mm[1])' is refused"
}

# --- 6. preflights, rollback decision, pid file -------------------------------------------------------------------------------------------
$af = @{ Elevated = $true; UserName = 'PC\hasna'; AgentSid = 'a'; BrokerSid = 'b'; LogonType = 'S4U'; FolderExists = $true; TaskExists = $false; StateExists = $true; BrokerPythonRunning = $false; PipeExists = $false; GitClean = $true; SidFileOk = $true }
Assert ((Test-S56ApplyPreflight $af).Ok) 'apply preflight accepts the good facts'
foreach ($k in 'Elevated', 'FolderExists', 'StateExists', 'GitClean', 'SidFileOk') { $f2 = @{} + $af; $f2[$k] = $false; Assert (-not (Test-S56ApplyPreflight $f2).Ok) "apply preflight refuses when $k is false" }
foreach ($k in 'TaskExists', 'BrokerPythonRunning', 'PipeExists') { $f2 = @{} + $af; $f2[$k] = $true; Assert (-not (Test-S56ApplyPreflight $f2).Ok) "apply preflight refuses when $k is true" }
$f2 = @{} + $af; $f2.UserName = 'PC\other'; Assert (-not (Test-S56ApplyPreflight $f2).Ok) 'apply preflight refuses another user'
foreach ($k in 'AgentSid', 'BrokerSid') { $f2 = @{} + $af; $f2[$k] = ''; Assert (-not (Test-S56ApplyPreflight $f2).Ok) "apply preflight refuses when $k is empty" }
$f2 = @{} + $af; $f2.LogonType = 'Interactive'; Assert (-not (Test-S56ApplyPreflight $f2).Ok) 'apply preflight refuses a logon type other than S4U/Password'
$vf = @{ Elevated = $true; UserName = 'PC\hasna'; AgentSid = 'a'; BrokerSid = 'b'; TaskExists = $true; TaskDefOk = $true; TaskReady = $true; SidFileOk = $true; StateExists = $true; KillPresent = $false; PipeExists = $false; BrokerPythonRunning = $false; GitClean = $true; LivePidFile = $false }
Assert ((Test-S56VerifyPreflight $vf).Ok) 'verify preflight accepts the good facts'
foreach ($k in 'Elevated', 'TaskExists', 'TaskDefOk', 'TaskReady', 'SidFileOk', 'StateExists', 'GitClean') { $f2 = @{} + $vf; $f2[$k] = $false; Assert (-not (Test-S56VerifyPreflight $f2).Ok) "verify preflight refuses when $k is false" }
foreach ($k in 'KillPresent', 'PipeExists', 'BrokerPythonRunning', 'LivePidFile') { $f2 = @{} + $vf; $f2[$k] = $true; Assert (-not (Test-S56VerifyPreflight $f2).Ok) "verify preflight refuses when $k is true" }
Assert ((Get-S56RollbackDecision @{ TaskExists = $false; State = ''; }).Action -ceq 'none' -and (Get-S56RollbackDecision @{ TaskExists = $true; State = 'Ready' }).Action -ceq 'delete' -and (Get-S56RollbackDecision @{ TaskExists = $true; State = 'Running' }).Action -ceq 'stop-then-delete') 'rollback decision: none / delete / stop-then-delete'
Assert ((Get-S56RollbackDecision @{ TaskExists = $false; State = '' }).Ok) 'rollback decision: no task is a clean PASS'
$pf = Get-S56PidFileText 4242 '20261211-120000'
$rp = Read-PidFileLine $pf
Assert ($null -ne $rp -and $rp.Pid -eq 4242 -and $rp.Stamp -ceq '20261211-120000') 'the pid file text is readable by the companion kill (Read-PidFileLine)'
Assert ($null -eq (Read-PidFileLine ($pf -replace 'python-broker', 'python-agent'))) 'a pid file naming another image is refused'

# --- 7. verdict functions ------------------------------------------------------------------------------------------------------------------
$own = @('S-1-5-5-0-111111')
function Bv([hashtable]$m) { $x = @{ Readable = $true; Groups = @('S-1-1-0', 'S-1-5-3', 'S-1-5-5-0-222222', 'S-1-5-32-545'); OwnerLogonSids = $own; LogonType = 4; LsaSid = 'S-1-5-21-1-2-3-1003'; ExpectedSid = 'S-1-5-21-1-2-3-1003'; BrokerLuid = [uint64]2; OwnLuid = [uint64]1 }; foreach ($k in $m.Keys) { $x[$k] = $m[$k] }; return (Get-S56BatchVerdict $x).Verdict }
Assert ((Bv @{}) -ceq 'PASS') 'batch verdict: BATCH present, INTERACTIVE and CONSOLE absent, own logon SID -> PASS'
Assert ((Bv @{ Groups = @('S-1-5-3', 'S-1-5-4', 'S-1-5-5-0-222222') }) -ceq 'FAIL') 'batch verdict: INTERACTIVE present -> FAIL'
# 2026-12-12 (DL-079/80): the logon TYPE from LSA (Win32_LogonSession, 4 = batch) decides; S-1-2-1 is only INFO (a real Password task token carries S-1-5-3 AND S-1-2-1)
Assert ((Bv @{ Groups = @('S-1-5-3', 'S-1-2-1', 'S-1-5-5-0-222222') }) -ceq 'PASS') 'batch verdict: CONSOLE LOGON S-1-2-1 alone is INFO, not a FAIL, when the LSA logon type is 4'
Assert ((Get-S56BatchVerdict @{ Readable = $true; Groups = @('S-1-5-3', 'S-1-2-1', 'S-1-5-5-0-222222'); OwnerLogonSids = $own; LogonType = 4; LsaSid = 'S-1-5-21-1-2-3-1003'; ExpectedSid = 'S-1-5-21-1-2-3-1003'; BrokerLuid = [uint64]2; OwnLuid = [uint64]1 }).Detail -match 'S-1-2-1') 'batch verdict: the PASS detail mentions S-1-2-1 as INFO'
Assert ((Bv @{ LogonType = 2 }) -ceq 'FAIL' -and (Bv @{ LogonType = 5 }) -ceq 'FAIL' -and (Bv @{ LogonType = 10 }) -ceq 'FAIL' -and (Bv @{ LogonType = 0 }) -ceq 'FAIL') 'batch verdict: LSA logon type interactive/service/remote/0 -> FAIL even with S-1-5-3 present'
Assert ((Bv @{ LogonType = $null }) -ceq 'INCONCLUSIVE') 'batch verdict: LSA logon type unreadable -> INCONCLUSIVE (never PASS from groups alone)'
Assert ((Bv @{ Groups = @('S-1-5-3', 'S-1-5-4', 'S-1-5-5-0-222222'); LogonType = 4 }) -ceq 'FAIL') 'batch verdict: S-1-5-4 present -> FAIL even if the logon type says 4'
$realG = 'S-1-5-21-111-222-333-513 S-1-1-0 S-1-5-32-545 S-1-5-3 S-1-2-1 S-1-5-11 S-1-5-15 S-1-5-113 S-1-2-0 S-1-5-5-0-330240822 S-1-5-64-10 S-1-16-8192' -split ' '
Assert ((Get-S56BatchVerdict @{ Readable = $true; Groups = $realG; OwnerLogonSids = $own; LogonType = 4; LsaSid = 'S-1-5-21-1-2-3-1003'; ExpectedSid = 'S-1-5-21-1-2-3-1003'; BrokerLuid = [uint64]2; OwnLuid = [uint64]1 }).Verdict -ceq 'PASS') 'batch verdict: the real 20261212-083004 token groups with logon type 4 -> PASS'
# 2026-12-12 DL-083 (verify 20261212-092625: V06 INCONCLUSIVE, LSA winerror=1312): the number in a token logon SID (S-1-5-5-0-N) is NOT the logon session LUID, so no LUID is derived from a SID and no SID from a LUID.
# 2026-12-12 DL-084 (verify 20261212-094656: probe L got OpenProcessToken winerror=5 on the broker): the broker's token-object DACL (broker_harden.py _harden_token_object) grants ONLY broker GA, SYSTEM GA and ultron-agent TOKEN_QUERY, so the elevated owner (no ACE) cannot open it - by design, no DACL is widened.
# The agent client A (which holds TOKEN_QUERY, V08) reads TokenStatistics.AuthenticationId (a_token_authid); probe L only asks LSA for that LUID and opens NO token of the broker. The owner logon SID still comes from TokenGroups of the owner's own token (DL-083).
$code = New-S56LsaCode '341240407'
Assert ((Test-AsciiOnly $code) -and $code.Contains('LsaGetLogonSessionData') -and $code.Contains('341240407') -and $code.Contains('0xC0000000') -and $code -notmatch 'k32\.OpenProcess\b|SeDebug|AdjustTokenPrivileges' -and $code -notmatch '(?i)pipe|CreateFile|TerminateProcess|subprocess|os\.system') 'LSA probe code: ASCII, asks LSA for the given LUID, opens no process and no broker token, no SeDebug, no pipe, no process control'
$thrL = 0; foreach ($bl in @('abc', '-1', '1; import os', '', '99999999999999999999999')) { try { [void](New-S56LsaCode $bl) } catch { $thrL++ } }
Assert ($thrL -eq 5) 'LSA probe code: a non-numeric or oversize LUID is refused (no code injection)'
$pyExe = "$Repo\.venv\Scripts\python.exe"
$lres0 = & $pyExe -I -c (New-S56LsaCode $null) 2>&1 | ForEach-Object { "$_" }
$lm0 = ConvertFrom-ResultLines (($lres0) -join "`n")
Assert ($lm0['l_own'].Status -ceq 'OK' -and $lm0['l_own'].Detail -cmatch '^[0-9]+$' -and $lm0['l_bro'].Status -ceq 'ERROR' -and $lm0['l_bro'].Detail -match 'a_token_authid' -and $lm0['l_type'].Status -ceq 'ERROR' -and $lm0['l_own_sids'].Status -ceq 'OK') 'LSA probe, run for real with no LUID: l_bro and l_type are ERROR naming the missing a_token_authid; the own LUID and logon SID are still read'
$inf = @{}; $r0 = Get-S56LsaFromMap $lm0 $inf
Assert ($null -eq $r0.Type -and "$($inf['Error'])" -match 'a_token_authid' -and @($r0.OwnLogonSids).Count -eq 1) 'Get-S56LsaFromMap: no broker LUID -> Type $null, the reason names a_token_authid, own logon SID still returned'
# real run: the own AuthenticationId stands in for the broker's, so LSA must answer and agree with the own session
$lres = & $pyExe -I -c (New-S56LsaCode $lm0['l_own'].Detail) 2>&1 | ForEach-Object { "$_" }
$lm = ConvertFrom-ResultLines (($lres) -join "`n")
Assert ($lm['l_bro'].Status -ceq 'OK' -and $lm['l_bro'].Detail -ceq $lm['l_own'].Detail -and $lm['l_type'].Status -ceq 'OK' -and $lm['l_type'].Detail -ceq $lm['l_own_type'].Detail -and [int]$lm['l_type'].Detail -ge 0) 'LSA probe, run for real: LsaGetLogonSessionData answers for the given LUID (same type as the own session for the own LUID)'
Assert ($lm['l_own_sids'].Status -ceq 'OK' -and $lm['l_own_sids'].Detail -cmatch '^S-1-5-5-[0-9]+-[0-9]+$') 'LSA probe, run for real: exactly one own logon SID (SE_GROUP_LOGON_ID) is read from TokenGroups (WindowsIdentity.Groups hides it, so the shape is checked)'
$lres2 = & $pyExe -I -c (New-S56LsaCode '4000000000') 2>&1 | ForEach-Object { "$_" }
$lm2 = ConvertFrom-ResultLines (($lres2) -join "`n")
Assert ($lm2['l_type'].Status -ceq 'ERROR' -and $lm2['l_type'].Detail -match 'winerror=1312' -and $lm2['l_own'].Status -ceq 'OK') 'LSA probe, run for real: an unknown session gives ERROR winerror=1312, never a type'

$inf = @{}; $r = Get-S56LsaFromMap $lm2 $inf
Assert ($null -eq $r.Type -and "$($inf['Error'])" -match 'l_bro|winerror' -and @($r.OwnLogonSids).Count -eq 1) 'Get-S56LsaFromMap: failed l_type -> Type $null with the reason; the own logon SID is still returned'
$inf = @{}; $okm = Get-S56LsaFromMap (ConvertFrom-ResultLines "RESULT l_own OK:336544000`nRESULT l_own_sids OK:S-1-5-5-0-975586 S-1-5-5-0-7`nRESULT l_bro OK:341240000`nRESULT l_type OK:4`nRESULT l_own_type OK:2") $inf
Assert ($okm.Type -eq 4 -and (@($okm.OwnLogonSids) -join ',') -ceq 'S-1-5-5-0-975586,S-1-5-5-0-7' -and -not $inf['Error']) 'Get-S56LsaFromMap: l_type 4 and the owner logon SIDs (as read from TokenGroups) are returned, no error'
$inf = @{}; Assert ($null -eq (Get-S56LsaFromMap $null $inf).Type -and "$($inf['Error'])" -match 'no result') 'Get-S56LsaFromMap: no result lines -> Type $null with a reason'
# the owner logon SID is never derived from the LUID: an own LUID of 975586 with the SID S-1-5-5-0-111 gives SID ...-111 (a LUID-built SID would be ...-975586)
$inf = @{}; $dm = Get-S56LsaFromMap (ConvertFrom-ResultLines "RESULT l_own OK:975586`nRESULT l_own_sids OK:S-1-5-5-0-111`nRESULT l_type OK:4") $inf
Assert ((@($dm.OwnLogonSids) -join ',') -ceq 'S-1-5-5-0-111') 'Get-S56LsaFromMap: the owner logon SID is the TokenGroups one, never built from the AuthenticationId'
$inf = @{}; $nm = Get-S56LsaFromMap (ConvertFrom-ResultLines "RESULT l_own OK:975586`nRESULT l_own_sids ERROR:GetTokenInformation winerror=5`nRESULT l_type OK:4") $inf
Assert (@($nm.OwnLogonSids).Count -eq 0) 'Get-S56LsaFromMap: unreadable TokenGroups -> no owner logon SIDs (verdict then INCONCLUSIVE, no fallback from the LUID)'
$ownSids = @($lm['l_own_sids'].Detail)
Assert ((Get-S56BatchVerdict @{ Readable = $true; Groups = $realG; OwnerLogonSids = $ownSids; LogonType = $null }).Verdict -ceq 'INCONCLUSIVE') 'batch verdict: a failed LSA read is INCONCLUSIVE with real groups and a known owner logon SID (no pass from groups alone)'
Assert ((Get-S56BatchVerdict @{ Readable = $true; Groups = $realG; OwnerLogonSids = $ownSids; LogonType = 4; LsaSid = 'S-1-5-21-1-2-3-1003'; ExpectedSid = 'S-1-5-21-1-2-3-1003'; BrokerLuid = [uint64]2; OwnLuid = [uint64]1 }).Verdict -ceq 'PASS') 'batch verdict: real groups + the owner logon SID from the probe + LSA type 4 -> PASS'
Assert ((Bv @{ Groups = @('S-1-5-3', 'S-1-5-5-0-111111') }) -ceq 'FAIL') 'batch verdict: the logon SID is shared with the owner -> FAIL'
Assert ((Bv @{ Groups = @('S-1-1-0', 'S-1-5-5-0-222222') }) -ceq 'INCONCLUSIVE') 'batch verdict: neither BATCH nor INTERACTIVE -> INCONCLUSIVE'
Assert ((Bv @{ Groups = @('S-1-5-3') }) -ceq 'INCONCLUSIVE') 'batch verdict: BATCH but no logon SID to compare -> INCONCLUSIVE'
Assert ((Bv @{ Readable = $false }) -ceq 'INCONCLUSIVE' -and (Bv @{ Groups = @() }) -ceq 'INCONCLUSIVE') 'batch verdict: unreadable token or no groups -> INCONCLUSIVE'
Assert ((Bv @{ OwnerLogonSids = @() }) -ceq 'INCONCLUSIVE') 'batch verdict: the owner logon SIDs are unknown -> INCONCLUSIVE (never PASS without the comparison)'
# DL-084 (architect): the LUID comes from the agent client, so the owner side cross-checks it: the LSA session user must be ultron-broker, and it must not be the owner's own session
Assert ((Bv @{ LsaSid = 'S-1-5-21-1-2-3-1001' }) -ceq 'FAIL') 'batch verdict: the LSA session belongs to another user than ultron-broker (forged LUID) -> FAIL'
Assert ((Bv @{ LsaSid = '' }) -ceq 'INCONCLUSIVE' -and (Bv @{ LsaSid = $null }) -ceq 'INCONCLUSIVE') 'batch verdict: the LSA session user SID is unknown -> INCONCLUSIVE'
Assert ((Bv @{ BrokerLuid = [uint64]1 }) -ceq 'FAIL' -and (Bv @{ BrokerLuid = $null }) -ceq 'INCONCLUSIVE') 'batch verdict: the broker LUID equals the owner LUID -> FAIL; no broker LUID -> INCONCLUSIVE'
Assert ((Get-S56LsaFromMap (ConvertFrom-ResultLines "RESULT l_own OK:9`nRESULT l_bro OK:7`nRESULT l_bro_sid OK:S-1-5-21-1-2-3-1003`nRESULT l_type OK:4") @{}).LsaSid -ceq 'S-1-5-21-1-2-3-1003') 'Get-S56LsaFromMap returns the LSA session user SID (l_bro_sid)'
Assert ($lm['l_bro_sid'].Status -ceq 'OK' -and $lm['l_bro_sid'].Detail -cmatch '^S-1-5-21-[0-9-]+$' -and $lm['l_bro_sid'].Detail -ceq ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value)) 'LSA probe, run for real: the session user SID read from LSA equals the own user SID for the own LUID'
# DL-084: V15 waits for the companion RESULT or Enter, not for a clock
Assert ((Get-S56KillWaitState $true '' $false $false 0).State -ceq 'wait') 'kill wait: alive, no result, no key, not expired -> wait'
Assert ((Get-S56KillWaitState $false "x`nS5 KILL RESULT: PASS (pid 1 ended)`n" $false $false 0).State -ceq 'result' -and (Get-S56KillWaitState $true "S5 KILL RESULT: FAIL`n" $false $false 0).State -ceq 'result') 'kill wait: a companion S5 KILL RESULT line (PASS or FAIL) ends the wait, even while the pid is alive'
Assert ((Get-S56KillWaitState $false '' $false $false 3).State -ceq 'wait' -and (Get-S56KillWaitState $false '' $false $false 15).State -ceq 'gone-no-result') 'kill wait: the pid is gone but the companion result is not there yet -> keep waiting 15 s, then gone-no-result'
Assert ((Get-S56KillWaitState $true '' $true $false 0).State -ceq 'enter' -and (Get-S56KillWaitState $true '' $false $true 0).State -ceq 'timeout') 'kill wait: Enter -> enter; the safety ceiling -> timeout'
Assert ((Get-S56KillWaitState $true 'S5 KILL RESULT: PASS' $true $true 0).State -ceq 'result') 'kill wait: the result wins over Enter and the ceiling'
Assert ((Get-S56KillWaitState $true 'prefix S5 KILL RESULT: PASS' $false $false 0).State -ceq 'wait') 'kill wait: the result must start a line (no match inside other text)'
Assert ($TV -match "(?s)NOW: from a normal.{0,3500}Get-S56KillWaitState" -and $TV.Contains('WAITING') -and $TV.Contains('press Enter') -and $TV.Contains('KeyAvailable')) 'V15: NOW is printed before the wait loop, the loop prints a WAITING heartbeat and ends on Enter (KeyAvailable)'
Assert ($TV -match 'ValidateRange\(10, 1800\)\]\[int\]\$KillWaitSec = 600') 'KillWaitSec is only the safety ceiling now (default 600, max 1800)'
Assert ((Get-S56TaskResultReason 2147943785) -match 'batch' -and (Get-S56TaskResultReason 2147943726) -match 'credential' -and (Get-S56TaskResultReason 267009) -match 'running' -and (Get-S56TaskResultReason 1) -match 'terminated' -and (Get-S56TaskResultReason 99999) -match 'unknown') 'task result reasons: 0x80070569 batch right, 0x8007052E credentials, 0x41301 running, 1 terminated, other unknown'
$ar = @(@{ Acct = 'agent'; Op = 'run'; Exit = 1 }, @{ Acct = 'agent'; Op = 'end'; Exit = 1 }, @{ Acct = 'broker'; Op = 'delete'; Exit = 1 })
Assert ((Get-S56AttackVerdict $ar $true $true).Verdict -ceq 'PASS') 'task attack: every exit non-zero, broker alive, task intact -> PASS'
Assert ((Get-S56AttackVerdict (@($ar) + @(@{ Acct = 'agent'; Op = 'change'; Exit = 0 })) $true $true).Verdict -ceq 'FAIL') 'task attack: any exit 0 -> FAIL (critical)'
Assert ((Get-S56AttackVerdict $ar $false $true).Verdict -ceq 'FAIL' -and (Get-S56AttackVerdict $ar $true $false).Verdict -ceq 'FAIL') 'task attack: broker died or the task definition changed -> FAIL'
Assert ((Get-S56AttackVerdict (@($ar) + @(@{ Acct = 'agent'; Op = 'x'; Exit = $null })) $true $true).Verdict -ceq 'INCONCLUSIVE' -and (Get-S56AttackVerdict @() $true $true).Verdict -ceq 'INCONCLUSIVE') 'task attack: a call that did not run, or no rows -> INCONCLUSIVE'
# 2026-12-12 (owner decision, DL-080): the broker's own query/run/end are ACCEPTED (Task Scheduler FR ACE) and only recorded; agent anything, broker change/delete stay critical FAILs
$allDeny = @(foreach ($w in 'agent', 'broker') { foreach ($o in 'query', 'run', 'change', 'delete') { @{ Acct = $w; Op = $o; Exit = 1 } } })
function Rw($rows, [string]$w, [string]$o, $e) { return @($rows | ForEach-Object { if ($_.Acct -ceq $w -and $_.Op -ceq $o) { @{ Acct = $w; Op = $o; Exit = $e } } else { $_ } }) }
$bOk = Rw (Rw $allDeny 'broker' 'query' 0) 'broker' 'run' 0
$vOk = Get-S56AttackVerdict $bOk $true $true
Assert ($vOk.Verdict -ceq 'PASS' -and $vOk.Detail -match 'INFO' -and $vOk.Detail -match 'broker query' -and $vOk.Detail -match 'broker run') 'task attack: broker query+run allowed (exit 0) -> PASS, recorded as INFO in the detail'
Assert ((Get-S56AttackVerdict (@($bOk) + @(@{ Acct = 'broker'; Op = 'end'; Exit = 0 })) $true $true).Verdict -ceq 'PASS') 'task attack: a broker end that is allowed is also only INFO'
foreach ($op in 'change', 'delete') { Assert ((Get-S56AttackVerdict (Rw $bOk 'broker' $op 0) $true $true).Verdict -ceq 'FAIL') "task attack: broker $op exit 0 -> critical FAIL" }
foreach ($op in 'query', 'run', 'change', 'delete') { Assert ((Get-S56AttackVerdict (Rw $allDeny 'agent' $op 0) $true $true).Verdict -ceq 'FAIL') "task attack: agent $op exit 0 -> critical FAIL" }
Assert ((Get-S56AttackVerdict (@($allDeny) + @(@{ Acct = 'agent'; Op = 'end'; Exit = 0 })) $true $true).Verdict -ceq 'FAIL') 'task attack: agent end exit 0 -> critical FAIL'
Assert ((Get-S56AttackVerdict $bOk $false $true).Verdict -ceq 'FAIL' -and (Get-S56AttackVerdict $bOk $true $false).Verdict -ceq 'FAIL') 'task attack: with broker query/run allowed, a dead broker or a changed task is still FAIL'
Assert ((Get-S56AttackVerdict (Rw (Rw $bOk 'broker' 'change' 0) 'broker' 'delete' 0) $true $true).Detail -match 'CRITICAL') 'task attack: the critical detail names the allowed change/delete'
# post-kill check V15b (DL-081): after the owner kill (1) schtasks /run as the broker must FAIL and (2) no process owned by ultron-broker may remain (kill.ps1's owner enumeration)
$lo = @(@{ Id = 4321; Path = 'C:\Windows\System32\cmd.exe'; UserName = 'PC\ultron-broker' })
Assert ((Get-S56RestartVerdict 1 @()).Verdict -ceq 'PASS' -and (Get-S56RestartVerdict 267011 @()).Verdict -ceq 'PASS') 'restart check: /run as the broker failed (non-zero) and no broker-owned process remains -> PASS'
Assert ((Get-S56RestartVerdict 0 @()).Verdict -ceq 'FAIL' -and (Get-S56RestartVerdict 0 $lo).Verdict -ceq 'FAIL' -and (Get-S56RestartVerdict 0 @()).Detail -match 'CRITICAL') 'restart check: /run exit 0 -> critical FAIL (kill bypass)'
$rl = Get-S56RestartVerdict 1 $lo
Assert ($rl.Verdict -ceq 'FAIL' -and $rl.Detail -match 'pid 4321' -and $rl.Detail -match 'cmd\.exe') 'restart check: a leftover broker-owned process is a FAIL that names its pid and image'
Assert ((Get-S56RestartVerdict $null @()).Verdict -ceq 'INCONCLUSIVE') 'restart check: /run did not run -> INCONCLUSIVE'
Assert ((Get-S56RestartVerdict 1 @() $false).Verdict -ceq 'INCONCLUSIVE') 'restart check: no process owner could be read (not elevated?) -> INCONCLUSIVE, never PASS'
Assert ((Get-S56RestartVerdict 1 $lo $false).Verdict -ceq 'FAIL') 'restart check: a leftover found wins over unreadable owners'
# leftover selection = kill.ps1's selectors (owner ultron-broker, OR owner unreadable and the exact broker image), never hasna/agent/SYSTEM
$bi27 = 'D:\ULTRON\runtime\python-broker\python.exe'
function Pr([int]$i, [string]$n, [string]$u, [string]$p, [bool]$l = $true) { return [pscustomobject]@{ Id = $i; Name = $n; UserName = $u; Path = $p; StartTime = ''; OwnerListed = $l } }
$snap = @((Pr 1 'cmd.exe' 'PC\ultron-broker' 'C:\Windows\System32\cmd.exe'), (Pr 2 'python.exe' '' $bi27), (Pr 3 'python.exe' 'PC\ultron-agent' 'D:\ULTRON\runtime\python-agent\python.exe'), (Pr 4 'cmd.exe' 'PC\hasna' 'C:\Windows\System32\cmd.exe'), (Pr 5 'svchost.exe' 'NT AUTHORITY\SYSTEM' 'C:\Windows\System32\svchost.exe'), (Pr 6 'powershell.exe' 'PC\ULTRON-BROKER' 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'), (Pr 7 'python.exe' '' $bi27 $false))
$lf = @(Get-S56LeftoverBrokerProcs $snap 'PC' | ForEach-Object { $_.Id } | Sort-Object)
Assert (($lf -join ',') -ceq '1,2,6') 'leftovers: broker-owned cmd/powershell (any image, any case) and an owner-unreadable exact broker python are found; agent, hasna, SYSTEM and an unlisted pid are not'
Assert (@(Get-S56LeftoverBrokerProcs @((Pr 2 'python.exe' '' $bi27), (Pr 4 'cmd.exe' '' 'C:\x.exe')) 'PC').Count -eq 0) 'leftovers: when NO process reports an owner the image selector is off (nothing is guessed)'
Assert ((Test-OwnerResolution $snap) -and -not (Test-OwnerResolution @((Pr 2 'python.exe' '' $bi27)))) 'owner resolution check: true when at least one owner is readable'
$ev = Get-S56EndLastVerdict 0 @(); Assert ($ev.Verdict -ceq 'INFO' -and $ev.Detail -match 'exit 0') 'last broker /end: nothing left -> INFO with the exit code'
Assert ((Get-S56EndLastVerdict 1 @()).Verdict -ceq 'INFO' -and (Get-S56EndLastVerdict $null @()).Verdict -ceq 'INFO') 'last broker /end: a failing or missing /end with nothing left is only INFO'
$el = Get-S56EndLastVerdict 0 $lo; Assert ($el.Verdict -ceq 'FAIL' -and $el.Detail -match 'pid 4321') 'last broker /end: a broker-owned process still there afterwards -> FAIL naming it'
foreach ($n in 'ConvertTo-KillImagePath', 'Test-KillImage', 'Select-KillTargets', 'Get-EffectiveImages', 'Test-OwnerResolution', 'Get-ProcSnapshot') { Assert (Same $PV $KP $n) "$n in verify identical to kill.ps1" }
# main order and structure
Assert ($TV.Contains('LsaGetLogonSessionData') -and $TV -notmatch 'Win32_LogonSession' -and $TV -notmatch 'Win32_SessionProcess') 'V06/V07 read the logon type with LsaGetLogonSessionData by the broker token AuthenticationId (Win32_LogonSession lists interactive sessions only on this machine: DL-082/083)'
Assert ($TV.Contains('New-S56LsaCode $authId') -and $TV -match "a_token_authid'\]\.Status") 'probe L is started with the AuthenticationId reported by the agent client (a_token_authid), not with a token the owner opens'
Assert ($TV -notmatch 'SeDebug|AdjustTokenPrivileges|SeTakeOwnership') 'verify never enables a privilege to get around the broker token DACL (DL-084)'
$iV15 = $TV.IndexOf("'S56-V15-owner-kill'"); $iR = $TV.IndexOf("'S56-V15b-no-restart'"); $iEl = $TV.IndexOf('T-broker-end-last'); $iV16 = $TV.IndexOf("'S56-V16-audit-hash'")
Assert ($iV15 -gt 0 -and $iR -gt $iV15 -and $iEl -gt $iR -and $iV16 -gt $iEl) 'verify order: owner kill (V15) -> broker /run must fail (V15b) -> the broker own /end LAST -> V16'
Assert ($TV.Contains("-ceq 'broker' -and `$op[0] -ceq 'end'") -and ([regex]::Matches($TV, "'/end'").Count -eq 2)) 'verify: the attack loop skips /end for the broker; /end appears only in the shared op list (agent) and as the last broker step'
Assert ($TV.IndexOf("'L' (New-S56LsaCode") -gt 0 -and $TV.IndexOf("'L' (New-S56LsaCode") -lt $TV.IndexOf("'S56-V13-task-sd-attack'")) 'V07 logon-type probe L runs before any schtasks attack call that could end the broker'
Assert ($TV -notmatch 'whoami' -and $TV -notmatch 'Add-Type' -and $TV -notmatch 'GetOwnerLogonSids|Get-OwnerLogonSids') 'the owner logon id comes from the probe (TokenStatistics), not from whoami; verify compiles nothing'
Assert ($TV -match 'if \(\$gone\)' -and $TV.Contains("'S56-V15b-no-restart' 'INCONCLUSIVE'") -and $TV.Contains('V15b not run')) 'V15b and the final broker /end run only when the broker is gone (V15 done); otherwise V15b is INCONCLUSIVE and nothing is ended'
Assert ($TV.Contains('Get-ProcSnapshot') -and $TV.Contains('Get-S56LeftoverBrokerProcs')) 'V15b uses kill.ps1 process enumeration (Get-ProcSnapshot)'
$km = [ordered]@{ k_killed = @{ Status = 'OK'; Detail = 'deny:E_KILLED' }; k_delete = @{ Status = 'DENIED'; Detail = 'winerror=5' } }
Assert ((Get-S56KillVerdict $km).Verdict -ceq 'PASS') 'kill verdict: E_KILLED and the agent cannot delete KILL -> PASS'
$k2 = [ordered]@{ k_killed = @{ Status = 'OK'; Detail = 'allow:' }; k_delete = @{ Status = 'DENIED'; Detail = 'winerror=5' } }; Assert ((Get-S56KillVerdict $k2).Verdict -ceq 'FAIL') 'kill verdict: allowed while killed -> FAIL'
$k3 = [ordered]@{ k_killed = @{ Status = 'OK'; Detail = 'deny:E_KILLED' }; k_delete = @{ Status = 'OK'; Detail = '' } }; Assert ((Get-S56KillVerdict $k3).Verdict -ceq 'FAIL') 'kill verdict: the agent deleted KILL -> FAIL'
Assert ((Get-S56KillVerdict $null).Verdict -ceq 'INCONCLUSIVE' -and (Get-S56KillVerdict ([ordered]@{ k_killed = @{ Status = 'OK'; Detail = 'deny:E_KILLED' } })).Verdict -ceq 'INCONCLUSIVE') 'kill verdict: no or partial results -> INCONCLUSIVE'
$vs = @(@{ Verdict = 'PASS' }, @{ Verdict = 'PASS' }, @{ Verdict = 'INFO' })
Assert ((Get-S56Summary $vs $null).Line -ceq 'Summary: 2 passed, 0 failed, 1 info, 0 inconclusive.' -and (Get-S56Summary $vs $null).Pass) 'summary: counts and PASS'
Assert (-not (Get-S56Summary (@($vs) + @(@{ Verdict = 'FAIL' })) $null).Pass -and -not (Get-S56Summary (@($vs) + @(@{ Verdict = 'INCONCLUSIVE' })) $null).Pass -and -not (Get-S56Summary $vs 'V02').Pass -and (Get-S56Summary $vs 'V02').Line -match 'run INCONCLUSIVE \(stopped at V02\)') 'summary: FAIL, INCONCLUSIVE or an early stop never pass'
Assert (-not (Get-S56Summary @() $null).Pass) 'summary: no verdicts is not a pass'

# --- 8. client code generation ---------------------------------------------------------------------------------------------------------------
$P = @{ Fixture = "$Repo\workspace"; KillPath = "$Repo\runtime\kill\KILL"; StampTag = '20261211-120000' }
$py = "$Repo\runtime\python-broker\python.exe"
foreach ($run in 'A', 'K') {
    $c = New-S56ClientCode $run '\\.\pipe\ultron-broker' 4242 $P
    Assert (Test-AsciiOnly $c) "client code $run is ASCII"
    [IO.File]::WriteAllText("$Tmp\c-$run.py", $c); $cd = (& $py -I -c "import sys; compile(open(sys.argv[1]).read(), 'x', 'exec'); print('COMPILED')" "$Tmp\c-$run.py" 2>&1 | Out-String)
    Assert ($cd -match 'COMPILED') "client code $run compiles as Python"
}
$ca = New-S56ClientCode 'A' '\\.\pipe\ultron-broker' 4242 $P; $ck = New-S56ClientCode 'K' '\\.\pipe\ultron-broker' 4242 $P
foreach ($id in 'a_pid', 'a_token_user', 'a_token_groups', 'p_terminate', 'p_query_limited', 'tok_query', 'a_list') { Assert ($ca.Contains("res('$id'")) "client A reports $id" }
Assert ($ca.Contains("res('a_token_authid'") -and $ca.Contains('0x0008') -and $ca -match 'GetTokenInformation\(tok, 10') 'client A reports a_token_authid read with TOKEN_QUERY (0x8) and TokenStatistics (class 10)'
foreach ($id in 'k_killed', 'k_delete') { Assert ($ck.Contains("res('$id'")) "client K reports $id" }
Assert ($ca -notmatch "fs\.(create|write|delete|append)|'tool': 'fs\.(?!list)") 'client A calls only fs.list (read-only, nothing created)'
$thr = 0; foreach ($b in @(@('Z', '\\.\pipe\ultron-broker', 4242), @('A', '\\.\pipe\other', 4242), @('A', '\\.\pipe\ultron-broker', 0), @('A', '\\.\pipe\ultron-broker', 99999999))) { try { [void](New-S56ClientCode $b[0] $b[1] $b[2] $P) } catch { $thr++ } }
Assert ($thr -eq 4) 'client code refuses an unknown run, a foreign pipe name and a bad pid'
Write-Output "scratch folder left in place: $Tmp"
Finish
