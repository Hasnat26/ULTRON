# Offline tests for Stage 4 (kill switch): scripts\kill.ps1, scripts\stage4-kill-apply.ps1, -task.ps1, -verify.ps1, -rollback.ps1.
# Design: docs\architecture\stage4-kill-design-v1.md. No elevation, no ULTRON account, no password, no ACL/task/firewall change,
# nothing outside D:\ULTRON. kill.ps1 itself is NEVER executed here (it would write the real runtime\kill\KILL): only its
# functions are loaded through the AST. Scratch: .pytest_tmp\s4kill-<stamp>\ (git-ignored, left in place). Run unelevated:
#   powershell -NoProfile -ExecutionPolicy Bypass -File D:\ULTRON\tests\scripts-offline\test23-s4kill-offline.ps1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$Repo = 'D:\ULTRON'
$script:ok = 0; $script:bad = 0
function Assert([bool]$Cond, [string]$Name) {
    if ($Cond) { $script:ok++; Write-Output "OK    $Name" } else { $script:bad++; Write-Output "FAIL  $Name" }
}
function Finish { Write-Output ''; Write-Output "test23: $($script:ok) OK, $($script:bad) FAIL"; if ($script:bad -gt 0) { exit 1 }; exit 0 }

$paths = @{ kill = "$Repo\scripts\kill.ps1"; apply = "$Repo\scripts\stage4-kill-apply.ps1"; task = "$Repo\scripts\stage4-kill-task.ps1"
            verify = "$Repo\scripts\stage4-kill-verify.ps1"; rb = "$Repo\scripts\stage4-kill-rollback.ps1" }
$missing = 0
foreach ($k in $paths.Keys) { $e = Test-Path -LiteralPath $paths[$k]; if (-not $e) { $missing++ }; Assert $e "exists: $($paths[$k])" }
if ($missing -gt 0) { Finish }

# --- 1. parse, ASCII, forbidden constructs (AST) --------------------------------------------------------------------------
function Get-Parsed([string]$Path) {
    $tok = $null; $err = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tok, [ref]$err)
    $fn = @{}; foreach ($d in $ast.FindAll({ $args[0] -is [Management.Automation.Language.FunctionDefinitionAst] }, $true)) { $fn[$d.Name] = $d.Extent.Text }
    return @{ Errors = $err.Count; Fn = $fn; Ast = $ast }
}
$PA = @{}; $RW = @{}
foreach ($k in $paths.Keys) {
    $PA[$k] = Get-Parsed $paths[$k]; $RW[$k] = [IO.File]::ReadAllText($paths[$k])
    Assert ($PA[$k].Errors -eq 0) "parse $k : $($PA[$k].Errors) errors"
    Assert ($RW[$k] -cmatch '^[\x00-\x7F]*$' -and $RW[$k] -notmatch "`r") "$k : ASCII only, LF line endings"
    $badc = @($PA[$k].Ast.FindAll({ $args[0] -is [Management.Automation.Language.CommandAst] }, $true) | Where-Object { $n = $_.GetCommandName(); $n -and $n -match '^(cmd|cmd\.exe|Invoke-Expression|iex|Add-Type|ConvertFrom-SecureString|Invoke-Command|Remove-NetFirewallRule|Remove-Item|python|python\.exe)$' })
    Assert ($badc.Count -eq 0) "$k : no cmd, iex, Add-Type, ConvertFrom-SecureString, Remove-Item, Remove-NetFirewallRule, python"
    Assert ($RW[$k] -notmatch '(?i)-AsPlainText|shell\s*=\s*True|\.bat\b|\.cmd\b|GetNetworkCredential|\.Password\b|\\\\\.\\pipe') "$k : no -AsPlainText, shell=True, .bat/.cmd, password handling, pipe"
}
# kill.ps1 specifics
$kraw = $RW.kill; $kp = $PA.kill
Assert ($kp.Ast.ParamBlock -eq $null) 'kill.ps1: no param() block (nothing can redirect paths)'
$noPrompt = @($kp.Ast.FindAll({ $args[0] -is [Management.Automation.Language.CommandAst] }, $true) | Where-Object { $n = $_.GetCommandName(); $n -and $n -match '^(Read-Host|Get-Credential|Start-Process|Start-Transcript|Out-GridView|Set-ExecutionPolicy)$' })
Assert ($noPrompt.Count -eq 0) 'kill.ps1: no Read-Host, Get-Credential, Start-Process, Start-Transcript (non-interactive, no child launcher)'
$dots = @($kp.Ast.FindAll({ $args[0] -is [Management.Automation.Language.CommandAst] -and $args[0].InvocationOperator -eq 'Dot' }, $true))
Assert ($dots.Count -eq 0) 'kill.ps1: no dot-sourcing'
$first = $kp.Ast.EndBlock.Statements | Select-Object -First 1
Assert ($first -and $first.Extent.Text -match "^\`$PSModuleAutoLoadingPreference\s*=\s*'None'") 'kill.ps1: FIRST statement disables module autoloading (step 0)'
Assert ($kraw.Contains('D:\ULTRON\runtime\kill\KILL') -and $kraw.Contains('C:\Windows\System32\schtasks.exe') -and $kraw.Contains('D:\ULTRON\logs\kill-')) 'kill.ps1: absolute paths for KILL flag, schtasks.exe, log'
$stops = @($kp.Ast.FindAll({ $args[0] -is [Management.Automation.Language.CommandAst] -and $args[0].GetCommandName() -eq 'Stop-Process' }, $true))
$inLoop = $true
foreach ($s in $stops) { $par = $s.Parent; $f = $false; while ($par) { if ($par -is [Management.Automation.Language.ForEachStatementAst] -and $par.Condition.Extent.Text -eq '$targets') { $f = $true; break }; $par = $par.Parent }; if (-not $f) { $inLoop = $false } }
Assert ($stops.Count -ge 1 -and $inLoop) "kill.ps1: Stop-Process only inside a foreach over selected targets ($($stops.Count) call)"
Assert ($kraw -notmatch '(?i)Get-Process\s+(-Name|python)|Stop-Process\s+-Name|taskkill') 'kill.ps1: never selects by process name (account is the only selector)'
Assert ($kraw -match 'IncludeUserName') 'kill.ps1: enumerates with -IncludeUserName'
$iFlag = $kraw.IndexOf('# 1. flag first'); $iTask = $kraw.IndexOf('# 1b. disable the scheduled tasks'); $iProc = $kraw.IndexOf('# 2. stop the processes'); $iFw = $kraw.IndexOf('# 3. firewall')
Assert ($iFlag -gt 0 -and $iTask -gt $iFlag -and $iProc -gt $iTask -and $iFw -gt $iProc) 'kill.ps1: order flag -> disable tasks -> stop processes -> firewall'
Assert ($kraw.Contains('Microsoft.PowerShell.Management') -and $kraw.Contains('Microsoft.PowerShell.Utility') -and $kraw.Contains("'NetSecurity'")) 'kill.ps1: imports Management, Utility, NetSecurity by absolute path (autoload is off)'
Assert ($kraw -match 'owner resolution failed') 'kill.ps1: reports an error when no process reports an owner (empty result is not proof)'
$rawApply = $RW.apply; $rawRb = $RW.rb
Assert ($rawApply.Contains('"$ScriptsDir\*" /reset /t /c') -and $rawApply -notmatch '\$ScriptsDir /reset') 'apply: /reset only on scripts\* (children), never on scripts\ itself'
Assert ($rawApply.Contains('/inheritance:r /grant:r "*${H}:(OI)(CI)F"') -and $rawApply.Contains("'*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F'")) 'apply: grants hasna (by SID), Administrators, SYSTEM full control, inheritance removed'
Assert ($rawApply.Contains('GetOwner') -and $RW.verify.Contains('GetOwner')) 'apply and verify check the OWNER too (owner keeps implicit WRITE_DAC)'
Assert ($rawRb.Contains('/restore $acl /c') -and $rawRb.Contains("^(scripts")) 'rollback: restores onto D:\ULTRON from a validated backup file'
Assert ($rawApply -match 'Stamp \$stamp' -and $rawApply -notmatch "-Stamp '") 'apply: failure messages carry the stamp'
# owner scripts: guard before YES before anything else
foreach ($k in 'apply', 'task', 'verify', 'rb') {
    $r = $RW[$k]
    Assert ($r.Contains('#Requires -Version 5.1') -and $r.Contains('Set-StrictMode -Version Latest') -and $r.Contains("`$ErrorActionPreference = 'Stop'") -and $r.Contains('Start-Transcript')) "$k : house style (Requires, StrictMode, EAP Stop, transcript)"
    $main = $r.Substring($r.LastIndexOf('# ---- main'))
    $iG = $main.IndexOf('IsInRole'); $iY = $main.IndexOf("-cne 'YES'")
    Assert ($iG -ge 0 -and $iY -gt $iG) "$k : main: elevation guard before the YES prompt"
    Assert ($r -notmatch 'Get-Credential') "$k : never asks for a password"
}

# --- load functions ---------------------------------------------------------------------------------------------------------
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$Tmp = "$Repo\.pytest_tmp\s4kill-$stamp"; New-Item -ItemType Directory -Path $Tmp -Force | Out-Null
function Import-Fns([hashtable]$Fn, [string[]]$Names, [string]$Tag) {
    $f = "$Tmp\fns-$Tag.ps1"; $t = ''
    foreach ($n in $Names) { if (-not $Fn.ContainsKey($n)) { Write-Output "FAIL  function missing: $n"; $script:bad++; continue }; $t += $Fn[$n] + "`n" }
    [IO.File]::WriteAllText($f, $t); return $f
}
. (Import-Fns $PA.kill.Fn @('Select-KillTargets', 'Write-KillFlag', 'Get-FirewallPlan', 'Format-KillLog', 'Test-OwnerResolution', 'Get-KillImages', 'ConvertTo-KillImagePath', 'Test-KillImage', 'Get-UnresolvedSuspects', 'Get-KillSurvivors', 'Get-EffectiveImages') 'kill')

# --- 2. Select-KillTargets: account is the only selector --------------------------------------------------------------------
function New-Proc($Id, $User, $Path) { [pscustomobject]@{ Id = $Id; UserName = $User; Path = $Path } }
$acc = @('PC\ultron-agent', 'PC\ultron-broker')
$list = @(
    (New-Proc 1 'PC\ultron-agent' 'D:\ULTRON\runtime\python-agent\python.exe'),
    (New-Proc 2 'PC\ultron-broker' 'D:\ULTRON\runtime\python-broker\python.exe'),
    (New-Proc 3 'pc\ULTRON-BROKER' 'C:\Windows\System32\conhost.exe'),
    (New-Proc 4 'PC\hasna' 'D:\ULTRON\runtime\python-broker\python.exe'),
    (New-Proc 5 'PC\hasna' 'C:\Program Files\Claude\claude.exe'),
    (New-Proc 6 'NT AUTHORITY\SYSTEM' 'C:\Windows\System32\svchost.exe'),
    (New-Proc 7 $null 'C:\x.exe'),
    (New-Proc 8 'OTHERPC\ultron-agent' 'C:\x.exe'),
    (New-Proc 9 'PC\ultron-agent2' 'C:\x.exe'),
    (New-Proc 10 '' 'C:\x.exe'),
    (New-Proc 11 'PC\ultron-agent ' 'C:\x.exe')
)
$sel = @(Select-KillTargets $list $acc | ForEach-Object { $_.Id })
Assert (($sel -join ',') -eq '1,2,3') "targets = agent and broker processes of ANY image, case-insensitive (got $($sel -join ','))"
Assert (@(Select-KillTargets $list $acc | Where-Object { $_.Id -in 4, 5, 6, 7, 8, 9, 10, 11 }).Count -eq 0) 'never selects hasna (even runtime python), SYSTEM, null/empty owner, other machine, lookalike names'
Assert (@(Select-KillTargets @() $acc).Count -eq 0) 'empty list -> 0 targets'
Assert (@(Select-KillTargets $list @()).Count -eq 0) 'empty account list -> 0 targets (fails safe)'

# --- 3. Write-KillFlag ------------------------------------------------------------------------------------------------------
$d = "$Tmp\kill"; New-Item -ItemType Directory -Path $d | Out-Null
Assert ((Write-KillFlag "$d\KILL" 'run1') -eq 'created' -and (Test-Path "$d\KILL" -PathType Leaf)) 'flag: absent -> created'
Assert ((Write-KillFlag "$d\KILL" 'run2') -eq 'present') 'flag: present file -> present (idempotent)'
Assert (([IO.File]::ReadAllText("$d\KILL")) -match 'run1' -and ([IO.File]::ReadAllText("$d\KILL")) -match 'run2') 'flag: existing content kept, new line appended'
$d2 = "$Tmp\kill2"; New-Item -ItemType Directory -Path "$d2\KILL" -Force | Out-Null
Assert ((Write-KillFlag "$d2\KILL" 'x') -eq 'present') 'flag: KILL is a folder -> present (broker treats any entry as killed)'
$r = Write-KillFlag "$Tmp\nodir\KILL" 'x'
Assert ($r -like 'FAIL*' -and -not (Test-Path "$Tmp\nodir")) 'flag: parent folder missing -> FAIL and the folder is NOT created'

# --- 4. Get-FirewallPlan ----------------------------------------------------------------------------------------------------
function New-Rule($N, $E, $A) { [pscustomobject]@{ DisplayName = $N; Enabled = $E; Action = $A } }
$S3 = New-Rule 'ULTRON-S3-broker-block-out' $true 'Block'
$plan = Get-FirewallPlan @($S3, (New-Rule 'ULTRON-S3-agent-block-out' $true 'Block'))
Assert ($plan.Ok -and @($plan.Enable).Count -eq 0 -and @($plan.Fail).Count -eq 0) 'firewall: kill rule absent, S3 broker rule enabled+Block -> OK, nothing to enable'
$plan = Get-FirewallPlan @($S3, (New-Rule 'ULTRON kill: block broker outbound' $false 'Block'))
Assert ($plan.Ok -and (@($plan.Enable) -join '|') -eq 'ULTRON kill: block broker outbound') 'firewall: kill rule present and disabled -> enable exactly that rule'
$plan = Get-FirewallPlan @((New-Rule 'ULTRON-S3-broker-block-out' $false 'Block'))
Assert (-not $plan.Ok -and @($plan.Fail).Count -ge 1 -and @($plan.Enable).Count -eq 0) 'firewall: S3 broker rule disabled -> FAIL (never auto-enabled)'
$plan = Get-FirewallPlan @((New-Rule 'ULTRON-S3-broker-block-out' $true 'Allow'))
Assert (-not $plan.Ok) 'firewall: S3 broker rule action Allow -> FAIL'
$plan = Get-FirewallPlan @()
Assert (-not $plan.Ok) 'firewall: no broker block rule at all -> FAIL'
$plan = Get-FirewallPlan @($S3, (New-Rule 'Some other rule' $false 'Block'), (New-Rule 'ULTRON-S3-agent-block-out' $false 'Block'))
Assert ($plan.Ok -and @($plan.Enable).Count -eq 0) 'firewall: other rules (incl. disabled agent rule) are never touched'

Assert ((Test-OwnerResolution @((New-Proc 1 $null 'x'), (New-Proc 2 '' 'y'))) -eq $false) 'owner resolution: all names empty -> false'
Assert ((Test-OwnerResolution @((New-Proc 1 $null 'x'), (New-Proc 2 'PC\a' 'y'))) -eq $true -and (Test-OwnerResolution @()) -eq $false) 'owner resolution: one name -> true; empty list -> false'

# --- 5. Format-KillLog ------------------------------------------------------------------------------------------------------
$txt = Format-KillLog @{ Flag = 'created'; Targets = @($list[0]); Survivors = @(); Firewall = 'OK'; ElapsedMs = 1234; Errors = @() }
Assert ($txt -match 'flag=created' -and $txt -match 'survivors=0' -and $txt -match '1234' -and $txt -match 'ultron-agent') 'log text names flag, survivors, elapsed ms and target owner'

# --- 6. SDDL builder/checker (apply, copy in verify) ------------------------------------------------------------------------
. (Import-Fns $PA.apply.Fn @('New-KillAclSddl', 'Test-KillAclSddl') 'apply')
foreach ($n in 'New-KillAclSddl', 'Test-KillAclSddl') { Assert ($PA.verify.Fn.ContainsKey($n) -and [string]::Equals($PA.verify.Fn[$n], $PA.apply.Fn[$n], [StringComparison]::Ordinal)) "verify: $n identical copy of apply" }
$H = 'S-1-5-21-111-222-333-1001'; $A = 'S-1-5-21-111-222-333-1002'; $B = 'S-1-5-21-111-222-333-1003'
$good = New-KillAclSddl $H
Assert ($good -eq "D:PAI(A;OICI;FA;;;$H)(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)") 'scripts\ SDDL builder: exact string (hasna, BA, SY full; protected)'
Assert ((Test-KillAclSddl $good $H).Ok) 'checker accepts the builder output'
Assert ((Test-KillAclSddl (New-KillAclSddl $H $B) $H $B).Ok) 'checker accepts runtime\kill form (broker read ACE)'
Assert (-not (Test-KillAclSddl $good.Replace('D:PAI', 'D:AI') $H).Ok) 'checker rejects an unprotected DACL (P flag missing)'
foreach ($x in @("(A;OICI;FA;;;$A)", "(A;OICI;FA;;;$B)", '(A;OICI;FA;;;WD)', '(A;OICI;FA;;;BU)', '(A;OICI;FA;;;AU)', '(A;OICI;FA;;;CO)', '(A;OICI;FA;;;IU)', "(A;OICI;FR;;;$B)")) {
    Assert (-not (Test-KillAclSddl ($good + $x) $H).Ok) "checker rejects extra ACE $x"
}
Assert (-not (Test-KillAclSddl "D:PAI(A;OICIID;FA;;;$H)(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)" $H).Ok) 'checker rejects an inherited ACE'
Assert (-not (Test-KillAclSddl "D:PAI(A;OICI;0x1200a9;;;$H)(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)" $H).Ok) 'checker rejects a weaker mask for hasna'
Assert (-not (Test-KillAclSddl "D:PAI(A;OICI;FA;;;$H)(A;OICI;FA;;;BA)" $H).Ok) 'checker rejects a missing SYSTEM ACE'
Assert (-not (Test-KillAclSddl "D:PAI(D;OICI;FA;;;$A)(A;OICI;FA;;;$H)(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)" $H).Ok) 'checker rejects a deny ACE (exact set only)'
Assert (-not (Test-KillAclSddl '' $H).Ok -and -not (Test-KillAclSddl 'garbage' $H).Ok) 'checker fails closed on empty/garbage'

# --- 7. Task XML ------------------------------------------------------------------------------------------------------------
. (Import-Fns $PA.task.Fn @('New-KillTaskXml', 'Test-KillTaskXml') 'task')
Assert ($PA.verify.Fn.ContainsKey('Test-KillTaskXml') -and [string]::Equals($PA.verify.Fn['Test-KillTaskXml'], $PA.task.Fn['Test-KillTaskXml'], [StringComparison]::Ordinal)) 'verify: Test-KillTaskXml identical copy of task script'
$x = New-KillTaskXml $H
Assert ((Test-KillTaskXml $x $H).Ok) 'task XML builder output passes its own checker'
Assert ($x -notmatch '<Triggers>' -and $x -match 'HighestAvailable' -and $x -match 'InteractiveToken' -and $x -match "<UserId>$H</UserId>") 'task XML: no trigger, HighestAvailable, InteractiveToken, UserId = SID'
Assert ($x.Contains('C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe') -and $x.Contains('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File D:\ULTRON\scripts\kill.ps1') -and $x -match 'PT1M') 'task XML: absolute powershell, exact arguments, 1 minute limit'
Assert (-not (Test-KillTaskXml ($x -replace '</Actions>', '<Exec><Command>x</Command></Exec></Actions>') $H).Ok) 'task XML checker rejects a second action'
Assert ((Test-KillTaskXml ($x -replace '<Settings>', '<Triggers /><Settings>') $H).Ok) 'task XML checker accepts an EMPTY <Triggers /> (what Task Scheduler writes back)'
Assert (-not (Test-KillTaskXml ($x -replace '<Settings>', '<Triggers><TimeTrigger><StartBoundary>2026-01-01T00:00:00</StartBoundary></TimeTrigger></Triggers><Settings>') $H).Ok) 'task XML checker rejects a trigger'
Assert (-not (Test-KillTaskXml ($x -replace 'kill\.ps1', 'other.ps1') $H).Ok) 'task XML checker rejects a different script'
Assert (-not (Test-KillTaskXml ($x -replace 'HighestAvailable', 'LeastPrivilege') $H).Ok) 'task XML checker rejects a non-elevated run level'
Assert (-not (Test-KillTaskXml $x 'S-1-5-21-9-9-9-1001').Ok) 'task XML checker rejects another user SID'
Assert (-not (Test-KillTaskXml 'not xml' $H).Ok) 'task XML checker fails closed on garbage'

# --- 7b. DL-053: task security descriptor (agent/broker denied), pinned kill.ps1 hash, loud log failure ----------------------------
. (Import-Fns $PA.task.Fn @('New-KillTaskSddl', 'Test-KillTaskSddl') 'tasksd')
foreach ($n in 'New-KillTaskSddl', 'Test-KillTaskSddl') { Assert ($PA.verify.Fn.ContainsKey($n) -and [string]::Equals($PA.verify.Fn[$n], $PA.task.Fn[$n], [StringComparison]::Ordinal)) "verify: $n identical copy of task script" }
$sdG = New-KillTaskSddl $H
Assert ($sdG -eq "D:P(A;;FA;;;$H)(A;;FA;;;BA)(A;;FA;;;SY)") 'task SDDL builder: exact (hasna, Administrators, SYSTEM only)'
Assert ((Test-KillTaskSddl $sdG $H).Ok) 'task SDDL checker accepts the builder output'
foreach ($x2 in @("(A;;FA;;;$A)", "(A;;FA;;;$B)", "(A;;FRFX;;;$A)", '(A;;FA;;;WD)', '(A;;FR;;;BU)', '(A;;FR;;;AU)', '(A;;FR;;;IU)')) {
    Assert (-not (Test-KillTaskSddl ($sdG + $x2) $H).Ok) "task SDDL checker rejects extra ACE $x2"
}
Assert (-not (Test-KillTaskSddl "D:P(D;;FA;;;$A)(A;;FA;;;$H)(A;;FA;;;BA)(A;;FA;;;SY)" $H).Ok) 'task SDDL checker rejects a deny ACE (exact set only)'
Assert (-not (Test-KillTaskSddl "D:P(A;;FA;;;$H)(A;;FA;;;BA)" $H).Ok -and -not (Test-KillTaskSddl '' $H).Ok -and -not (Test-KillTaskSddl 'x' $H).Ok) 'task SDDL checker: missing ACE / empty / garbage fail closed'
Assert ($RW.task.Contains('SetSecurityDescriptor') -and $RW.task.Contains('GetSecurityDescriptor') -and $RW.verify.Contains('GetSecurityDescriptor')) 'task script sets and reads back the task SD; verify reads it'
$pin = [regex]::Match($RW.verify, "\`$ExpectedKillSha256 = '([0-9A-F]{64})'")
$real = (Get-FileHash -LiteralPath $paths.kill -Algorithm SHA256).Hash
Assert ($pin.Success -and $pin.Groups[1].Value -ceq $real) "verify pins the SHA-256 of kill.ps1 and it equals the file now ($real)"
Assert ($RW.verify -match "(?s)ExpectedKillSha256.{0,400}v2-kill-sha256") 'verify compares the pinned kill.ps1 hash (PASS/FAIL, not only INFO)'
Assert ($kraw.Contains('LOG WRITE FAILED') -and $kraw -match '(?m)^if \(\$logFailed\) \{ Write-Host ''[^'']*'' -ForegroundColor Red \}$') 'kill.ps1: a failed log write is printed loudly (single Write-Host line, no exit/throw: only the exit code changes)'
Assert ($RW.rb.Contains('ULTRON\KillSwitch') -and $RW.task.Contains("Stop-Script 'schtasks /create failed") ) 'task/rollback names the task'

# --- 7c. icacls /save file format (real UTF-16LE output; a UTF-8 fixture hid this on the first owner run, 2026-12-11) -----------
foreach ($k2 in 'apply', 'rb') { . (Import-Fns $PA[$k2].Fn @('Get-AclSaveText', 'Test-AclSaveFile') "aclsave-$k2") }
Assert ($PA.apply.Fn.ContainsKey('Get-AclSaveText') -and $PA.rb.Fn.ContainsKey('Get-AclSaveText') -and [string]::Equals($PA.apply.Fn['Get-AclSaveText'], $PA.rb.Fn['Get-AclSaveText'], [StringComparison]::Ordinal) -and [string]::Equals($PA.apply.Fn['Test-AclSaveFile'], $PA.rb.Fn['Test-AclSaveFile'], [StringComparison]::Ordinal)) 'apply and rollback use identical Get-AclSaveText / Test-AclSaveFile'
Assert (-not ($RW.apply -match 'ReadAllText\(\$acl\)') -and -not ($RW.rb -match 'ReadAllText\(\$acl\)')) 'apply and rollback no longer decode the .acl file with ReadAllText (wrong encoding)'
$aclDir = "$Tmp\aclsave"; New-Item -ItemType Directory -Path "$aclDir\scripts\sub" -Force | Out-Null
[IO.File]::WriteAllText("$aclDir\scripts\a.ps1", 'x'); [IO.File]::WriteAllText("$aclDir\scripts\sub\b.ps1", 'y')
$realAcl = "$aclDir\real.acl"
& "$env:SystemRoot\System32\icacls.exe" "$aclDir\scripts" /save $realAcl /t /c | Out-Null
Assert ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $realAcl)) 'fixture: real icacls /save of a throwaway scripts folder worked'
$rb0 = [IO.File]::ReadAllBytes($realAcl)
Assert ($rb0.Length -gt 10 -and (($rb0[0] -eq 0xFF -and $rb0[1] -eq 0xFE) -or $rb0[1] -eq 0)) 'fixture: real icacls output is UTF-16LE (the format that broke the first owner run)'
$tr = Test-AclSaveFile $realAcl
Assert ($tr.Ok) "REAL icacls /save file accepted ($($tr.Reason); first line '$($tr.FirstLine)')"
Assert ($tr.FirstLine -ceq 'scripts') 'first line decoded cleanly as "scripts" (no NULs, no BOM)'
$txt = 'scripts' + "`r`n" + 'D:AI(A;OICI;FA;;;SY)' + "`r`n" + 'scripts\a.ps1' + "`r`n" + 'D:AI(A;;FA;;;SY)' + "`r`n"
$f16 = "$aclDir\u16.acl"; [IO.File]::WriteAllBytes($f16, [Text.Encoding]::Unicode.GetBytes($txt))
Assert ((Test-AclSaveFile $f16).Ok) 'UTF-16LE with NO BOM accepted'
$f16b = "$aclDir\u16bom.acl"; [IO.File]::WriteAllBytes($f16b, [Text.Encoding]::Unicode.GetPreamble() + [Text.Encoding]::Unicode.GetBytes($txt))
Assert ((Test-AclSaveFile $f16b).Ok) 'UTF-16LE with BOM accepted'
$f8 = "$aclDir\u8.acl"; [IO.File]::WriteAllBytes($f8, (New-Object Text.UTF8Encoding($false)).GetBytes($txt))
Assert ((Test-AclSaveFile $f8).Ok) 'UTF-8 accepted (fallback)'
$fbad = "$aclDir\bad.acl"; [IO.File]::WriteAllBytes($fbad, [Text.Encoding]::Unicode.GetBytes("evil\path`r`nD:AI(A;;FA;;;SY)`r`n"))
Assert (-not (Test-AclSaveFile $fbad).Ok) 'a save of another folder (first line not scripts) is rejected'
$fone = "$aclDir\one.acl"; [IO.File]::WriteAllBytes($fone, [Text.Encoding]::Unicode.GetBytes("scripts`r`n"))
Assert (-not (Test-AclSaveFile $fone).Ok) 'a file with only one line is rejected'
$fmix = "$aclDir\mix.acl"; [IO.File]::WriteAllBytes($fmix, [Text.Encoding]::Unicode.GetBytes($txt + "icacls /grant evil`r`n"))
Assert (-not (Test-AclSaveFile $fmix).Ok) 'a foreign line inside the file is rejected'
Assert (-not (Test-AclSaveFile "$aclDir\missing.acl").Ok -and -not (Test-AclSaveFile $aclDir).Ok) 'missing file / folder fails closed'
$fgar = "$aclDir\gar.acl"; [IO.File]::WriteAllBytes($fgar, [byte[]](0, 1, 2, 3, 255, 254, 0, 0, 7))
Assert (-not (Test-AclSaveFile $fgar).Ok) 'binary garbage fails closed'
$fempty = "$aclDir\empty.acl"; [IO.File]::WriteAllBytes($fempty, [byte[]]@())
Assert (-not (Test-AclSaveFile $fempty).Ok) 'empty file fails closed'
Assert ($RW.apply -match '(?s)Test-AclSaveFile \$acl.{0,400}nothing changed' -and $RW.rb -match 'Test-AclSaveFile \$acl') 'apply and rollback call Test-AclSaveFile on the backup (apply before any change)'
$iChk = $RW.apply.IndexOf('Test-AclSaveFile $acl'); $iChg = $RW.apply.IndexOf('/inheritance:r /grant:r "*')
Assert ($iChk -gt 0 -and $iChg -gt $iChk) 'apply: backup format check comes BEFORE the first ACL change'

# --- 7d. REAL Windows PowerShell 5.1 behaviour of native commands under $ErrorActionPreference='Stop' ---------------------------
# (second bug the offline tests missed: owner verify run 112733 - schtasks /query of a missing task with *> $null threw under Stop)
$ps5 = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
$nx = 'ULTRON\NoSuchTaskForTest23'
function Invoke-Child([string]$Code, [string]$Name) {
    $f = "$Tmp\child-$Name.ps1"; [IO.File]::WriteAllText($f, $Code)
    $eap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try { $o = & $ps5 -NoProfile -ExecutionPolicy Bypass -File $f 2>&1 | ForEach-Object { "$_" } | Out-String; $code = $LASTEXITCODE } finally { $ErrorActionPreference = $eap }
    return @{ Exit = $code; Out = $o }
}
$c1 = Invoke-Child "`$ErrorActionPreference = 'Stop'; & 'C:\Windows\System32\schtasks.exe' /query /tn '$nx' *> `$null; 'REACHED'" 'premise'
Assert ($c1.Out -notmatch 'REACHED') 'premise (real PS 5.1): the OLD construct (schtasks /query of a missing task with *> $null under EAP Stop) throws'
$c2 = Invoke-Child "`$ErrorActionPreference = 'Continue'; & 'C:\Windows\System32\schtasks.exe' /query /tn '$nx' *> `$null; 'REACHED code=' + `$LASTEXITCODE" 'killps1'
Assert ($c2.Out -match 'REACHED code=[1-9]') 'kill.ps1 construct (EAP Continue + *> $null) is safe in real PS 5.1: reached, non-zero exit code'
foreach ($k3 in 'task', 'rb', 'verify') {
    $r3 = @(Import-Fns $PA[$k3].Fn @('Invoke-Native', 'Test-TaskExists') "native-$k3"); $f3 = $r3[-1]
    $c3 = Invoke-Child "`$ErrorActionPreference = 'Stop'; Set-StrictMode -Version Latest; . '$f3'; 'EXISTS=' + (Test-TaskExists '$nx'); `$n = Invoke-Native 'C:\Windows\System32\schtasks.exe' @('/query', '/tn', '$nx'); 'CODE=' + `$n.ExitCode; 'TEXT=' + (`$n.Output.Length -gt 0)" "native-$k3"
    Assert ($c3.Out -match 'EXISTS=False' -and $c3.Out -match 'CODE=[1-9]' -and $c3.Out -match 'TEXT=True' -and $c3.Out -notmatch '(?i)exception|terminat') "$k3 : Test-TaskExists/Invoke-Native on a missing task under EAP Stop: False, non-zero code, message captured, no error"
}
foreach ($n in 'Invoke-Native', 'Test-TaskExists') { Assert ($PA.rb.Fn.ContainsKey($n) -and [string]::Equals($PA.rb.Fn[$n], $PA.task.Fn[$n], [StringComparison]::Ordinal) -and [string]::Equals($PA.verify.Fn[$n], $PA.task.Fn[$n], [StringComparison]::Ordinal)) "$n : identical in task, rollback, verify" }
foreach ($k3 in 'task', 'rb', 'verify') { Assert ($RW[$k3] -notmatch '&\s+\$Schtasks[^\r\n]*\*>\s*\$null|&\s+\$Schtasks[^\r\n]*\|\s*Out-(String|Host)') "$k3 : no direct '& `$Schtasks ... *> `$null / | Out-String' left (all schtasks calls go through Invoke-Native)" }
# verify: the v5 + NOT RUN part really prints, with the real schtasks, under EAP Stop
$r4 = @(Import-Fns $PA.verify.Fn @('Write-Result', 'Invoke-Native', 'Test-TaskExists', 'Test-KillTaskXml', 'New-KillTaskSddl', 'Test-KillTaskSddl', 'Write-TaskAndNotRunResults', 'Format-VerifySummary') 'verifypart'); $f4 = $r4[-1]
$c4 = Invoke-Child "`$ErrorActionPreference = 'Stop'; Set-StrictMode -Version Latest; `$Schtasks = 'C:\Windows\System32\schtasks.exe'; `$script:pass = 0; `$script:fail = 0; `$script:info = 0; . '$f4'; Write-TaskAndNotRunResults 'S-1-5-21-1-2-3-1001' '$nx'; Format-VerifySummary" 'verifypart'
Assert ($c4.Out -match 'S4 RESULT v5-task INFO') 'verify (real schtasks, EAP Stop): prints v5-task INFO for a missing task'
$nrl = @([regex]::Matches($c4.Out, '(?m)^S4 RESULT 05-ACL-[1-5] INFO .*NOT RUN')).Count
Assert ($nrl -eq 5) "verify prints all five 05-ACL-n NOT RUN lines (found $nrl)"
Assert ($c4.Out -match 'Summary: 0 passed, 0 failed, 6 info\.' -and $c4.Out -notmatch '(?i)exception|terminat|ERROR:') 'verify part: exact summary 0 passed, 0 failed, 6 info and no raw error'
# real ACL read-back format: a real icacls-protected folder passes the exact-SDDL checker (offline tests used hand-made SDDL strings)
$hs = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$rd = "$Tmp\realacl"; New-Item -ItemType Directory -Path $rd | Out-Null
& "$env:SystemRoot\System32\icacls.exe" $rd /inheritance:r /grant:r "*${hs}:(OI)(CI)F" '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' | Out-Null
$sdReal = (Get-Acl -LiteralPath $rd).GetSecurityDescriptorSddlForm('Access')
$tReal = Test-KillAclSddl $sdReal $hs
Assert ($LASTEXITCODE -eq 0 -and $tReal.Ok) "REAL icacls-protected folder passes Test-KillAclSddl ($sdReal ; $($tReal.Reason))"
# Task Scheduler COM (read-only): connect works, a missing folder throws (verify wraps it in try)
$svc = New-Object -ComObject Schedule.Service; $svc.Connect()
Assert ($null -ne $svc.GetFolder('\')) 'Schedule.Service COM: Connect + GetFolder(root) works unelevated'
$thr = $false; try { [void]$svc.GetFolder('\ULTRON_NoSuchFolder_Test23') } catch { $thr = $true }
Assert $thr 'Schedule.Service COM: GetFolder of a missing folder throws (so verify/task must wrap it)'

# Task Scheduler's OWN parser accepts our XML (in memory only, nothing registered): ITaskService.NewTask(0).XmlText
$def = $svc.NewTask(0); $xmlOk = $true; $why = ''
try { $def.XmlText = (New-KillTaskXml $hs) } catch { $xmlOk = $false; $why = $_.Exception.Message }
Assert $xmlOk "Task Scheduler COM parses the generated task XML in memory (no task registered) $why"
if ($xmlOk) {
    $norm = [string]$def.XmlText
    $tn2 = Test-KillTaskXml $norm $hs
    Assert $tn2.Ok "the XML as Task Scheduler normalises it still passes Test-KillTaskXml ($($tn2.Reason))"
    Assert ($def.Principal.RunLevel -eq 1 -and $def.Triggers.Count -eq 0 -and $def.Actions.Count -eq 1) 'COM view of the definition: RunLevel highest(1), 0 triggers, 1 action'
}

# verify must not print a clean-looking line when it stopped early (run 112733 looked clean; verifier D1)
$vm = $RW.verify.Substring($RW.verify.LastIndexOf('# ---- main'))
Assert ($vm.Contains('$reached = $false') -and $vm.IndexOf('$reached = $true') -gt $vm.IndexOf('Write-TaskAndNotRunResults $H') -and $vm.Contains('INCOMPLETE')) 'verify: $reached flag set only after the last check; an early stop prints INCOMPLETE'
Assert ($vm -match '(?s)\$exit = 0' -and $vm -match '(?s)if \(\$reached -and \$script:fail -eq 0\) \{ \$exit = 0 \}') 'verify: exit 0 only when the end was reached and nothing failed'

# --- 7g. owner step 4 run 114259: Task Scheduler added a second READ ACE for hasna; that is a false FAIL (2026-12-11) --------------
$realSd = "D:(A;;FA;;;$H)(A;;FA;;;BA)(A;;FA;;;SY)(A;;FR;;;$H)"
Assert ((Test-KillTaskSddl $realSd $H).Ok) 'REAL Windows read-back (extra read ACE for hasna) is accepted by the task SD checker'
Assert ((Test-KillTaskSddl "D:(A;;FA;;;$H)(A;;FA;;;BA)(A;;FA;;;SY)(A;;FR;;;BA)(A;;FRFX;;;SY)" $H).Ok) 'extra allow ACEs for Administrators / SYSTEM are tolerated'
foreach ($x3 in @("(A;;FR;;;$A)", "(A;;FA;;;$A)", "(A;;FR;;;$B)", '(A;;FR;;;WD)', '(A;;FR;;;BU)', '(A;;FR;;;AU)', '(A;;FR;;;IU)', '(A;;FR;;;S-1-5-11)', "(D;;FA;;;$H)", "(D;;FA;;;$A)")) {
    Assert (-not (Test-KillTaskSddl ($realSd + $x3) $H).Ok) "real SD + $x3 is still REJECTED"
}
Assert (-not (Test-KillTaskSddl "D:(A;;FR;;;$H)(A;;FA;;;BA)(A;;FA;;;SY)" $H).Ok) 'hasna with only the READ ACE (no full control ACE) is rejected'
Assert (-not (Test-KillTaskSddl "D:(A;;FA;;;$H)(A;;FA;;;SY)(A;;FR;;;$H)" $H).Ok) 'missing Administrators full-control ACE is rejected'
Assert (-not (Test-KillTaskSddl "D:(A;;FA;;;$A)(A;;FA;;;BA)(A;;FA;;;SY)" $H).Ok) 'agent instead of hasna is rejected'
. (Import-Fns $PA.verify.Fn @('Test-KillTaskSddl') 'verify-sd')
Assert ((Test-KillTaskSddl $realSd $H).Ok -and -not (Test-KillTaskSddl ($realSd + "(A;;FR;;;$A)") $H).Ok) 'verify copy behaves the same'
# an existing task must never be recreated or modified by stage4-kill-task.ps1
Assert ($PA.task.Fn.ContainsKey('Invoke-KillTaskCheck')) 'task script has a read-only Invoke-KillTaskCheck'
$chkTxt = if ($PA.task.Fn.ContainsKey('Invoke-KillTaskCheck')) { $PA.task.Fn['Invoke-KillTaskCheck'] } else { '' }
Assert ($chkTxt.Length -gt 0 -and $chkTxt -notmatch 'SetSecurityDescriptor|/create|/delete|/change|/run|Remove-|Set-|Register') 'Invoke-KillTaskCheck is read-only (no set/create/delete/change/run)'
$tm = $RW.task.Substring($RW.task.LastIndexOf('# ---- main'))
$iEx = $tm.IndexOf('Test-TaskExists $TaskName'); $iCr = $tm.IndexOf("'/create'"); $iYes = $tm.IndexOf("-cne 'YES'")
Assert ($iEx -gt 0 -and $iCr -gt $iEx -and $iYes -gt $iEx -and $tm -match '(?s)Test-TaskExists \$TaskName\).{0,500}Invoke-KillTaskCheck') 'task main: existing task -> read-only check, decided BEFORE the YES prompt and the create'
Assert ($tm.Contains('already existed') -and $tm -notmatch 'already exists; not overwritten') 'task main: an existing task ends in a read-only PASS/FAIL, not in "delete it with rollback"'

# --- 7h. verifier gaps 2026-12-11 (G0 closing): callback ACE, inherit-only ACE, task OWNER, loud log failure ---------------------------
# FACT (this machine, 2026-12-11): RawSecurityDescriptor parses a callback ACE (XA) as CommonAce with AceQualifier AccessAllowed,
# so a check on AceQualifier alone would accept it; AceType is AccessAllowedCallback.
$cb = "D:PAI(XA;OICI;FA;;;$H;(Member_of {SID(BA)}))(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)"
Assert (-not (Test-KillAclSddl $cb $H).Ok) 'scripts\ checker rejects a CALLBACK ACE (XA) that looks like an allow'
Assert (-not (Test-KillAclSddl "D:PAI(A;OICIIO;FA;;;$H)(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)" $H).Ok) 'scripts\ checker rejects an INHERIT-ONLY ACE for hasna'
Assert (-not (Test-KillAclSddl "D:PAI(OA;OICI;FA;00000000-0000-0000-0000-000000000001;;$H)(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)" $H).Ok) 'scripts\ checker rejects an OBJECT ACE'
Assert (-not (Test-KillTaskSddl "D:(XA;;FA;;;$H;(Member_of {SID(BA)}))(A;;FA;;;BA)(A;;FA;;;SY)" $H).Ok) 'task SD checker rejects a CALLBACK ACE for hasna'
Assert (-not (Test-KillTaskSddl ($realSd + "(XA;;FR;;;BA;(Member_of {SID(BA)}))") $H).Ok) 'task SD checker rejects an extra callback ACE even for Administrators'
Assert (-not (Test-KillTaskSddl "D:(A;;FA;;;$H)(A;;FA;;;BA)(A;;FA;;;SY)(A;OICIIO;FA;;;BA)" $H).Ok) 'task SD checker rejects an extra inherit-only ACE'
Assert (-not (Test-KillTaskSddl "D:(OA;;FA;00000000-0000-0000-0000-000000000001;;$H)(A;;FA;;;BA)(A;;FA;;;SY)" $H).Ok) 'task SD checker rejects an object ACE'
foreach ($n in 'Test-KillAclSddl') { Assert ([string]::Equals($PA.verify.Fn[$n], $PA.apply.Fn[$n], [StringComparison]::Ordinal)) "$n still identical in apply and verify after the hardening" }
. (Import-Fns $PA.task.Fn @('Test-KillTaskOwner') 'taskowner')
Assert ($PA.verify.Fn.ContainsKey('Test-KillTaskOwner') -and $PA.task.Fn.ContainsKey('Test-KillTaskOwner') -and [string]::Equals($PA.verify.Fn['Test-KillTaskOwner'], $PA.task.Fn['Test-KillTaskOwner'], [StringComparison]::Ordinal)) 'Test-KillTaskOwner exists, identical in task and verify'
if ($PA.task.Fn.ContainsKey('Test-KillTaskOwner')) {
    Assert ((Test-KillTaskOwner "O:${H}D:(A;;FA;;;$H)" $H).Ok -and (Test-KillTaskOwner 'O:BAD:(A;;FA;;;SY)' $H).Ok -and (Test-KillTaskOwner 'O:SYD:(A;;FA;;;SY)' $H).Ok) 'task owner: hasna, Administrators, SYSTEM accepted'
    Assert (-not (Test-KillTaskOwner "O:${A}D:(A;;FA;;;$H)" $H).Ok -and -not (Test-KillTaskOwner "O:${B}D:(A;;FA;;;$H)" $H).Ok) 'task owner: ultron-agent / ultron-broker rejected (an owner keeps implicit WRITE_DAC)'
    Assert (-not (Test-KillTaskOwner 'O:WDD:(A;;FA;;;SY)' $H).Ok -and -not (Test-KillTaskOwner 'D:(A;;FA;;;SY)' $H).Ok -and -not (Test-KillTaskOwner '' $H).Ok -and -not (Test-KillTaskOwner 'garbage' $H).Ok) 'task owner: Everyone, missing owner, empty, garbage rejected'
}
Assert ($RW.task.Contains('GetSecurityDescriptor(5)') -and $RW.verify.Contains('GetSecurityDescriptor(5)') -and $RW.verify.Contains('v5-task-owner')) 'task and verify read the SD with OWNER (flag 5) and verify prints v5-task-owner'
# kill.ps1: when the log cannot be written, a marker line is ALSO appended to the KILL flag (Write-Host is invisible without a console)
Assert ($kraw -match "(?s)if \(\`$logFailed\) \{.{0,400}Write-KillFlag 'D:\\ULTRON\\runtime\\kill\\KILL' \('LOG WRITE FAILED ") 'kill.ps1: a log failure appends "LOG WRITE FAILED <time>" to the KILL flag (visible without a console)'
$mk = "$Tmp\markerkill"; New-Item -ItemType Directory -Path $mk | Out-Null
[void](Write-KillFlag "$mk\KILL" 'killed X'); [void](Write-KillFlag "$mk\KILL" 'LOG WRITE FAILED 2026-12-11T00:00:00Z')
$mkl = @([IO.File]::ReadAllLines("$mk\KILL"))
Assert ($mkl.Count -eq 2 -and $mkl[0] -ceq 'killed X' -and $mkl[1] -cmatch '^LOG WRITE FAILED ') 'marker append keeps the first line and adds the marker as the last line'

# --- 8. unelevated start stops at the guard (only meaningful when this run is unelevated) -----------------------------------
$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    foreach ($k in 'apply', 'task', 'verify', 'rb') {
        $out = & "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File $paths[$k] 2>&1 | Out-String
        Assert ($LASTEXITCODE -ne 0 -and $out -match 'not elevated') "$k : started unelevated stops at 'not elevated' (exit $LASTEXITCODE)"
    }
} else { Write-Output 'SKIP  guard run: this test run is elevated' }
# --- 2b. owner-run 2026-12-11 (s4-kill-e2e, stamp 20261211-163720): the hardened broker has NO resolvable owner -> it was skipped -------------------
$IMG = Get-KillImages 'D:\ULTRON'
function NP($Id, $User, $Path, $Name = 'python.exe', $Start = '2026-12-11T10:00:00Z') { [pscustomobject]@{ Id = $Id; Name = $Name; UserName = $User; Path = $Path; StartTime = $Start } }
$BP = 'D:\ULTRON\runtime\python-broker\python.exe'; $AP2 = 'D:\ULTRON\runtime\python-agent\python.exe'
Assert (@($IMG).Count -eq 2 -and $IMG -contains $BP -and $IMG -contains $AP2) 'image allowlist = exactly the broker and agent python copies'
$t1 = @(Select-KillTargets @((NP 17012 '' $BP)) $acc $IMG)
Assert ($t1.Count -eq 1 -and $t1[0].Id -eq 17012) 'T1: unresolved owner + broker image -> TARGET (the real run missed pid 17012)'
$t1b = @(Select-KillTargets @((NP 5 $null $AP2)) $acc $IMG)
Assert ($t1b.Count -eq 1) 'T1b: null owner + agent image -> target'
Assert (@(Select-KillTargets @((NP 17012 '' ('\\?\' + $BP.ToLower()))) $acc $IMG).Count -eq 1) 'T1c: \\?\ prefix and case are normalised'
Assert (@(Select-KillTargets @((NP 20 'DESKTOP\hasna' $BP)) $acc $IMG).Count -eq 0) 'T2: the hasna decoy (same image, owner resolved) is NOT a target'
Assert (@(Select-KillTargets @((NP 21 'NT AUTHORITY\SYSTEM' $BP)) $acc $IMG).Count -eq 0) 'T2b: a resolved SYSTEM owner on the image is NOT a target'
$o3 = @((NP 30 '' 'C:\Python314\python.exe'))
Assert (@(Select-KillTargets $o3 $acc $IMG).Count -eq 0 -and @(Get-UnresolvedSuspects $o3 $acc $IMG).Count -eq 1) 'T3: unresolved owner + other python image: not killed, listed as UNRESOLVED suspect'
$o4 = @((NP 31 '' ''))
Assert (@(Select-KillTargets $o4 $acc $IMG).Count -eq 0 -and @(Get-UnresolvedSuspects $o4 $acc $IMG).Count -eq 1) 'T4: unresolved owner + unreadable image (python name): not killed, suspect'
foreach ($badp in @(($BP + '.evil'), 'D:\ULTRON\runtime\python-broker\..\python-broker\python.exe', 'D:\ULTRON\runtime\PYTHON~1\python.exe', 'E:\ULTRON\runtime\python-broker\python.exe', 'D:\ULTRON\runtime\python-broker\python.exe ', 'D:\ULTRON\runtime\python-broker\')) {
    Assert (@(Select-KillTargets @((NP 40 '' $badp)) $acc $IMG).Count -eq 0) "T5: near-miss image is not selected: '$badp'"
}
Assert (@(Get-UnresolvedSuspects @((NP 50 '' 'C:\Windows\System32\svchost.exe' 'svchost.exe')) $acc $IMG).Count -eq 0) 'unresolved NON-python system process is not a suspect (no noise)'
Assert (@(Get-UnresolvedSuspects @((NP 17012 '' $BP)) $acc $IMG).Count -eq 0) 'a process that IS a target is not also a suspect'
# survivors: pid-based as well as selector-based
$seen = @{ 17012 = (NP 17012 '' $BP 'python.exe' '2026-12-11T10:00:00Z') }
$now1 = @((NP 17012 '' $BP 'python.exe' '2026-12-11T10:00:00Z'))
Assert (@(Get-KillSurvivors $seen $now1 $acc $IMG).Count -eq 1) 'T6: a seen pid still alive with the same start time is a survivor even with an empty owner'
$now2 = @((NP 17012 'DESKTOP\hasna' 'C:\other.exe' 'x.exe' '2026-12-11T11:30:00Z'))
Assert (@(Get-KillSurvivors $seen $now2 $acc $IMG).Count -eq 0) 'T6b: pid reuse (different start time) is not a survivor'
Assert (@(Get-KillSurvivors @{} @((NP 99 '' $BP)) $acc $IMG).Count -eq 1) 'T6c: an unresolved process on the broker image left over is a survivor (never survivors=0)'
Assert (@(Get-KillSurvivors @{} @((NP 98 'DESKTOP\hasna' $BP)) $acc $IMG).Count -eq 0) 'T6d: the decoy is no survivor'
$mix = @((NP 1 'PC\ultron-agent' $AP2), (NP 17012 '' $BP))
Assert (@(Select-KillTargets $mix $acc $IMG).Count -eq 2 -and (Test-OwnerResolution $mix)) 'T7: one resolved process does not hide the unresolved broker (both selected)'
$snap = NP 17012 '' $BP; $txt2 = Format-KillLog @{ Flag = 'created'; Targets = @($snap); Survivors = @(); Unresolved = @((NP 31 '' '')); Firewall = 'OK'; ElapsedMs = 1; Errors = @() }
Assert ($txt2 -match 'pid=17012' -and $txt2 -match [regex]::Escape($BP) -and $txt2 -match 'UNRESOLVED pid=31') 'T8: the log shows the snapshot image and UNRESOLVED suspects'
$txt3 = Format-KillLog @{ Flag = 'created'; Targets = @(); Survivors = @(); Firewall = 'OK'; ElapsedMs = 1; Errors = @() }
Assert ($txt3 -match 'survivors=0' -and $txt3 -notmatch 'UNRESOLVED') 'log without Unresolved key still formats'
$rawKill = [IO.File]::ReadAllText("$Repo\scripts\kill.ps1")
Assert ($rawKill.Contains("'CimCmdlets'") -and $rawKill.Contains('Win32_Process')) 'kill.ps1 reads image paths through Win32_Process (CimCmdlets imported by absolute path)'
Assert ($rawKill -notmatch 'CommandLine') 'kill.ps1 never uses CommandLine (a process can rewrite it)'

# --- 2c. verifier gaps (kill.ps1 fix review) -------------------------------------------------------------------------------------------------
$allBlind = @((NP 1 '' $BP), (NP 2 '' $AP2), (NP 3 '' 'C:\Windows\System32\svchost.exe' 'svchost.exe'))
Assert (@(Get-EffectiveImages $allBlind $IMG).Count -eq 0) 'G1: when NO process reports an owner the image selector is switched off (a hasna/SYSTEM process on the image must not be killed blind)'
Assert (@(Get-EffectiveImages $mix $IMG).Count -eq 2) 'G1b: with at least one resolved owner the image selector stays on'
function NL($Id, $User, $Path, $Listed) { $o = NP $Id $User $Path; $o | Add-Member -NotePropertyName OwnerListed -NotePropertyValue $Listed; $o }
Assert (@(Select-KillTargets @((NL 70 '' $BP $false)) $acc $IMG).Count -eq 0) 'G2: a process missing from the owner listing (started between the two enumerations / pid reused) is not killed on the image alone'
Assert (@(Select-KillTargets @((NL 71 '' $BP $true)) $acc $IMG).Count -eq 1) 'G2b: listed with an empty owner + exact image is still a target'
Assert (@(Get-UnresolvedSuspects @((NL 70 '' $BP $false)) $acc $IMG).Count -eq 1) 'G2c: the unlisted python is a SUSPECT (exit 1, next round re-checks it)'
$k3 = [IO.File]::ReadAllText("$Repo\scripts\kill.ps1")
Assert ($k3 -match 'if \(\$_\.CreationDate\)' -and $k3 -match 'StartTime') 'G3: null CreationDate / StartTime is guarded in the snapshot'
Assert ($k3 -notmatch 'the account is the ONLY selector') 'stale wording removed from kill.ps1'

Finish
