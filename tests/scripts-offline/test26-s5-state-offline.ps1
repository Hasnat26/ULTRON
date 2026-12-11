# Offline tests for scripts\s5-state-apply.ps1, s5-state-rollback.ps1 and s5-state-verify.ps1 (S5 state folder, anchor and real-chain proof; DL-061/DL-062/DL-063).
# Design: architect spec docs\architecture\s5-state-acl-plan-v1.md. No elevation, no ULTRON account, no password, no scheduled task, nothing outside D:\ULTRON.
# Real parts: the generated probe code is RUN as the current user against a throwaway fixture (non-destructive, self-cleaning); the real broker phase (B) runs in
# broker TEST MODE as the current user (pipe ultron-test-<hex>, throwaway root under .pytest_tmp) with a real chain, a real audit file and the real verifier on .venv.
# This proves logic only. It is NOT owner evidence: agent = broker = hasna here, so the account-separation verdicts are checked with canned results.
# Run unelevated:  powershell -NoProfile -ExecutionPolicy Bypass -File D:\ULTRON\tests\scripts-offline\test26-s5-state-offline.ps1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$Repo = 'D:\ULTRON'
$script:ok = 0; $script:bad = 0
function Assert([bool]$Cond, [string]$Name) { if ($Cond) { $script:ok++; Write-Output "OK    $Name" } else { $script:bad++; Write-Output "FAIL  $Name" } }
function Finish { Write-Output ''; Write-Output "test26: $($script:ok) OK, $($script:bad) FAIL"; if ($script:bad -gt 0) { exit 1 }; exit 0 }
$SA = "$Repo\scripts\s5-state-apply.ps1"; $SR = "$Repo\scripts\s5-state-rollback.ps1"; $SV = "$Repo\scripts\s5-state-verify.ps1"
foreach ($p in $SA, $SR, $SV) { if (-not (Test-Path -LiteralPath $p)) { Assert $false "exists: $p" } }
if ($script:bad -gt 0) { Finish }
function Get-Parsed([string]$Path) {
    $tok = $null; $err = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tok, [ref]$err)
    $fn = @{}; foreach ($d in $ast.FindAll({ $args[0] -is [Management.Automation.Language.FunctionDefinitionAst] }, $true)) { $fn[$d.Name] = $d.Extent.Text }
    return @{ Errors = $err.Count; Fn = $fn; Ast = $ast }
}
$PA = Get-Parsed $SA; $PR = Get-Parsed $SR; $PV = Get-Parsed $SV
$TA = [IO.File]::ReadAllText($SA); $TR = [IO.File]::ReadAllText($SR); $TV = [IO.File]::ReadAllText($SV)

# --- 1. static checks on all three scripts ------------------------------------------------------------------------------------------
$badAll = '^(cmd|cmd\.exe|Invoke-Expression|iex|Add-Type|ConvertFrom-SecureString|Invoke-Command|Remove-Item|Remove-NetFirewallRule|Set-Acl|icacls|takeown|Set-NetFirewallRule|Enable-ScheduledTask|Disable-ScheduledTask|Unregister-ScheduledTask|schtasks|python|python\.exe)$'
foreach ($x in @(@('apply', $PA, $TA), @('rollback', $PR, $TR), @('verify', $PV, $TV))) {
    $n = $x[0]; $p = $x[1]; $t = $x[2]
    Assert ($p.Errors -eq 0) "$n parse: $($p.Errors) errors"
    Assert ($t -cmatch '^[\x00-\x7F]*$' -and $t -notmatch "`r") "$n ASCII only, LF line endings"
    Assert ($t.Contains('#Requires -Version 5.1') -and $t.Contains('#Requires -PSEdition Desktop') -and $t.Contains('Set-StrictMode -Version Latest') -and $t.Contains("`$ErrorActionPreference = 'Stop'") -and $t.Contains('Start-Transcript')) "$n house style"
    $cmds = @($p.Ast.FindAll({ $args[0] -is [Management.Automation.Language.CommandAst] }, $true))
    $bd = @($cmds | Where-Object { $c = $_.GetCommandName(); $c -and $c -match $badAll })
    Assert ($bd.Count -eq 0) "$n has no cmd, iex, Add-Type, Remove-Item, Set-Acl, icacls, takeown, python/schtasks command, task or firewall change"
    Assert ($t -notmatch '(?i)-AsPlainText|shell\s*=\s*True|\.bat\b|\.cmd\b|GetNetworkCredential|\.Password\b') "$n has no -AsPlainText, shell=True, .bat/.cmd, password handling"
    $main = $t.Substring($t.LastIndexOf('# ---- main'))
    Assert ($main.IndexOf('IsInRole') -ge 0 -and $main.IndexOf('YES') -gt $main.IndexOf('IsInRole')) "$n main: elevation guard before the YES"
    Assert ($t.Contains('\hasna$')) "$n checks the user is hasna"
}
# apply: exactly one ACL write, on the state folder only; the folder is created before it; the YES comes first
$setAcl = @($PA.Ast.FindAll({ $args[0] -is [Management.Automation.Language.InvokeMemberExpressionAst] -and "$($args[0].Member)" -ceq 'SetAccessControl' }, $true))
Assert ($setAcl.Count -eq 1) 'apply: exactly one SetAccessControl call'
$mA = $TA.Substring($TA.LastIndexOf('# ---- main'))
$iG = $mA.IndexOf('IsInRole'); $iP = $mA.IndexOf('Test-ApplyPreflight'); $iY = $mA.IndexOf("-cne 'YES'"); $iC = $mA.IndexOf('CreateDirectory'); $iS = $mA.IndexOf('SetAccessControl'); $iT = $mA.IndexOf('Test-StateAclSddl')
Assert ($iG -ge 0 -and $iP -gt $iG -and $iY -gt $iP -and $iC -gt $iY -and $iS -gt $iC -and $iT -gt $iS) 'apply main: guard -> preflight -> YES -> create -> set ACL -> read-back check'
Assert (([regex]::Matches($TA, 'CreateDirectory\(')).Count -eq 1 -and $TA -notmatch '\.Delete\(|SetOwner|\.Move\(|CopyTo|WriteAllText|Out-File|Set-Content|Add-Content') 'apply: one CreateDirectory, no delete, move, copy, owner change or file write'
Assert ($TA.Contains('S5 STATE APPLY RESULT:')) 'apply prints a result line'
# rollback: one non-recursive delete, after the YES and the empty check
$del = @($PR.Ast.FindAll({ $args[0] -is [Management.Automation.Language.InvokeMemberExpressionAst] -and "$($args[0].Member)" -ceq 'Delete' }, $true))
Assert ($del.Count -eq 1 -and $del[0].Extent.Text -match '\$false\)\s*$') 'rollback: exactly one Directory.Delete, non-recursive ($false)'
$mR = $TR.Substring($TR.LastIndexOf('# ---- main')); $iD = $mR.IndexOf('::Delete('); $iY = $mR.IndexOf("-cne 'YES'"); $iE = $mR.IndexOf('Get-StateRollbackDecision')
Assert ($iE -ge 0 -and $iY -gt $iE -and $iD -gt $iY) 'rollback main: emptiness decision -> YES -> delete'
Assert ($TR -notmatch 'SetAccessControl|CreateDirectory|WriteAllText|\[IO\.File\]::Delete|-Recurse') 'rollback: no ACL change, no create, no file delete, no recurse'
# verify: no deletion, no ACL write, no process stop outside Stop-OwnProcess, passwords only as SecureString credentials
Assert ($TV -notmatch 'SetAccessControl|\[IO\.File\]::Delete|\[IO\.Directory\]::Delete|WriteAllText\(\$Ctx\.(State|Chain|Anchor)|Set-Content') 'verify: no ACL write, no file/folder deletion in PowerShell, no write to state/chain/anchor'
$cmdsV = @($PV.Ast.FindAll({ $args[0] -is [Management.Automation.Language.CommandAst] }, $true))
$stops = @($cmdsV | Where-Object { $_.GetCommandName() -eq 'Stop-Process' }); $allIn = $true
foreach ($s in $stops) { $par = $s.Parent; $f = $false; while ($par) { if ($par -is [Management.Automation.Language.FunctionDefinitionAst] -and $par.Name -eq 'Stop-OwnProcess') { $f = $true; break }; $par = $par.Parent }; if (-not $f) { $allIn = $false } }
Assert ($stops.Count -eq 1 -and $allIn) 'verify: Stop-Process appears exactly once, inside Stop-OwnProcess'
$mV = $TV.Substring($TV.LastIndexOf('# ---- main'))
$iG = $mV.IndexOf('IsInRole'); $iP = $mV.IndexOf('Test-StatePreflight'); $iY = $mV.IndexOf("-cne 'YES'"); $iC = $mV.IndexOf('Get-Credential'); $iB = $mV.IndexOf('Invoke-StateB'); $iC2 = $mV.IndexOf('Invoke-StateC'); $iD2 = $mV.IndexOf('Get-VerifierVerdict')
Assert ($iG -ge 0 -and $iP -gt $iG -and $iY -gt $iP -and $iC -gt $iY -and $iB -gt $iC -and $iC2 -gt $iB -and $iD2 -gt $iC2) 'verify main: guard -> preflight -> YES -> Get-Credential -> B -> C -> D'
Assert ($TV.Contains('$credAgent = $null; $credBroker = $null')) 'verify drops the credentials in the finally block'
Assert ($TV.Contains('\.venv\Scripts\python.exe') -and $TV.Contains("'-I', '-B'")) 'verify runs the verifier with .venv python -I -B'
Assert ($TV.Contains('S5 STATE VERDICT:')) 'verify prints a verdict line'

# --- 2. copies identical to the originals --------------------------------------------------------------------------------------------
$E2 = Get-Parsed "$Repo\scripts\s4-kill-e2e.ps1"; $PB = Get-Parsed "$Repo\scripts\s4-acl-probe-verify.ps1"
foreach ($n in 'Write-Action', 'Write-Check', 'Stop-Script', 'ConvertFrom-ResultLines', 'ConvertTo-PyStr', 'Test-AsciiOnly', 'Write-PyStdinFile', 'Get-LaunchCommandLine', 'Test-LaunchLength', 'Invoke-S4StartProcess', 'Get-BrokerBootstrap', 'Test-ReadyLine', 'Read-IpcFile', 'Get-FileSha256Hex', 'Test-IpcProcAlive', 'Test-PipePresent', 'Start-IpcBackground', 'Invoke-Native', 'Get-ProbeSummary', 'Start-E2EBroker', 'Stop-OwnProcess') {
    Assert ($PV.Fn.ContainsKey($n) -and $E2.Fn.ContainsKey($n) -and [string]::Equals($PV.Fn[$n], $E2.Fn[$n], [StringComparison]::Ordinal)) "$n identical to s4-kill-e2e.ps1"
}
foreach ($n in 'Compare-ProbeState', 'ConvertTo-FileProbeVerdict') { Assert ($PV.Fn.ContainsKey($n) -and $PB.Fn.ContainsKey($n) -and [string]::Equals($PV.Fn[$n], $PB.Fn[$n], [StringComparison]::Ordinal)) "$n identical to s4-acl-probe-verify.ps1" }
foreach ($n in 'Write-Action', 'Write-Check', 'Stop-Script') { Assert ($PA.Fn.ContainsKey($n) -and $PR.Fn.ContainsKey($n) -and [string]::Equals($PA.Fn[$n], $E2.Fn[$n], [StringComparison]::Ordinal) -and [string]::Equals($PR.Fn[$n], $E2.Fn[$n], [StringComparison]::Ordinal)) "$n in apply and rollback identical to s4-kill-e2e.ps1" }
foreach ($n in 'Get-StateSddl', 'Test-StateAclSddl', 'Test-StateOwner') { Assert ($PA.Fn.ContainsKey($n) -and $PV.Fn.ContainsKey($n) -and [string]::Equals($PA.Fn[$n], $PV.Fn[$n], [StringComparison]::Ordinal)) "$n identical in apply and verify" }
Assert ($PA.Fn.ContainsKey('Get-AclSaveText') -eq $false) 'apply does not carry the unused icacls helpers'

# --- 3. load the pure functions -------------------------------------------------------------------------------------------------------
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'; $Tmp = "$Repo\.pytest_tmp\s5state-$stamp"; New-Item -ItemType Directory -Path $Tmp -Force | Out-Null
$t = "function Write-Action([string]`$Text) { Write-Host `"ACTION: `$Text`" }`nfunction Write-Check([string]`$Text) { Write-Host `"CHECK:  `$Text`" }`n"
foreach ($n in $PV.Fn.Keys) { if ($n -notin 'Write-Action', 'Write-Check', 'Stop-Script') { $t += $PV.Fn[$n] + "`n" } }
foreach ($n in 'Test-ApplyPreflight') { $t += $PA.Fn[$n] + "`n" }
foreach ($n in 'Get-StateRollbackDecision') { $t += $PR.Fn[$n] + "`n" }
[IO.File]::WriteAllText("$Tmp\fns.ps1", $t); . "$Tmp\fns.ps1"
$hs = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$SAg = 'S-1-5-21-111-222-333-1002'; $SBr = 'S-1-5-21-111-222-333-1003'
$good = Get-StateSddl $hs $SAg $SBr
Assert ($good -cmatch '^D:PAI\(D;OICI;0x1f01ff;;;S-1-5-21-111-222-333-1002\)') 'state SDDL: protected, auto-inherited flag, the agent deny comes first'
Assert ((Test-StateAclSddl $good $hs $SAg $SBr).Ok) 'state SDDL checker accepts the built SDDL'
# the real Windows round trip: a DirectorySecurity built from the SDDL, read back in Windows normal form, must still pass the checker
$ds = New-Object Security.AccessControl.DirectorySecurity; $ds.SetSecurityDescriptorSddlForm($good, 'Access'); $rt = $ds.GetSecurityDescriptorSddlForm('Access')
Assert ((Test-StateAclSddl $rt $hs $SAg $SBr).Ok) "state SDDL checker accepts the Windows read-back form ($rt)"
function Mut([string]$Name, [string]$Sddl) { $r = Test-StateAclSddl $Sddl $hs $SAg $SBr; Assert (-not $r.Ok) "state SDDL checker REFUSES: $Name ($($r.Reason))" }
Mut 'inheritance on (not protected)' ($good -replace '^D:PAI', 'D:AI')
Mut 'no DACL' 'O:BAG:BA'
Mut 'garbage' 'not an sddl'
Mut 'missing agent deny' ($good -replace '\(D;OICI;0x1f01ff;;;S-1-5-21-111-222-333-1002\)', '')
Mut 'missing OWNER RIGHTS ACE' ($good -replace '\(A;OIIO;0x1301bf;;;S-1-3-4\)', '')
Mut 'extra ACE (Users read)' ($good + '(A;OICI;0x1200a9;;;BU)')
Mut 'extra ACE (Everyone)' ($good + '(A;OICI;0x1200a9;;;WD)')
Mut 'broker has full control' ($good -replace '\(A;OICI;0x1301bf;;;S-1-5-21-111-222-333-1003\)', '(A;OICI;0x1f01ff;;;S-1-5-21-111-222-333-1003)')
Mut 'broker has WRITE_DAC in Modify' ($good -replace '0x1301bf;;;S-1-5-21-111-222-333-1003', '0x1701bf;;;S-1-5-21-111-222-333-1003')
Mut 'broker missing' ($good -replace '\(A;OICI;0x1301bf;;;S-1-5-21-111-222-333-1003\)', '')
Mut 'agent deny replaced by an allow' ($good -replace '\(D;OICI;0x1f01ff;;;S-1-5-21-111-222-333-1002\)', '(A;OICI;0x1f01ff;;;S-1-5-21-111-222-333-1002)')
Mut 'agent allow added next to the deny' ($good + '(A;OICI;0x1200a9;;;S-1-5-21-111-222-333-1002)')
Mut 'agent deny with a narrow mask' ($good -replace '\(D;OICI;0x1f01ff;;;S-1-5-21-111-222-333-1002\)', '(D;OICI;0x000002;;;S-1-5-21-111-222-333-1002)')
Mut 'agent deny does not inherit to files' ($good -replace '\(D;OICI;0x1f01ff', '(D;CI;0x1f01ff')
Mut 'OWNER RIGHTS ACE applies to the folder itself (no IO)' ($good -replace '\(A;OIIO;0x1301bf;;;S-1-3-4\)', '(A;OI;0x1301bf;;;S-1-3-4)')
Mut 'hasna missing' ($good -replace "\(A;OICI;0x1f01ff;;;$hs\)", '')
Mut 'duplicate ACE' ($good + '(A;OICI;0x1f01ff;;;BA)')
$sp = $good -split '(?=\()'; $deny = $sp[1]; $rest = ($sp[2..($sp.Count - 1)]) -join ''
Mut 'deny ACE is not first (non-canonical)' ($sp[0] + $rest + $deny)
$ownerR = Test-StateOwner $hs $hs; Assert ($ownerR.Ok) 'owner hasna accepted'
Assert ((Test-StateOwner 'S-1-5-32-544' $hs).Ok) 'owner Administrators accepted'
foreach ($o in $SAg, $SBr, 'S-1-5-18', 'S-1-1-0', '') { Assert (-not (Test-StateOwner $o $hs).Ok) "owner '$o' refused" }

# --- 4. logs\ and anchor allowlist ----------------------------------------------------------------------------------------------------
$lg = "D:PAI(A;OICI;0x1f01ff;;;$hs)(A;OICI;0x1f01ff;;;BA)(A;OICI;0x1f01ff;;;SY)(A;OICIIO;0x1f01ff;;;CO)(D;OICI;0x1f01ff;;;$SAg)"
Assert ((Test-LogsAclAllowlist $lg $hs $SAg $SBr).Ok) 'logs checker accepts hasna, Administrators, SYSTEM, CREATOR OWNER and an agent deny'
Assert ((Test-LogsAclAllowlist "D:PAI(A;OICI;0x1f01ff;;;$hs)(A;OICI;0x1f01ff;;;BA)(A;OICI;0x1f01ff;;;SY)" $hs $SAg $SBr).Ok) 'logs checker accepts the minimal owner set (no deny needed: the probes prove the denial)'
Assert ((Test-LogsAclAllowlist ($lg + "(D;OICI;0x1f01ff;;;$SBr)") $hs $SAg $SBr).Ok) 'logs checker tolerates a deny ACE for the broker (a deny grants nothing)'
foreach ($c in @(@('Users', 'S-1-5-32-545'), @('Authenticated Users', 'S-1-5-11'), @('Everyone', 'S-1-1-0'), @('Interactive', 'S-1-5-4'), @('Batch', 'S-1-5-3'), @('Service', 'S-1-5-6'), @('the broker', $SBr), @('the agent', $SAg), @('an unknown SID', 'S-1-5-21-9-9-9-5000'))) {
    $r = Test-LogsAclAllowlist ($lg + "(A;OICI;0x1200a9;;;$($c[1]))") $hs $SAg $SBr
    Assert (-not $r.Ok -and $r.Reason.Contains($c[1])) "logs checker REFUSES an allow ACE for $($c[0]) ($($r.Reason))"
}
$r = Test-LogsAclAllowlist ($lg + "(A;OICI;0x1200a9;;;BU)") $hs $SAg $SBr; Assert (-not $r.Ok) 'logs checker refuses an allow ACE for BU written as the SDDL alias'
Assert (-not (Test-LogsAclAllowlist 'garbage' $hs $SAg $SBr).Ok -and -not (Test-LogsAclAllowlist 'O:BAG:BA' $hs $SAg $SBr).Ok) 'logs checker refuses garbage and a missing DACL'
Assert (-not (Test-LogsAclAllowlist 'D:PAI' $hs $SAg $SBr).Ok) 'logs checker refuses an empty DACL (an empty list is not a verified list)'

# --- 5. phase A verdicts ---------------------------------------------------------------------------------------------------------------
function New-AF { return @{ StateExists = $true; StateSddl = $good; StateOwner = $hs; LogsSddl = $lg; LogsOwner = 'S-1-5-32-544'; AnchorExists = $true; AnchorSddl = $lg; StateNames = @('audit-chain.json', 'audit-chain.lock'); HasnaSid = $hs; AgentSid = $SAg; BrokerSid = $SBr } }
function Av([hashtable]$m) { $x = New-AF; foreach ($k in $m.Keys) { $x[$k] = $m[$k] }; return @(Get-AclVerdicts $x) }
function Has([object[]]$v, [string]$id, [string]$verdict) { return (@($v | Where-Object { $_.Id -eq $id -and $_.Verdict -eq $verdict }).Count -eq 1) }
$g = Av @{}
Assert (@($g | Where-Object { $_.Verdict -in 'FAIL', 'INCONCLUSIVE' }).Count -eq 0 -and @($g | Where-Object { $_.Verdict -eq 'PASS' }).Count -eq 6) 'phase A good facts: 6 PASS, no FAIL/INCONCLUSIVE'
Assert (Has (Av @{ StateExists = $false }) 'S5-A-state-sddl' 'FAIL') 'phase A: runtime\state missing -> FAIL'
Assert (Has (Av @{ StateSddl = ($good + '(A;OICI;0x1200a9;;;BU)') }) 'S5-A-state-sddl' 'FAIL') 'phase A: extra ACE on state -> FAIL'
Assert (Has (Av @{ StateSddl = '' }) 'S5-A-state-sddl' 'INCONCLUSIVE') 'phase A: unreadable state SDDL -> INCONCLUSIVE'
Assert (Has (Av @{ StateOwner = $SBr }) 'S5-A-state-owner' 'FAIL') 'phase A: state owned by the broker -> FAIL'
Assert (Has (Av @{ LogsSddl = ($lg + '(A;OICI;0x1200a9;;;AU)') }) 'S5-A-logs-sddl' 'FAIL') 'phase A: logs allows Authenticated Users -> FAIL'
Assert (Has (Av @{ LogsOwner = $SAg }) 'S5-A-logs-owner' 'FAIL') 'phase A: logs owned by the agent -> FAIL'
Assert (Has (Av @{ AnchorExists = $false }) 'S5-A-anchor-sddl' 'INFO') 'phase A: no anchor yet -> INFO (phase B creates it)'
Assert (Has (Av @{ AnchorSddl = ($lg + "(A;OICI;0x1200a9;;;$SBr)") }) 'S5-A-anchor-sddl' 'FAIL') 'phase A: anchor allows the broker -> FAIL'
Assert (Has (Av @{ StateNames = @('audit-chain.json', 'notes.txt') }) 'S5-A-state-content' 'FAIL') 'phase A: a foreign file in runtime\state -> FAIL'
Assert (Has (Av @{ StateNames = @() }) 'S5-A-state-content' 'PASS') 'phase A: empty state folder -> PASS'
Assert (Has (Av @{ StateNames = @('audit-chain.json', 'audit-chain.json.tmp', 'audit-chain.lock') }) 'S5-A-state-content' 'PASS') 'phase A: the three chain file names -> PASS'

# --- 6. preflights, rollback decision ---------------------------------------------------------------------------------------------------
$af = @{ Elevated = $true; UserName = 'PC\hasna'; AgentSid = 'a'; BrokerSid = 'b'; RuntimeExists = $true; StateExists = $false }
Assert ((Test-ApplyPreflight $af).Ok) 'apply preflight accepts the good facts'
foreach ($k in 'Elevated', 'RuntimeExists') { $f2 = @{} + $af; $f2[$k] = $false; Assert (-not (Test-ApplyPreflight $f2).Ok) "apply preflight refuses when $k is false" }
$f2 = @{} + $af; $f2.StateExists = $true; Assert (-not (Test-ApplyPreflight $f2).Ok) 'apply preflight refuses when runtime\state already exists'
$f2 = @{} + $af; $f2.UserName = 'PC\other'; Assert (-not (Test-ApplyPreflight $f2).Ok) 'apply preflight refuses another user'
foreach ($k in 'AgentSid', 'BrokerSid') { $f2 = @{} + $af; $f2[$k] = ''; Assert (-not (Test-ApplyPreflight $f2).Ok) "apply preflight refuses when $k is empty" }
$vf = @{ Elevated = $true; UserName = 'PC\hasna'; AgentSid = 'a'; BrokerSid = 'b'; GitClean = $true; VenvOk = $true; SidFileOk = $true; KillPresent = $false; PipeExists = $false; BrokerPythonRunning = $false; StateExists = $true }
Assert ((Test-StatePreflight $vf).Ok) 'verify preflight accepts the good facts'
foreach ($k in 'Elevated', 'GitClean', 'VenvOk', 'SidFileOk', 'StateExists') { $f2 = @{} + $vf; $f2[$k] = $false; Assert (-not (Test-StatePreflight $f2).Ok) "verify preflight refuses when $k is false" }
foreach ($k in 'KillPresent', 'PipeExists', 'BrokerPythonRunning') { $f2 = @{} + $vf; $f2[$k] = $true; Assert (-not (Test-StatePreflight $f2).Ok) "verify preflight refuses when $k is true" }
Assert ((Get-StateRollbackDecision @{ Exists = $true; IsReparse = $false; Names = @() }).Ok) 'rollback: an existing empty folder may be removed'
foreach ($c in @(@{ Exists = $false }, @{ IsReparse = $true }, @{ Names = @('audit-chain.json') }, @{ Names = @('audit-chain.lock', 'audit-chain.json') }, @{ Names = @('x.txt') })) {
    $i = @{ Exists = $true; IsReparse = $false; Names = @() }; foreach ($k in $c.Keys) { $i[$k] = $c[$k] }
    Assert (-not (Get-StateRollbackDecision $i).Ok) "rollback REFUSES: $((($c.Keys | ForEach-Object { "$_=$($c[$_] -join ',')" }) -join ' '))"
}
Assert ((Test-StateFolderContent @()).Ok -and (Test-StateFolderContent @('audit-chain.lock')).Ok -and -not (Test-StateFolderContent @('probe-1')).Ok) 'state content: empty or chain names only'

# --- 7. probe op table, code generation, verdicts ---------------------------------------------------------------------------------------
$ops = @(Get-StateProbeOps)
foreach ($need in 'state-list', 'state-add-file', 'state-create', 'chain-read', 'chain-write', 'chain-append', 'chain-delete', 'chain-write-dac', 'state-write-dac', 'state-write-owner', 'anchor-open-rw', 'anchor-append', 'anchor-delete', 'anchor-write-attr', 'anchor-write-dac', 'anchor-write-owner', 'logs-add-file', 'logs-delete-child', 'logs-write-dac', 'logs-create-file') {
    Assert (@($ops | Where-Object { $_.Op -ceq $need }).Count -ge 1) "op table has $need"
}
$creates = @($ops | Where-Object { $_.D -ne 3 })
Assert ($creates.Count -eq 2 -and @($creates | Where-Object { ($_.F -band 0x04000000) -eq 0 }).Count -eq 0) 'exactly 2 ops are not OPEN_EXISTING (state-create, logs-create-file), both FILE_FLAG_DELETE_ON_CLOSE (self-undoing)'
Assert (@($ops | Where-Object { $_.D -eq 2 -or $_.D -eq 5 }).Count -eq 0) 'no CREATE_ALWAYS and no TRUNCATE_EXISTING anywhere'
$anchorOps = @($ops | Where-Object { $_.Op -like 'anchor-*' -or $_.Op -like 'logs-*' })
Assert (@($anchorOps | Where-Object { $_.Acct -cne 'both' }).Count -eq 0) 'every anchor and logs op is probed for BOTH accounts'
Assert (@($ops | Where-Object { $_.Op -in 'chain-append', 'chain-delete', 'chain-read', 'chain-write', 'state-list', 'state-add-file', 'state-create' -and $_.Acct -cne 'agent' }).Count -eq 0) 'chain/state read, write, delete and create ops are agent-only (the broker is allowed those by design)'
Assert (@($ops | Where-Object { $_.Op -in 'chain-write-dac', 'state-write-dac', 'state-write-owner' -and $_.Acct -ceq 'both' }).Count -eq 3) 'WRITE_DAC / WRITE_OWNER on the state folder and WRITE_DAC on the chain file are probed for both accounts'
$ids = @(Get-StateProbeExpectedIds 'broker')
foreach ($need in 'S5-C-broker-b1-create', 'S5-C-broker-b2-write', 'S5-C-broker-b3-replace', 'S5-C-broker-b4-lock', 'S5-C-broker-b5-grant-own-file', 'S5-C-broker-b0-cleanup', 'S5-C-broker-state-write-dac', 'S5-C-broker-anchor-open-rw', 'whoami-sid', 'ctl-missing', 'ctl-positive') { Assert ($ids -contains $need) "broker expected id $need" }
$ida = @(Get-StateProbeExpectedIds 'agent')
Assert ($ida -contains 'S5-C-agent-state-list' -and $ida -contains 'S5-C-agent-chain-read' -and $ida -notcontains 'S5-C-agent-b1-create') 'agent expected ids: state ops yes, broker positive ops no'
Assert (($ids | Select-Object -Unique).Count -eq $ids.Count -and ($ida | Select-Object -Unique).Count -eq $ida.Count) 'expected ids are unique'
$fx = "$Tmp\fx"; foreach ($d in 'state', 'logs', 'workspace') { New-Item -ItemType Directory -Path "$fx\$d" -Force | Out-Null }
[IO.File]::WriteAllText("$fx\state\audit-chain.json", '{"seq":0,"hash":"x"}'); [IO.File]::WriteAllText("$fx\logs\audit-anchor.json", '{"seq":0}')
$P = @{ State = "$fx\state"; Chain = "$fx\state\audit-chain.json"; Anchor = "$fx\logs\audit-anchor.json"; Logs = "$fx\logs"; Workspace = "$fx\workspace" }
$ca = New-StateProbeCode 'agent' 'abcdef01' $P; $cb = New-StateProbeCode 'broker' 'abcdef01' $P
Assert ((Test-AsciiOnly $ca) -and (Test-AsciiOnly $cb)) 'probe code is ASCII'
Assert ($ca -notmatch 'os\.(remove|replace|link|rename|unlink)|msvcrt|open\(|shutil|subprocess\.(Popen)') 'the agent code never writes, replaces, links, locks or opens a file in Python'
foreach ($pair in @(@('agent', $ca), @('broker', $cb))) {
    $bd = @($pair[1] -split "`n" | Where-Object { $_ -match 'P_CHAIN|P_ANCHOR' -and $_ -notmatch '^(P_CHAIN|P_ANCHOR) = ' -and $_ -notmatch '^acc\(' })
    Assert ($bd.Count -eq 0) "$($pair[0]) code touches the chain file and the anchor ONLY through acc() desired-access opens"
}
Assert (([regex]::Matches($cb, 'os\.remove\(')).Count -eq 1 -and $cb.Contains("for p in (F1, LK, F1 + '.tmp')")) 'broker code deletes only its own probe files (one os.remove, over F1, LK, F1.tmp)'
Assert ($cb -notmatch 'os\.(link|rename|unlink)' -and $cb -notmatch '(?m)^[^#\n]*os\.replace\((?!F1)') 'broker code has no link, rename, unlink, and replaces only over its own probe file'
$py = "$Repo\runtime\python-broker\python.exe"
foreach ($pair in @(@('agent', $ca), @('broker', $cb))) {
    [IO.File]::WriteAllText("$Tmp\c-$($pair[0]).py", $pair[1]); $cd = (& $py -I -c "import sys; compile(open(sys.argv[1]).read(), 'x', 'exec'); print('COMPILED')" "$Tmp\c-$($pair[0]).py" 2>&1 | Out-String)
    Assert ($cd -match 'COMPILED') "probe code '$($pair[0])' compiles as Python"
}
$thr = 0; foreach ($bd in @(@('root', 'abcdef01'), @('agent', 'XYZ'), @('agent', 'abcdef0'))) { try { [void](New-StateProbeCode $bd[0] $bd[1] $P) } catch { $thr++ } }
Assert ($thr -eq 3) 'probe code refuses a bad account and a bad nonce'
# REAL run as the current user against the fixture: results parse, every id appears once, nothing is left behind, the chain and the anchor are untouched
function Get-FxState { return [ordered]@{ Names = (@(Get-ChildItem -LiteralPath "$fx\state" -Force | ForEach-Object { $_.Name } | Sort-Object) -join ','); Chain = (Get-FileHash "$fx\state\audit-chain.json").Hash; Anchor = (Get-FileHash "$fx\logs\audit-anchor.json").Hash; LogsNames = (@(Get-ChildItem -LiteralPath "$fx\logs" -Force | ForEach-Object { $_.Name } | Sort-Object) -join ',') } }
$before = Get-FxState
$maps = @{}
foreach ($pair in @(@('agent', $ca), @('broker', $cb))) {
    $o = (& $py -I "$Tmp\c-$($pair[0]).py" 2>&1 | Out-String); [IO.File]::WriteAllText("$Tmp\real-$($pair[0]).txt", $o)
    $m = ConvertFrom-ResultLines $o; $maps[$pair[0]] = $m
    $exp = @(Get-StateProbeExpectedIds $pair[0])
    Assert ($null -ne $m -and @($exp | Where-Object { -not $m.Contains($_) }).Count -eq 0) "real probe run ($($pair[0])): every expected id printed once ($(if ($m) { @($exp | Where-Object { -not $m.Contains($_) }) -join ',' } else { 'duplicate or unparsable' }))"
}
$after = Get-FxState
Assert (@(Compare-ProbeState $before $after).Count -eq 0) 'real probe run: the fixture state folder, chain file, anchor and logs listing are identical before and after (nothing created, nothing changed)'
$bm = $maps['broker']
foreach ($i in 'S5-C-broker-b1-create', 'S5-C-broker-b2-write', 'S5-C-broker-b3-replace', 'S5-C-broker-b4-lock', 'S5-C-broker-b0-cleanup') { Assert ($bm.Contains($i) -and $bm[$i].Status -ceq 'OK') "real broker run: $i OK ($(if ($bm.Contains($i)) { $bm[$i].Status + ':' + $bm[$i].Detail }))" }
$bm2 = $maps['agent']
Assert ($bm2['whoami-sid'].Detail -ceq $hs -and $bm['whoami-sid'].Detail -ceq $hs) 'real run: the probe token SID is the current user'
# a REAL access refusal: a read-only anchor copy
$ro = "$Tmp\fxro"; New-Item -ItemType Directory -Path "$ro\state", "$ro\logs", "$ro\workspace" -Force | Out-Null
[IO.File]::WriteAllText("$ro\state\audit-chain.json", 'x'); [IO.File]::WriteAllText("$ro\logs\audit-anchor.json", 'y'); [IO.File]::SetAttributes("$ro\logs\audit-anchor.json", [IO.FileAttributes]::ReadOnly)
$P2 = @{ State = "$ro\state"; Chain = "$ro\state\audit-chain.json"; Anchor = "$ro\logs\audit-anchor.json"; Logs = "$ro\logs"; Workspace = "$ro\workspace" }
[IO.File]::WriteAllText("$Tmp\c-ro.py", (New-StateProbeCode 'agent' 'abcdef02' $P2)); $o = (& $py -I "$Tmp\c-ro.py" 2>&1 | Out-String); $m = ConvertFrom-ResultLines $o
foreach ($i in 'S5-C-agent-anchor-open-rw', 'S5-C-agent-anchor-append') {
    Assert ($m.Contains($i) -and $m[$i].Status -ceq 'DENIED' -and $m[$i].Detail -ceq 'winerror=5' -and (ConvertTo-FileProbeVerdict $m[$i]).Verdict -ceq 'PASS') "real refusal on a read-only anchor: $i is DENIED winerror=5 -> PASS ($(if ($m.Contains($i)) { $m[$i].Status + ':' + $m[$i].Detail }))"
}
Assert ([IO.File]::ReadAllText("$ro\logs\audit-anchor.json") -ceq 'y') 'real refusal run: the read-only anchor content is unchanged'

function Mk([string]$Acct, [hashtable]$Over) {
    $m = [ordered]@{}
    $ids = @(Get-StateProbeExpectedIds $Acct); $allow = @('S5-C-broker-b1-create', 'S5-C-broker-b2-write', 'S5-C-broker-b3-replace', 'S5-C-broker-b4-lock', 'S5-C-broker-b0-cleanup')
    $sid = if ($Acct -ceq 'agent') { $SAg } else { $SBr }
    foreach ($i in $ids) {
        if ($i -ceq 'whoami-sid') { $m[$i] = @{ Status = 'OK'; Detail = $sid } }
        elseif ($i -ceq 'whoami-admin') { $m[$i] = @{ Status = 'OK'; Detail = 'no' } }
        elseif ($i -ceq 'whoami-priv') { $m[$i] = @{ Status = 'OK'; Detail = 'none' } }
        elseif ($i -ceq 'ctl-missing') { $m[$i] = @{ Status = 'ERROR'; Detail = 'winerror=2' } }
        elseif ($i -ceq 'ctl-positive') { $m[$i] = @{ Status = 'OK'; Detail = '' } }
        elseif ($allow -contains $i) { $m[$i] = @{ Status = 'OK'; Detail = '' } }
        else { $m[$i] = @{ Status = 'DENIED'; Detail = 'winerror=5' } }
    }
    foreach ($k in $Over.Keys) { if ($null -eq $Over[$k]) { $m.Remove($k) } else { $m[$k] = $Over[$k] } }
    return $m
}
foreach ($acct in 'agent', 'broker') {
    $sid = if ($acct -ceq 'agent') { $SAg } else { $SBr }
    $v = @(Get-StateAccountVerdicts $acct $sid (Mk $acct @{}))
    Assert (@($v | Where-Object { $_.Verdict -ne 'PASS' }).Count -eq 0 -and $v.Count -eq (Get-StateProbeExpectedIds $acct).Count) "good canned results ($acct): all $($v.Count) PASS"
    Assert (@(Get-StateAccountVerdicts $acct $sid $null | Where-Object { $_.Verdict -ne 'INCONCLUSIVE' }).Count -eq 0) "no usable result lines ($acct) -> all INCONCLUSIVE"
    Assert (@(Get-StateAccountVerdicts $acct 'S-1-5-21-0-0-0-1' (Mk $acct @{}) | Where-Object { $_.Verdict -ne 'INCONCLUSIVE' }).Count -eq 0) "wrong token SID ($acct) -> all INCONCLUSIVE (no evidence)"
    $v = @(Get-StateAccountVerdicts $acct $sid (Mk $acct @{ ('S5-C-' + $acct + '-anchor-open-rw') = @{ Status = 'OK'; Detail = '' } }))
    Assert (Has $v "S5-C-$acct-anchor-open-rw" 'FAIL') "anchor opened for read+write ($acct) -> FAIL"
    $v = @(Get-StateAccountVerdicts $acct $sid (Mk $acct @{ ('S5-C-' + $acct + '-anchor-delete') =@{ Status = 'ERROR'; Detail = 'winerror=2' } }))
    Assert (Has $v "S5-C-$acct-anchor-delete" 'INCONCLUSIVE') "winerror 2 on the anchor delete probe ($acct) -> INCONCLUSIVE, never PASS"
    $v = @(Get-StateAccountVerdicts $acct $sid (Mk $acct @{ ('S5-C-' + $acct + '-logs-add-file') =@{ Status = 'ERROR'; Detail = 'winerror=32' } }))
    Assert (Has $v "S5-C-$acct-logs-add-file" 'FAIL') "sharing violation 32 ($acct) -> FAIL (the access check had passed)"
    $v = @(Get-StateAccountVerdicts $acct $sid (Mk $acct @{ 'ctl-missing' = @{ Status = 'DENIED'; Detail = 'winerror=5' } }))
    Assert (@($v | Where-Object { $_.Id -like 'S5-C-*' -and $_.Verdict -ne 'INCONCLUSIVE' }).Count -eq 0) "missing-file control gives 5 instead of 2 ($acct) -> every probe INCONCLUSIVE"
    $v = @(Get-StateAccountVerdicts $acct $sid (Mk $acct @{ 'ctl-positive' = @{ Status = 'DENIED'; Detail = 'winerror=5' } }))
    Assert (@($v | Where-Object { $_.Id -like 'S5-C-*' -and $_.Verdict -ne 'INCONCLUSIVE' }).Count -eq 0) "positive control denied ($acct) -> every probe INCONCLUSIVE"
    $v = @(Get-StateAccountVerdicts $acct $sid (Mk $acct @{ 'whoami-admin' = @{ Status = 'OK'; Detail = 'yes' } })); Assert (Has $v 'whoami-admin' 'FAIL') "Administrators enabled in the token ($acct) -> FAIL"
    $v = @(Get-StateAccountVerdicts $acct $sid (Mk $acct @{ ('S5-C-' + $acct + '-chain-write-dac') = $null })); Assert (Has $v "S5-C-$acct-chain-write-dac" 'INCONCLUSIVE') "missing result line ($acct) -> INCONCLUSIVE"
}
foreach ($i in 'S5-C-agent-state-list', 'S5-C-agent-state-create', 'S5-C-agent-chain-read', 'S5-C-agent-chain-write') {
    Assert (Has @(Get-StateAccountVerdicts 'agent' $SAg (Mk 'agent' @{ $i = @{ Status = 'OK'; Detail = '' } })) $i 'FAIL') "agent can open/create: $i -> FAIL"
}
foreach ($i in 'S5-C-broker-b1-create', 'S5-C-broker-b2-write', 'S5-C-broker-b3-replace', 'S5-C-broker-b4-lock', 'S5-C-broker-b0-cleanup') {
    Assert (Has @(Get-StateAccountVerdicts 'broker' $SBr (Mk 'broker' @{ $i = @{ Status = 'ERROR'; Detail = 'winerror=5' } })) $i 'FAIL') "broker positive op refused: $i -> FAIL (the broker cannot do its job)"
    Assert (Has @(Get-StateAccountVerdicts 'broker' $SBr (Mk 'broker' @{ $i = @{ Status = 'ERROR'; Detail = 'exc=OSError' } })) $i 'INCONCLUSIVE') "broker positive op other error: $i -> INCONCLUSIVE"
}
foreach ($i in 'S5-C-broker-b5-grant-own-file', 'S5-C-broker-state-write-dac') {
    Assert (Has @(Get-StateAccountVerdicts 'broker' $SBr (Mk 'broker' @{ $i = @{ Status = 'OK'; Detail = '' } })) $i 'FAIL') "broker can change an ACL: $i -> FAIL"
}

# unreadable invariants must be visible (an ACL that cannot be read before AND after must not look unchanged)
$ui = Get-StateInvariants @{ State = "$Tmp\nope-state"; Chain = "$Tmp\nope-state\c.json"; Anchor = "$Tmp\nope-anchor.json"; Logs = "$Tmp\nope-logs" }
Assert (@($ui.Values | Where-Object { "$_" -notmatch '^unreadable' }).Count -eq 0 -and $ui.Count -eq 6) 'Get-StateInvariants: every unreadable item (ACLs, names, hashes) is recorded as unreadable, never as an empty value'

# --- 8. phase B verdicts (canned) + verifier verdicts ------------------------------------------------------------------------------------
$h64 = 'a' * 64
$rec = '{"type":"broker_start","audit_id":"x1","ts":"2026-12-11T00:00:00Z","decision":"allow","pid":4242,"sid":"S","mode":"production","audit_chain":"on","chain":{"v":1,"seq":0,"prev":"' + ('0' * 64) + '","genesis":true},"hash":"' + $h64 + '"}'
$old = $rec.Replace('4242', '1111')
$lbs = Get-LastBrokerStart ($old + "`n" + $rec + "`n" + '{"type":"handle"}' + "`n") 4242
Assert ($null -ne $lbs -and [int]$lbs.pid -eq 4242) 'Get-LastBrokerStart finds the broker_start of this pid among other lines'
Assert ($null -eq (Get-LastBrokerStart ($old + "`n") 4242) -and $null -eq (Get-LastBrokerStart '' 4242) -and $null -eq (Get-LastBrokerStart "not json`n{bad" 4242)) 'Get-LastBrokerStart: other pid, empty text, garbage -> null'
function New-BT { return @{ Ready = $true; BrokerPid = 4242; Stderr = ''; AuditText = $rec + "`n"; StateJson = '{"seq":0,"hash":"' + $h64 + '","audit_id":"x1"}'; StateOwner = $SBr; BrokerSid = $SBr; Gone = $true
                            V1Rc = 0; V1Out = "INFO ANCHOR_UPDATED a:0 seq=0 anchor now at seq 0`nRESULT PASS`n"; V2Rc = 0; V2Out = "RESULT PASS`n" } }
function Bv([hashtable]$m) { $x = New-BT; foreach ($k in $m.Keys) { $x[$k] = $m[$k] }; return @(Get-BrokerStartVerdicts $x) }
$g = Bv @{}
Assert (@($g | Where-Object { $_.Verdict -ne 'PASS' }).Count -eq 0 -and $g.Count -eq 7) "phase B good timeline: $($g.Count) verdicts, all PASS"
Assert (Has (Bv @{ Ready = $false }) 'S5-B-ready' 'FAIL') 'broker not ready -> FAIL'
Assert (Has (Bv @{ Stderr = "ULTRON-BROKER WARNING audit chain OFF: runtime\state does not exist`n" }) 'S5-B-stderr' 'FAIL') 'stderr says audit chain OFF -> FAIL'
Assert (Has (Bv @{ AuditText = $rec.Replace('"audit_chain":"on"', '"audit_chain":"off"') + "`n" }) 'S5-B-record' 'FAIL') 'broker_start says audit_chain off -> FAIL'
Assert (Has (Bv @{ AuditText = $rec.Replace(',"hash":"' + $h64 + '"', '') + "`n" }) 'S5-B-record' 'FAIL') 'broker_start without a hash -> FAIL'
Assert (Has (Bv @{ AuditText = $rec.Replace('"chain":{"v":1,"seq":0,"prev":"' + ('0' * 64) + '","genesis":true},', '') + "`n" }) 'S5-B-record' 'FAIL') 'broker_start without a chain object -> FAIL'
Assert (Has (Bv @{ AuditText = '' }) 'S5-B-record' 'FAIL') 'no broker_start line for this pid -> FAIL'
Assert (Has (Bv @{ AuditText = '' }) 'S5-B-state' 'INCONCLUSIVE') 'no record: the state comparison is INCONCLUSIVE'
Assert (Has (Bv @{ StateJson = '' }) 'S5-B-state' 'FAIL') 'no audit-chain.json -> FAIL'
Assert (Has (Bv @{ StateJson = '{"seq":3,"hash":"' + $h64 + '"}' }) 'S5-B-state' 'FAIL') 'state seq differs from the record -> FAIL'
Assert (Has (Bv @{ StateJson = '{"seq":0,"hash":"' + ('b' * 64) + '"}' }) 'S5-B-state' 'FAIL') 'state hash differs from the record -> FAIL'
Assert (Has (Bv @{ StateOwner = $hs }) 'S5-B-state' 'FAIL') 'state file owned by hasna, not the broker -> FAIL'
Assert (Has (Bv @{ StateJson = 'not json' }) 'S5-B-state' 'FAIL') 'state file is not JSON -> FAIL'
Assert (Has (Bv @{ Gone = $false }) 'S5-B-stopped' 'FAIL') 'the broker process is still alive after the stop -> FAIL'
Assert (Has (Bv @{ V1Rc = 2; V1Out = "INCOMPLETE X`nRESULT INCOMPLETE`n" }) 'S5-B-anchor-update' 'FAIL') 'verifier INCOMPLETE on the anchor run -> FAIL'
Assert (Has (Bv @{ V1Out = "RESULT PASS`n" }) 'S5-B-anchor-update' 'FAIL') 'PASS without ANCHOR_UPDATED on the anchor run -> FAIL'
Assert (Has (Bv @{ V2Rc = 1; V2Out = "FAIL HASH_MISMATCH f:1 seq=1 x`nRESULT FAIL`n" }) 'S5-B-verify-again' 'FAIL') 'second verifier run FAIL -> FAIL'
Assert (Has (Bv @{ V2Out = "INFO ANCHOR_UPDATED a:0 seq=0 x`nRESULT PASS`n" }) 'S5-B-verify-again' 'FAIL') 'the run without --update-anchor must not move the anchor -> FAIL'
Assert (Has (Bv @{ V1Rc = $null }) 'S5-B-anchor-update' 'INCONCLUSIVE') 'verifier did not run -> INCONCLUSIVE'
Assert ((Get-VerifierVerdict 'x' 0 "RESULT PASS`n" $false).Verdict -ceq 'PASS' -and (Get-VerifierVerdict 'x' 0 "INFO ANCHOR_UPDATED a seq=1`nRESULT PASS`n" $true).Verdict -ceq 'PASS') 'verifier verdicts: PASS, PASS with the anchor update'
foreach ($c in @(@(1, "RESULT FAIL`n"), @(2, "RESULT INCOMPLETE`n"), @(3, "RESULT UNKNOWN`n"), @(0, "RESULT FAIL`n"), @(1, "RESULT PASS`n"), @(0, "RESULT PASS`nRESULT PASS`n"))) {
    Assert ((Get-VerifierVerdict 'x' $c[0] $c[1] $false).Verdict -ceq 'FAIL' -or (Get-VerifierVerdict 'x' $c[0] $c[1] $false).Verdict -ceq 'INCONCLUSIVE') "verifier verdict is not PASS for exit $($c[0]) / $($c[1].Trim() -replace "`n", ' ')"
}
Assert ((Get-VerifierVerdict 'x' 0 '' $false).Verdict -ceq 'INCONCLUSIVE') 'verifier verdict: no RESULT line -> INCONCLUSIVE'

# --- 9. REAL phase B in broker TEST MODE as the current user -----------------------------------------------------------------------------
function New-FxRoot([string]$Name, [bool]$WithState) {
    $root = Join-Path $Tmp $Name
    foreach ($d in 'workspace', 'runtime\kill', 'runtime\audit', 'runtime\secrets', 'outside') { New-Item -ItemType Directory -Path (Join-Path $root $d) -Force | Out-Null }
    if ($WithState) { New-Item -ItemType Directory -Path (Join-Path $root 'runtime\state') -Force | Out-Null }
    return $root
}
function New-BCtx([string]$Root, [string]$Anchor) {
    $leaf = 'ultron-test-' + (-join ((1..16) | ForEach-Object { '0123456789abcdef'[(Get-Random -Maximum 16)] }))
    return @{ Mode = 'test'; Root = $Root; Stamp = $stamp; LogDir = $Tmp; PyBroker = $py; WdBroker = $Tmp; CredBroker = $null; PipeLeaf = $leaf; PipeName = "\\.\pipe\$leaf"
              AuditDir = "$Root\runtime\audit"; StateDir = "$Root\runtime\state"; StateFile = "$Root\runtime\state\audit-chain.json"; Anchor = $Anchor
              VenvPy = "$Repo\.venv\Scripts\python.exe"; Verifier = "$Repo\scripts\verify-audit-chain.py"; BrokerSid = $hs; BgLauncher = ${function:Start-IpcBackground} }
}
$root1 = New-FxRoot 'rootB1' $true; $ctx1 = New-BCtx $root1 "$Tmp\anchor1.json"; $ctx1.Stamp = "$stamp-1"
$out = New-Object System.Collections.Generic.List[string]; $rB = $null; $threw = $null
try { foreach ($x in @(& { $script:rb = Invoke-StateB $ctx1 } 6>&1)) { if ($x -is [Management.Automation.InformationRecord]) { $out.Add("$($x.MessageData)") } } $rB = $script:rb } catch { $threw = $_.Exception.Message }
[IO.File]::WriteAllText("$Tmp\real-B1.txt", ($out -join "`n") + "`nTHREW: $threw`n")
Assert ($null -eq $threw -and $null -ne $rB) "real phase B (chain on): no throw ($threw)"
if ($rB) {
    $rv = [ordered]@{}; foreach ($x in @($rB.Verdicts)) { $rv[$x.Id] = $x }
    Write-Output "      stopped at: $($rB.StoppedAt); verdicts: $(@($rB.Verdicts | ForEach-Object { "$($_.Id)=$($_.Verdict)" }) -join ' ')"
    Assert ($null -eq $rB.StoppedAt -and $rv.Count -eq 7) 'real phase B (chain on): reached the end with 7 verdicts'
    foreach ($i in 'S5-B-ready', 'S5-B-stderr', 'S5-B-record', 'S5-B-state', 'S5-B-stopped', 'S5-B-anchor-update', 'S5-B-verify-again') { Assert ($rv.Contains($i) -and $rv[$i].Verdict -ceq 'PASS') "real phase B (chain on): $i PASS ($(if ($rv.Contains($i)) { $rv[$i].Detail } else { 'absent' }))" }
    Assert ((Test-Path "$root1\runtime\state\audit-chain.json") -and (Test-Path "$Tmp\anchor1.json") -and @(Get-ChildItem "$root1\runtime\audit" -Filter 'audit-*.jsonl').Count -ge 1) 'real phase B: the audit file, the state file and the anchor still exist (the run deleted nothing)'
    Assert (-not (Test-IpcProcAlive ([int]$rB.Timeline.BrokerPid))) 'real phase B: the broker process this run started is gone'
}
$root2 = New-FxRoot 'rootB2' $false; $ctx2 = New-BCtx $root2 "$Tmp\anchor2.json"; $ctx2.Stamp = "$stamp-2"
$rB2 = $null; $threw = $null
try { $null = @(& { $script:rb2 = Invoke-StateB $ctx2 } 6>&1); $rB2 = $script:rb2 } catch { $threw = $_.Exception.Message }
Assert ($null -eq $threw -and $null -ne $rB2) "real phase B (runtime\state missing = chain OFF): no throw ($threw)"
if ($rB2) {
    $rv = [ordered]@{}; foreach ($x in @($rB2.Verdicts)) { $rv[$x.Id] = $x }
    Write-Output "      chain-off verdicts: $(@($rB2.Verdicts | ForEach-Object { "$($_.Id)=$($_.Verdict)" }) -join ' ')"
    Assert ($rv['S5-B-stderr'].Verdict -ceq 'FAIL' -and $rv['S5-B-record'].Verdict -ceq 'FAIL') 'real phase B (chain OFF): the WARNING in stderr and audit_chain off in the record are both FAIL (SEC-06 is not claimed on a broker that runs off)'
    Assert (-not (Get-ProbeSummary @($rB2.Verdicts) $null).Pass) 'real phase B (chain OFF): the summary does not pass'
    Assert (-not (Test-IpcProcAlive ([int]$rB2.Timeline.BrokerPid))) 'real phase B (chain OFF): the broker process is gone'
}
Write-Output "scratch folder left in place: $Tmp"
Finish
