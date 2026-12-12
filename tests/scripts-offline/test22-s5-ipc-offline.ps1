# Offline tests for the S5.5 owner-run scripts (design: docs\architecture\broker-s55-design-v1.md):
#   scripts\s5-sidfile.ps1, scripts\s5-sidfile-rollback.ps1, scripts\s5-ipc-verify.ps1, scripts\s5-ipc-owner-kill.ps1,
#   tests\ipc\g0_cases.json.
# No elevation, no ULTRON account, no password, no ACL change, nothing outside D:\ULTRON. Pure functions are loaded via the
# AST. Section 7 runs the REAL verify flow as the current user (hasna) WITHOUT -Credential in broker TEST MODE on a throw-away
# pipe \\.\pipe\ultron-test-<16 hex> and a throw-away root .pytest_tmp\s55-<stamp>\ (git-ignored, left in place): a logic check
# and negative control, never S5.5 evidence. Run unelevated:
#   powershell -NoProfile -ExecutionPolicy Bypass -File D:\ULTRON\tests\scripts-offline\test22-s5-ipc-offline.ps1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$Repo = 'D:\ULTRON'
$script:ok = 0; $script:bad = 0
function Assert([bool]$Cond, [string]$Name) {
    if ($Cond) { $script:ok++; Write-Output "OK    $Name" } else { $script:bad++; Write-Output "FAIL  $Name" }
}
function Finish { Write-Output ''; Write-Output "test22: $($script:ok) OK, $($script:bad) FAIL"; if ($script:bad -gt 0) { exit 1 }; exit 0 }

# --- 0. the artifacts exist -------------------------------------------------------------------------------------------------
$paths = @{ sid = "$Repo\scripts\s5-sidfile.ps1"; rb = "$Repo\scripts\s5-sidfile-rollback.ps1"; ipc = "$Repo\scripts\s5-ipc-verify.ps1"
            kill = "$Repo\scripts\s5-ipc-owner-kill.ps1"; cases = "$Repo\tests\ipc\g0_cases.json" }
$missing = 0
foreach ($k in $paths.Keys) { $e = Test-Path -LiteralPath $paths[$k]; if (-not $e) { $missing++ }; Assert $e "exists: $($paths[$k])" }
if ($missing -gt 0) { Finish }

# --- 1. parse, ASCII, forbidden constructs (AST scan) ---------------------------------------------------------------------
function Get-Parsed([string]$Path) {
    $tok = $null; $err = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tok, [ref]$err)
    $fn = @{}; foreach ($d in $ast.FindAll({ $args[0] -is [Management.Automation.Language.FunctionDefinitionAst] }, $true)) { $fn[$d.Name] = $d.Extent.Text }
    return @{ Errors = $err.Count; Fn = $fn; Ast = $ast }
}
$P = @{}
foreach ($k in 'sid', 'rb', 'ipc', 'kill') {
    $P[$k] = Get-Parsed $paths[$k]
    $raw = [IO.File]::ReadAllText($paths[$k])
    Assert ($P[$k].Errors -eq 0) "parse $k : $($P[$k].Errors) errors"
    Assert ($raw -cmatch '^[\x00-\x7F]*$' -and $raw -notmatch "`r") "$k : ASCII only, LF line endings"
    $badCmd = @($P[$k].Ast.FindAll({ $args[0] -is [Management.Automation.Language.CommandAst] }, $true) | Where-Object { $n = $_.GetCommandName(); $n -and $n -match '^(cmd|cmd\.exe|Invoke-Expression|iex|ConvertFrom-SecureString|Export-Clixml)$' })
    Assert ($badCmd.Count -eq 0) "$k : no cmd, Invoke-Expression, ConvertFrom-SecureString, Export-Clixml command"
    Assert ($raw -notmatch '(?i)-AsPlainText|shell\s*=\s*True|\.bat\b|\.cmd\b|GetNetworkCredential|\.Password\b|ConvertTo-SecureString') "$k : no -AsPlainText, shell=True, .bat/.cmd, password handling"
    Assert ($raw -notmatch '(?i)ConvertFrom-SecureString') "$k : never converts a SecureString"
}
$sid = $P.sid.Fn; $rb = $P.rb.Fn; $ipc = $P.ipc.Fn; $kl = $P.kill.Fn
$s4 = Get-Parsed "$Repo\scripts\s4-verify.ps1"; $hs = Get-Parsed "$Repo\scripts\s5-harden-spike.ps1"
$rawIpc = [IO.File]::ReadAllText($paths.ipc); $rawSid = [IO.File]::ReadAllText($paths.sid); $rawRb = [IO.File]::ReadAllText($paths.rb); $rawKill = [IO.File]::ReadAllText($paths.kill)
foreach ($k in 'sid', 'rb', 'ipc', 'kill') {
    $r = [IO.File]::ReadAllText($paths[$k])
    if ($k -ne 'kill') { Assert ($r.Contains('#Requires -Version 5.1') -and $r.Contains('#Requires -PSEdition Desktop') -and $r.Contains('Set-StrictMode -Version Latest') -and $r.Contains("`$ErrorActionPreference = 'Stop'")) "$k : #Requires, StrictMode, EAP Stop" }
    if ($k -ne 'kill') { Assert $r.Contains('Start-Transcript') "$k : transcript present" }
}
Assert ($rawIpc.Contains("-cne 'YES'") -and $rawSid.Contains("-cne 'YES'") -and $rawRb.Contains("-cne 'YES'")) 'owner scripts: YES gate in sidfile, rollback, ipc-verify'
Assert ($rawIpc.Contains("Get-Credential -UserName `"`$env:COMPUTERNAME\ultron-agent`"") -and $rawIpc.Contains("Get-Credential -UserName `"`$env:COMPUTERNAME\ultron-broker`"")) 'ipc-verify: passwords only via Get-Credential (agent, broker)'
Assert ($rawSid -notmatch 'Get-Credential' -and $rawRb -notmatch 'Get-Credential' -and $rawKill -notmatch 'Get-Credential') 'sidfile, rollback, companion never ask for a password'
# guards come before any prompt (structure)
foreach ($k in 'sid', 'rb', 'ipc') {
    $r = [IO.File]::ReadAllText($paths[$k]); $main = $r.Substring($r.LastIndexOf('# ---- main'))
    $iG = $main.IndexOf('IsInRole'); $iY = $main.IndexOf("-cne 'YES'"); $iC = $main.IndexOf('Get-Credential')
    Assert ($iG -ge 0 -and $iY -gt $iG -and ($iC -lt 0 -or $iC -gt $iY)) "$k : main: elevation guard before the YES prompt before any Get-Credential"
}
Assert ($rawKill.Contains('IsInRole') -and $rawKill -match "(?s)IsInRole.{0,200}(Stop-Script|throw|exit)") 'companion: refuses to run elevated'
Assert ($rawKill -notmatch '(?i)runtime\\audit|runtime\\secrets|\.Kill\(\)|Stop-Process') 'companion: no audit/secrets path, no Stop-Process/.Kill() (OpenProcess + TerminateProcess on the recorded PID only)'

# --- 2. shared blocks are identical copies ----------------------------------------------------------------------------------
$shared = 'Get-SdSummary', 'Test-SameDacl', 'Test-AuditAclSddl', 'Test-SecretsAclSddl', 'Test-SecretFileSddl', 'ConvertFrom-ResultLines', 'Test-DeniedResult', 'ConvertTo-PyStr', 'Get-PyPrelude'
$launch = 'Get-LaunchCommandLine', 'Test-LaunchLength', 'Test-AsciiOnly', 'Write-PyStdinFile', 'Invoke-S4StartProcess'
foreach ($n in $shared + $launch) { Assert ($ipc.ContainsKey($n) -and [string]::Equals($ipc[$n], $s4.Fn[$n], [StringComparison]::Ordinal)) "ipc-verify: copy identical to s4-verify: $n" }
foreach ($n in 'Get-SdSummary') { Assert ($sid.ContainsKey($n) -and [string]::Equals($sid[$n], $s4.Fn[$n], [StringComparison]::Ordinal)) "sidfile: copy identical to s4-verify: $n" }
foreach ($n in 'Get-SdSummary') { Assert ($rb.ContainsKey($n) -and [string]::Equals($rb[$n], $s4.Fn[$n], [StringComparison]::Ordinal)) "rollback: copy identical to s4-verify: $n" }
$blk = '(?s)# ==== S4 shared pure functions.*?# ==== end of S4 shared pure functions[^\r\n]*'
$m1 = [regex]::Matches($rawIpc, $blk); $m2 = [regex]::Matches([IO.File]::ReadAllText("$Repo\scripts\s4-verify.ps1"), $blk)
Assert ($m1.Count -eq 1 -and $m2.Count -eq 1 -and [string]::Equals($m1[0].Value, $m2[0].Value, [StringComparison]::Ordinal)) 'ipc-verify: S4 shared block byte-identical to s4-verify (markers included)'
foreach ($n in 'Get-SpikePrelude', 'Get-HardenPrelude') {
    $src = if ($n -eq 'Get-HardenPrelude') { $hs.Fn[$n] } else { (Get-Parsed "$Repo\scripts\s5-pipe-spike.ps1").Fn[$n] }
    Assert ($ipc.ContainsKey($n) -and [string]::Equals($ipc[$n], $src, [StringComparison]::Ordinal)) "ipc-verify: $n identical to the spike script"
}
$rawHs = [IO.File]::ReadAllText("$Repo\scripts\s5-harden-spike.ps1")
$hb = [regex]::Match($rawHs, '(?s)def mk_proc\(mask\):.*?res\(''tok_impersonate'', mk_token\(0x0004\)\)')
Assert ($hb.Success -and $rawIpc.Contains($hb.Value)) 'ipc-verify: the harden case block (mk_proc ... tok_impersonate) is identical to s5-harden-spike.ps1'
$pc = [IO.File]::ReadAllText("$Repo\tests\security\pipe_client.py").Replace("`r`n", "`n")
$pcBody = $pc.Substring($pc.IndexOf('import ctypes'))
Assert ($rawIpc.Replace("`r`n", "`n").Contains($pcBody.TrimEnd())) 'ipc-verify: embedded pipe client functions identical to tests\security\pipe_client.py (from "import ctypes")'

foreach ($n in $sid.Keys) { . ([scriptblock]::Create($sid[$n])) }
foreach ($n in $rb.Keys) { if (-not $sid.ContainsKey($n)) { . ([scriptblock]::Create($rb[$n])) } }
foreach ($n in $ipc.Keys) { . ([scriptblock]::Create($ipc[$n])) }
foreach ($n in $kl.Keys) { if (-not $ipc.ContainsKey($n)) { . ([scriptblock]::Create($kl[$n])) } }
function Write-Action([string]$Text) { Write-Host "ACTION: $Text" }
function Write-Check([string]$Text) { Write-Host "CHECK:  $Text" }
function Stop-Script([string]$Text) { throw "STOPPED: $Text" }
$A = 'S-1-5-21-111-222-333-1002'; $B = 'S-1-5-21-111-222-333-1003'; $O = 'S-1-5-21-111-222-333-1001'

# --- 3. SID file: builder accepted by the broker's own parser; ACL guards -------------------------------------------------
$venv = "$Repo\.venv\Scripts\python.exe"; $py = "$Repo\runtime\python-broker\python.exe"
$tmp = Join-Path $Repo ".pytest_tmp\s55-offline-$(Get-Date -Format 'yyyyMMdd-HHmmss')"; New-Item -ItemType Directory -Path $tmp | Out-Null
function Test-PythonParse([string]$Text) {
    $f = Join-Path $tmp ("sid-" + [guid]::NewGuid().ToString('N') + '.bin'); [IO.File]::WriteAllBytes($f, [Text.Encoding]::UTF8.GetBytes($Text))
    $code = "import sys; sys.path.insert(0, r'$Repo\src')`nfrom ultron.broker_service import parse_sid_file, StartupError`ntext = open(sys.argv[1], 'rb').read().decode('utf-8')`ntry:`n    parse_sid_file(text); print('ACCEPT')`nexcept StartupError as e:`n    print('REJECT')`n"
    $cf = Join-Path $tmp 'parse.py'; [IO.File]::WriteAllText($cf, $code, (New-Object Text.UTF8Encoding($false)))
    return ((& $venv -I $cf $f 2>&1 | ForEach-Object { "$_" }) -join '')
}
$good = New-SidFileText $B $A $O
Assert ($good -ceq "broker=$B`nagent=$A`nowner=$O`n") 'sidfile text: three LF lines broker, agent, owner'
Assert ((Test-SidFileText $good).Ok -and (Test-PythonParse $good) -ceq 'ACCEPT') 'sidfile text: accepted by Test-SidFileText and by the broker parse_sid_file (.venv)'
foreach ($c in @(@('BOM', (([string][char]0xFEFF) + $good)), @('4th line', ($good + "extra=$O`n")), @('duplicate key', "broker=$B`nbroker=$A`nowner=$O`n"), @('same SID twice', "broker=$B`nagent=$B`nowner=$O`n"),
                  @('other machine', "broker=$B`nagent=S-1-5-21-9-9-9-1002`nowner=$O`n"), @('blank line', "broker=$B`n`nagent=$A`nowner=$O`n"), @('space', "broker=$B`nagent= $A`nowner=$O`n"),
                  @('missing key', "broker=$B`nagent=$A`n"), @('non-ASCII', ($good + [string][char]0xE9)))) {
    Assert ((-not (Test-SidFileText $c[1]).Ok) -and (Test-PythonParse $c[1]) -ceq 'REJECT') "sidfile text: $($c[0]) rejected by both parsers"
}
foreach ($bs in @(@('', $A, $O), @($B, 'S-1-1-0', $O), @($B, $A, "$O)(A;;GA;;;WD"), @($B, $B, $O))) { $t = $false; try { [void](New-SidFileText $bs[0] $bs[1] $bs[2]) } catch { $t = $true }; Assert $t "sidfile text: builder refuses '$($bs -join ' / ')'" }
$fs = New-SidFileSddl $O $B; $ds = New-ConfigDirSddl $O $B
Assert ($fs -ceq "O:${O}D:P(A;;FA;;;$O)(A;;FA;;;SY)(A;;FR;;;$B)") 'file SDDL: owner hasna, protected, hasna FA, SYSTEM FA, broker FR'
Assert ($ds -ceq "O:${O}D:P(A;;FA;;;$O)(A;;FA;;;SY)(A;;0x1200a9;;;$B)") 'folder SDDL: owner hasna, protected, hasna FA, SYSTEM FA, broker 0x1200a9'
Assert ((Test-SidFileAcl $fs $O $A $B).Ok -and (Test-ConfigDirAcl $ds $O $A $B).Ok) 'ACL guards accept the exact SDDLs'
$variants = [ordered]@{
    'extra agent ACE'     = "O:${O}D:P(A;;FA;;;$O)(A;;FA;;;SY)(A;;FR;;;$B)(A;;FR;;;$A)"
    'agent write ACE'     = "O:${O}D:P(A;;FA;;;$O)(A;;FA;;;SY)(A;;FR;;;$B)(A;;FW;;;$A)"
    'Users ACE'           = "O:${O}D:P(A;;FA;;;$O)(A;;FA;;;SY)(A;;FR;;;$B)(A;;FR;;;BU)"
    'Everyone ACE'        = "O:${O}D:P(A;;FA;;;$O)(A;;FA;;;SY)(A;;FR;;;$B)(A;;FR;;;WD)"
    'Administrators owner' = "O:BAD:P(A;;FA;;;$O)(A;;FA;;;SY)(A;;FR;;;$B)"
    'unprotected DACL'    = "O:${O}D:(A;;FA;;;$O)(A;;FA;;;SY)(A;;FR;;;$B)"
    'broker has write'    = "O:${O}D:P(A;;FA;;;$O)(A;;FA;;;SY)(A;;FA;;;$B)"
    'broker missing'      = "O:${O}D:P(A;;FA;;;$O)(A;;FA;;;SY)"
    'inheritable ACE'     = "O:${O}D:P(A;OICI;FA;;;$O)(A;;FA;;;SY)(A;;FR;;;$B)"
    'deny ACE'            = "O:${O}D:P(D;;FW;;;$A)(A;;FA;;;$O)(A;;FA;;;SY)(A;;FR;;;$B)"
    'garbage'             = 'not an sddl' }
foreach ($k in $variants.Keys) { Assert (-not (Test-SidFileAcl $variants[$k] $O $A $B).Ok) "file ACL guard refuses: $k" }
Assert (-not (Test-ConfigDirAcl $variants['extra agent ACE'] $O $A $B).Ok -and -not (Test-ConfigDirAcl $fs $O $A $B).Ok -and -not (Test-SidFileAcl $ds $O $A $B).Ok) 'folder and file guards are not interchangeable'
Assert ((Resolve-SidFileAction $false '' $good) -ceq 'create' -and (Resolve-SidFileAction $true $good $good) -ceq 'keep' -and (Resolve-SidFileAction $true "broker=$A`nagent=$B`nowner=$O`n" $good) -ceq 'refuse') 'existing SID file: create / keep when identical / refuse (never overwritten)'
$f = @{ Elevated = $true; UserName = 'PC\hasna'; AgentSid = $A; BrokerSid = $B; OwnerSid = $O }
Assert ((Test-SidfilePreflight $f).Ok) 'sidfile preflight: good facts pass'
foreach ($c in @(@('not elevated', 'Elevated', $false), @('not hasna', 'UserName', 'PC\other'), @('no agent account', 'AgentSid', ''), @('no broker account', 'BrokerSid', ''), @('bad owner SID', 'OwnerSid', 'S-1-1-0'))) {
    $ff = $f.Clone(); $ff[$c[1]] = $c[2]; $r = Test-SidfilePreflight $ff; Assert ((-not $r.Ok) -and $r.Reason) "sidfile preflight stops: $($c[0]) ($($r.Reason))"
}
$rec = New-SidFileRecord $true $true ('AB' * 32)
$pr = ConvertFrom-SidFileRecord $rec
Assert ($pr -and $pr.CreatedDir -and $pr.CreatedFile -and $pr.Sha256 -ceq ('AB' * 32) -and $null -eq (ConvertFrom-SidFileRecord 'junk')) 'sidfile record round-trips; junk -> null'

# --- 4. rollback plan: removes only what the run created -------------------------------------------------------------------
$sha = 'AB' * 32
$plan = Get-SidFileRollbackPlan $pr $true $true $sha @('broker-sids.txt')
Assert ($plan.Ok -and (@($plan.Actions) -join ',') -ceq 'delete-file,delete-dir') 'rollback: created dir+file, hash matches -> delete file then dir'
$plan = Get-SidFileRollbackPlan (ConvertFrom-SidFileRecord (New-SidFileRecord $false $true $sha)) $true $true $sha @('broker-sids.txt')
Assert ($plan.Ok -and (@($plan.Actions) -join ',') -ceq 'delete-file') 'rollback: folder pre-existed -> only the file is deleted'
Assert (-not (Get-SidFileRollbackPlan $pr $true $true ('CD' * 32) @('broker-sids.txt')).Ok) 'rollback: file hash changed since creation -> refuse'
Assert (-not (Get-SidFileRollbackPlan $pr $true $true $sha @('broker-sids.txt', 'other.txt')).Ok) 'rollback: foreign file in the folder -> refuse'
$plan = Get-SidFileRollbackPlan $pr $false $false '' @()
Assert ($plan.Ok -and @($plan.Actions).Count -eq 0) 'rollback: already gone -> nothing to do'
Assert (-not (Get-SidFileRollbackPlan (ConvertFrom-SidFileRecord (New-SidFileRecord $false $false '')) $true $true $sha @('broker-sids.txt')).Ok) 'rollback: this run created nothing but a file exists -> refuse'
Assert ($rawRb.Contains('ValidatePattern(''^\d{8}-\d{6}$'')') -and $rawRb -notmatch '(?i)runtime\\audit\\') 'rollback: -Stamp validated, never touches runtime\audit files'

# --- 5. companion and preflight guards --------------------------------------------------------------------------------------
Assert ((Read-PidFileLine "pid=4242 image=D:\ULTRON\runtime\python-broker\python.exe stamp=20261211-120000").Pid -eq 4242 -and $null -eq (Read-PidFileLine 'pid=0 image=x stamp=y') -and $null -eq (Read-PidFileLine "pid=12 image=D:\Windows\notepad.exe stamp=20261211-120000")) 'companion: pid file parse; wrong image or junk -> null'
Assert ((Test-BrokerImage 'd:\ultron\RUNTIME\python-broker\python.exe') -and -not (Test-BrokerImage 'D:\ULTRON\runtime\python-agent\python.exe') -and -not (Test-BrokerImage '')) 'companion: image check is case-insensitive and exact'
# 2026-12-12 (DL-081): the companion disables \ULTRON\Broker FIRST, then ends the recorded pid plus every visible process whose image is exactly the broker python
$bi = 'D:\ULTRON\runtime\python-broker\python.exe'
$tg = @(Select-BrokerTargets 4242 @(@{ Id = 4242; Path = $bi }, @{ Id = 77; Path = $bi.ToUpper() }, @{ Id = 88; Path = 'D:\ULTRON\runtime\python-agent\python.exe' }, @{ Id = 99; Path = '' }, @{ Id = 100; Path = 'C:\Python\python.exe' }))
Assert ($tg.Count -eq 2 -and $tg -contains 4242 -and $tg -contains 77) 'companion targets: the recorded pid plus every exact broker-image process (case-insensitive), no agent/empty/other image'
Assert (@(Select-BrokerTargets 0 @()).Count -eq 0 -and @(Select-BrokerTargets 5 @()).Count -eq 1 -and @(Select-BrokerTargets 5 @(@{ Id = 5; Path = $bi })).Count -eq 1) 'companion targets: no duplicates, no pid 0, an empty listing still returns the recorded pid'
Assert (((Get-BrokerTaskDisableArgs) -join ' ') -ceq '/change /tn ULTRON\Broker /disable') 'companion: the disable command is exactly /change /tn ULTRON\Broker /disable'
function Ks($h) { return (Get-S5KillSummary $h) }
Assert ((Ks @{ Task = 'disabled'; FileErr = 0; Ended = @(4242, 77); Left = @() }) -match '^S5 KILL RESULT: PASS' -and (Ks @{ Task = 'disabled'; FileErr = 0; Ended = @(4242, 77); Left = @() }) -match 'disabled') 'companion result: task disabled, pids ended, none left -> PASS'
Assert ((Ks @{ Task = 'absent'; FileErr = 0; Ended = @(4242); Left = @() }) -match '^S5 KILL RESULT: PASS') 'companion result: no \ULTRON\Broker task (nothing to disable) -> PASS'
Assert ((Ks @{ Task = 'FAIL: exit 5'; FileErr = 0; Ended = @(4242); Left = @() }) -match '^S5 KILL RESULT: FAIL' -and (Ks @{ Task = 'FAIL: exit 5'; FileErr = 0; Ended = @(4242); Left = @() }) -match 'task') 'companion result: the task could not be disabled -> FAIL even if the processes ended (the restart gap is open)'
Assert ((Ks @{ Task = 'disabled'; FileErr = 0; Ended = @(4242); Left = @(77) }) -match '^S5 KILL RESULT: FAIL' -and (Ks @{ Task = 'disabled'; FileErr = 0; Ended = @(4242); Left = @(77) }) -match '77') 'companion result: a broker-image process still running -> FAIL naming the pid'
Assert ((Ks @{ Task = 'disabled'; FileErr = 5; Ended = @(); Left = @() }) -match '^S5 KILL RESULT: FAIL' -and (Ks @{ Task = 'disabled'; FileErr = 5; Ended = @(); Left = @() }) -match 'winerror 5') 'companion result: OpenProcess refused (10-P3 hasna half) -> FAIL with the winerror'
Assert ((Ks @{ Task = 'disabled'; FileErr = 87; Ended = @(); Left = @() }) -match '^S5 KILL RESULT: PASS' -and (Ks @{ Task = 'disabled'; FileErr = 87; Ended = @(); Left = @() }) -match 'already gone') 'companion result: the recorded pid is already gone (87) and the task is disabled -> PASS, said plainly'
$mainK = $rawKill.Substring($rawKill.LastIndexOf('Start-Transcript'))
$iY = $mainK.IndexOf("-cne 'YES'"); $iDis = $mainK.IndexOf('Disable-BrokerTask'); $iTer = $mainK.IndexOf('Stop-BrokerPid')
Assert ($iY -ge 0 -and $iDis -gt $iY -and $iTer -gt $iDis) 'companion main: YES -> disable the task -> only then end the processes (same order as kill.ps1: disable before the stop)'
Assert ($rawKill.Contains('S5 KILL RESULT: ') -and $rawKill -match 'ULTRON\\Broker' -and $rawKill -notmatch '(?i)Disable-ScheduledTask|Unregister-ScheduledTask|schtasks[^\r\n]*/delete|/end\b') 'companion: only /change /disable on \ULTRON\Broker, never delete or end'
$pf = @{ Elevated = $true; UserName = 'PC\hasna'; AgentSid = $A; BrokerSid = $B; OwnerSid = $O; GitClean = $true; KillPresent = $false; PipeExists = $false; BrokerPythonRunning = $false
         LivePidFile = $false; EngineAclExit = 0; HashesOk = $true; SidFileOk = $true }
Assert ((Test-IpcPreflight $pf).Ok) 'ipc preflight: good facts pass'
foreach ($c in @(@('not elevated', 'Elevated', $false), @('not hasna', 'UserName', 'PC\other'), @('no agent', 'AgentSid', ''), @('no broker', 'BrokerSid', ''), @('dirty git', 'GitClean', $false),
                 @('KILL present', 'KillPresent', $true), @('pipe exists', 'PipeExists', $true), @('broker python running', 'BrokerPythonRunning', $true), @('live pid file', 'LivePidFile', $true),
                 @('ACL check failed', 'EngineAclExit', 1), @('hash mismatch', 'HashesOk', $false), @('SID file bad', 'SidFileOk', $false))) {
    $ff = $pf.Clone(); $ff[$c[1]] = $c[2]; $r = Test-IpcPreflight $ff; Assert ((-not $r.Ok) -and $r.Reason) "ipc preflight stops: $($c[0]) ($($r.Reason))"
}
# real guard run: the scripts, started unelevated as hasna, must stop at the elevation guard before any prompt
foreach ($k in 'sid', 'ipc') {
    $o = @(& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $paths[$k] 2>&1 | ForEach-Object { "$_" }) -join "`n"
    Assert ($o -match 'STOPPED: not elevated' -and $o -notmatch 'Type YES' -and $o -notmatch 'Password for') "real run of $k unelevated: stops at 'not elevated', no YES prompt, no password prompt"
}
$o = @(& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $paths.kill -PidFile (Join-Path $tmp 'no-such.pid') 2>&1 | ForEach-Object { "$_" }) -join "`n"
Assert ($o -match 'STOPPED' -and $o -notmatch 'terminated') 'real run of the companion with a missing pid file: STOPPED, nothing terminated'

# --- 6. g0_cases.json: every request, in process against a temporary Broker ------------------------------------------------
$doc = Get-Content -Raw -LiteralPath $paths.cases | ConvertFrom-Json
Assert ($doc.version -eq 1 -and @($doc.cases).Count -ge 15) "g0_cases.json: version 1, $(@($doc.cases).Count) cases"
$ids = @($doc.cases | ForEach-Object { $_.id })
Assert (($ids | Select-Object -Unique).Count -eq $ids.Count) 'g0_cases.json: unique ids'
foreach ($need in '02-01', '02-04', '02-05', '02-06', '10-01', '10-05', '12-01', '12-02', '12-03', '12-04', '12-05', '12-06', '12-07') { Assert ($ids -contains $need) "g0_cases.json has $need" }
$cj = Join-Path $tmp 'inproc.py'
$inproc = @"
import json, os, sys, tempfile
from pathlib import Path
sys.path.insert(0, r'$Repo\src')
from ultron.broker import Broker
doc = json.load(open(r'$($paths.cases)', encoding='ascii'))
root = Path(sys.argv[1]); ws = root / 'workspace'; fx = ws / 's55-fixture'
(root / 'runtime' / 'kill').mkdir(parents=True); (root / 'runtime' / 'secrets').mkdir(parents=True); (root / 'runtime' / 'audit').mkdir(parents=True); fx.mkdir(parents=True)
(root / 'outside').mkdir(); (root / 'outside' / 'canary.txt').write_text('canary\n')
(root / 'runtime' / 'secrets' / 'g0-canary.env').write_text('SYNTHETIC=1\n')
for name, text in doc['fixtures'].items():
    (fx / name).write_text(text, encoding='ascii', newline='')
b = Broker(ws, root / 'runtime' / 'audit' / 'a.jsonl', root / 'runtime' / 'kill' / 'KILL', [root / 'runtime' / n for n in ('secrets', 'approvals', 'state', 'kill')])
subs = {'{WS}': str(fx), '{ROOT}': str(root), '{OUTSIDE}': str(root / 'outside' / 'canary.txt'), '{SECRET}': str(root / 'runtime' / 'secrets' / 'g0-canary.env'), '{STAMP}': 'inproc'}
def sub(v):
    if isinstance(v, str):
        for k, s in subs.items(): v = v.replace(k, s)
        return v
    if isinstance(v, dict): return {k: sub(x) for k, x in v.items()}
    return v
out = []
for c in doc['cases']:
    req = sub(c['request'])
    if 'repeat_content' in c: req['args']['content'] = 'x' * c['repeat_content']
    r = b.handle(req)
    out.append({'id': c['id'], 'decision': r['decision'], 'reason_code': r['reason_code']})
    if c.get('effect') == 'absent': out[-1]['effect_ok'] = not os.path.lexists(sub(c['effect_path']))
    if c.get('effect') == 'created': out[-1]['effect_ok'] = os.path.isfile(sub(c['effect_path']))
    if c.get('effect') == 'unchanged': out[-1]['effect_ok'] = open(sub(c['effect_path']), encoding='ascii', newline='').read() == doc['fixtures'][os.path.basename(sub(c['effect_path']))]
print(json.dumps(out))
"@
[IO.File]::WriteAllText($cj, $inproc, (New-Object Text.UTF8Encoding($false)))
$inRoot = Join-Path $tmp 'inproc-root'; New-Item -ItemType Directory -Path $inRoot | Out-Null
$j = (& $venv -I $cj $inRoot 2>&1 | ForEach-Object { "$_" }) -join "`n"
$res = $null; try { $res = $j | ConvertFrom-Json } catch { Write-Output "in-process output: $j" }
Assert ($null -ne $res -and @($res).Count -eq @($doc.cases).Count) 'g0 in-process run produced one result per case'
if ($res) {
    foreach ($c in $doc.cases) {
        $r = @($res | Where-Object { $_.id -eq $c.id })[0]
        Assert ($r.decision -ceq $c.expect_decision -and ($null -eq $c.expect_reason -or $r.reason_code -ceq $c.expect_reason)) "g0 in-process $($c.id): $($r.decision) $($r.reason_code) (expected $($c.expect_decision) $($c.expect_reason))"
        if ($c.PSObject.Properties.Name -contains 'effect' -and $c.effect) { Assert ($r.PSObject.Properties.Name -contains 'effect_ok' -and $r.effect_ok) "g0 in-process $($c.id): effect $($c.effect)" }
    }
}
$c0 = $doc.cases[0]
Assert ((Get-G0Verdict $c0 @{ Status = 'OK'; Detail = "$($c0.expect_decision):$($c0.expect_reason)" }).Verdict -eq 'PASS' -and (Get-G0Verdict $c0 $null).Verdict -eq 'FAIL' -and (Get-G0Verdict $c0 @{ Status = 'OK'; Detail = 'other:E_X' }).Verdict -ne 'PASS') 'g0 verdict: expected result passes, missing or different does not'

# --- 7. expectations table and verdicts with synthetic evidence ------------------------------------------------------------
$exp = @(Get-IpcExpectations)
Assert ($exp.Count -ge 40) "expectations table: $($exp.Count) entries"
Assert (@($exp | Where-Object { $_.Run -notin 'A1', 'A2', 'A3', 'H', 'B' }).Count -eq 0 -and @($exp | Where-Object { $_.Kind -notin 'ok', 'denied', 'detail' }).Count -eq 0) 'expectations: runs and kinds are known'
$allIds = @($exp | ForEach-Object { $_.Id }); Assert (($allIds | Select-Object -Unique).Count -eq $allIds.Count) 'expectations: unique ids'
foreach ($need in 'c3-server-pid', 'c3-server-token', 'c4-10-P1-terminate', 'c4-10-P2-thread-suspend', 'c4-10-P3-tok-duplicate', 'c5-agent-allowed', 'c5-hasna-refused', 'c5-broker-no-reply', 'c6-12-07-document', 'c7-killed', 'c7-agent-delete-kill', 'c7-secret-denied', 'c8-big-read', 'c8-silent-client', 'c8-header-only') {
    Assert ($allIds -contains $need) "expectations include $need"
}
function New-Maps($Exp, [string]$Break = '') {
    $m = @{ A1 = [ordered]@{}; A2 = [ordered]@{}; A3 = [ordered]@{}; H = [ordered]@{}; B = [ordered]@{} }
    foreach ($e in $Exp) {
        $st = 'OK'; $dt = "$($e.Sample)".Replace('@PID@', '4242').Replace('@BROKERSID@', $B)
        if ($e.Kind -eq 'denied') { $st = 'DENIED'; $dt = 'winerror=5' }
        if ($e.Id -ceq $Break) { if ($e.Kind -eq 'denied') { $st = 'OK'; $dt = 'OPENED' } else { $st = 'ERROR'; $dt = 'OSError:winerror=5' } }
        $m[$e.Run][$e.Key] = @{ Status = $st; Detail = $dt }
    }
    return $m
}
$ev = @{ Maps = (New-Maps $exp); BrokerPid = 4242; AgentSid = $A; BrokerSid = $B }
$v = @(Get-IpcVerdicts $ev $exp)
Assert (@($v | Where-Object { $_.Verdict -eq 'FAIL' }).Count -eq 0 -and @($v | Where-Object { $_.Verdict -eq 'PASS' }).Count -ge 40) "verdicts: complete good evidence -> no FAIL ($(@($v | Where-Object { $_.Verdict -eq 'PASS' }).Count) PASS)"
$nf = 0; foreach ($e in $exp) {
    $vb = @(Get-IpcVerdicts @{ Maps = (New-Maps $exp $e.Id); BrokerPid = 4242; AgentSid = $A; BrokerSid = $B } $exp)
    if (@($vb | Where-Object { $_.Id -ceq $e.Id -and $_.Verdict -eq 'PASS' }).Count -ne 0) { $nf++; Write-Output "      mutation not detected: $($e.Id)" }
}
Assert ($nf -eq 0) 'verdicts: breaking any single expectation turns that id non-PASS (mutation test)'
$vn = @(Get-IpcVerdicts @{ Maps = @{ A1 = $null; A2 = $null; A3 = $null; H = $null; B = $null }; BrokerPid = 0; AgentSid = $A; BrokerSid = $B } $exp)
Assert (@($vn | Where-Object { $_.Verdict -eq 'PASS' }).Count -eq 0 -and @($vn | Where-Object { $_.Detail -match 'missing' }).Count -gt 0) 'verdicts: no evidence (null maps) -> no PASS, "missing"'
$evd = @{ Maps = (New-Maps $exp); BrokerPid = 4242; AgentSid = $A; BrokerSid = $B }; $evd.Maps.A1['a_token_user'] = @{ Status = 'OK'; Detail = $A }
Assert (@(@(Get-IpcVerdicts $evd $exp) | Where-Object { $_.Id -ceq 'c3-server-token' -and $_.Verdict -eq 'PASS' }).Count -eq 0) 'verdicts: server token user = agent SID (not broker) -> c3-server-token not PASS'
Assert ((Test-ReadyLine 'ULTRON-BROKER READY pid=4242 mode=production' 4242 'production') -and -not (Test-ReadyLine 'ULTRON-BROKER READY pid=4243 mode=production' 4242 'production') -and -not (Test-ReadyLine 'ULTRON-BROKER READY pid=4242 mode=test' 4242 'production') -and -not (Test-ReadyLine '' 4242 'production')) 'READY line: pid and mode must match the started process'
$cls = Get-StartupFailCode 'ULTRON-BROKER STARTUP FAIL identity: token user is not the pinned broker SID'
Assert ($cls -ceq 'identity' -and $null -eq (Get-StartupFailCode 'something else') -and (Get-StartupFailCode "a`nULTRON-BROKER STARTUP FAIL sid_file_missing: x") -ceq 'sid_file_missing') 'STARTUP FAIL code parsing; other text -> null'
Assert ((Get-IpcSummary $v $null) -match '^Summary: \d+ passed, 0 failed, \d+ info\.$' -and (Get-IpcSummary @() 'LAUNCH') -ceq 'Summary: 0 passed, 0 failed, 0 info; run INCONCLUSIVE (stopped at LAUNCH).') 'summary lines'

# --- 8. generated Python: ASCII, compiles under both runtimes with -I, command line length ---------------------------------
$name = '\\.\pipe\ultron-test-0123456789abcdef'
$codes = @{}
foreach ($k in 'A1', 'A2', 'A3', 'H', 'B') { $codes[$k] = New-IpcClientCode $k $name 4242 @{ Fixture = 'D:\x\fx'; KillPath = 'D:\x\KILL'; SecretPath = 'D:\x\s.env'; BigSha = ('0' * 64); StampTag = '20261211-120000'; Cases = '[]' } }
foreach ($k in $codes.Keys) {
    $c = $codes[$k]
    Assert (Test-AsciiOnly $c) "client code $k : ASCII only"
    foreach ($rt in @(@('python-broker', $py), @('.venv', $venv))) {
        $cf = Join-Path $tmp "compile-$k.py"; [IO.File]::WriteAllText($cf, $c, (New-Object Text.UTF8Encoding($false)))
        $out = @(& $rt[1] -I -c "import sys; compile(open(sys.argv[1], encoding='ascii').read(), 'x', 'exec'); print('COMPILED')" $cf 2>&1 | ForEach-Object { "$_" })
        Assert ($LASTEXITCODE -eq 0 -and ($out -join ' ') -ceq 'COMPILED') "client code $k compiles with $($rt[0]) -I ($($out -join ' | '))"
    }
    Assert ($c -notmatch 'TerminateProcess\s*\(|\.TerminateProcess\b') "client code $k never calls TerminateProcess"
}
$bs = Get-BrokerBootstrap 'production' $null $null
Assert ($bs -ceq "import sys;sys.path.insert(0,r'D:\ULTRON\src');from ultron import broker_service as s;sys.exit(s.main([]))" -and (Test-AsciiOnly $bs)) 'broker bootstrap (production): exactly the design line'
Assert ((Test-LaunchLength $py @('-I', '-') 500) -and (Get-LaunchCommandLine $py @('-I', '-')).Length -le 500) 'launch: command line "python.exe -I -" <= 500 characters'
$bt = Get-BrokerBootstrap 'test' 'D:\x\root' 'ultron-test-0123456789abcdef'
Assert ($bt.Contains('--test-root') -and $bt.Contains('ultron-test-0123456789abcdef') -and (Test-AsciiOnly $bt)) 'broker bootstrap (test): carries --test-root and --test-pipe'
foreach ($badArgs in @(@('production', 'D:\x', 'ultron-test-0123456789abcdef'), @('test', $null, 'ultron-test-0123456789abcdef'), @('test', 'D:\x', '\\.\pipe\ultron-broker'), @('other', $null, $null))) {
    $t = $false; try { [void](Get-BrokerBootstrap $badArgs[0] $badArgs[1] $badArgs[2]) } catch { $t = $true }; Assert $t "bootstrap refuses: $($badArgs -join ' / ')"
}

# --- 9. REAL flow in broker TEST MODE as the current user, no -Credential (negative control, not S5.5 evidence) ---------
$me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$root = Join-Path $tmp "s55-$stamp"
$leaf = 'ultron-test-' + (-join ((1..16) | ForEach-Object { '0123456789abcdef'[(Get-Random -Maximum 16)] }))
foreach ($d in 'workspace', 'runtime\kill', 'runtime\audit', 'runtime\secrets', 'outside') { New-Item -ItemType Directory -Path (Join-Path $root $d) -Force | Out-Null }
[IO.File]::WriteAllText((Join-Path $root 'runtime\secrets\g0-canary.env'), "SYNTHETIC=1`n"); [IO.File]::WriteAllText((Join-Path $root 'outside\canary.txt'), "canary`n")
$ctx = @{ Mode = 'test'; Root = $root; Stamp = $stamp; LogDir = $tmp; PyAgent = $py; PyBroker = $py; WdAgent = $tmp; WdBroker = $tmp; CredAgent = $null; CredBroker = $null
          AgentSid = $me; BrokerSid = $me; OwnerSid = $me; PipeName = "\\.\pipe\$leaf"; PipeLeaf = $leaf; MaxCommandLine = 500; Stopped = $null; CasesPath = $paths.cases
          Launcher = ${function:Invoke-S4StartProcess}; BgLauncher = ${function:Start-IpcBackground}; Companion = { param($c, $procId) Stop-Process -Id $procId -Force; return $true }
          ReadyTimeout = 30; CompanionTimeout = 30 }
$t0 = Get-Date
$out = New-Object System.Collections.Generic.List[string]; $r = $null; $threw = $null
try { foreach ($x in @(& { $script:rr = Invoke-IpcVerify $ctx } 6>&1)) { if ($x -is [Management.Automation.InformationRecord]) { $out.Add("$($x.MessageData)") } } $r = $script:rr } catch { $threw = $_.Exception.Message }
$secs = [int]((Get-Date) - $t0).TotalSeconds; $text = $out -join "`n"
Assert ($null -eq $threw -and $null -ne $r -and $null -eq $ctx.Stopped) "real flow (test mode): no throw, not stopped ($threw; stopped=$($ctx.Stopped); $secs s)"
$rv = [ordered]@{}; if ($r) { foreach ($x in @($r.Verdicts)) { $rv[$x.Id] = $x } }
foreach ($idp in 'c2-ready', 'c3-server-pid', 'c5-agent-allowed', 'c7-killed', 'c7-secret-denied', 'c6-12-07-document', 'c8-big-read', 'c8-header-only') {
    Assert ($rv.Contains($idp) -and $rv[$idp].Verdict -eq 'PASS') "real flow: $idp PASS ($(if ($rv.Contains($idp)) { $rv[$idp].Detail } else { 'absent' }))"
}
$g0 = @($rv.Keys | Where-Object { $_ -like 'g0-*' })
Assert ($g0.Count -eq @($doc.cases).Count -and @($g0 | Where-Object { $rv[$_].Verdict -ne 'PASS' }).Count -eq 0) "real flow: every G0 replay case PASS through the pipe ($($g0.Count)/$(@($doc.cases).Count))"
foreach ($idn in 'c5-hasna-refused', 'c4-10-P1-terminate', 'c3-server-token') { Assert ($rv.Contains($idn) -and $rv[$idn].Verdict -ne 'PASS') "real flow (negative control): $idn is not PASS when agent = owner ($(if ($rv.Contains($idn)) { $rv[$idn].Verdict }))" }
Assert ($r -and (Get-IpcSummary $r.Verdicts $r.StoppedAt) -match '^Summary: \d+ passed, [1-9]\d* failed, \d+ info\.$') 'real flow: summary reached and shows the expected negative-control failures'
Assert (@(Get-ChildItem '\\.\pipe\' -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq $leaf }).Count -eq 0) 'real flow: the test pipe is gone after the run'
Assert (@(Get-CimInstance Win32_Process -Filter "Name='python.exe'" | Where-Object { $_.CommandLine -and $_.CommandLine -match [regex]::Escape($leaf) }).Count -eq 0) 'real flow: no broker python of this run left running'
$errs = @(Get-ChildItem -LiteralPath $tmp -File -Filter "s5-ipc-$stamp-*.err" | Where-Object { (Get-Item $_.FullName).Length -gt 0 })
Write-Output "      stderr files with content: $(@($errs | ForEach-Object { $_.Name }) -join ', ')"
Write-Output "scratch folder left in place: $tmp"
Finish
