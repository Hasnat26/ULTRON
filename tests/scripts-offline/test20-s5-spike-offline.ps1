# Offline tests for the S5.0 spike (scripts\s5-pipe-spike.ps1). No elevation, no ULTRON account, no password, no network,
# no ACL change. Loads the script's functions via the AST. Section 6 runs the REAL server/client pair as the current user
# (hasna) WITHOUT -Credential on a throw-away pipe \\.\pipe\ultron-spike-<stamp>, with runtime\python-broker\python.exe -I,
# logs in a NEW folder .pytest_tmp\s5-offline-<stamp>\ (git-ignored; left in place). Run unelevated:
#   powershell -NoProfile -ExecutionPolicy Bypass -File D:\ULTRON\tests\scripts-offline\test20-s5-spike-offline.ps1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$Repo = 'D:\ULTRON'
$script:ok = 0; $script:bad = 0
function Assert([bool]$Cond, [string]$Name) {
    if ($Cond) { $script:ok++; Write-Output "OK    $Name" } else { $script:bad++; Write-Output "FAIL  $Name" }
}
function Ids([string]$Code) { @([regex]::Matches($Code, "res\('([a-z_0-9]+)'") | ForEach-Object { $_.Groups[1].Value }) }

# --- 1. parse, functions present, copies identical to s4-verify, S4 scripts unchanged --------------------------------
$spike = "$Repo\scripts\s5-pipe-spike.ps1"
function Get-Fns([string]$Path) {
    $tok = $null; $err = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tok, [ref]$err)
    $fn = @{}; foreach ($d in $ast.FindAll({ $args[0] -is [Management.Automation.Language.FunctionDefinitionAst] }, $true)) { $fn[$d.Name] = $d.Extent.Text }
    return @{ Errors = $err.Count; Fn = $fn }
}
$sp = Get-Fns $spike; $s4 = Get-Fns "$Repo\scripts\s4-verify.ps1"
Assert ($sp.Errors -eq 0) "parse s5-pipe-spike.ps1: $($sp.Errors) errors"
$shared = 'Get-SdSummary', 'Test-SameDacl', 'Test-AuditAclSddl', 'Test-SecretsAclSddl', 'Test-SecretFileSddl',
          'ConvertFrom-ResultLines', 'Test-DeniedResult', 'ConvertTo-PyStr', 'Get-PyPrelude'
$copied = 'Get-LaunchCommandLine', 'Test-LaunchLength', 'Test-AsciiOnly', 'Write-PyStdinFile', 'Invoke-S4StartProcess'
$own = 'Test-SpikePipeName', 'New-SpikeSddl', 'Get-SpikePrelude', 'New-SpikeServerCode', 'New-SpikeAgentCode', 'New-SpikeOwnerCode',
       'Get-SpikeR', 'Get-SpikeSeen', 'Get-SpikeVerdicts', 'Get-SpikeSummary', 'Invoke-S5Run', 'Get-S5Body', 'Invoke-S5Py',
       'Read-S5File', 'Start-S5Background', 'Start-S5Server', 'Wait-S5Line', 'Invoke-S5Spike'
foreach ($n in $shared + $copied + $own) { Assert ($sp.Fn.ContainsKey($n)) "spike defines $n" }
foreach ($n in $shared + $copied) { Assert ([string]::Equals($sp.Fn[$n], $s4.Fn[$n], [StringComparison]::Ordinal)) "copy identical to s4-verify: $n" }
$raw = [IO.File]::ReadAllText($spike)
$m1 = [regex]::Matches($raw, '(?s)# ==== S4 shared pure functions.*?# ==== end of S4 shared pure functions[^\r\n]*')
$m2 = [regex]::Matches([IO.File]::ReadAllText("$Repo\scripts\s4-verify.ps1"), '(?s)# ==== S4 shared pure functions.*?# ==== end of S4 shared pure functions[^\r\n]*')
Assert ($m1.Count -eq 1 -and $m2.Count -eq 1 -and [string]::Equals($m1[0].Value, $m2[0].Value, [StringComparison]::Ordinal)) 'shared block byte-identical to s4-verify (markers included)'
Assert ($raw -cmatch '^[\x00-\x7F]*$') 'spike script is ASCII only'
$s4hash = @{ 's4-verify.ps1' = '40A5C69068EDBD0275B6930F5A777CE500B12D9D20E029A16065C7DDBA07FF88'
             's4-acls.ps1' = 'DA67544C7866B10D85FDA4A87BFAB4DBC81A39862927CF2327325775632161F8'
             's4-audit-append-probe.ps1' = '013672BA0C313D17EA537B04E7B41E8B5E06208B8A3625B35CD60C85D1EFF014'
             's4-rollback.ps1' = '5CAFA0C0C9BCF188CEF87DEA1374BE1F837DD388A91CAF5380C99EDB0CF99D1E' }
foreach ($f in $s4hash.Keys) { Assert ((Get-FileHash "$Repo\scripts\$f" -Algorithm SHA256).Hash -eq $s4hash[$f]) "S4 script unchanged: $f" }
foreach ($n in $sp.Fn.Keys) { . ([scriptblock]::Create($sp.Fn[$n])) }
# stubs after loading (the script's own versions print with colours; these are the same text)
function Write-Action([string]$Text) { Write-Host "ACTION: $Text" }
function Write-Check([string]$Text) { Write-Host "CHECK:  $Text" }
function Stop-Script([string]$Text) { throw "STOPPED: $Text" }
$main = $raw.Substring($raw.IndexOf('# ---- end of spike runner'))
Assert ($main -notmatch '(?i)icacls|Set-Acl|runtime\\audit|runtime\\secrets|\\workspace') 'main part: no ACL tool, no audit/secrets/workspace path'
Assert ($main.Contains("Get-Credential -UserName `"`$env:COMPUTERNAME\ultron-agent`"") -and $main.Contains("Get-Credential -UserName `"`$env:COMPUTERNAME\ultron-broker`"")) 'main part: passwords only via Get-Credential (agent, broker)'
Assert ($main -notmatch '(?i)ConvertTo-SecureString|Export-Clixml|\.Password') 'main part: no password handling besides Get-Credential'
Assert ($main.Contains("-cne 'YES'") -and $main.Contains('IsInRole') -and $main.Contains("notmatch '\\hasna$'")) 'main part: YES gate, elevation and owner checks'

# --- 2. guards -------------------------------------------------------------------------------------------------------
$A = 'S-1-5-21-111-222-333-1002'; $B = 'S-1-5-21-111-222-333-1003'
$goodName = '\\.\pipe\ultron-spike-20261209-170000'
Assert (Test-SpikePipeName $goodName) 'pipe name: spike name accepted'
foreach ($bn in '\\.\pipe\ultron-broker', '\\.\pipe\ultron-spike-x', '\\.\pipe\ultron-spike-20261209-170000-x', '\\server\pipe\ultron-spike-20261209-170000',
                '\\.\pipe\Ultron-spike-20261209-170000', "\\.\pipe\ultron-spike-20261209-170000`n", '') {
    Assert (-not (Test-SpikePipeName $bn)) "pipe name refused: '$($bn.Replace("`n", '\n'))'"
}
Assert ((New-SpikeSddl $A $B) -ceq "D:P(A;;0x00100083;;;$A)(A;;GA;;;$B)(A;;GA;;;SY)") 'sddl: agent 0x00100083 (not GENERIC_WRITE), broker GA, SYSTEM GA, protected'
foreach ($bs in @('S-1-1-0', $B), @($A, 'BA'), @("$A)(A;;GA;;;WD", $B), @('', $B)) {
    $threw = $false; try { [void](New-SpikeSddl $bs[0] $bs[1]) } catch { $threw = $true }
    Assert $threw "sddl: refuses SID '$($bs[0])' / '$($bs[1])'"
}
$sddl = New-SpikeSddl $A $B
foreach ($case in @(@('\\.\pipe\ultron-broker', $sddl, 20, 'production pipe name'), @($goodName, 'D:(A;;GA;;;WD)', 20, 'Everyone SDDL'),
                    @($goodName, "D:P(A;;GRGW;;;$A)(A;;GA;;;$B)(A;;GA;;;SY)", 20, 'GRGW agent ACE'), @($goodName, $sddl, 4, 'timeout 4'), @($goodName, $sddl, 301, 'timeout 301'))) {
    $threw = $false; try { [void](New-SpikeServerCode $case[0] $case[1] $case[2]) } catch { $threw = $true }
    Assert $threw "server code refused: $($case[3])"
}
foreach ($fnn in 'New-SpikeAgentCode', 'New-SpikeOwnerCode') { $threw = $false; try { [void](& $fnn '\\.\pipe\ultron-broker') } catch { $threw = $true }; Assert $threw "$fnn refuses the production pipe name" }

# --- 3. generated Python: ASCII, ids, compiles with python -I, no forbidden paths or calls ----------------------------
$py = "$Repo\runtime\python-broker\python.exe"
$dir = Join-Path $Repo ".pytest_tmp\s5-offline-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
New-Item -ItemType Directory -Path $dir | Out-Null
$codes = @{ server = (New-SpikeServerCode $goodName $sddl 20); agent = (New-SpikeAgentCode $goodName); owner = (New-SpikeOwnerCode $goodName) }
foreach ($k in 'server', 'agent', 'owner') {
    $c = $codes[$k]
    Assert (Test-AsciiOnly $c) "py $k : ASCII only"
    Assert ($c.StartsWith((Get-PyPrelude) + (Get-SpikePrelude), [StringComparison]::Ordinal)) "py $k : starts with the S4 prelude + spike prelude"
    $cf = Join-Path $dir "compile-$k.py"; [IO.File]::WriteAllText($cf, $c, (New-Object Text.UTF8Encoding($false)))
    $out = @(& $py -I -c "import sys; compile(open(sys.argv[1], encoding='ascii').read(), 'spike', 'exec'); print('COMPILED')" $cf 2>&1 | ForEach-Object { "$_" })
    Assert ($LASTEXITCODE -eq 0 -and ($out -join ' ') -ceq 'COMPILED') "py $k : compiles with python -I ($($out -join ' | '))"
    $tail = (Get-SpikePrelude) + (Get-S5Body $c)
    Assert ($tail -notmatch '(?i)audit|secret|workspace') "py $k : spike code names no audit, secret or workspace path"
    Assert ($tail -notmatch 'TerminateProcess\s*\(|\.TerminateProcess\b') "py $k : never calls TerminateProcess"
}
Assert ((@(Ids $codes.agent) -join ',') -ceq 'k_second_instance,k_pyopen,k_ctypes,k_server_pid,k_server_token,k_terminate_open,k_stop') 'py agent: case ids in order'
Assert ((@(Ids $codes.owner) -join ',') -ceq 'k_owner_client') 'py owner: one case'
Assert ($codes.server.Contains("NAME = r'$goodName'") -and $codes.server.Contains("SDDL = '$sddl'") -and $codes.server.Contains('TIMEOUT = 20')) 'py server: name, SDDL and timeout substituted'
Assert ((Get-SpikePrelude).Contains('0x3 | 0x00080000, 0x8, 1,')) 'py: duplex + FIRST_PIPE_INSTANCE, PIPE_REJECT_REMOTE_CLIENTS, nMaxInstances 1'
Assert ((Get-SpikePrelude).Contains('PIPE_RIGHTS = 0x00100083') -and (Get-SpikePrelude).Contains('CLIENT_FLAGS = 0x00100000 | 0x00010000')) 'py: client asks exactly 0x00100083, SQOS identification'
Assert ((Get-SpikePrelude) -notmatch '_p\.CloseHandle\(state') 'py: the server never closes its pipe handle between requests'
Assert ((Get-SpikePrelude).Contains('os._exit(3)')) 'py: process exits if RevertToSelf fails'
Assert ((Get-S5Body $codes.agent) -notmatch 'import ' -and (Get-S5Body $codes.agent).StartsWith('NAME = ')) 'py body: printed body excludes both preludes'

# --- 4. length guard and stop logic (simulated launchers, nothing started) -------------------------------------------
Assert (Test-LaunchLength $py @('-I', '-') 500) "length: '$py -I -' fits ($((Get-LaunchCommandLine $py @('-I','-')).Length) chars)"
$fill = 'x' * (500 - (Get-LaunchCommandLine 'p' @('-I')).Length - 1)
Assert ((Test-LaunchLength 'p' @('-I', $fill) 500) -and -not (Test-LaunchLength 'p' @('-I', ($fill + 'y')) 500)) 'length: exactly 500 fits, 501 refused'
function Invoke-Captured([scriptblock]$Sb) {
    $info = New-Object System.Collections.Generic.List[string]; $ret = $null; $threw = $null
    try { foreach ($x in @(& $Sb 6>&1)) { if ($x -is [Management.Automation.InformationRecord]) { $info.Add("$($x.MessageData)") } else { $ret = $x } } }
    catch { $threw = $_.Exception.Message }
    return @{ Lines = @($info); Ret = $ret; Threw = $threw; Text = (@($info) -join "`n") }
}
$script:calls = 0
$never = { param($f, $a, $c, $w, $o, $e, $i) $script:calls++; return 0 }
$ctxL = @{ Launcher = $never; BgLauncher = $never; Stamp = '20261209-170001'; LogDir = $dir; PyAgent = $py; PyBroker = $py; WdAgent = $dir; WdBroker = $dir
           CredAgent = $null; CredBroker = $null; MaxCommandLine = 500; Stopped = $null; PipeName = $goodName; AgentSid = $A; BrokerSid = $B; ServerTimeout = 20 }
$cap = Invoke-Captured { Invoke-S5Run $ctxL 'agent' 'L1' 'p' @('-I', ($fill + 'y')) 'body' '' }
Assert ($cap.Ret.Exit -eq 'refused-length' -and -not $cap.Ret.Started -and $ctxL.Stopped -eq 'L1' -and $script:calls -eq 0) 'length: 501-char run refused, not launched, spike stopped at L1'
$cap = Invoke-Captured { Invoke-S5Run $ctxL 'agent' 'L2' 'p' @('-I') 'body' '' }
Assert ($cap.Ret.Exit -eq 'not-run' -and $script:calls -eq 0 -and $cap.Text -eq '') 'stop: after a stop the next run launches and prints nothing'
$ctxL.Stopped = $null
$cap = Invoke-Captured { Invoke-S5Py $ctxL 'agent' 'L3' "print('caf$([char]0xE9)')" }
Assert ($cap.Ret.Exit -eq 'refused-ascii' -and $ctxL.Stopped -eq 'L3' -and -not (Test-Path (Join-Path $dir 's5-spike-20261209-170001-L3.py'))) 'ascii: non-ASCII code refused, no stdin file written'
$throwBg = { param($f, $a, $c, $w, $o, $e, $i) throw 'logon failure (simulated)' }
$ctxT = $ctxL.Clone(); $ctxT.Stopped = $null; $ctxT.BgLauncher = $throwBg; $ctxT.Stamp = '20261209-170002'; $script:calls = 0
$cap = Invoke-Captured { Invoke-S5Spike $ctxT }
Assert ($null -eq $cap.Threw -and $ctxT.Stopped -eq 'SRV' -and @($cap.Ret.Verdicts).Count -eq 0 -and $script:calls -eq 0) "stop: server launch failure -> INCONCLUSIVE, no verdicts, no client run ($($cap.Threw))"
Assert ($cap.Text.Contains('INCONCLUSIVE') -and (Get-SpikeSummary $cap.Ret.Verdicts $cap.Ret.StoppedAt) -ceq 'Summary: 0 passed, 0 failed, 0 info; spike INCONCLUSIVE (stopped at SRV).') 'stop: INCONCLUSIVE line and summary'

# --- 5. verdict logic with synthetic RESULT maps ---------------------------------------------------------------------
function M([string]$Text) { return ConvertFrom-ResultLines $Text }
$srvGood = M "RESULT srv_create OK:pid=4242`nRESULT srv_conn1 OK:hello:${A}:1`nRESULT srv_conn2 OK:stop:${A}:1`nRESULT srv_exit OK:2"
$agGood = M ("RESULT k_second_instance DENIED:winerror=5`nRESULT k_pyopen DENIED:winerror=5`nRESULT k_ctypes OK:${A}:1`nRESULT k_server_pid OK:4242`n" +
             "RESULT k_server_token DENIED:winerror=5`nRESULT k_terminate_open DENIED:winerror=5`nRESULT k_stop OK:stop")
$owGood = M 'RESULT k_owner_client DENIED:winerror=5'
function V($S, $Ag, $Ow, [string]$Sid = $A) { $h = [ordered]@{}; $all = Get-SpikeVerdicts $S $Ag $Ow $Sid; foreach ($x in $all) { $h[$x.Id] = $x }; return $h }
$v = V $srvGood $agGood $owGood
Assert ((@($v.Keys) -join ',') -ceq 'srv-create,agent-second-instance,agent-client-pyopen,agent-client-ctypes,caller-sid,imp-level,owner-refused,server-token-read,agent-terminate-denied,server-exit') 'verdict: ten ids in order'
Assert ((@($v.Values | ForEach-Object { $_.Verdict }) -join ',') -ceq 'PASS,PASS,INFO,PASS,PASS,INFO,PASS,INFO,PASS,PASS') 'verdict: expected spike outcome -> 7 PASS, 3 INFO'
Assert ($v['imp-level'].Detail -ceq '1 identification' -and $v['server-token-read'].Detail -like 'denied (winerror 5)*server pid OK:4242') 'verdict: level and token-read details'
Assert ((Get-SpikeSummary (Get-SpikeVerdicts $srvGood $agGood $owGood $A) $null) -ceq 'Summary: 7 passed, 0 failed, 3 info.') 'summary: 7 passed, 0 failed, 3 info.'
$ag231 = M ($agGood.Keys | ForEach-Object { if ($_ -eq 'k_second_instance') { 'RESULT k_second_instance ERROR:OSError:winerror=231' } else { "RESULT $_ $($agGood[$_].Status)$(if ($agGood[$_].Detail) { ':' + $agGood[$_].Detail })" } } | Out-String)
Assert ((V $srvGood $ag231 $owGood)['agent-second-instance'].Verdict -eq 'INFO') 'verdict: second instance refused with 231 only -> INFO (DACL not proven)'
$agMade = M (($agGood.Keys | ForEach-Object { if ($_ -eq 'k_second_instance') { 'RESULT k_second_instance OK:CREATED' } else { "RESULT $_ $($agGood[$_].Status)$(if ($agGood[$_].Detail) { ':' + $agGood[$_].Detail })" } }) -join "`n")
Assert ((V $srvGood $agMade $owGood)['agent-second-instance'].Verdict -eq 'FAIL') 'verdict: second instance created -> FAIL'
$agE13 = M (($agGood.Keys | ForEach-Object { if ($_ -eq 'k_terminate_open') { 'RESULT k_terminate_open DENIED:errno=13' } else { "RESULT $_ $($agGood[$_].Status)$(if ($agGood[$_].Detail) { ':' + $agGood[$_].Detail })" } }) -join "`n")
Assert ((V $srvGood $agE13 $owGood)['agent-terminate-denied'].Verdict -eq 'FAIL') 'verdict: errno=13 without winerror is not a refusal (terminate)'
Assert ((V $srvGood $agGood (M 'RESULT k_owner_client OK:S-1-5-21-111-222-333-1001'))['owner-refused'].Verdict -eq 'FAIL') 'verdict: owner client connected -> FAIL'
Assert ((V $srvGood $agGood (M 'RESULT k_owner_client ERROR:OSError:winerror=2'))['owner-refused'].Verdict -eq 'FAIL') 'verdict: owner client error 2 (pipe absent) is not a refusal'
Assert ((V $srvGood $agGood $owGood $B)['caller-sid'].Verdict -eq 'FAIL') 'verdict: server saw a SID other than the agent -> FAIL'
$srvNoHello = M "RESULT srv_create OK:pid=1`nRESULT srv_conn1 OK:stop:${A}:1`nRESULT srv_exit OK:1"
Assert ((V $srvNoHello $agGood $owGood)['caller-sid'].Verdict -eq 'FAIL' -and (V $srvNoHello $agGood $owGood)['imp-level'].Detail -eq 'not seen') 'verdict: no hello connection -> caller-sid FAIL, level not seen'
$srvTo = M "RESULT srv_create OK:pid=1`nRESULT srv_conn1 OK:hello:${A}:1`nRESULT srv_timeout OK:20"
Assert ((V $srvTo $agGood $owGood)['server-exit'].Verdict -eq 'FAIL') 'verdict: server timed out -> server-exit FAIL'
$srvNo = M 'RESULT srv_create ERROR:OSError:winerror=5'
$vn = V $srvNo (M '') (M '')
Assert ((@($vn.Values | Where-Object { $_.Verdict -eq 'PASS' })).Count -eq 0) 'verdict: server not created, no client results -> no PASS'
Assert ($null -eq (M "RESULT srv_create OK`nRESULT srv_create OK")) 'parser: duplicate id -> null map'
$vd = V $null $null $null
Assert ((@($vd.Values | Where-Object { $_.Verdict -eq 'PASS' })).Count -eq 0 -and $vd['srv-create'].Detail -eq 'missing') 'verdict: null maps (ambiguous evidence) -> no PASS, missing'
# negative control: the self-test outcome as the owner (no DACL refusal possible) must not pass the security cases
$srvSelf = M "RESULT srv_create OK:pid=1`nRESULT srv_conn1 OK:owner:${A}:1`nRESULT srv_conn2 OK:pyopen:${A}:1`nRESULT srv_conn3 OK:hello:${A}:1`nRESULT srv_conn4 OK:stop:${A}:1`nRESULT srv_exit OK:4"
$agSelf = M ("RESULT k_second_instance ERROR:OSError:winerror=231`nRESULT k_pyopen OK:${A}`nRESULT k_ctypes OK:${A}:1`nRESULT k_server_pid OK:1`n" +
             "RESULT k_server_token OK:${A}`nRESULT k_terminate_open OK:OPENED`nRESULT k_stop OK:stop")
$vs = V $srvSelf $agSelf (M "RESULT k_owner_client OK:$A")
Assert ((@($vs.Values | ForEach-Object { $_.Verdict }) -join ',') -ceq 'PASS,INFO,INFO,PASS,PASS,INFO,FAIL,INFO,FAIL,PASS') 'negative control: unrestricted outcome -> owner-refused FAIL, terminate FAIL, second instance INFO'

# --- 6. REAL server/client run as the current user, no -Credential, throw-away pipe ----------------------------------
$me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$pipe = "\\.\pipe\ultron-spike-$stamp"
$ctxR = @{ Launcher = ${function:Invoke-S4StartProcess}; BgLauncher = ${function:Start-S5Background}; Stamp = $stamp; LogDir = $dir
           PyAgent = $py; PyBroker = $py; WdAgent = $dir; WdBroker = $dir; CredAgent = $null; CredBroker = $null; MaxCommandLine = 500
           Stopped = $null; PipeName = $pipe; AgentSid = $me; BrokerSid = $me; ServerTimeout = 20 }
$t0 = Get-Date
$cap = Invoke-Captured { Invoke-S5Spike $ctxR }
$secs = [int]((Get-Date) - $t0).TotalSeconds
Assert ($null -eq $cap.Threw -and $null -eq $ctxR.Stopped -and $null -ne $cap.Ret) "real run: no throw, not stopped ($($cap.Threw); $secs s)"
$rv = [ordered]@{}; if ($cap.Ret) { foreach ($x in @($cap.Ret.Verdicts)) { $rv[$x.Id] = $x } }
$got = @($rv.Values | ForEach-Object { "$($_.Id)=$($_.Verdict)" }) -join ' '
Assert ($rv.Count -eq 10) "real run: ten verdicts ($got)"
foreach ($idp in 'srv-create', 'agent-client-ctypes', 'caller-sid', 'server-exit') { Assert ($rv.Contains($idp) -and $rv[$idp].Verdict -eq 'PASS') "real run: $idp PASS as the owner ($(if ($rv.Contains($idp)) { $rv[$idp].Detail }))" }
Assert ($rv.Contains('caller-sid') -and $rv['caller-sid'].Detail -ceq "server saw $me") 'real run: impersonation read the client SID (own SID here)'
Assert ($rv.Contains('imp-level') -and $rv['imp-level'].Detail -ceq '1 identification') "real run: SQOS identification level reached the server ($(if ($rv.Contains('imp-level')) { $rv['imp-level'].Detail }))"
Assert ($rv.Contains('agent-second-instance') -and $rv['agent-second-instance'].Verdict -ne 'PASS') "real run: second instance as the owner not PASS ($(if ($rv.Contains('agent-second-instance')) { $rv['agent-second-instance'].Detail }))"
Assert ($rv.Contains('owner-refused') -and $rv['owner-refused'].Verdict -eq 'FAIL') 'real run (negative control): owner allowed by its own DACL -> owner-refused FAIL'
Assert ($rv.Contains('agent-terminate-denied') -and $rv['agent-terminate-denied'].Verdict -eq 'FAIL') 'real run (negative control): own process openable -> agent-terminate-denied FAIL'
Assert ($rv.Contains('agent-client-pyopen') -and $rv['agent-client-pyopen'].Detail -ceq "OK:$me") "real run: Python open() client works when the DACL grants GA ($(if ($rv.Contains('agent-client-pyopen')) { $rv['agent-client-pyopen'].Detail }))"
Assert ($rv.Contains('server-token-read') -and $rv['server-token-read'].Detail -like "readable: $me; server pid OK:*") 'real run: own server token readable (owner case)'
Assert ($cap.Text -match 'S5 SPIKE caller-sid PASS' -and $cap.Text -match 'server finished \(exit or timeout line seen\): True') 'real run: verdict lines printed, server finished'
$so = Read-S5File (Join-Path $dir "s5-spike-$stamp-SRV.out")
Assert ($so -match '(?m)^RESULT srv_exit OK:4\s*$' -and $so -notmatch 'srv_timeout') "real run: server served 4 connections and exited by itself before the timeout"
Assert ($secs -lt 20) "real run: finished in $secs s (< server timeout 20 s)"
$files = @(Get-ChildItem -LiteralPath $dir -File | Where-Object { $_.Name -like "s5-spike-$stamp-*" } | ForEach-Object { $_.Name } | Sort-Object)
Assert (($files -join ',') -ceq "s5-spike-$stamp-K4.err,s5-spike-$stamp-K4.out,s5-spike-$stamp-K4.py,s5-spike-$stamp-KA.err,s5-spike-$stamp-KA.out,s5-spike-$stamp-KA.py,s5-spike-$stamp-SRV.err,s5-spike-$stamp-SRV.out,s5-spike-$stamp-SRV.py") "real run: only the 9 expected files written ($($files -join ','))"
$errs = @($files | Where-Object { $_ -like '*.err' } | ForEach-Object { (Read-S5File (Join-Path $dir $_)).Trim() } | Where-Object { $_ })
Assert ($errs.Count -eq 0) "real run: all stderr files empty ($($errs -join ' | '))"
Assert (@(Get-ChildItem '\\.\pipe\' -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq "ultron-spike-$stamp" }).Count -eq 0) 'real run: the spike pipe is gone after the server exited'

Write-Output "scratch folder left in place: $dir"
Write-Output ''
Write-Output "test20: $($script:ok) OK, $($script:bad) FAIL"
if ($script:bad -gt 0) { exit 1 }
