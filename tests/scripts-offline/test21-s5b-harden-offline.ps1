# Offline tests for the S5.0b spike (scripts\s5-harden-spike.ps1). No elevation, no ULTRON account, no password, no network, no ACL
# change on any file. Section 3 runs the REAL harden() code in a child python (runtime\python-broker, -I) as the current user with
# made-up broker/agent SIDs and checks, from this unelevated process, that the child's process and thread DACLs refuse rights.
# Run unelevated:  powershell -NoProfile -ExecutionPolicy Bypass -File D:\ULTRON\tests\scripts-offline\test21-s5b-harden-offline.ps1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$Repo = 'D:\ULTRON'
$script:ok = 0; $script:bad = 0
function Assert([bool]$Cond, [string]$Name) { if ($Cond) { $script:ok++; Write-Output "OK    $Name" } else { $script:bad++; Write-Output "FAIL  $Name" } }
$f = "$Repo\scripts\s5-harden-spike.ps1"
$tok = $null; $err = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($f, [ref]$tok, [ref]$err)
Assert ($err.Count -eq 0) "parse s5-harden-spike.ps1: $($err.Count) errors"
foreach ($d in $ast.FindAll({ $args[0] -is [Management.Automation.Language.FunctionDefinitionAst] }, $true)) { . ([scriptblock]::Create($d.Extent.Text)) }
foreach ($a in $ast.FindAll({ $args[0] -is [Management.Automation.Language.AssignmentStatementAst] -and $args[0].Left.Extent.Text -like '$script:Harden*' }, $false)) { . ([scriptblock]::Create($a.Extent.Text)) }
$raw = [IO.File]::ReadAllText($f)
$code0 = [regex]::Replace($raw, '(?s)<#.*?#>', '', 1)   # the header comment names forbidden things on purpose
Assert ($raw -cmatch '^[\x00-\x7F]*$') 'script is ASCII only'
$mainPart = $raw.Substring($raw.IndexOf('# ---- end of spike runner'))
Assert ($mainPart -notmatch '(?i)icacls|Set-Acl|runtime\\audit|runtime\\secrets|\\workspace') 'main part: no ACL tool, no audit/secrets/workspace path'
Assert (([regex]::Match($code0, '(?s)function Get-HardenPrelude.*?function Test-SidText').Value) -notmatch '(?i)audit|secret|workspace') 'harden helpers name no audit, secret or workspace path'
Assert ($code0 -notmatch 'TerminateProcess\s*\(|WriteProcessMemory|CreateRemoteThread|SuspendThread|SetThreadContext|DuplicateToken') 'never calls an attack API'
Assert ($raw -cmatch "ValidateSet\('off', 'on'\)") 'param -Harden is validated off|on'
Assert ($raw.Contains('-cne ''YES''') -and $raw.Contains('IsInRole')) 'YES gate and elevation check present'

# --- 1. guards and generated code -------------------------------------------------------------------------------------
$A = 'S-1-5-21-111-222-333-1002'; $B = 'S-1-5-21-111-222-333-1003'; $H = 'S-1-5-21-111-222-333-1001'
$name = '\\.\pipe\ultron-spike-20261211-120000'; $sddl = New-SpikeSddl $A $B
foreach ($case in @(@('\\.\pipe\ultron-broker', $sddl, 'on', $B, $H, $A, 'production pipe name'), @($name, $sddl, 'maybe', $B, $H, $A, 'bad mode'),
                    @($name, $sddl, 'on', 'S-1-1-0', $H, $A, 'bad broker sid'), @($name, $sddl, 'on', $B, "$H)(A;;GA;;;WD", $A, 'sddl injection via hasna sid'))) {
    $threw = $false; try { [void](New-HardenServerCode $case[0] $case[1] 20 $case[2] $case[3] $case[4] $case[5]) } catch { $threw = $true }
    Assert $threw "server code refused: $($case[6])"
}
$threw = $false; try { [void](New-HardenOwnerCode $name 0) } catch { $threw = $true }; Assert $threw 'owner code refuses pid 0'
$py = "$Repo\runtime\python-broker\python.exe"
$dir = Join-Path $Repo ".pytest_tmp\s5b-offline-$(Get-Date -Format 'yyyyMMdd-HHmmss')"; New-Item -ItemType Directory -Path $dir | Out-Null
$codes = @{ srv_on = (New-HardenServerCode $name $sddl 20 'on' $B $H $A); srv_off = (New-HardenServerCode $name $sddl 20 'off' $B $H $A)
            agent = (New-HardenAgentCode $name); owner = (New-HardenOwnerCode $name 4242) }
foreach ($k in $codes.Keys) {
    $c = $codes[$k]
    Assert (Test-AsciiOnly $c) "py $k : ASCII only"
    $cf = Join-Path $dir "compile-$k.py"; [IO.File]::WriteAllText($cf, $c, (New-Object Text.UTF8Encoding($false)))
    $out = @(& $py -I -c "import sys; compile(open(sys.argv[1], encoding='ascii').read(), 'spike', 'exec'); print('COMPILED')" $cf 2>&1 | ForEach-Object { "$_" })
    Assert ($LASTEXITCODE -eq 0 -and ($out -join ' ') -ceq 'COMPILED') "py $k : compiles with python -I"
}
Assert ($codes.srv_on.Contains("MODE = 'on'") -and $codes.srv_off.Contains("MODE = 'off'")) 'server code carries the mode'
$ids = @([regex]::Matches($codes.agent, "res\('([a-z_0-9]+)'") | ForEach-Object { $_.Groups[1].Value })
foreach ($c in $script:HardenCases) { Assert ($ids -contains $c) "agent code runs case $c" }

# --- 2. verdict logic (synthetic maps) ----------------------------------------------------------------------------------
$goodDacl = "D:P(A;;GA;;;$B)(A;;GA;;;SY)(A;;0x101001;;;$H)(A;;0x101000;;;$A)"
$goodDacl = $goodDacl + '(A;;0x20000;;;OW)'
Assert (Test-HardenReadback $goodDacl $A $H) 'readback: expected DACL accepted'
Assert (-not (Test-HardenReadback "D:P(A;;GA;;;$B)(A;;0x101001;;;$H)(A;;0x101000;;;$A)" $A $H)) 'readback: missing OWNER RIGHTS ACE refused'
Assert (-not (Test-HardenReadback "D:P(A;;GA;;;$B)(A;;0x101001;;;$H)(A;;0x101001;;;$A)" $A $H)) 'readback: agent with TERMINATE refused'
Assert (-not (Test-HardenReadback "D:P(A;;GA;;;$B)(A;;0x101001;;;$H)" $A $H)) 'readback: missing agent ACE refused'
Assert (-not (Test-HardenReadback "D:(A;;GA;;;$B)(A;;0x101001;;;$H)(A;;0x101000;;;$A)" $A $H)) 'readback: not protected refused'
Assert (-not (Test-HardenReadback "D:P(A;;GA;;;$B)(A;;0x101000;;;$H)(A;;0x101000;;;$A)" $A $H)) 'readback: hasna without TERMINATE refused'
function New-Maps([string]$Mode, [string]$Open) {
    $srv = @{ srv_harden = @{ Status = 'OK'; Detail = "threads=3 dacl=$goodDacl" }; srv_create = @{ Status = 'OK'; Detail = 'pid=1' }; srv_exit = @{ Status = 'OK'; Detail = '2' } }
    $ag = @{ k_ctypes = @{ Status = 'OK'; Detail = "${A}:1" }; k_stop = @{ Status = 'OK'; Detail = 'stop' } }
    foreach ($c in $script:HardenCases) {
        if ($script:HardenAllowed -contains $c -or $Open -eq 'all') { $ag[$c] = @{ Status = 'OK'; Detail = 'OPENED' } } else { $ag[$c] = @{ Status = 'DENIED'; Detail = 'winerror=5' } }
    }
    $ow = @{ k_owner_client = @{ Status = 'DENIED'; Detail = 'winerror=5' }; k_owner_terminate = @{ Status = 'OK'; Detail = 'OPENED' } }
    return @($srv, $ag, $ow)
}
$m = New-Maps 'on' 'none'
$v = Get-HardenVerdicts $m[0] $m[1] $m[2] $A $H 'on'
Assert (@($v | Where-Object { $_.Verdict -eq 'FAIL' }).Count -eq 0) 'on, ideal maps: 0 FAIL'
Assert (@($v | Where-Object { $_.Id -eq 'srv-harden' -and $_.Verdict -eq 'PASS' }).Count -eq 1) 'on: srv-harden PASS'
$m = New-Maps 'on' 'all'
$v = Get-HardenVerdicts $m[0] $m[1] $m[2] $A $H 'on'
Assert (@($v | Where-Object { $_.Verdict -eq 'FAIL' -and $_.Id -eq 'agent-p_terminate' }).Count -eq 1) 'on, agent opens everything: p_terminate FAIL'
Assert (@($v | Where-Object { $_.Verdict -eq 'FAIL' }).Count -eq 16) 'on, agent opens everything: 16 FAIL (all but the 3 allowed)'
$m = New-Maps 'on' 'none'; $m[0].srv_harden = @{ Status = 'ERROR'; Detail = 'OSError:winerror=5' }
$v = Get-HardenVerdicts $m[0] $m[1] $m[2] $A $H 'on'
Assert (@($v | Where-Object { $_.Id -eq 'srv-harden' -and $_.Verdict -eq 'FAIL' }).Count -eq 1) 'on: failed harden is FAIL'
$m = New-Maps 'off' 'all'; $m[0].srv_harden = @{ Status = 'OK'; Detail = 'skipped (off)' }
$v = Get-HardenVerdicts $m[0] $m[1] $m[2] $A $H 'off'
Assert (@($v | Where-Object { $_.Verdict -eq 'FAIL' }).Count -eq 0) 'off: measurement only, 0 FAIL'
Assert (@($v | Where-Object { $_.Id -eq 'off-critical-summary' -and $_.Detail -match '^CRITICAL if real: .*p_vm_write' }).Count -eq 1) 'off: critical summary names p_vm_write'
$m = New-Maps 'off' 'none'; $m[0].srv_harden = @{ Status = 'OK'; Detail = 'skipped (off)' }
$v = Get-HardenVerdicts $m[0] $m[1] $m[2] $A $H 'off'
Assert (@($v | Where-Object { $_.Id -eq 'off-critical-summary' -and $_.Detail -match '^none' }).Count -eq 1) 'off: nothing critical opened -> none'

# --- 3. REAL harden() in a child python, checked from this unelevated parent -------------------------------------------
$me = [Security.Principal.WindowsIdentity]::GetCurrent()
Assert (-not ([Security.Principal.WindowsPrincipal]$me).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) 'test runner is NOT elevated (required for section 3)'
$meSid = $me.User.Value
$FB = 'S-1-5-21-9-9-9-1003'; $FA = 'S-1-5-21-9-9-9-1002'; $FH = 'S-1-5-21-9-9-9-1001'
function Start-Child([string]$Tag, [string]$HasnaSid) {
    $body = "res('harden', lambda: 'threads=%d dacl=%s' % harden('$FB', '$HasnaSid', '$FA'))`nprint('RESULT pid OK:%d' % os.getpid()); sys.stdout.flush()`ntime.sleep(25)`nos._exit(0)`n"
    $code = (Get-PyPrelude) + (Get-SpikePrelude) + (Get-HardenPrelude) + "`n" + $body
    $in = Join-Path $dir "child-$Tag.py"; $o = Join-Path $dir "child-$Tag.out"; $e = Join-Path $dir "child-$Tag.err"
    [IO.File]::WriteAllText($in, $code, (New-Object Text.UTF8Encoding($false)))
    $p = Start-Process -FilePath $py -ArgumentList @('-I', '-') -RedirectStandardInput $in -RedirectStandardOutput $o -RedirectStandardError $e -NoNewWindow -PassThru
    $end = (Get-Date).AddSeconds(20)
    do { Start-Sleep -Milliseconds 300; $txt = Read-S5File $o } while ($txt -notmatch '(?m)^RESULT pid ' -and (Get-Date) -lt $end)
    return @{ Proc = $p; Out = $txt; Err = (Read-S5File $e) }
}
$probe = @"
import ctypes, sys
k = ctypes.WinDLL('kernel32', use_last_error=True)
k.OpenProcess.restype = ctypes.c_void_p
k.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
k.OpenThread.restype = ctypes.c_void_p
k.OpenThread.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
pid = int(sys.argv[1])
for tag, mask in (('terminate', 0x1), ('vm_write', 0x20), ('create_thread', 0x2), ('query_limited', 0x1000), ('write_dac', 0x40000)):
    h = k.OpenProcess(mask, False, pid)
    print(tag, 'OPENED' if h else 'DENIED:%d' % ctypes.get_last_error())
    if h: k.CloseHandle(ctypes.c_void_p(h))
"@
$pf = Join-Path $dir 'probe.py'; [IO.File]::WriteAllText($pf, $probe, (New-Object Text.UTF8Encoding($false)))
foreach ($mode in 'nohasna', 'hasna') {
    $hs = $(if ($mode -eq 'hasna') { $meSid } else { $FH })
    $c = Start-Child $mode $hs
    try {
        $okh = ($c.Out -match '(?m)^RESULT harden OK:threads=\d+ dacl=D:P')
        $dl = [regex]::Match($c.Out, '(?m)^RESULT harden OK:threads=\d+ dacl=(\S+)').Groups[1].Value
        Assert (Test-HardenReadback $dl $FA $hs) "child ($mode): REAL read-back passes Test-HardenReadback: $dl"
        Assert ($c.Out -match 'threads=[1-9]') "child ($mode): at least one thread hardened"
        Assert $okh "child ($mode): harden() ran and read back a protected DACL ($((($c.Out -split "`r?`n") | Select-Object -First 1) -replace '\s+',' ' | ForEach-Object { $_.Substring(0, [Math]::Min(150, $_.Length)) }); err: $($c.Err.Trim()))"
        $cp = [int]([regex]::Match($c.Out, '(?m)^RESULT pid OK:(\d+)').Groups[1].Value)
        $pr = @(& $py -I $pf "$cp" 2>&1 | ForEach-Object { "$_" })
        $r = @{}; foreach ($l in $pr) { $p2 = $l -split ' ', 2; if ($p2.Count -eq 2) { $r[$p2[0]] = $p2[1] } }
        if ($mode -eq 'nohasna') {
            foreach ($t in 'terminate', 'vm_write', 'create_thread', 'query_limited', 'write_dac') { Assert ($r[$t] -ceq 'DENIED:5') "child ($mode): parent open $t -> $($r[$t]) (expected DENIED:5)" }
        } else {
            Assert ($r['terminate'] -ceq 'OPENED') "child ($mode): hasna ACE 0x101001 lets the owner open TERMINATE -> $($r['terminate'])"
            Assert ($r['query_limited'] -ceq 'OPENED') "child ($mode): owner opens QUERY_LIMITED -> $($r['query_limited'])"
            foreach ($t in 'vm_write', 'create_thread', 'write_dac') { Assert ($r[$t] -ceq 'DENIED:5') "child ($mode): owner open $t -> $($r[$t]) (expected DENIED:5)" }
        }
    } finally { try { if (-not $c.Proc.HasExited) { $c.Proc.Kill() } } catch { } }
}
Write-Output ''
Write-Output "Summary: $script:ok passed, $script:bad failed."
if ($script:bad -gt 0) { exit 1 }
