#Requires -Version 5.1
#Requires -PSEdition Desktop
<#
ULTRON v0.1 launcher: starts the real Tool Broker (as ultron-broker) and the engine + chat page (as ultron-agent), prints the chat URL.
Run from a NORMAL (not admin) PowerShell, ONE command:
    powershell -NoProfile -ExecutionPolicy Bypass -File D:\ULTRON\scripts\run-ultron.ps1
Options: -Model stub (default, offline) | freellm (router, key from scripts\llm-key-set.ps1 or -Llm) | ollama:<name> (local Ollama on this PC); -NoBrowser; -NoWait (return at once);
         -DryRun (read-only checks only, starts nothing, asks for no password).
You type the two account passwords into Windows' own credential prompts; they are SecureStrings handed to Start-Process and are
never printed, stored or logged. The browser URL holds a one-time token after the # sign (kept in logs\ultron-run-<stamp>.json,
readable by you only). Stop: press Enter in this window, or scripts\stop-ultron.ps1, or the STOP button on the page.
Emergency stop = the kill switch (schtasks /run /tn ULTRON\KillSwitch), which also sets the KILL flag.
TEST MODE (-TestMode -TestRoot <dir under D:\ULTRON\.pytest_tmp>): both processes run as the current user on a test pipe (offline tests only).
#>
param(
    [string]$Model = 'stub',
    [switch]$NoBrowser,
    [switch]$NoWait,
    [switch]$NoStt,
    [switch]$Llm,   # ask for the model key (hidden) and give it to the BROKER process only; use with -Model llm
    [switch]$DryRun,
    [switch]$TestMode,
    [string]$TestRoot = '',
    [ValidateRange(5, 300)][int]$ReadySec = 60
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Repo = 'D:\ULTRON'
$LogDir = "$Repo\logs"
$PyAgent = "$Repo\runtime\python-agent\python.exe"
$PyBroker = "$Repo\runtime\python-broker\python.exe"
$PyStt = "$Repo\runtime\python-stt\Scripts\python.exe"
$KillFlag = "$Repo\runtime\kill\KILL"

# ---- pure helpers (offline-tested by tests\security\test_v01_launcher.py) ------------------------------------------------------------------------------------
function Test-ModelSpec([string]$Spec) { return $Spec -cmatch '^(stub|llm|freellm|ollama:[A-Za-z0-9][A-Za-z0-9._:-]{0,63})$' -and $Spec -notmatch '\.\.' }
function New-RunToken {
    $b = New-Object byte[] 32
    $r = New-Object Security.Cryptography.RNGCryptoServiceProvider
    try { $r.GetBytes($b) } finally { $r.Dispose() }
    return ([Convert]::ToBase64String($b).TrimEnd('=').Replace('+', '-').Replace('/', '_'))
}
function ConvertTo-PyStr([string]$S) { if ($S -match "['\r\n]") { throw 'quote or line break in a path' }; return "r'" + $S + "'" }
function Get-BrokerBootstrap([string]$Mode, [string]$Root, [string]$Leaf) {
    if ($Mode -ceq 'production') {
        return "import sys;sys.path.insert(0,r'D:\ULTRON\src');from ultron import broker_service as s;sys.exit(s.main([]))"
    }
    if ($Leaf -cnotmatch '^ultron-test-[0-9a-f]{16}\z') { throw 'bad test pipe leaf' }
    return ("import sys,threading;sys.path.insert(0,r'D:\ULTRON\src');from ultron import broker_service as s;d=s.Deps(stdin=type('B',(),{'read':lambda self:threading.Event().wait()})());sys.exit(s.main(['--test-root',$(ConvertTo-PyStr $Root),'--test-pipe','$Leaf'],d))")
}
function Get-EngineBootstrap([string]$Token, [string]$Spec, [string]$Leaf, [string]$Workspace, [int]$SttPort = 0, [string]$SttToken = '') {
    if ($Token -cnotmatch '^[A-Za-z0-9_-]{43}\z') { throw 'bad token' }
    if (-not (Test-ModelSpec $Spec)) { throw 'bad model spec' }
    $tail = ''
    if ($Leaf) { $tail = ",r'\\.\pipe\$Leaf',$(ConvertTo-PyStr $Workspace)" }
    if ($SttPort -gt 0) {
        if ($SttToken -cnotmatch '^[A-Za-z0-9_-]{43}\z' -or $SttPort -lt 1024 -or $SttPort -gt 65535) { throw 'bad stt port or token' }
        $tail += ",stt_port=$SttPort,stt_token='$SttToken'"
    }
    return "import sys;sys.path.insert(0,r'D:\ULTRON\src');from ultron import engine_main as m;sys.exit(m.main('$Token','$Spec'$tail))"
}
function Get-SttBootstrap([bool]$Fake) {
    $a = ''; if ($Fake) { $a = 'fake=True' }
    return "import sys;sys.path.insert(0,r'D:\ULTRON\src');from ultron.stt.service import main;sys.exit(main($a))"
}
function Get-SttReadyPort([string]$Text) {
    $m = [regex]::Match("$Text", '(?m)^ULTRON-STT READY port=([0-9]{4,5})\s*$')
    if ($m.Success) { return [int]$m.Groups[1].Value }
    return 0
}
# Starts the STT service as the current user (hasna, DL-088). The token goes over a stdin PIPE (never a file, never argv, never the run record).
function Start-Stt([bool]$Fake, [string]$SttToken, [int]$Sec) {
    $psi = New-Object Diagnostics.ProcessStartInfo
    $psi.FileName = $PyStt
    $psi.Arguments = '-I -c "' + (Get-SttBootstrap $Fake) + '"'
    $psi.WorkingDirectory = "$Repo\runtime"
    $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true; $psi.RedirectStandardOutput = $true
    $proc = [Diagnostics.Process]::Start($psi)
    try {
        $proc.StandardInput.WriteLine($SttToken); $proc.StandardInput.Flush()
        $t = $proc.StandardOutput.ReadLineAsync()
        if (-not $t.Wait($Sec * 1000)) { throw 'no READY line in time' }
        $port = Get-SttReadyPort $t.Result
        if ($port -le 0) { throw 'no valid READY line' }
        return @{ Proc = $proc; Port = $port }
    } catch { try { & taskkill.exe /PID $proc.Id /T /F 2>&1 | Out-Null } catch { }; throw }   # the venv python is a launcher: kill its child too
}
function Get-ReadyPort([string]$Text, [int]$ExpectedPid) {
    $m = [regex]::Match("$Text", "(?m)^ULTRON-ENGINE READY pid=$ExpectedPid port=([0-9]{2,5})\s*$")
    if ($m.Success) { return [int]$m.Groups[1].Value }
    return 0
}
function Test-BrokerReady([string]$Text, [int]$ExpectedPid, [string]$Mode) { return [bool]($Text -cmatch "(?m)^ULTRON-BROKER READY pid=$ExpectedPid mode=$Mode\s*$") }
function Read-Shared([string]$Path) {
    try {
        $fs = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite, Delete')
        try { return (New-Object IO.StreamReader($fs)).ReadToEnd() } finally { $fs.Dispose() }
    } catch { return '' }
}
function Test-PipePresent([string]$Leaf) {
    try { return ([IO.Directory]::GetFiles('\\.\pipe\') -contains "\\.\pipe\$Leaf") } catch { return $true }
}
function Test-Alive([int]$ProcId) { try { return [bool](Get-Process -Id $ProcId -ErrorAction Stop) } catch { return $false } }
function Write-Utf8([string]$Path, [string]$Text) { [IO.File]::WriteAllText($Path, $Text, (New-Object Text.UTF8Encoding($false))) }
function Start-Bg([string]$File, $Cred, [string]$Wd, [string]$Out, [string]$Err, [string]$In) {
    $sp = @{ FilePath = $File; ArgumentList = @('-I', '-'); WorkingDirectory = $Wd; NoNewWindow = $true; PassThru = $true
             RedirectStandardOutput = $Out; RedirectStandardError = $Err; RedirectStandardInput = $In }
    if ($null -ne $Cred) { $sp['Credential'] = $Cred }
    return (Start-Process @sp)
}
# ---- end pure helpers ---------------------------------------------------------------------------------------------------------

function Fail([string]$Text) { throw "STOPPED: $Text" }
if (Test-Path Env:\ULTRON_LLM_KEY) { Fail 'ULTRON_LLM_KEY is set in this shell; the engine could inherit it. Remove it and use -Llm instead.' }
if (-not (Test-ModelSpec $Model)) { Fail "unknown -Model '$Model' (use stub, freellm or ollama:<name>)" }
if ($TestMode) {
    if (-not $TestRoot -or $TestRoot -notlike "$Repo\.pytest_tmp\*" -or $TestRoot -match '\.\.') { Fail 'test mode needs -TestRoot below D:\ULTRON\.pytest_tmp' }
}
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$mode = 'production'; if ($TestMode) { $mode = 'test' }
$leaf = ''; $root = $Repo; if ($TestMode) { $leaf = 'ultron-test-' + ((1..16 | ForEach-Object { '{0:x}' -f (Get-Random -Max 16) }) -join ''); $root = $TestRoot }
$workspace = "$root\workspace"

Write-Host "ULTRON v0.1 launcher ($mode mode, model $Model)"
foreach ($f in @($PyAgent, $PyBroker, "$Repo\src\ultron\engine_main.py", "$Repo\src\ultron\broker_service.py")) { if (-not (Test-Path -LiteralPath $f)) { Fail "missing file $f" } }
if (-not $TestMode) {
    $acl = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$Repo\scripts\check-engine-acls.ps1" 2>&1 | ForEach-Object { "$_" }
    if ($LASTEXITCODE -ne 0) { Fail 'check-engine-acls.ps1 is not CLEAN (a file the engine needs is unreadable, see isolation doc 6.12); nothing started' }
    Write-Host 'CHECK: engine ACL check CLEAN'
    if (Test-Path -LiteralPath $KillFlag) { Fail "the KILL flag exists ($KillFlag). Read it, and only when you are sure it is safe delete that one file yourself; nothing started" }
    Write-Host 'CHECK: no KILL flag'
    if (Test-PipePresent 'ultron-broker') { Fail 'a broker pipe already exists (ULTRON seems to be running). Stop it first with scripts\stop-ultron.ps1; nothing started' }
    Write-Host 'CHECK: no broker running yet'
}
if ($DryRun) {
    Write-Host 'DRY RUN: all read-only checks passed. Broker bootstrap:'; Write-Host (Get-BrokerBootstrap $mode $root $leaf)
    Write-Host 'Engine bootstrap (token hidden):'; Write-Host (Get-EngineBootstrap ('x' * 43) $Model $leaf $workspace 54321 ('x' * 43))
    Write-Host 'STT service bootstrap (token comes over stdin):'; Write-Host (Get-SttBootstrap $TestMode)
    if (-not (Test-Path -LiteralPath $PyStt)) { Write-Host "NOTE: $PyStt missing; the launcher would start without voice input." }
    return
}
$credBroker = $null; $credAgent = $null
if (-not $TestMode) {
    Write-Host 'Windows will now ask for the two account passwords (they are not stored or shown).'
    $credBroker = Get-Credential -UserName "$env:COMPUTERNAME\ultron-broker" -Message 'Password for ultron-broker (not stored)'
    $credAgent = Get-Credential -UserName "$env:COMPUTERNAME\ultron-agent" -Message 'Password for ultron-agent (not stored)'
    if ($null -eq $credBroker -or $null -eq $credAgent) { Fail 'a password prompt was cancelled; nothing started' }
}
if (-not (Test-Path -LiteralPath $LogDir)) { New-Item -ItemType Directory -Path $LogDir | Out-Null }
$p = "$LogDir\ultron-run-$stamp"
$token = New-RunToken
$brokerProc = $null; $engineProc = $null; $sttProc = $null; $sttPort = 0; $stopper = "$Repo\scripts\stop-ultron.ps1"
try {
    Write-Utf8 "$p.broker.in" (Get-BrokerBootstrap $mode $root $leaf)
    Write-Host 'STEP: starting the Tool Broker as ultron-broker ...'
    if ($Llm) { . "$PSScriptRoot\llm-key.ps1"; Set-LlmKeyEnv }   # key in this process only while the broker is created
    try { $brokerProc = Start-Bg $PyBroker $credBroker "$Repo\runtime\python-broker" "$p.broker.out" "$p.broker.err" "$p.broker.in" }
    finally { Remove-Item Env:\ULTRON_LLM_KEY -ErrorAction SilentlyContinue }
    $end = (Get-Date).AddSeconds($ReadySec); $ok = $false
    do { if (Test-BrokerReady (Read-Shared "$p.broker.out") $brokerProc.Id $mode) { $ok = $true; break }; if (-not (Test-Alive $brokerProc.Id)) { break }; Start-Sleep -Milliseconds 250 } while ((Get-Date) -lt $end)
    if (-not $ok) { Fail ("the broker did not report READY. stderr: " + (Read-Shared "$p.broker.err").Trim()) }
    Write-Host "OK: broker READY (pid $($brokerProc.Id))"
    if (-not $NoStt) {
        if (-not (Test-Path -LiteralPath $PyStt)) { Write-Host "WARN: $PyStt missing; starting without voice input." -ForegroundColor Yellow }
        else {
            try {
                Write-Host 'STEP: starting the STT service (as you, 127.0.0.1) ...'
                $sttTok = New-RunToken
                $r = Start-Stt $TestMode $sttTok $ReadySec
                $sttProc = $r.Proc; $sttPort = $r.Port
                Write-Host "OK: STT READY (pid $($sttProc.Id), port $sttPort)"
            } catch { Write-Host "WARN: STT service did not start ($($_.Exception.Message)); continuing without voice input." -ForegroundColor Yellow; $sttPort = 0; $sttTok = '' }
        }
    }
    if ($sttPort -le 0) { $sttTok = '' }
    Write-Utf8 "$p.engine.in" (Get-EngineBootstrap $token $Model $leaf $workspace $sttPort $sttTok)
    Write-Host 'STEP: starting the engine and chat page as ultron-agent ...'
    $engineProc = Start-Bg $PyAgent $credAgent "$Repo\runtime\python-agent" "$p.engine.out" "$p.engine.err" "$p.engine.in"
    $end = (Get-Date).AddSeconds($ReadySec); $port = 0
    do { $port = Get-ReadyPort (Read-Shared "$p.engine.out") $engineProc.Id; if ($port -gt 0) { break }; if (-not (Test-Alive $engineProc.Id)) { break }; Start-Sleep -Milliseconds 250 } while ((Get-Date) -lt $end)
    if ($port -le 0) { Fail ("the engine did not report READY. stderr: " + (Read-Shared "$p.engine.err").Trim()) }
    Write-Host "OK: engine READY (pid $($engineProc.Id), port $port)"
} catch {
    Write-Host "FAILED: $($_.Exception.Message)" -ForegroundColor Red
    $partial = @{ stamp = $stamp; mode = $mode; token = $token; port = 0; brokerPid = $(if ($brokerProc) { $brokerProc.Id } else { 0 }); enginePid = $(if ($engineProc) { $engineProc.Id } else { 0 }); sttPid = $(if ($sttProc) { $sttProc.Id } else { 0 }) }
    Write-Utf8 "$p.json" (($partial | ConvertTo-Json))
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $stopper -RunFile "$p.json" | ForEach-Object { Write-Host "  $_" }
    exit 1
}
# The running children keep their stdin file open, so Windows may refuse to delete it now; stop-ultron.ps1 deletes the bootstrap
# files and the run record. They sit in logs\ (you only; ultron-agent is denied there), like the run record that holds the token.
foreach ($f in "$p.broker.in", "$p.engine.in") { try { Remove-Item -LiteralPath $f -ErrorAction Stop } catch { try { Write-Utf8 $f '' } catch { } } }   # the child already read it; if deletion is refused, blank it (it holds the STT token)
$run = @{ stamp = $stamp; mode = $mode; token = $token; port = $port; brokerPid = $brokerProc.Id; enginePid = $engineProc.Id; sttPid = $(if ($sttProc) { $sttProc.Id } else { 0 }); model = $Model }
Write-Utf8 "$p.json" (($run | ConvertTo-Json))
$url = "http://127.0.0.1:$port/#$token"
Write-Host ''
Write-Host 'ULTRON is running. Chat page:'
Write-Host "  $url"
Write-Host "Run record (for stop-ultron.ps1): $p.json"
if (-not $NoBrowser) { try { Start-Process $url } catch { Write-Host 'Could not open the browser; copy the address above into it.' } }
if ($NoWait) { return }
[void](Read-Host 'Press Enter here to STOP ULTRON (or use the STOP button on the page)')
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $stopper -RunFile "$p.json" | ForEach-Object { Write-Host $_ }
