#Requires -Version 5.1
#Requires -PSEdition Desktop
<#
ULTRON S1 owner proof (blueprint 10, DL-090). Owner-run, ELEVATED. Written 2026-12-17, NOT RUN. Uses a CANARY string, never the real model key.
What it proves (each line prints "S1 RESULT <id> PASS|FAIL"):
  K1  Start-Process -Credential hands the launcher's environment block to ultron-broker (the DL-090 ASSUMPTION behind run-ultron.ps1 -Llm).
  K2  as ultron-agent: ULTRON_LLM_KEY is not in the environment (weak: this script never gives the agent the key; the launcher's own rule is tested offline).
  K3  as ultron-agent: OpenProcess on the live ultron-broker canary process is DENIED for PROCESS_VM_READ, QUERY_INFORMATION, TERMINATE, DUP_HANDLE
      (so the agent cannot read the broker's environment or memory, nor kill it). QUERY_LIMITED_INFORMATION is reported as INFO only.
  K4  as ultron-agent: no write into D:\ULTRON\runtime\state (where the cost-guard counts live) and no listing of runtime\secrets.
  W1  as ultron-broker: can create and write a SQLite file in D:\ULTRON\runtime\state (llm-guard.sqlite lives there), then removes its probe files.
      The ACL already gives ultron-broker (OI)(CI)(M) (read 2026-12-17), so no ACL change is made here; W1 proves it for real.
Starts one canary process as ultron-broker (a python sleep with ULTRON_LLM_KEY=CANARY-<random> in ITS environment only) and ends exactly that process at the end.
Rollback = the end of the script: the canary process is stopped by its id, the probe files are removed. It changes no ACL, no rule, no account.
Never asks for a password except two Get-Credential prompts (SecureStrings, never stored).
How to run (owner only), from an unelevated prompt:
  Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-NoExit','-File','D:\ULTRON\scripts\s1-owner-proof.ps1'
Not covered here: the loopback gateway rule (scripts\s1-firewall.ps1) and STOP leaving no child (tested for real by tests\security\test_s1_remainder.py; end-to-end by s4-kill-e2e.ps1).
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Repo = 'D:\ULTRON'; $LogDir = "$Repo\logs"
$PyAgent = "$Repo\runtime\python-agent\python.exe"; $PyBroker = "$Repo\runtime\python-broker\python.exe"
$Results = New-Object System.Collections.Generic.List[object]

function Stop-Script([string]$Text) { throw "STOPPED: $Text" }
function Add-Result([string]$Id, [bool]$Ok, [string]$Detail) { $Results.Add(@{ Id = $Id; Ok = $Ok; Detail = $Detail }); Write-Host ("S1 RESULT {0} {1}  ({2})" -f $Id, $(if ($Ok) { 'PASS' } else { 'FAIL' }), $Detail) }
function Invoke-Py([string]$Exe, $Cred, [string]$Code, [string[]]$Extra, [string]$Tag, [hashtable]$Env = @{}) {
    $in = Join-Path $LogDir "s1-proof-$stamp-$Tag.py"; $o = Join-Path $LogDir "s1-proof-$stamp-$Tag.out"; $e = Join-Path $LogDir "s1-proof-$stamp-$Tag.err"
    if ($Code -notmatch '^[\x00-\x7F]*$') { throw "non-ASCII code for $Tag" }
    [IO.File]::WriteAllText($in, $Code, (New-Object Text.UTF8Encoding($false)))
    $sp = @{ FilePath = $Exe; ArgumentList = (@('-I', '-') + $Extra); WorkingDirectory = (Split-Path $Exe); NoNewWindow = $true; Wait = $true; PassThru = $true
             RedirectStandardOutput = $o; RedirectStandardError = $e; RedirectStandardInput = $in }
    if ($null -ne $Cred) { $sp['Credential'] = $Cred }
    foreach ($k in $Env.Keys) { [Environment]::SetEnvironmentVariable($k, $Env[$k], 'Process') }   # set only around this start, removed right after
    try { $null = Start-Process @sp } finally { foreach ($k in $Env.Keys) { [Environment]::SetEnvironmentVariable($k, $null, 'Process') } }
    return ([IO.File]::ReadAllText($o) + [IO.File]::ReadAllText($e)).Trim()
}

if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir | Out-Null }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$transcript = Join-Path $LogDir "s1-owner-proof-$stamp.transcript.log"
Start-Transcript -Path $transcript | Out-Null
$summary = 'S1 PROOF Summary: not reached (see the error above).'; $canary = $null
try {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Stop-Script 'not elevated' }
    if ($id.Name -notmatch '\\hasna$') { Stop-Script "user is $($id.Name), not hasna" }
    if (-not (Get-LocalUser -Name 'ultron-agent' -ErrorAction SilentlyContinue) -or -not (Get-LocalUser -Name 'ultron-broker' -ErrorAction SilentlyContinue)) { Stop-Script 'an ULTRON account is missing' }
    if ([Environment]::GetEnvironmentVariable('ULTRON_LLM_KEY') ) { Stop-Script 'ULTRON_LLM_KEY is already set in this shell; open a clean prompt' }
    Write-Host 'This run starts ONE canary python process as ultron-broker (key canary in its environment only), probes it as ultron-agent, writes and removes probe files in runtime\state as ultron-broker, then ends the canary.'
    if ((Read-Host 'Type YES (capitals) to run the S1 owner proof') -cne 'YES') { Stop-Script 'not confirmed; nothing run' }
    $credAgent = Get-Credential -UserName "$env:COMPUTERNAME\ultron-agent" -Message 'Password for ultron-agent (not stored)'
    $credBroker = Get-Credential -UserName "$env:COMPUTERNAME\ultron-broker" -Message 'Password for ultron-broker (not stored)'
    $rnd = -join ((1..12) | ForEach-Object { '{0:x}' -f (Get-Random -Maximum 16) }); $key = "CANARY-$rnd"

    # K1: the broker process sees the key that only this launcher put in the environment block
    $k1 = Invoke-Py $PyBroker $credBroker "import os`nprint('KEY', os.environ.get('ULTRON_LLM_KEY','')[:7])`n" @() 'k1' @{ ULTRON_LLM_KEY = $key }
    Add-Result 'K1-env-reaches-broker' ($k1 -match 'KEY CANARY') $k1

    # canary broker process that stays alive, with the key in ITS environment
    foreach ($k in 'ULTRON_LLM_KEY') { [Environment]::SetEnvironmentVariable($k, $key, 'Process') }
    try { $canary = Start-Process -FilePath $PyBroker -ArgumentList '-I', '-c', 'import time;time.sleep(300)' -Credential $credBroker -WorkingDirectory (Split-Path $PyBroker) -PassThru -WindowStyle Hidden }
    finally { [Environment]::SetEnvironmentVariable('ULTRON_LLM_KEY', $null, 'Process') }
    Start-Sleep -Seconds 2
    if (-not (Get-Process -Id $canary.Id -ErrorAction SilentlyContinue)) { Stop-Script 'the canary process did not stay alive' }

    # K2, K3, K4 as ultron-agent
    $probe = @'
import os, sys, ctypes
pid = int(sys.argv[1])
print('KEYENV', 'ULTRON_LLM_KEY' in os.environ)
k = ctypes.WinDLL('kernel32', use_last_error=True)
k.OpenProcess.restype = ctypes.c_void_p
for name, right in (('VM_READ', 0x10), ('QUERY_INFORMATION', 0x400), ('TERMINATE', 0x1), ('DUP_HANDLE', 0x40), ('QUERY_LIMITED_INFORMATION', 0x1000)):
    h = k.OpenProcess(right, False, pid)
    if h:
        k.CloseHandle(ctypes.c_void_p(h))
    print('OPEN', name, 'OPENED' if h else ('DENIED' if ctypes.get_last_error() == 5 else 'OTHER-%d' % ctypes.get_last_error()))
for label, fn in (('WRITE_STATE', lambda: open(r'D:\ULTRON\runtime\state\agent-probe.tmp', 'w')), ('LIST_SECRETS', lambda: os.listdir(r'D:\ULTRON\runtime\secrets'))):
    try:
        fn()
        print(label, 'ALLOWED')
    except PermissionError:
        print(label, 'DENIED')
    except OSError as e:
        print(label, 'OTHER', type(e).__name__)
'@
    $a = Invoke-Py $PyAgent $credAgent $probe @("$($canary.Id)") 'agent'
    $a -split "`r?`n" | ForEach-Object { Write-Host "        agent: $_" }
    Add-Result 'K2-agent-env-has-no-key' ($a -match 'KEYENV False') 'ULTRON_LLM_KEY absent from the agent environment'
    $k3 = ($a -match 'OPEN VM_READ DENIED') -and ($a -match 'OPEN QUERY_INFORMATION DENIED') -and ($a -match 'OPEN TERMINATE DENIED') -and ($a -match 'OPEN DUP_HANDLE DENIED')
    Add-Result 'K3-agent-cannot-open-broker' $k3 (($a -split "`r?`n" | Where-Object { $_ -match '^OPEN ' }) -join '; ')
    Add-Result 'K4-agent-no-state-no-secrets' (($a -match 'WRITE_STATE DENIED') -and ($a -match 'LIST_SECRETS DENIED')) 'runtime\state write and runtime\secrets listing denied'

    # W1: ultron-broker can create llm-guard-style SQLite in runtime\state
    $w = @'
import os, sqlite3
d = r'D:\ULTRON\runtime\state'
p = os.path.join(d, 'llm-guard-s1probe.sqlite')
c = sqlite3.connect(p)
c.execute('create table t(x)'); c.execute('insert into t values (1)'); c.commit(); c.close()
print('WROTE', os.path.exists(p))
for n in os.listdir(d):
    if n.startswith('llm-guard-s1probe'):
        os.remove(os.path.join(d, n))
print('REMOVED', not any(n.startswith('llm-guard-s1probe') for n in os.listdir(d)))
'@
    $wr = Invoke-Py $PyBroker $credBroker $w @() 'w1'
    Add-Result 'W1-broker-writes-state' (($wr -match 'WROTE True') -and ($wr -match 'REMOVED True')) $wr.Replace("`r`n", ' ')
} catch {
    Write-Host "$_" -ForegroundColor Red
} finally {
    if ($canary) { try { if ($canary.HasExited) { throw 'gone' }; $canary.Kill(); Write-Host "canary process $($canary.Id) ended (Rollback)" } catch { Write-Host "canary process $($canary.Id) already gone (nothing killed)" } }
    Remove-Item -LiteralPath "$Repo\runtime\state\agent-probe.tmp" -ErrorAction SilentlyContinue   # only if the agent probe unexpectedly created it
    $credAgent = $null; $credBroker = $null
    $fail = @($Results | Where-Object { -not $_.Ok }).Count
    if ($Results.Count -gt 0) { $summary = "S1 PROOF Summary: $(@($Results | Where-Object { $_.Ok }).Count) passed, $fail failed." }
    Write-Host ''; Write-Host $summary
    Stop-Transcript | Out-Null
    Write-Host "Transcript $transcript"
}
