#Requires -Version 5.1
#Requires -PSEdition Desktop
<#
M4 demo (no LLM): calls app.open, folder.open, system.status and file.search through ultron.broker_client.BrokerClient (the engine's own
path) against a REAL broker process, prints PASS / DENIED / FAIL / SKIP per call and a SUMMARY line. Run as you (not admin):
    powershell -NoProfile -ExecutionPolicy Bypass -File D:\ULTRON\scripts\m4-demo.ps1 [-SkipGui]
The broker runs in TEST MODE as you (the production pipe only accepts ultron-agent, so it is not used here) on a scratch root under
D:\ULTRON\.pytest_tmp\m4-demo-<stamp>: own workspace with one file, own policy\computer.json = your real apps + the scratch workspace as the
only folder. Your real policy, workspace, audit log and keys are not touched. The scratch folder is left in place (git-ignored); delete it yourself.
Without -SkipGui it really opens an Explorer window and each app in policy\computer.json, then does what STOP does: closes the Explorer
window (scripts\close-folder-windows.ps1) and ends the broker, which ends the apps through the job object.
Exit code 0 only if no call failed.
#>
param([switch]$SkipGui)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$Repo = 'D:\ULTRON'
$py = "$Repo\.venv\Scripts\python.exe"
if (-not (Test-Path -LiteralPath $py)) { throw "STOPPED: $py not found" }

$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$root = "$Repo\.pytest_tmp\m4-demo-$stamp"
$ws = "$root\workspace"
foreach ($d in $ws, "$root\runtime\kill", "$root\runtime\audit", "$root\policy") { [void](New-Item -ItemType Directory -Force -Path $d) }
Set-Content -LiteralPath "$ws\m4-demo-note.txt" -Value 'synthetic demo file' -Encoding ASCII

$apps = [ordered]@{}
$real = Get-Content -LiteralPath "$Repo\policy\computer.json" -Raw | ConvertFrom-Json
foreach ($p in $real.apps.PSObject.Properties) { $apps[$p.Name] = [string]$p.Value }
[IO.File]::WriteAllText("$root\policy\computer.json", ([ordered]@{ apps = $apps; folders = @($ws) } | ConvertTo-Json -Depth 4), (New-Object Text.UTF8Encoding($false)))

$leaf = 'ultron-test-' + (-join ((1..16) | ForEach-Object { '{0:x}' -f (Get-Random -Maximum 16) }))
$boot = "import sys;sys.path.insert(0,r'$Repo\src');from ultron import broker_service as s;sys.exit(s.main(['--test-root',r'$root','--test-pipe','$leaf']))"
$psi = New-Object Diagnostics.ProcessStartInfo
$psi.FileName = $py; $psi.Arguments = "-I -c `"$boot`""; $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
$psi.RedirectStandardInput = $true; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
$broker = [Diagnostics.Process]::Start($psi)
$exit = 1
try {
    $line = $broker.StandardOutput.ReadLineAsync()
    if (-not $line.Wait(15000) -or $line.Result -notmatch '^ULTRON-BROKER READY') {
        $err = $broker.StandardError.ReadToEndAsync(); [void]$err.Wait(2000)
        throw "STOPPED: test broker did not start: $($line.Result) $($err.Result)"
    }
    Write-Host "Broker (test mode, pid $($broker.Id)): $($line.Result)"
    # job check: remember which processes with the apps' names already run, so what appears after app.open is attributable to the demo
    $procNames = @(); foreach ($k in $apps.Keys) { $b = [IO.Path]::GetFileNameWithoutExtension([string]$apps[$k]); $procNames += $b; if ($b -eq 'calc') { $procNames += 'CalculatorApp', 'Calculator' } }
    $before = @(); if ($procNames.Count -and -not $SkipGui) { $before = @(Get-Process -Name $procNames -ErrorAction SilentlyContinue | ForEach-Object { $_.Id }) }
    $sg = if ($SkipGui) { '1' } else { '0' }
    $out = & $py -I "$Repo\scripts\m4-demo.py" "\\.\pipe\$leaf" $ws "$root\policy\computer.json" $sg 2>&1
    $exit = $LASTEXITCODE
    $out | ForEach-Object { Write-Host $_ }
    if (-not $SkipGui) {
        Start-Sleep -Seconds 2
        Write-Host 'STOP step: closing the Explorer window the demo opened, then ending the broker (its job object ends the apps).'
        & "$Repo\scripts\close-folder-windows.ps1" -Roots @($ws)
        if ($procNames.Count) {
            $new = @(Get-Process -Name $procNames -ErrorAction SilentlyContinue | Where-Object { $before -notcontains $_.Id })
            $broker.StandardInput.Close(); [void]$broker.WaitForExit(8000); Start-Sleep -Seconds 3   # STOP: the broker ends, its job should end the apps
            foreach ($p in $new) {
                if (Get-Process -Id $p.Id -ErrorAction SilentlyContinue) { Write-Host "JOB     ESCAPED  $($p.ProcessName) pid $($p.Id) is STILL RUNNING after the broker ended: not in the job (document as an exception; close it by hand)" }
                else { Write-Host "JOB     STAYED   $($p.ProcessName) pid $($p.Id) ended with the broker" }
            }
            if (-not $new.Count) { Write-Host 'JOB     UNKNOWN  no new process with the app names was seen (app.open not run, or the app started under another name)' }
        }
    }
} finally {
    try { $broker.StandardInput.Close() } catch { }
    if (-not $broker.WaitForExit(8000)) { Write-Host "Broker pid $($broker.Id) did not end by itself; end it with scripts\stop-ultron.ps1 or the kill switch."; $exit = 1 }
    else { Write-Host "Broker ended (exit $($broker.ExitCode))." }
}
exit $exit
