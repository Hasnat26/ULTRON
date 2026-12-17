<#
M1 recorder (unelevated, no install): records the default microphone through Windows MCI to workspace\stt-test\NN.wav (16 kHz mono 16-bit).
For each sentence in docs\stt-test-sentences.md: shows it, Enter = start, Enter = stop. Skips ids already recorded unless -Redo.
Usage: .\scripts\stt-record.ps1 [-Only 01,02] [-Redo]     (audio is personal data: it stays in workspace\, which is git-ignored)
UNVERIFIED on this laptop until the owner runs it (MCI capture needs a working default input device).
#>
param([string]$Only = '', [switch]$Redo)
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$dir = Join-Path $repo 'workspace\stt-test'
New-Item -ItemType Directory -Force $dir | Out-Null
Add-Type -Namespace Ultron -Name Mci -MemberDefinition '[System.Runtime.InteropServices.DllImport("winmm.dll", CharSet=System.Runtime.InteropServices.CharSet.Unicode)] public static extern int mciSendString(string c, System.Text.StringBuilder r, int n, System.IntPtr h);'
function Send-Mci([string]$c) { $rc = [Ultron.Mci]::mciSendString($c, $null, 0, [IntPtr]::Zero); if ($rc -ne 0) { throw "MCI '$c' failed ($rc)" } }
$rows = Get-Content (Join-Path $repo 'docs\stt-test-sentences.md') -Encoding UTF8 | ForEach-Object { if ($_ -match '^\|\s*(\d\d)\s*\|\s*(bn|en|mix)\s*\|\s*(.+?)\s*\|\s*$') { [pscustomobject]@{ Id = $Matches[1]; Lang = $Matches[2]; Text = $Matches[3] } } }
$only = @($Only -split ',' | Where-Object { $_ })
foreach ($r in $rows) {
    if ($only.Count -and $only -notcontains $r.Id) { continue }
    $wav = Join-Path $dir "$($r.Id).wav"
    if ((Test-Path $wav) -and -not $Redo) { continue }
    Write-Host ''; Write-Host "[$($r.Id)] ($($r.Lang))  $($r.Text)"
    [void](Read-Host 'Enter = start recording')
    Send-Mci 'open new type waveaudio alias ustt'
    try {
        Send-Mci 'set ustt time format ms'; Send-Mci 'set ustt bitspersample 16'; Send-Mci 'set ustt channels 1'; Send-Mci 'set ustt samplespersec 16000'; Send-Mci 'set ustt alignment 2'; Send-Mci 'set ustt bytespersec 32000'
        Send-Mci 'record ustt'; Write-Host 'RECORDING ... speak, then press Enter'; [void](Read-Host)
        Send-Mci 'stop ustt'; Send-Mci "save ustt `"$wav`""
    } finally { [void][Ultron.Mci]::mciSendString('close ustt', $null, 0, [IntPtr]::Zero) }
    Write-Host "saved $wav"
}
Write-Host 'done. Score with: .\scripts\stt-benchmark.ps1'
