# M1 benchmark launcher (unelevated, offline). Usage: .\scripts\stt-benchmark.ps1 [-Only 01,02] [-Model small] [-LangHint]
param([string]$Only = '', [string]$Model = 'small', [switch]$LangHint)
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$py = Join-Path $repo 'runtime\python-stt\Scripts\python.exe'
$a = @('-I', (Join-Path $PSScriptRoot 'stt-benchmark.py'), '--model', $Model)
if ($Only) { $a += @('--only', $Only) }
if ($LangHint) { $a += '--lang-hint' }
$env:PYTHONIOENCODING = 'utf-8'
& $py @a
