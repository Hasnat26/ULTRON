<#
M2 owner-run step (unelevated, you). ONE real FreeLLMAPI call with a synthetic prompt, through the guard/registry/audit.
Before: (1) edit policy\llm.json: base_url (e.g. http://127.0.0.1:<port>/v1); (2) edit policy\provider-registry.json: fill the line for each
provider key you keep in FreeLLMAPI and set zero_cost_confirmed true ONLY for those you verified free; remove the others from FreeLLMAPI.
Run:  powershell -NoProfile -ExecutionPolicy Bypass -File D:\ULTRON\scripts\m2-real-call.ps1
It asks for the key as a hidden prompt; the key lives only in this PowerShell process and the python child's environment, and is removed after.
Rollback: delete workspace\m2 (guard counts, audit); revert the two policy files with git.
#>
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$py = Join-Path $repo '.venv\Scripts\python.exe'
$sec = Read-Host 'FreeLLMAPI key (hidden, not stored)' -AsSecureString
$bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
try {
    $env:ULTRON_LLM_KEY = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
    & $py (Join-Path $PSScriptRoot 'm2-real-call.py')
    exit $LASTEXITCODE
} finally {
    Remove-Item Env:\ULTRON_LLM_KEY -ErrorAction SilentlyContinue
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
}
