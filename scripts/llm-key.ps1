# Dot-sourced by run-ultron.ps1 -Llm. Reads the model key as a hidden prompt into THIS process's environment (name ULTRON_LLM_KEY only).
# The caller starts the broker, then removes the variable BEFORE any other child is created. Never written to disk, never printed.
function Set-LlmKeyEnv {
    $sec = Read-Host 'Model key (hidden, not stored)' -AsSecureString
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
    try { $env:ULTRON_LLM_KEY = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) }
    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
}
