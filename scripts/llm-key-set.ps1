#Requires -Version 5.1
#Requires -PSEdition Desktop
<#
ULTRON owner script (2026-12-18). Run from a NORMAL PowerShell as the owner (not admin):
    powershell -NoProfile -ExecutionPolicy Bypass -File D:\ULTRON\scripts\llm-key-set.ps1
Asks for the FreeLLMAPI key (hidden) and stores it in D:\ULTRON\runtime\secrets\llm.key.
It does NOT touch the folder ACL (set once by s4-acls.ps1: owner/SYSTEM/Admins full, ultron-broker read, engine account denied, inheritance off).
The new file only INHERITS that ACL, and is checked read-only afterwards. The key is never printed, logged or put in a command line.
Re-run it to replace the key. Delete the file to remove it. The broker uses ULTRON_LLM_KEY (the -Llm prompt) first, then this file.
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$Dir = 'D:\ULTRON\runtime\secrets'; $File = "$Dir\llm.key"
$me = [Security.Principal.WindowsIdentity]::GetCurrent().User
$broker = (New-Object Security.Principal.NTAccount("$env:COMPUTERNAME\ultron-broker")).Translate([Security.Principal.SecurityIdentifier])
$ok = @($me.Value, 'S-1-5-18', 'S-1-5-32-544', $broker.Value)

# Read-only check of a file ACL: inheriting, owned by me, Allow only for the four accounts, and the broker has no write right.
function Test-KeyFileAcl([string]$Path) {
    $acl = Get-Acl -LiteralPath $Path
    if ($acl.AreAccessRulesProtected) { return $false }
    if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $me.Value) { return $false }
    foreach ($r in $acl.Access) {
        $sid = $r.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
        if ($r.AccessControlType -eq 'Allow') {
            if ($ok -notcontains $sid) { return $false }
            if ($sid -eq $broker.Value -and ($r.FileSystemRights -band ([Security.AccessControl.FileSystemRights]'WriteData,AppendData,Delete,ChangePermissions,TakeOwnership,WriteAttributes,WriteExtendedAttributes'))) { return $false }
        }
    }
    return $true
}

if (-not (Test-Path -LiteralPath $Dir)) { throw 'STOPPED: runtime\secrets does not exist; it is created and locked by s4-acls.ps1, not by this script' }
$sec = Read-Host 'FreeLLMAPI key (hidden, stored only in runtime\secrets\llm.key)' -AsSecureString
$bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
try { $plain = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
if ($plain -notmatch '^[\x21-\x7e]{1,512}$') { throw 'STOPPED: the key must be 1-512 printable characters without spaces; nothing written' }
try {
    if (Test-Path -LiteralPath $File) { Remove-Item -LiteralPath $File -Force }
    New-Item -ItemType File -Path $File | Out-Null   # inherits the folder ACL
    if (-not (Test-KeyFileAcl $File)) { Remove-Item -LiteralPath $File -Force; throw 'STOPPED: the new file ACL is not as designed (run scripts\s4-verify.ps1); file removed, no key written' }
    [IO.File]::WriteAllText($File, $plain, [Text.Encoding]::ASCII)
} finally { $plain = $null }
Write-Host 'OK: key stored. ACL read back (inherited from runtime\secrets):'
(Get-Acl -LiteralPath $File).Access | ForEach-Object { Write-Host ("  {0}  {1}  {2}" -f $_.IdentityReference, $_.AccessControlType, $_.FileSystemRights) }
