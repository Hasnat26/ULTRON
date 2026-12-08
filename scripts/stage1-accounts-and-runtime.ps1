#Requires -Version 5.1
#Requires -PSEdition Desktop
<#
ULTRON isolation, stage 1 (docs/architecture/isolation-options-v1.md, section 6.7).

Does ONLY this:
  1. create local users ultron-agent and ultron-broker (standard, not admin)
  2. make sure both are members of the local Users group
  3. copy the Python 3.14.10 folder twice (robocopy /E, never deletes):
       -> D:\ULTRON\runtime\python-agent
       -> D:\ULTRON\runtime\python-broker
  4. print verification commands (does not run them)

Changes NO ACLs, NO firewall rules, creates NO scheduled tasks, starts NO process as the new accounts.
Run stage 2 immediately afterwards (see the doc).

How to run (owner only): open "Windows PowerShell" (5.1, not pwsh 7; the LocalAccounts
cmdlets are a Windows PowerShell module) with "Run as administrator", then:
  powershell -NoProfile -ExecutionPolicy Bypass -File D:\ULTRON\scripts\stage1-accounts-and-runtime.ps1

Passwords are read twice each with Read-Host -AsSecureString (no echo), must match, and are
collected before any change is made. They are passed straight to New-LocalUser and are never
written to a file, the transcript or the screen. A separate YES is required for copying the
third-party packages found in the source install's Lib\site-packages.
ASSUMPTION: Start-Transcript does not record the characters typed into Read-Host -AsSecureString.
#>

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$RepoRoot   = 'D:\ULTRON'
$LogDir     = Join-Path $RepoRoot 'logs'
$Source     = 'C:\Users\hasna\AppData\Local\Programs\Python\Python314'
$ExpectedPy = 'Python 3.14.10'
$Accounts   = @(
    @{ Name = 'ultron-agent';  Description = 'ULTRON engine (low privilege)';  Runtime = Join-Path $RepoRoot 'runtime\python-agent' },
    @{ Name = 'ultron-broker'; Description = 'ULTRON broker (low privilege)'; Runtime = Join-Path $RepoRoot 'runtime\python-broker' }
)

function Write-Action([string]$Text) { Write-Host "ACTION: $Text" -ForegroundColor Cyan }
function Write-Check([string]$Text)  { Write-Host "CHECK:  $Text" }
function Stop-Script([string]$Text)  { throw "STOPPED: $Text" }

function Read-NewPassword([string]$Account) {
    # Asks twice, no echo. The two entries are compared in unmanaged memory, which is
    # zeroed immediately; the plain text is never assigned to a PowerShell variable,
    # written to a file or printed. Returns the first SecureString.
    for ($try = 1; $try -le 3; $try++) {
        $first  = Read-Host -AsSecureString "Password for $Account"
        $second = Read-Host -AsSecureString "Repeat password for $Account"
        $p1 = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($first)
        $p2 = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($second)
        try {
            $len1 = [Runtime.InteropServices.Marshal]::ReadInt32($p1, -4)
            $len2 = [Runtime.InteropServices.Marshal]::ReadInt32($p2, -4)
            $same = ($len1 -eq $len2) -and ($len1 -gt 0)
            for ($i = 0; $same -and $i -lt $len1; $i++) {
                if ([Runtime.InteropServices.Marshal]::ReadByte($p1, $i) -ne [Runtime.InteropServices.Marshal]::ReadByte($p2, $i)) { $same = $false }
            }
        } finally {
            [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($p1)
            [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($p2)
        }
        $second.Dispose()
        if ($same) { return $first }
        $first.Dispose()
        Write-Host "The two entries do not match (or are empty). Try again ($try of 3)." -ForegroundColor Yellow
    }
    Stop-Script "passwords for $Account did not match three times"
}

if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir | Out-Null }
$stamp      = Get-Date -Format 'yyyyMMdd-HHmmss'
$Transcript = Join-Path $LogDir "stage1-$stamp.transcript.log"
Start-Transcript -Path $Transcript | Out-Null

try {
    Write-Host "ULTRON stage 1 - accounts and Python runtime copies"
    Write-Host "Transcript: $Transcript"

    # --- Pre-checks (read-only) -------------------------------------------------
    $principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Stop-Script 'not elevated. Open Windows PowerShell with "Run as administrator".'
    }
    Write-Check 'running elevated'

    foreach ($a in $Accounts) {
        if (Get-LocalUser -Name $a.Name -ErrorAction SilentlyContinue) { Stop-Script "user $($a.Name) already exists. Run stage1-rollback.ps1 first or review manually." }
        if (Test-Path $a.Runtime) { Stop-Script "$($a.Runtime) already exists. Nothing is overwritten; remove it by hand first." }
    }
    Write-Check 'users do not exist yet; runtime target folders do not exist yet'

    if (-not (Test-Path (Join-Path $Source 'python.exe'))) { Stop-Script "source Python not found at $Source" }
    $ver = (& (Join-Path $Source 'python.exe') --version) 2>&1
    if ("$ver".Trim() -ne $ExpectedPy) { Stop-Script "source Python reports '$ver', expected '$ExpectedPy'" }
    Write-Check "source Python: $ver"

    $needMB = [math]::Ceiling(2 * ((Get-ChildItem $Source -Recurse -File -Force | Measure-Object Length -Sum).Sum) / 1MB)
    $freeMB = [math]::Floor((Get-PSDrive D).Free / 1MB)
    if ($freeMB -lt ($needMB + 1024)) { Stop-Script "D: has $freeMB MB free; need $needMB MB plus 1 GB margin" }
    Write-Check "space: need about $needMB MB, D: has $freeMB MB free"

    # --- Third-party packages in the source install (separate confirmation) -----
    $sp = Join-Path $Source 'Lib\site-packages'
    Write-Host ''
    Write-Host "Contents of $sp that will be copied into BOTH runtimes:"
    Write-Host '  Directories:'
    Get-ChildItem $sp -Directory -Force | Where-Object { $_.Name -notlike '*.dist-info' } | Sort-Object Name | ForEach-Object { Write-Host "    $($_.Name)" }
    Write-Host '  *.dist-info (installed distributions):'
    Get-ChildItem $sp -Directory -Force -Filter '*.dist-info' | Sort-Object Name | ForEach-Object { Write-Host "    $($_.Name)" }
    Write-Host 'NOTE: in the copies, run pip only as "python -m pip". The Scripts\*.exe launchers (pip.exe etc.)'
    Write-Host '      were built for the original install path and may point back to it (ASSUMPTION).'
    $answerSp = Read-Host 'Type YES (capitals) to copy these packages into both runtimes, anything else to stop'
    if ($answerSp -cne 'YES') { Stop-Script 'site-packages copy not confirmed; no changes made' }

    # --- Plan and confirmation --------------------------------------------------
    Write-Host ''
    Write-Host 'This script will:'
    foreach ($a in $Accounts) {
        Write-Host "  - create local user $($a.Name) (standard user, password typed by you, password never expires)"
        Write-Host "  - ensure $($a.Name) is a member of the local group Users"
        Write-Host "  - robocopy $Source -> $($a.Runtime) (/E, no deletion)"
    }
    Write-Host 'It will NOT change ACLs, firewall rules or scheduled tasks, and will start no process as the new users.'
    Write-Host ''
    $answer = Read-Host 'Type YES (capitals) to continue, anything else to stop'
    if ($answer -cne 'YES') { Stop-Script 'not confirmed; no changes made' }

    # --- Passwords (collected before any change) ---------------------------------
    $passwords = @{}
    foreach ($a in $Accounts) { $passwords[$a.Name] = Read-NewPassword $a.Name }

    # --- Changes ----------------------------------------------------------------
    foreach ($a in $Accounts) {
        $pw = $passwords[$a.Name]
        $passwords.Remove($a.Name)
        Write-Action "New-LocalUser -Name $($a.Name) -Description '$($a.Description)' -PasswordNeverExpires -AccountNeverExpires -Password <hidden>"
        New-LocalUser -Name $a.Name -Description $a.Description -Password $pw -PasswordNeverExpires -AccountNeverExpires | Out-Null
        $pw.Dispose()
        Remove-Variable pw

        # UNVERIFIED whether New-LocalUser already adds the account to Users; check before adding.
        $isMember = @(Get-LocalGroupMember -Group 'Users' | Where-Object { $_.Name -like "*\$($a.Name)" }).Count -gt 0
        if ($isMember) {
            Write-Check "$($a.Name) is already a member of Users; Add-LocalGroupMember skipped"
        } else {
            Write-Action "Add-LocalGroupMember -Group Users -Member $($a.Name)"
            Add-LocalGroupMember -Group 'Users' -Member $a.Name
        }
    }

    foreach ($a in $Accounts) {
        $rcLog = Join-Path $LogDir "stage1-$stamp-robocopy-$($a.Name).log"
        Write-Action "robocopy `"$Source`" `"$($a.Runtime)`" /E /COPY:DAT /DCOPY:DAT /R:1 /W:1 /NP /LOG:`"$rcLog`""
        & robocopy $Source $a.Runtime /E /COPY:DAT /DCOPY:DAT /R:1 /W:1 /NP "/LOG:$rcLog" | Out-Null
        $rc = $LASTEXITCODE
        if ($rc -ge 8) { Stop-Script "robocopy failed for $($a.Runtime) with exit code $rc (see $rcLog)" }
        Write-Check "robocopy exit code $rc (0-7 = success) for $($a.Runtime)"
    }

    # --- Verification commands (printed, not run) ------------------------------
    Write-Host ''
    Write-Host 'Stage 1 changes done. Verify with (as hasna; starts no process as the new users):'
    Write-Host '  Get-LocalUser ultron-agent, ultron-broker | Select-Object Name, Enabled, PasswordExpires'
    Write-Host '  Get-LocalGroupMember Users | Where-Object Name -like "*ultron*"'
    Write-Host '  Get-LocalGroupMember Administrators | Where-Object Name -like "*ultron*"   # must be empty'
    Write-Host '  D:\ULTRON\runtime\python-agent\python.exe --version                          # Python 3.14.10'
    Write-Host '  D:\ULTRON\runtime\python-broker\python.exe --version                         # Python 3.14.10'
    Write-Host '  D:\ULTRON\runtime\python-agent\python.exe -m venv D:\ULTRON\.pytest_tmp\venv-check-agent'
    Write-Host '  D:\ULTRON\runtime\python-broker\python.exe -m venv D:\ULTRON\.pytest_tmp\venv-check-broker'
    Write-Host ''
    Write-Host 'NEXT: run stage 2 now. Start no process as ultron-agent or ultron-broker before stage 2 is complete.'
}
catch {
    Write-Host $_.Exception.Message -ForegroundColor Red
    Write-Host 'Stopped on first error. Changes made before this point remain; see the transcript. Rollback: scripts\stage1-rollback.ps1'
    throw
}
finally {
    Stop-Transcript | Out-Null
}
