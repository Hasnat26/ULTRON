#Requires -Version 5.1
#Requires -PSEdition Desktop
<#
Closes Explorer windows that show one of -Roots (or a subfolder of one). Used by scripts\stop-ultron.ps1 and scripts\m4-demo.ps1 so that
STOP also closes the window folder.open opened. It closes WINDOWS through the shell COM object, it never ends a process, and it only
sees windows of the account that runs it (you, hasna).
Limits (shortcut): it cannot tell a window ULTRON opened from one you opened yourself on the same folder, so both close; a window with
several tabs closes with all its tabs. If the broker runs as ultron-broker, a window it opens is not on your desktop (UNVERIFIED) and
there is nothing to close here.
#>
param([Parameter(Mandatory)][string[]]$Roots)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$norm = @()
foreach ($r in $Roots) { try { $norm += [IO.Path]::GetFullPath($r).TrimEnd('\') } catch { } }
$closed = 0
try {
    $shell = New-Object -ComObject Shell.Application
    foreach ($w in @($shell.Windows())) {
        try {
            if ($w.FullName -notlike '*\explorer.exe') { continue }
            $p = [string]$w.Document.Folder.Self.Path
            if (-not $p) { continue }
            $p = [IO.Path]::GetFullPath($p).TrimEnd('\')
            foreach ($r in $norm) {
                if ($p.Equals($r, [StringComparison]::OrdinalIgnoreCase) -or $p.StartsWith($r + '\', [StringComparison]::OrdinalIgnoreCase)) {
                    $w.Quit()
                    $closed++
                    break
                }
            }
        } catch { }   # a window that vanished or is not a file-system folder: skip it
    }
} catch { Write-Host "Explorer: could not list windows: $($_.Exception.Message)"; return }
Write-Host "Explorer: closed $closed window(s) showing the ULTRON folders."
