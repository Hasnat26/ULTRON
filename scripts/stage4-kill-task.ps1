#Requires -Version 5.1
#Requires -PSEdition Desktop
<#
ULTRON Stage 4: create the on-demand scheduled task ULTRON\KillSwitch (docs/architecture/stage4-kill-design-v1.md). Elevated, owner only.
Written 2026-12-11, NOT RUN. Run it only AFTER stage4-kill-apply.ps1 and stage4-kill-verify.ps1 passed (the script ACL must be locked first).
Does ONLY this:
   1. pre-checks: elevated; user is hasna; scripts\kill.ps1 exists; the task does not exist yet (never overwrites)
   2. builds the task XML (no trigger, run level highest, interactive token of hasna, 1 minute limit, absolute powershell path,
      arguments -NoProfile -NonInteractive -ExecutionPolicy Bypass -File D:\ULTRON\scripts\kill.ps1), checks it, shows it, asks YES
   3. schtasks /create /tn ULTRON\KillSwitch /xml <file>  (the XML file goes to logs\), then reads the task back and compares
Then sets the task security descriptor (hasna, Administrators, SYSTEM only: the ULTRON accounts cannot read or run it, DL-053 ii) and reads it back.
It does NOT run the task and never starts kill.ps1. No password is asked or stored (interactive token: it runs only while hasna is signed in).
Rollback: stage4-kill-rollback.ps1 deletes the task.
How to run (owner only), from an unelevated prompt:
  Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-NoExit','-File','D:\ULTRON\scripts\stage4-kill-task.ps1'
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Repo       = 'D:\ULTRON'
$LogDir     = Join-Path $Repo 'logs'
$KillScript = "$Repo\scripts\kill.ps1"
$TaskName   = 'ULTRON\KillSwitch'
$Schtasks   = 'C:\Windows\System32\schtasks.exe'

function Write-Action([string]$Text) { Write-Host "ACTION: $Text" -ForegroundColor Cyan }
function Write-Check([string]$Text)  { Write-Host "CHECK:  $Text" }
function Stop-Script([string]$Text)  { throw "STOPPED: $Text" }

$KillExe  = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
$KillArgs = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File D:\ULTRON\scripts\kill.ps1'

function New-KillTaskXml([string]$Sid) {
    $e = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
    $a = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File D:\ULTRON\scripts\kill.ps1'
    return @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>ULTRON kill switch (on demand only; scripts\kill.ps1)</Description></RegistrationInfo>
  <Principals><Principal id="Author"><UserId>$Sid</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><AllowHardTerminate>true</AllowHardTerminate><StartWhenAvailable>false</StartWhenAvailable><Enabled>true</Enabled><ExecutionTimeLimit>PT1M</ExecutionTimeLimit></Settings>
  <Actions Context="Author"><Exec><Command>$e</Command><Arguments>$a</Arguments></Exec></Actions>
</Task>
"@
}
function Test-KillTaskXml([string]$Xml, [string]$Sid) {
    try { $x = [xml]$Xml } catch { return @{ Ok = $false; Reason = 'XML does not parse' } }
    $n = { param($name) @($x.SelectNodes("//*[local-name()='$name']")) }
    # Task Scheduler normalises 'no trigger' to an EMPTY <Triggers />; only a Triggers element with a trigger inside is a failure
    foreach ($tr in @(& $n 'Triggers')) { if ($tr.HasChildNodes) { return @{ Ok = $false; Reason = 'task has a trigger' } } }
    $ex = @(& $n 'Exec'); if ($ex.Count -ne 1) { return @{ Ok = $false; Reason = "Exec count is $($ex.Count), not 1" } }
    $cmd = @(& $n 'Command'); $arg = @(& $n 'Arguments')
    if ($cmd.Count -ne 1 -or $cmd[0].InnerText -cne 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe') { return @{ Ok = $false; Reason = 'command is not the absolute powershell.exe' } }
    if ($arg.Count -ne 1 -or $arg[0].InnerText -cne '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File D:\ULTRON\scripts\kill.ps1') { return @{ Ok = $false; Reason = 'arguments differ from the expected kill.ps1 line' } }
    $u = @(& $n 'UserId'); if ($u.Count -ne 1 -or $u[0].InnerText -cne $Sid) { return @{ Ok = $false; Reason = 'UserId is not the expected SID' } }
    $l = @(& $n 'LogonType'); if ($l.Count -ne 1 -or $l[0].InnerText -cne 'InteractiveToken') { return @{ Ok = $false; Reason = 'LogonType is not InteractiveToken' } }
    $r = @(& $n 'RunLevel'); if ($r.Count -ne 1 -or $r[0].InnerText -cne 'HighestAvailable') { return @{ Ok = $false; Reason = 'RunLevel is not HighestAvailable' } }
    $t = @(& $n 'ExecutionTimeLimit'); if ($t.Count -ne 1 -or $t[0].InnerText -cne 'PT1M') { return @{ Ok = $false; Reason = 'ExecutionTimeLimit is not PT1M' } }
    return @{ Ok = $true; Reason = 'exact' }
}

function New-KillTaskSddl([string]$HasnaSid) {
    return "D:P(A;;FA;;;$HasnaSid)(A;;FA;;;BA)(A;;FA;;;SY)"
}
function Test-KillTaskSddl([string]$Sddl, [string]$HasnaSid) {
    # Task Scheduler adds extra ALLOW ACEs for the principals that already have full control (real read-back 2026-12-11: a second
    # READ ACE for hasna). Accepted: allow ACEs for hasna, Administrators, SYSTEM only, each with a full-control ACE. Rejected: any
    # other principal (agent, broker, Users, Everyone ...), any deny or non-standard ACE.
    try { $sd = New-Object Security.AccessControl.RawSecurityDescriptor($Sddl) } catch { return @{ Ok = $false; Reason = 'SDDL does not parse' } }
    if ($null -eq $sd.DiscretionaryAcl) { return @{ Ok = $false; Reason = 'no DACL' } }
    $allowed = @($HasnaSid, 'S-1-5-32-544', 'S-1-5-18'); $haveFull = @()
    foreach ($a in $sd.DiscretionaryAcl) {
        if (-not ($a -is [Security.AccessControl.CommonAce])) { return @{ Ok = $false; Reason = 'non-standard ACE' } }
        $sid = $a.SecurityIdentifier.Value
        if ("$($a.AceQualifier)" -ne 'AccessAllowed') { return @{ Ok = $false; Reason = "ACE is not an allow: $($a.AceQualifier) $sid" } }
        if ("$($a.AceType)" -ne 'AccessAllowed') { return @{ Ok = $false; Reason = "ACE type is $($a.AceType) (callback/object ACEs are refused): $sid" } }
        if ([int]$a.AceFlags -ne 0) { return @{ Ok = $false; Reason = "ACE has flags $([int]$a.AceFlags) (inherit-only/inherit flags are refused): $sid" } }
        if ($allowed -notcontains $sid) { return @{ Ok = $false; Reason = "unexpected principal: $sid (mask $([int]$a.AccessMask))" } }
        if ([int]$a.AccessMask -eq 2032127 -and [int]$a.AceFlags -eq 0) { $haveFull += $sid }
    }
    $lack = @($allowed | Where-Object { $haveFull -notcontains $_ })
    if ($lack.Count -gt 0) { return @{ Ok = $false; Reason = "no full-control ACE for: $($lack -join ', ')" } }
    return @{ Ok = $true; Reason = 'only hasna, Administrators, SYSTEM' }
}
function Test-KillTaskOwner([string]$Sddl, [string]$HasnaSid) {
    # the OWNER of an object keeps implicit WRITE_DAC: the task must be owned by hasna, Administrators or SYSTEM, never by an ULTRON account
    try { $sd = New-Object Security.AccessControl.RawSecurityDescriptor($Sddl) } catch { return @{ Ok = $false; Reason = 'SDDL does not parse' } }
    if ($null -eq $sd.Owner) { return @{ Ok = $false; Reason = 'no owner in the descriptor (was it read with OWNER information?)' } }
    $o = $sd.Owner.Value
    if (@($HasnaSid, 'S-1-5-32-544', 'S-1-5-18') -contains $o) { return @{ Ok = $true; Reason = "owner $o" } }
    return @{ Ok = $false; Reason = "task owner is $o (must be hasna, Administrators or SYSTEM)" }
}
function Invoke-KillTaskCheck([string]$H, [string]$TaskName) {
    # READ-ONLY: queries the task XML and its security descriptor; changes nothing
    $qx = Invoke-Native 'C:\Windows\System32\schtasks.exe' @('/query', '/tn', $TaskName, '/xml')
    if ($qx.ExitCode -ne 0) { return @{ Ok = $false; Reason = "cannot read the task: $($qx.Output)"; SdText = '' } }
    $c = Test-KillTaskXml $qx.Output $H
    $parts = $TaskName.Split('\'); $sdText = ''
    try { $svc = New-Object -ComObject Schedule.Service; $svc.Connect(); $sdText = [string]$svc.GetFolder('\' + $parts[0]).GetTask($parts[1]).GetSecurityDescriptor(5) } catch { $sdText = '' }
    $sc = Test-KillTaskSddl $sdText $H; $oc = Test-KillTaskOwner $sdText $H
    return @{ Ok = ($c.Ok -and $sc.Ok -and $oc.Ok); Reason = "xml: $($c.Reason); sd: $($sc.Reason); owner: $($oc.Reason)"; SdText = $sdText }
}

function Get-KillTaskObject {
    $svc = New-Object -ComObject Schedule.Service; $svc.Connect()
    return $svc.GetFolder('\ULTRON').GetTask('KillSwitch')
}

# ---- shared with stage4-kill-task/-rollback/-verify (test23 checks the copies are identical) ----------------------------
# Windows PowerShell 5.1: a native command whose stderr is redirected (2>&1, *> $null) throws under $ErrorActionPreference='Stop'
# (verify run 112733, 2026-12-11: schtasks /query of a missing task). Native calls go through this wrapper: EAP Continue only
# around the call, the exit code is returned, nothing else is swallowed.
function Invoke-Native([string]$Exe, [string[]]$ArgList) {
    $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try {
        $out = & $Exe @ArgList 2>&1 | ForEach-Object { "$_" } | Out-String
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $old }
    return @{ ExitCode = $code; Output = $out }
}
function Test-TaskExists([string]$Name) {
    $r = Invoke-Native 'C:\Windows\System32\schtasks.exe' @('/query', '/tn', $Name)
    return ($r.ExitCode -eq 0)
}
# ---- end of shared functions -------------------------------------------------------------------------------------------

# ---- main -----------------------------------------------------------------------------------------------------------------
if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir | Out-Null }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
Start-Transcript -Path (Join-Path $LogDir "stage4-kill-task-$stamp.transcript.log") | Out-Null
$summary = 'S4 KILL TASK RESULT: not reached (see the error above).'; $exit = 1
try {
    Write-Host "ULTRON Stage 4 kill task (stamp $stamp)"
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Stop-Script 'not elevated' }
    if ($id.Name -notmatch '\\hasna$') { Stop-Script "user is $($id.Name), not hasna" }
    $H = $id.User.Value
    if (-not (Test-Path -LiteralPath $KillScript -PathType Leaf)) { Stop-Script "kill.ps1 missing: $KillScript" }
    if (Test-TaskExists $TaskName) {
        Write-Host "Task $TaskName already existed: NOT recreated, NOT modified. Read-only check:"
        $ex = Invoke-KillTaskCheck $H $TaskName
        Write-Check "task SD read: $($ex.SdText)"
        Write-Check "check result: $($ex.Ok) ($($ex.Reason))"
        if ($ex.Ok) { $summary = 'S4 KILL TASK RESULT: PASS (task already existed; read-only check; not recreated)'; $exit = 0 } else { $summary = "S4 KILL TASK RESULT: FAIL (task already existed, nothing changed): $($ex.Reason)" }
        return
    }
    $xml = New-KillTaskXml $H
    $t = Test-KillTaskXml $xml $H
    if (-not $t.Ok) { Stop-Script "built XML fails its own check: $($t.Reason)" }
    Write-Host $xml
    Write-Host "kill.ps1 SHA-256 now: $((Get-FileHash -LiteralPath $KillScript -Algorithm SHA256).Hash)"
    if ((Read-Host "Type YES (capitals) to create the task $TaskName (it will NOT be run)") -cne 'YES') { Stop-Script 'not confirmed; nothing created' }
    $file = Join-Path $LogDir "stage4-kill-task-$stamp.xml"
    [IO.File]::WriteAllText($file, $xml, [Text.Encoding]::Unicode)
    Write-Action "schtasks /create /tn $TaskName /xml $file"
    $cr = Invoke-Native $Schtasks @('/create', '/tn', $TaskName, '/xml', $file)
    Write-Host $cr.Output
    if ($cr.ExitCode -ne 0) { Stop-Script 'schtasks /create failed; nothing to roll back' }
    $qx = Invoke-Native $Schtasks @('/query', '/tn', $TaskName, '/xml')
    if ($qx.ExitCode -ne 0) { Stop-Script "task created but cannot be read back: $($qx.Output); do not run it, tell Claude" }
    $back = $qx.Output
    $c = Test-KillTaskXml $back $H
    Write-Check "task read-back matches: $($c.Ok) ($($c.Reason))"
    Write-Action 'set the task security descriptor: hasna, Administrators, SYSTEM only (ultron-agent and ultron-broker get nothing)'
    $tk = Get-KillTaskObject
    $tk.SetSecurityDescriptor((New-KillTaskSddl $H), 0)
    $sdBack = [string](Get-KillTaskObject).GetSecurityDescriptor(4)
    $sc = Test-KillTaskSddl $sdBack $H
    Write-Check "task SD read-back: $sdBack"
    Write-Check "task SD exact (agent/broker denied by absence): $($sc.Ok) ($($sc.Reason))"
    if ($c.Ok -and -not $sc.Ok) { $c = $sc }
    if ($c.Ok) { $summary = 'S4 KILL TASK RESULT: PASS (created, not run)'; $exit = 0 } else { $summary = "S4 KILL TASK RESULT: FAIL read-back ($($c.Reason)); review, delete with stage4-kill-rollback.ps1" }
} catch {
    Write-Host "$_" -ForegroundColor Red
} finally {
    Write-Host ''
    Write-Host $summary
    Stop-Transcript | Out-Null
}
exit $exit
