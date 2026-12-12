#Requires -Version 5.1
#Requires -PSEdition Desktop
<#
ULTRON S5.6 batch-logon task, APPLY (docs/architecture/broker-s56-batch-design-v1.md). Owner-run, ELEVATED. Written 2026-12-11, NOT RUN.
Does ONLY this:
   1. pre-checks: elevated; user is hasna; both accounts exist; the task folder \ULTRON exists (it holds KillSwitch; this script never creates it); task \ULTRON\Broker does NOT exist;
      runtime\state exists; SID file present; no broker python process; no pipe \\.\pipe\ultron-broker; git clean
   2. builds the task XML (no trigger, on demand only; principal ultron-broker, logon type S4U or Password, LeastPrivilege; action = runtime\python-broker\python.exe -I -c <production bootstrap>),
      checks it against its own checker, prints it, asks YES
   3. registers the task through the Task Scheduler COM API with the task security descriptor (hasna, Administrators, SYSTEM only) given in the same call
   4. reads the XML and the security descriptor back and checks them
It NEVER starts the task (s56-batch-verify.ps1 does). -LogonType S4U (default): no password is asked or stored. -LogonType Password: Get-Credential for ultron-broker; the password goes straight into the
registration call and is cleared afterwards (Task Scheduler then holds it; it is never written to a file, a log or the transcript by this script).
Undo: scripts\s56-batch-rollback.ps1. SEC proof stays OPEN until s56-batch-verify.ps1 has passed and the owner has signed.
How to run (owner only), from an unelevated prompt:
  Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-NoExit','-File','D:\ULTRON\scripts\s56-batch-apply.ps1'
#>
param([ValidateSet('S4U', 'Password')][string]$LogonType = 'S4U')

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Repo      = 'D:\ULTRON'
$LogDir    = Join-Path $Repo 'logs'
$PyBroker  = "$Repo\runtime\python-broker\python.exe"
$StateDir  = "$Repo\runtime\state"
$SidFile   = "$Repo\runtime\config\broker-sids.txt"
$TaskName  = 'ULTRON\Broker'

function Write-Action([string]$Text) { Write-Host "ACTION: $Text" -ForegroundColor Cyan }
function Write-Check([string]$Text)  { Write-Host "CHECK:  $Text" }
function Stop-Script([string]$Text)  { throw "STOPPED: $Text" }

# ---- shared (test27 checks the copies are identical) -----------------------------------------------------------------------------------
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
function Get-BrokerBootstrap([string]$Mode, [string]$TestRoot, [string]$TestPipeLeaf) {
    if ($Mode -ceq 'production') {
        if ($TestRoot -or $TestPipeLeaf) { throw 'production bootstrap takes no test arguments' }
        return "import sys;sys.path.insert(0,r'D:\ULTRON\src');from ultron import broker_service as s;sys.exit(s.main([]))"
    }
    if ($Mode -ceq 'test') {
        if (-not $TestRoot -or $TestPipeLeaf -cnotmatch '^ultron-test-[0-9a-f]{16}\z') { throw 'test bootstrap needs a root and an ultron-test-<16 hex> pipe leaf' }
        return ("import sys,threading;sys.path.insert(0,r'D:\ULTRON\src');from ultron import broker_service as s;d=s.Deps(stdin=type('B',(),{'read':lambda self:threading.Event().wait()})());sys.exit(s.main(['--test-root',$(ConvertTo-PyStr $TestRoot),'--test-pipe','$TestPipeLeaf'],d))")
    }
    throw "unknown mode '$Mode'"
}
# ---- end of shared ---------------------------------------------------------------------------------------------------------------------

# ---- pure functions (tests\scripts-offline\test27-s56-batch-offline.ps1) ---------------------------------------------------------------
function New-BrokerTaskXml([string]$Account, [string]$LogonType) {
    if ($LogonType -cne 'S4U' -and $LogonType -cne 'Password') { throw "unknown logon type '$LogonType'" }
    if ($Account -cnotmatch '^[A-Za-z0-9._-]+\\ultron-broker\z') { throw "not the ultron-broker account: '$Account'" }
    $e = 'D:\ULTRON\runtime\python-broker\python.exe'
    $a = '-I -c "' + (Get-BrokerBootstrap 'production' $null $null) + '"'
    $w = 'D:\ULTRON\runtime\python-broker'
    return @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>ULTRON broker (S5.6 batch-logon proof; on demand only; src\ultron\broker_service.py)</Description></RegistrationInfo>
  <Principals><Principal id="Author"><UserId>$Account</UserId><LogonType>$LogonType</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
  <Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><AllowHardTerminate>true</AllowHardTerminate><StartWhenAvailable>false</StartWhenAvailable><AllowStartOnDemand>true</AllowStartOnDemand><Enabled>true</Enabled><Hidden>false</Hidden><ExecutionTimeLimit>PT0S</ExecutionTimeLimit></Settings>
  <Actions Context="Author"><Exec><Command>$e</Command><Arguments>$a</Arguments><WorkingDirectory>$w</WorkingDirectory></Exec></Actions>
</Task>
"@
}
function Test-BrokerTaskSddl([string]$Sddl, [string]$HasnaSid, [string]$BrokerSid) {
    # Task Scheduler adds ONE read ACE for the run-as account (real read-back 2026-12-12: FILE_GENERIC_READ 1179785 for ultron-broker). Allow exactly
    # that: one plain allow ACE, broker SID, that mask. Any other broker ACE (write right, deny, flags, duplicate) fails; the rest must pass the KillSwitch check, so any agent ACE fails.
    if (-not $BrokerSid) { return @{ Ok = $false; Reason = 'no broker SID to check against' } }
    try { $sd = New-Object Security.AccessControl.RawSecurityDescriptor($Sddl) } catch { return @{ Ok = $false; Reason = 'SDDL does not parse' } }
    if ($null -eq $sd.DiscretionaryAcl) { return @{ Ok = $false; Reason = 'no DACL' } }
    $idx = @(); for ($i = 0; $i -lt $sd.DiscretionaryAcl.Count; $i++) { $a = $sd.DiscretionaryAcl[$i]; if ($a -is [Security.AccessControl.CommonAce] -and $a.SecurityIdentifier.Value -ceq $BrokerSid) { $idx += $i } }
    if ($idx.Count -gt 1) { return @{ Ok = $false; Reason = "$($idx.Count) ACEs for the broker (at most one read ACE is allowed)" } }
    if ($idx.Count -eq 1) {
        $a = $sd.DiscretionaryAcl[$idx[0]]
        if ("$($a.AceQualifier)" -ne 'AccessAllowed' -or "$($a.AceType)" -ne 'AccessAllowed' -or [int]$a.AceFlags -ne 0 -or [int]$a.AccessMask -ne 1179785) { return @{ Ok = $false; Reason = "broker ACE is not a plain read allow: $($a.AceQualifier) $($a.AceType) flags $([int]$a.AceFlags) mask $([int]$a.AccessMask)" } }
        $sd.DiscretionaryAcl.RemoveAce($idx[0])
    }
    return (Test-KillTaskSddl $sd.GetSddlForm([Security.AccessControl.AccessControlSections]::All) $HasnaSid)
}
function Test-BrokerTaskXml([string]$Xml, [string]$Sid, [string]$Account, [string]$LogonType) {
    try { $x = [xml]$Xml } catch { return @{ Ok = $false; Reason = 'XML does not parse' } }
    $n = { param($name) @($x.SelectNodes("//*[local-name()='$name']")) }
    # Task Scheduler normalises 'no trigger' to an EMPTY <Triggers />; only a Triggers element with a trigger inside is a failure
    foreach ($tr in @(& $n 'Triggers')) { if ($tr.HasChildNodes) { return @{ Ok = $false; Reason = 'task has a trigger' } } }
    $ex = @(& $n 'Exec'); if ($ex.Count -ne 1) { return @{ Ok = $false; Reason = "Exec count is $($ex.Count), not 1" } }
    $cmd = @(& $n 'Command'); $arg = @(& $n 'Arguments'); $wd = @(& $n 'WorkingDirectory')
    if ($cmd.Count -ne 1 -or $cmd[0].InnerText -cne 'D:\ULTRON\runtime\python-broker\python.exe') { return @{ Ok = $false; Reason = 'command is not runtime\python-broker\python.exe' } }
    if ($arg.Count -ne 1 -or $arg[0].InnerText -cne ('-I -c "' + (Get-BrokerBootstrap 'production' $null $null) + '"')) { return @{ Ok = $false; Reason = 'arguments differ from -I -c plus the production bootstrap' } }
    if ($wd.Count -ne 1 -or $wd[0].InnerText -cne 'D:\ULTRON\runtime\python-broker') { return @{ Ok = $false; Reason = 'WorkingDirectory is not runtime\python-broker' } }
    $u = @(& $n 'UserId'); if ($u.Count -ne 1 -or ($u[0].InnerText -cne $Sid -and $u[0].InnerText -ine $Account)) { return @{ Ok = $false; Reason = 'UserId is not the ultron-broker account or SID' } }
    if ($LogonType -cne 'S4U' -and $LogonType -cne 'Password') { return @{ Ok = $false; Reason = 'unknown expected logon type' } }
    $l = @(& $n 'LogonType'); if ($l.Count -ne 1 -or $l[0].InnerText -cne $LogonType) { return @{ Ok = $false; Reason = "LogonType is not $LogonType" } }
    # Task Scheduler drops elements whose value is the schema default on read-back (seen 2026-12-12: RunLevel, Enabled): absent = default, any explicit other value or a duplicate fails.
    # ExecutionTimeLimit (default PT72H, wanted PT0S), LogonType and the Exec fields are NOT defaults here, so they stay required.
    $r = @(& $n 'RunLevel'); if ($r.Count -gt 1 -or ($r.Count -eq 1 -and $r[0].InnerText -cne 'LeastPrivilege')) { return @{ Ok = $false; Reason = 'RunLevel is not LeastPrivilege' } }
    $t = @(& $n 'ExecutionTimeLimit'); if ($t.Count -ne 1 -or $t[0].InnerText -cne 'PT0S') { return @{ Ok = $false; Reason = 'ExecutionTimeLimit is not PT0S' } }
    $m = @(& $n 'MultipleInstancesPolicy'); if ($m.Count -gt 1 -or ($m.Count -eq 1 -and $m[0].InnerText -cne 'IgnoreNew')) { return @{ Ok = $false; Reason = 'MultipleInstancesPolicy is not IgnoreNew' } }
    $en = @(& $n 'Enabled'); if ($en.Count -gt 1 -or ($en.Count -eq 1 -and $en[0].InnerText -cne 'true')) { return @{ Ok = $false; Reason = 'task is not enabled' } }
    return @{ Ok = $true; Reason = 'exact' }
}
function Test-S56ApplyPreflight($F) {
    if (-not $F.Elevated) { return @{ Ok = $false; Reason = 'not elevated' } }
    if ("$($F.UserName)" -notmatch '\\hasna$') { return @{ Ok = $false; Reason = "user is $($F.UserName), not hasna" } }
    if (-not "$($F.AgentSid)") { return @{ Ok = $false; Reason = 'ultron-agent does not exist' } }
    if (-not "$($F.BrokerSid)") { return @{ Ok = $false; Reason = 'ultron-broker does not exist' } }
    if ("$($F.LogonType)" -cne 'S4U' -and "$($F.LogonType)" -cne 'Password') { return @{ Ok = $false; Reason = "logon type '$($F.LogonType)' is not S4U or Password" } }
    if (-not $F.FolderExists) { return @{ Ok = $false; Reason = 'task folder \ULTRON does not exist (run stage4-kill-task.ps1 first; this script never creates it)' } }
    if ($F.TaskExists) { return @{ Ok = $false; Reason = 'task \ULTRON\Broker already exists: nothing was changed. Use s56-batch-verify.ps1 to test it or s56-batch-rollback.ps1 to remove it' } }
    if (-not $F.StateExists) { return @{ Ok = $false; Reason = 'runtime\state does not exist (run s5-state-apply.ps1)' } }
    if (-not $F.SidFileOk) { return @{ Ok = $false; Reason = 'SID file missing (run s5-sidfile.ps1)' } }
    if ($F.BrokerPythonRunning) { return @{ Ok = $false; Reason = 'a runtime\python-broker process is already running' } }
    if ($F.PipeExists) { return @{ Ok = $false; Reason = 'the pipe \\.\pipe\ultron-broker already exists' } }
    if (-not $F.GitClean) { return @{ Ok = $false; Reason = 'git working tree is not clean' } }
    return @{ Ok = $true; Reason = '' }
}
function Test-PipePresent([string]$Leaf) {
    try { return ([IO.Directory]::GetFiles('\\.\pipe\') -contains "\\.\pipe\$Leaf") } catch { return $true }  # fail closed: if the pipe list cannot be read, treat the pipe as PRESENT (preflight stops, c7-pipe-gone and c2-neg FAIL)
}
# ---- end of pure functions ----------------------------------------------------------------------------------------------------------------

# ---- main -----------------------------------------------------------------------------------------------------------------------------------
if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir | Out-Null }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$transcript = Join-Path $LogDir "s56-batch-apply-$stamp.transcript.log"
Start-Transcript -Path $transcript | Out-Null
$summary = 'S56 APPLY RESULT: not reached (see the error above).'; $exit = 1
try {
    Write-Host "ULTRON S5.6 batch-logon task apply (stamp $stamp, LogonType $LogonType)"
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Stop-Script 'not elevated' }
    if ($id.Name -notmatch '\\hasna$') { Stop-Script "user is $($id.Name), not hasna" }
    $H = $id.User.Value
    $agent = Get-LocalUser -Name 'ultron-agent' -ErrorAction SilentlyContinue; $broker = Get-LocalUser -Name 'ultron-broker' -ErrorAction SilentlyContinue
    $aSid = ''; if ($agent) { $aSid = $agent.SID.Value }; $bSid = ''; if ($broker) { $bSid = $broker.SID.Value }
    $account = "$env:COMPUTERNAME\ultron-broker"
    Write-Check "OWNER IDENTITY $($id.Name) $H; ultron-agent $aSid; ultron-broker $bSid"
    $folderOk = $false; $svc = New-Object -ComObject Schedule.Service; $svc.Connect()
    try { $null = $svc.GetFolder('\ULTRON'); $folderOk = $true } catch { $folderOk = $false }
    $git = @(& git -C $Repo status --porcelain 2>&1 | ForEach-Object { "$_" })
    $bpy = @(Get-CimInstance Win32_Process -Filter "Name='python.exe'" | Where-Object { $_.ExecutablePath -and [string]::Equals($_.ExecutablePath, $PyBroker, [StringComparison]::OrdinalIgnoreCase) })
    $facts = @{ Elevated = $true; UserName = $id.Name; AgentSid = $aSid; BrokerSid = $bSid; LogonType = $LogonType; FolderExists = $folderOk; TaskExists = (Test-TaskExists $TaskName)
                StateExists = (Test-Path -LiteralPath $StateDir -PathType Container); SidFileOk = (Test-Path -LiteralPath $SidFile -PathType Leaf); BrokerPythonRunning = ($bpy.Count -gt 0)
                PipeExists = (Test-PipePresent 'ultron-broker'); GitClean = ($git.Count -eq 0) }
    $pre = Test-S56ApplyPreflight $facts
    if (-not $pre.Ok) { if ($git.Count) { $git | ForEach-Object { Write-Host "git: $_" } }; Stop-Script $pre.Reason }
    $xml = New-BrokerTaskXml $account $LogonType
    $self = Test-BrokerTaskXml $xml $bSid $account $LogonType
    if (-not $self.Ok) { Stop-Script "built XML fails its own check: $($self.Reason)" }
    $sddl = New-KillTaskSddl $H
    Write-Host $xml
    Write-Host "task security descriptor to set: $sddl (hasna, Administrators, SYSTEM only; after registration Task Scheduler itself adds a read ACE for the task principal ultron-broker, accepted DL-080; ultron-agent gets nothing)"
    foreach ($f in @("$Repo\src\ultron\broker_service.py", "$Repo\scripts\s56-batch-apply.ps1", "$Repo\scripts\s56-batch-verify.ps1", "$Repo\scripts\s56-batch-rollback.ps1")) { Write-Host ("SHA-256 {0}  {1}" -f (Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash, $f.Substring($Repo.Length + 1)) }
    Write-Host 'Effects: ONE scheduled task \ULTRON\Broker (not started). Task Scheduler may grant ultron-broker the batch-logon right on registration (UNVERIFIED); rollback does not revoke it.'
    if ((Read-Host "Type YES (capitals) to register \ULTRON\Broker as ultron-broker with logon type $LogonType (it will NOT be run)") -cne 'YES') { Stop-Script 'not confirmed; nothing created' }
    $flags = 2   # TASK_CREATE: fails if the task exists
    $lt = 2      # TASK_LOGON_S4U
    $pw = $null
    $bstr = [IntPtr]::Zero
    try {
        if ($LogonType -ceq 'Password') {
            $lt = 1   # TASK_LOGON_PASSWORD
            $cred = Get-Credential -UserName $account -Message 'Password for ultron-broker (held by Task Scheduler, never written by this script)'
            if ($null -eq $cred -or "$($cred.UserName)" -notmatch '(^|\\)ultron-broker$') { Stop-Script 'the credential is not for ultron-broker' }
            $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($cred.Password)
            $pw = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
        }
        Write-Action "Schedule.Service RegisterTask \ULTRON\Broker (TASK_CREATE, logon type $LogonType, SDDL set in the same call)"
        $null = $svc.GetFolder('\ULTRON').RegisterTask('Broker', $xml, $flags, $account, $pw, $lt, $sddl)
    } finally {
        if ($bstr -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
        $pw = $null; $cred = $null
    }
    $tk = $svc.GetFolder('\ULTRON').GetTask('Broker')
    $back = [string]$tk.Xml
    $c = Test-BrokerTaskXml $back $bSid $account $LogonType
    Write-Check "task XML read-back matches: $($c.Ok) ($($c.Reason))"
    $sdBack = [string]$tk.GetSecurityDescriptor(5)
    $sc = Test-BrokerTaskSddl $sdBack $H $bSid; $oc = Test-KillTaskOwner $sdBack $H
    if (-not ($sc.Ok -and $oc.Ok)) {
        Write-Action 'the read-back security descriptor differs: set it once and read it back again'
        $tk.SetSecurityDescriptor($sddl, 0)
        $sdBack = [string]$svc.GetFolder('\ULTRON').GetTask('Broker').GetSecurityDescriptor(5)
        $sc = Test-BrokerTaskSddl $sdBack $H $bSid; $oc = Test-KillTaskOwner $sdBack $H
    }
    Write-Check "task SD read-back: $sdBack"
    Write-Check "task SD exact (agent/broker denied by absence): $($sc.Ok) ($($sc.Reason)); owner: $($oc.Ok) ($($oc.Reason))"
    if ($c.Ok -and $sc.Ok -and $oc.Ok) { $summary = "S56 APPLY RESULT: PASS (created, not run; logon type $LogonType)"; $exit = 0 }
    else { $summary = 'S56 APPLY RESULT: FAIL read-back (xml: ' + $c.Reason + '; sd: ' + $sc.Reason + '; owner: ' + $oc.Reason + '); review, then run s56-batch-rollback.ps1' }
} catch {
    Write-Host "$_" -ForegroundColor Red
} finally {
    Write-Host ''
    Write-Host $summary
    Stop-Transcript | Out-Null
    try { Write-Host "Transcript $transcript" } catch { }
}
exit $exit
