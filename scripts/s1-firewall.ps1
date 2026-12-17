#Requires -Version 5.1
#Requires -PSEdition Desktop
<#
ULTRON S1 (blueprint 10, DL-090): the engine account must not reach the model gateway directly. Owner-run, ELEVATED. Written 2026-12-17, NOT RUN.
One rule, nothing else:  ULTRON-S1-agent-block-gateway  (group 'ULTRON stage 1')
   outbound, TCP, Block, local user = ultron-agent (SDDL like stage 3a), remote 127.0.0.1 and ::1, remote port = the port of policy\llm.json base_url.
Modes (-Mode):
   Apply     asks YES, creates the rule, reads it back and checks every field. Refuses if base_url is empty or not loopback (then stage 3a already
             blocks ultron-agent from the internet and there is nothing to add) or if the rule already exists.
   Verify    asks YES, then Get-Credential for ultron-agent and ultron-broker (SecureStrings, never stored). Connects to 127.0.0.1:<port> as hasna (control),
             ultron-broker (must CONNECT) and ultron-agent (must be BLOCKED with WSAEACCES 10013, not refused 10061). If nothing listens on the port the
             script opens a temporary listener as hasna for the run. A refused (10061) result is INCONCLUSIVE, not a pass.
   Rollback  asks YES, removes ONLY the rule with that exact name and group, reads back that it is gone.
UNVERIFIED (this is what Verify settles): that Windows Firewall filters loopback traffic for a per-user Block rule. If the agent connect SUCCEEDS the result is FAIL
and the gateway must then be protected another way (bind plus key); nothing else changes.
Changes no profile, no other rule, no account, no ACL. Never asks for a password except the two Get-Credential prompts of Verify.
How to run (owner only), from an unelevated prompt:
  Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-NoExit','-File','D:\ULTRON\scripts\s1-firewall.ps1','-Mode','Apply'
#>
param([Parameter(Mandatory)][ValidateSet('Apply', 'Verify', 'Rollback')][string]$Mode)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Repo = 'D:\ULTRON'; $LogDir = "$Repo\logs"
$RuleName = 'ULTRON-S1-agent-block-gateway'; $Group = 'ULTRON stage 1'
$PyAgent = "$Repo\runtime\python-agent\python.exe"; $PyBroker = "$Repo\runtime\python-broker\python.exe"

function Write-Check([string]$Text) { Write-Host "CHECK:  $Text" }
function Stop-Script([string]$Text) { throw "STOPPED: $Text" }
# Pure: the port of a loopback base_url, or $null
function Get-GatewayPort([string]$BaseUrl) {
    $m = [regex]::Match("$BaseUrl", '^https?://(127\.0\.0\.1|localhost|\[::1\]):(\d{2,5})(/|$)')
    if (-not $m.Success) { return $null }
    $p = [int]$m.Groups[2].Value; if ($p -lt 1024 -or $p -gt 65535) { return $null }
    return $p
}
function Get-ConnectCode([int]$Port) {
    return "import socket,sys`ns=socket.socket();s.settimeout(3)`ntry:`n    s.connect(('127.0.0.1',$Port));print('CONNECTED')`nexcept OSError as e:`n    print('BLOCKED' if getattr(e,'winerror',0)==10013 else 'REFUSED' if getattr(e,'winerror',0)==10061 else 'OTHER:%s' % getattr(e,'winerror',e))`n"
}
function Invoke-Probe([string]$Exe, $Cred, [string]$Code, [string]$Tag) {
    $in = Join-Path $LogDir "s1-fw-$stamp-$Tag.py"; $o = Join-Path $LogDir "s1-fw-$stamp-$Tag.out"; $e = Join-Path $LogDir "s1-fw-$stamp-$Tag.err"
    [IO.File]::WriteAllText($in, $Code, (New-Object Text.UTF8Encoding($false)))
    $sp = @{ FilePath = $Exe; ArgumentList = @('-I', '-'); WorkingDirectory = (Split-Path $Exe); NoNewWindow = $true; Wait = $true; PassThru = $true
             RedirectStandardOutput = $o; RedirectStandardError = $e; RedirectStandardInput = $in }
    if ($null -ne $Cred) { $sp['Credential'] = $Cred }
    $null = Start-Process @sp
    return ([IO.File]::ReadAllText($o)).Trim()
}

if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir | Out-Null }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$transcript = Join-Path $LogDir "s1-firewall-$Mode-$stamp.transcript.log"
Start-Transcript -Path $transcript | Out-Null
$summary = "S1 FIREWALL $Mode RESULT: not reached (see the error above)."
try {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Stop-Script 'not elevated' }
    if ($id.Name -notmatch '\\hasna$') { Stop-Script "user is $($id.Name), not hasna" }
    $agent = Get-LocalUser -Name 'ultron-agent' -ErrorAction SilentlyContinue
    if (-not $agent) { Stop-Script 'ultron-agent does not exist' }
    $aSid = $agent.SID.Value
    $cfg = Get-Content -Raw -LiteralPath "$Repo\policy\llm.json" | ConvertFrom-Json
    $port = Get-GatewayPort "$($cfg.base_url)"
    Write-Check "agent SID $aSid; base_url '$($cfg.base_url)'; gateway loopback port $port"
    $existing = @(Get-NetFirewallRule -Name $RuleName -ErrorAction SilentlyContinue)
    if ($Mode -eq 'Apply') {
        if ($null -eq $port) { Stop-Script 'base_url is empty or not a loopback http(s)://127.0.0.1:<port> URL: nothing to add (stage 3a already blocks the agent from the internet)' }
        if ($existing.Count -gt 0) { Stop-Script "rule $RuleName already exists: nothing changed (run Verify, or Rollback first)" }
        if ((Read-Host "Type YES (capitals) to create the block rule for ultron-agent -> 127.0.0.1/::1 port $port") -cne 'YES') { Stop-Script 'not confirmed; nothing changed' }
        New-NetFirewallRule -Name $RuleName -DisplayName $RuleName -Group $Group -Direction Outbound -Action Block -Protocol TCP -RemoteAddress '127.0.0.1', '::1' -RemotePort $port `
            -LocalUser "D:(A;;CC;;;$aSid)" -Profile Any -Enabled True | Out-Null
        $r = Get-NetFirewallRule -Name $RuleName; $pf = $r | Get-NetFirewallPortFilter; $af = $r | Get-NetFirewallAddressFilter; $sf = $r | Get-NetFirewallSecurityFilter
        $ok = ("$($r.Direction)" -eq 'Outbound') -and ("$($r.Action)" -eq 'Block') -and ("$($r.Enabled)" -eq 'True') -and ("$($pf.Protocol)" -eq 'TCP') -and ("$($pf.RemotePort)" -eq "$port") `
              -and ("$($sf.LocalUser)" -like "*$aSid*") -and (@($af.RemoteAddress).Count -eq 2)
        Write-Check "read-back: dir $($r.Direction) action $($r.Action) enabled $($r.Enabled) proto $($pf.Protocol) port $($pf.RemotePort) remote $(@($af.RemoteAddress) -join ',') user $($sf.LocalUser)"
        $summary = if ($ok) { "S1 FIREWALL Apply RESULT: PASS (rule created; now run -Mode Verify)" } else { "S1 FIREWALL Apply RESULT: FAIL (read-back differs; run -Mode Rollback)" }
    } elseif ($Mode -eq 'Rollback') {
        if ($existing.Count -eq 0) { $summary = 'S1 FIREWALL Rollback RESULT: PASS (the rule was not there; nothing changed)' }
        else {
            if ("$($existing[0].Group)" -cne $Group) { Stop-Script "rule $RuleName is not in group '$Group'; refusing to remove it" }
            if ((Read-Host "Type YES (capitals) to remove the rule $RuleName") -cne 'YES') { Stop-Script 'not confirmed; nothing changed' }
            Remove-NetFirewallRule -Name $RuleName
            $gone = -not (Get-NetFirewallRule -Name $RuleName -ErrorAction SilentlyContinue)
            $summary = if ($gone) { 'S1 FIREWALL Rollback RESULT: PASS (rule removed)' } else { 'S1 FIREWALL Rollback RESULT: FAIL (rule still present)' }
        }
    } else {
        if ($null -eq $port) { Stop-Script 'no loopback gateway port in policy\llm.json' }
        if ($existing.Count -ne 1 -or "$($existing[0].Enabled)" -ne 'True') { Stop-Script "rule $RuleName is missing or disabled: run -Mode Apply first" }
        if ((Read-Host 'Type YES (capitals) to run the connection probes (as hasna, ultron-broker, ultron-agent)') -cne 'YES') { Stop-Script 'not confirmed; nothing run' }
        $credAgent = Get-Credential -UserName "$env:COMPUTERNAME\ultron-agent" -Message 'Password for ultron-agent (not stored)'
        $credBroker = Get-Credential -UserName "$env:COMPUTERNAME\ultron-broker" -Message 'Password for ultron-broker (not stored)'
        $lst = $null
        $busy = @(Get-NetTCPConnection -State Listen -LocalPort $port -ErrorAction SilentlyContinue).Count -gt 0
        if (-not $busy) { $lst = New-Object Net.Sockets.TcpListener([Net.IPAddress]::Loopback, $port); $lst.Start(); Write-Check "nothing listened on ${port}: temporary listener opened by this script" }
        try {
            $code = Get-ConnectCode $port
            $ctl = Invoke-Probe $PyBroker $null $code 'owner'; $brk = Invoke-Probe $PyBroker $credBroker $code 'broker'; $agt = Invoke-Probe $PyAgent $credAgent $code 'agent'
        } finally { if ($lst) { $lst.Stop() } }
        Write-Host "S1 RESULT control(hasna) $ctl"; Write-Host "S1 RESULT broker $brk"; Write-Host "S1 RESULT agent $agt"
        $pass = ($ctl -eq 'CONNECTED') -and ($brk -eq 'CONNECTED') -and ($agt -eq 'BLOCKED')
        $summary = if ($pass) { 'S1 FIREWALL Verify RESULT: PASS (broker reaches the gateway port, the agent is blocked with WSAEACCES)' }
                   elseif ($agt -eq 'CONNECTED') { 'S1 FIREWALL Verify RESULT: FAIL (the agent CONNECTED: the rule does not stop loopback; tell Claude, then run -Mode Rollback)' }
                   else { "S1 FIREWALL Verify RESULT: INCONCLUSIVE (control $ctl, broker $brk, agent $agt; REFUSED means nothing listened)" }
    }
} catch {
    Write-Host "$_" -ForegroundColor Red
} finally {
    $credAgent = $null; $credBroker = $null
    Write-Host ''; Write-Host $summary
    Stop-Transcript | Out-Null
    Write-Host "Transcript $transcript"
}
