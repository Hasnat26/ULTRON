# Offline tests for the stage 3a verify classification fix (run 031219 evidence). No firewall change, no elevation,
# no ULTRON account, no network. Loads only pure functions from the verify script via the AST.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$Repo = 'D:\ULTRON'
$verify = "$Repo\scripts\stage3a-firewall-verify.ps1"
$script:ok = 0; $script:bad = 0
function Assert([bool]$Cond, [string]$Name) {
    if ($Cond) { $script:ok++; Write-Output "OK    $Name" } else { $script:bad++; Write-Output "FAIL  $Name" }
}
$tok = $null; $err = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($verify, [ref]$tok, [ref]$err)
Assert ($err.Count -eq 0) "parse verify : $($err.Count) errors"
$fn = @{}; foreach ($f in $ast.FindAll({ $args[0] -is [Management.Automation.Language.FunctionDefinitionAst] }, $true)) { $fn[$f.Name] = $f.Extent.Text }
foreach ($n in 'Get-CurlVerdict', 'Get-CurlReportedMs', 'Get-CurlCalibratedVerdict', 'ConvertFrom-PfwLine', 'Get-PfwTargetCounts',
               'Get-UdpDropVerdict', 'Get-TestOutcome', 'Get-Stage3aVerdict') {
    Assert ($fn.ContainsKey($n)) "function present: $n"; . ([scriptblock]::Create($fn[$n]))
}

# --- curl reported ms (real stderr lines from run 031219) ---------------------------------------------------------
$ctlErr = 'curl: (28) Connection timed out after 3011 milliseconds'
$accErr = 'curl: (7) Failed to connect to 192.0.2.1:9 after 0 ms: Could not connect to server'
Assert ((Get-CurlReportedMs $ctlErr) -eq 3011) 'reported ms: control 3011'
Assert ((Get-CurlReportedMs $accErr) -eq 0) 'reported ms: account 0'
Assert ((Get-CurlReportedMs 'curl: (7) Could not connect') -eq -1) 'reported ms: absent -> -1'

# --- 3a.6 calibration, real values ------------------------------------------------------------------------------------
Assert ((Get-CurlCalibratedVerdict 7 0 $accErr 28 3011) -eq 'BLOCKED-LOCAL') 'calib: run 031219 agent/broker (exit 7, 0 ms; control 28, 3011 ms) -> BLOCKED-LOCAL'
Assert ((Get-TestOutcome 'blocked' 'BLOCKED-LOCAL' '') -eq 'PASS') 'outcome: BLOCKED-LOCAL passes a blocked test'
# negative cases
Assert ((Get-CurlCalibratedVerdict 7 0 $accErr 7 0) -eq 'INCONCLUSIVE') 'calib: hasna also fast-fails -> INCONCLUSIVE'
Assert ((Get-CurlCalibratedVerdict 7 0 $accErr 28 2499) -eq 'INCONCLUSIVE') 'calib: control timed out too fast (2499 ms) -> INCONCLUSIVE'
Assert ((Get-CurlCalibratedVerdict 7 0 $accErr 0 50) -eq 'INCONCLUSIVE') 'calib: control connected -> INCONCLUSIVE'
Assert ((Get-CurlCalibratedVerdict 7 1500 'curl: (7) Failed to connect after 1500 ms: Could not connect to server' 28 3011) -eq 'OSERROR') 'calib: exit 7 slow (1500 ms) -> OSERROR (FAIL)'
Assert ((Get-CurlCalibratedVerdict 7 1000 $accErr 28 3011) -eq 'OSERROR') 'calib: exit 7 at exactly 1000 ms -> OSERROR'
Assert ((Get-CurlCalibratedVerdict 7 999 $accErr 28 2500) -eq 'BLOCKED-LOCAL') 'calib: boundary 999 ms / 2500 ms -> BLOCKED-LOCAL'
Assert ((Get-CurlCalibratedVerdict 7 -1 $accErr 28 3011) -eq 'OSERROR') 'calib: unknown account time -> OSERROR'
Assert ((Get-CurlCalibratedVerdict 28 3010 $ctlErr 28 3011) -eq 'TIMEOUT') 'calib: account exit 28 -> TIMEOUT (traffic left)'
Assert ((Get-TestOutcome 'blocked' 'TIMEOUT' '') -eq 'FAIL') 'outcome: account TIMEOUT -> FAIL'
Assert ((Get-CurlCalibratedVerdict 0 20 '' 28 3011) -eq 'CONNECTED') 'calib: account exit 0 -> CONNECTED'
Assert ((Get-CurlCalibratedVerdict 7 0 'curl: (7) Failed to connect after 0 ms: Connection refused' 28 3011) -eq 'REFUSED') 'calib: fast RST (refused) stays REFUSED'
Assert ((Get-CurlCalibratedVerdict 7 0 'curl: (7) Failed to connect after 0 ms: Permission denied' 7 0) -eq 'BLOCKED') 'calib: explicit block text -> BLOCKED regardless of control'
Assert ((Get-CurlCalibratedVerdict 'start-failed' 0 '' 28 3011) -eq 'NORESULT') 'calib: start failed -> NORESULT'
foreach ($v in 'INCONCLUSIVE', 'OSERROR', 'NORESULT', 'REFUSED') { Assert ((Get-TestOutcome 'blocked' $v '') -eq 'FAIL') "outcome: $v -> FAIL" }

# --- 3a.9 with BLOCKED-LOCAL ----------------------------------------------------------------------------------------
function New-Res([string]$a6, [string]$b6, [string]$b7) { @(
    @{ Id = '3a.1'; Who = 'agent'; Verdict = 'BLOCKED' }, @{ Id = '3a.6'; Who = 'agent'; Verdict = $a6 },
    @{ Id = '3a.1'; Who = 'broker'; Verdict = 'BLOCKED' }, @{ Id = '3a.6'; Who = 'broker'; Verdict = $b6 },
    @{ Id = '3a.7'; Who = 'broker'; Verdict = $b7 }, @{ Id = '3a.2'; Who = 'agent'; Verdict = 'SENT' }) }
Assert ((Get-Stage3aVerdict (New-Res 'BLOCKED-LOCAL' 'BLOCKED-LOCAL' 'BLOCKED')).Passed) '3a.9: run 031219 values with calibration -> PASSED (3a.2 SENT ignored)'
Assert (-not (Get-Stage3aVerdict (New-Res 'OSERROR' 'OSERROR' 'BLOCKED')).Passed) '3a.9: run 031219 values without calibration -> FAILED (as reported)'
Assert (-not (Get-Stage3aVerdict (New-Res 'BLOCKED-LOCAL' 'INCONCLUSIVE' 'BLOCKED')).Passed) '3a.9: broker 3a.6 INCONCLUSIVE -> FAILED'
Assert (-not (Get-Stage3aVerdict (New-Res 'BLOCKED-LOCAL' 'BLOCKED-LOCAL' 'BLOCKED-LOCAL')).Passed) '3a.9: 3a.7 BLOCKED-LOCAL not accepted (3a.7 needs BLOCKED)'
$r = New-Res 'BLOCKED' 'BLOCKED' 'BLOCKED'; $r[0].Verdict = 'BLOCKED-LOCAL'
Assert ((Get-Stage3aVerdict $r).Passed) '3a.9: 3a.1 BLOCKED-LOCAL accepted'

# --- 3a.2 / evidence: pfirewall parsing with the real lines of run 031219 -----------------------------------------------
$real = @(
    "$([char]0)$([char]0)   2026-12-09 03:10:18 DROP UDP 192.168.68.1 239.255.255.250 49727 1900 417 - - - - - - - RECEIVE 15312",
    '2026-12-09 03:13:19 DROP UDP 192.168.68.1 239.255.255.250 49727 1900 417 - - - - - - - RECEIVE 15312',
    '2026-12-09 03:13:23 DROP TCP 192.168.68.101 192.0.2.1 49764 9 0 - 0 0 0 - - - SEND 21136',
    '2026-12-09 03:13:25 DROP UDP 192.168.68.101 192.168.68.1 56406 53 0 - - - - - - - SEND 11792',
    '2026-12-09 03:13:26 DROP TCP 192.168.68.101 192.168.68.1 49766 53 0 - 0 0 0 - - - SEND 13688',
    '2026-12-09 03:13:30 DROP TCP fe80::7d6c:df5e:fd49:fe68 2001:db8::1 61544 9 0 - 0 0 0 - - - SEND 14912',
    '2026-12-09 03:13:31 DROP TCP 192.168.68.101 192.0.2.1 61546 9 0 - 0 0 0 - - - SEND 10944',
    '2026-12-09 03:13:35 DROP TCP 192.168.68.101 192.0.2.1 61547 9 0 - 0 0 0 - - - SEND 10216',
    '2026-12-09 03:13:36 DROP UDP 192.168.68.101 192.168.68.1 53652 53 0 - - - - - - - SEND 6984',
    '2026-12-09 03:13:37 DROP TCP 192.168.68.101 192.168.68.1 49673 53 0 - 0 0 0 - - - SEND 10148',
    '2026-12-09 03:13:40 DROP TCP fe80::7d6c:df5e:fd49:fe68 2001:db8::1 49680 9 0 - 0 0 0 - - - SEND 12840',
    '2026-12-09 03:13:41 DROP TCP 192.168.68.101 192.0.2.1 49682 9 0 - 0 0 0 - - - SEND 20592')
$p = ConvertFrom-PfwLine $real[2]
Assert ($p -and $p.Action -eq 'DROP' -and $p.Proto -eq 'TCP' -and $p.Dst -eq '192.0.2.1' -and $p.DPort -eq '9' -and $p.Path -eq 'SEND' -and $p.Time -eq [datetime]'2026-12-09 03:13:23') 'pfw: TCP SEND line parsed'
$p = ConvertFrom-PfwLine $real[0]; Assert ($p -and $p.Path -eq 'RECEIVE' -and $p.Proto -eq 'UDP') 'pfw: NUL-padded first line parsed (RECEIVE)'
Assert ($null -eq (ConvertFrom-PfwLine '#Fields: date time action protocol')) 'pfw: header line -> null'
Assert ($null -eq (ConvertFrom-PfwLine '')) 'pfw: empty -> null'
Assert ($null -eq (ConvertFrom-PfwLine 'xx-12-09 03:13:23 DROP TCP a b 1 2 0 - 0 0 0 - - - SEND 1')) 'pfw: bad date -> null'
$tg = @(@{ Key = 'tcp 192.0.2.1:9'; Proto = 'TCP'; Dst = '192.0.2.1'; DPort = 9 },
        @{ Key = 'tcp 192.168.68.1:53'; Proto = 'TCP'; Dst = '192.168.68.1'; DPort = 53 },
        @{ Key = 'udp 192.168.68.1:53'; Proto = 'UDP'; Dst = '192.168.68.1'; DPort = 53 },
        @{ Key = 'tcp 2001:db8::1:9'; Proto = 'TCP'; Dst = '2001:db8::1'; DPort = 9 },
        @{ Key = 'tcp 1.1.1.1:443'; Proto = 'TCP'; Dst = '1.1.1.1'; DPort = 443 })
# Run 031219 window: tests started after 03:13:0x (3a.0) and ended 03:13:59 (3a.8)
$c = Get-PfwTargetCounts $real ([datetime]'2026-12-09 03:13:05.400') ([datetime]'2026-12-09 03:13:59.700') $tg
Assert ($c.Counts['tcp 192.0.2.1:9'] -eq 4) "counts: 192.0.2.1:9 = 4 in the saved copy (copy probe line missing = flush lag) (got $($c.Counts['tcp 192.0.2.1:9']))"
Assert ($c.Counts['tcp 192.168.68.1:53'] -eq 2) 'counts: gateway:53 TCP = 2'
Assert ($c.Counts['udp 192.168.68.1:53'] -eq 2) 'counts: gateway:53 UDP = 2 (3a.2 dropped for both accounts)'
Assert ($c.Counts['tcp 2001:db8::1:9'] -eq 2) 'counts: 2001:db8::1:9 = 2'
Assert ($c.Counts['tcp 1.1.1.1:443'] -eq 0) 'counts: 1.1.1.1:443 = 0 in the saved copy (flush lag)'
Assert (@($c.Lines).Count -eq 10) 'counts: SSDP RECEIVE noise excluded (10 SEND lines kept)'
$c2 = Get-PfwTargetCounts $real ([datetime]'2026-12-09 03:13:26.900') ([datetime]'2026-12-09 03:13:35.100') $tg
Assert ($c2.Counts['tcp 192.0.2.1:9'] -eq 2 -and $c2.Counts['udp 192.168.68.1:53'] -eq 0 -and $c2.Counts['tcp 192.168.68.1:53'] -eq 1) 'counts: window edges inclusive at whole seconds'
$c3 = Get-PfwTargetCounts @(($real[3] -replace ' SEND ', ' RECEIVE ')) ([datetime]'2026-12-09 03:13:00') ([datetime]'2026-12-09 03:14:00') $tg
Assert ($c3.Counts['udp 192.168.68.1:53'] -eq 0) 'counts: RECEIVE direction not counted'
$c4 = Get-PfwTargetCounts @(($real[3] -replace ' DROP ', ' ALLOW ')) ([datetime]'2026-12-09 03:13:00') ([datetime]'2026-12-09 03:14:00') $tg
Assert ($c4.Counts['udp 192.168.68.1:53'] -eq 0) 'counts: ALLOW not counted'
$c5 = Get-PfwTargetCounts @(($real[3] -replace ' 53 0 ', ' 5353 0 ')) ([datetime]'2026-12-09 03:13:00') ([datetime]'2026-12-09 03:14:00') $tg
Assert ($c5.Counts['udp 192.168.68.1:53'] -eq 0) 'counts: other port not counted'

# --- 3a.2-log verdict --------------------------------------------------------------------------------------------------
Assert ((Get-UdpDropVerdict $true 2 2) -eq 'CORROBORATED') '3a.2-log: run 031219 (2 found, 2 expected) -> CORROBORATED'
Assert ((Get-UdpDropVerdict $true 1 2) -eq 'INCONCLUSIVE') '3a.2-log: 1 of 2 -> INCONCLUSIVE'
Assert ((Get-UdpDropVerdict $true 0 2) -eq 'INCONCLUSIVE') '3a.2-log: 0 -> INCONCLUSIVE'
Assert ((Get-UdpDropVerdict $false 5 2) -eq 'INCONCLUSIVE') '3a.2-log: log not read -> INCONCLUSIVE'
Assert ((Get-TestOutcome 'info' 'SENT' '') -eq 'INFO') '3a.2: SENT as INFO'

# --- static checks -------------------------------------------------------------------------------------------------------
$txt = [IO.File]::ReadAllText($verify)
Assert ($txt -match "Id = '3a\.2';[^\r\n]*Expect = 'info'") '3a.2 probe expectation is info'
Assert ($txt -match "Add-Result '3a\.2-log' 'both' \`$uv 'INFO'") '3a.2-log is always INFO'
Assert ($txt -match 'Start-Sleep -Seconds 10') 'evidence waits 10 s'
Assert ($txt.IndexOf('Start-Sleep -Seconds 10') -lt $txt.IndexOf('=== 3a.9 verdict ===')) 'evidence is collected before the 3a.9 verdict'
Assert ($txt -match 'rollback \(scripts\\stage3a-firewall-rollback\.ps1, elevated\) is optional, not mandatory') '3a FAILED text: rollback optional'
Assert ($txt -match 'Diagnostics\.Stopwatch') 'stopwatch recorded'
Assert ($txt -notmatch 'New-NetFirewallRule\s|Remove-NetFirewallRule\s|Set-NetFirewall') 'verify still never changes the firewall'

Write-Output ''
Write-Output "test18 summary: $($script:ok) OK, $($script:bad) FAIL"
if ($script:bad) { exit 1 }
