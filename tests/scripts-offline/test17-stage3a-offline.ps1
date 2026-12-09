# Offline tests for the stage 3a scripts (no firewall change, no elevation, no ULTRON account, no network).
# Loads ONLY the pure functions from the scripts via the PowerShell AST (the scripts' main bodies never run).
# Python is used only to compile() the probe code (no execution).
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$Repo = 'D:\ULTRON'
$files = @{
    apply    = "$Repo\scripts\stage3a-firewall-apply.ps1"
    rollback = "$Repo\scripts\stage3a-firewall-rollback.ps1"
    verify   = "$Repo\scripts\stage3a-firewall-verify.ps1"
}
$script:ok = 0; $script:bad = 0
function Assert([bool]$Cond, [string]$Name) {
    if ($Cond) { $script:ok++; Write-Output "OK    $Name" } else { $script:bad++; Write-Output "FAIL  $Name" }
}

# --- parse + function extraction ---------------------------------------------------------------
$fn = @{}
foreach ($k in 'apply', 'rollback', 'verify') {
    $tok = $null; $err = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile($files[$k], [ref]$tok, [ref]$err)
    Assert ($err.Count -eq 0) "parse $k : $($err.Count) errors"
    $fn[$k] = @{}
    foreach ($f in $ast.FindAll({ $args[0] -is [Management.Automation.Language.FunctionDefinitionAst] }, $true)) { $fn[$k][$f.Name] = $f.Extent.Text }
}
foreach ($n in 'Get-SddlAceSummary', 'Test-RuleSpec', 'Get-ConnectVerdict', 'New-ProbeCode') {
    Assert ($fn.apply.ContainsKey($n) -and $fn.verify.ContainsKey($n) -and $fn.apply[$n] -ceq $fn.verify[$n]) "identical in apply and verify: $n"
}
Assert ($fn.apply['Get-RowsHash'] -ceq $fn.rollback['Get-RowsHash']) 'identical in apply and rollback: Get-RowsHash'
$load = @(
    $fn.apply['Get-SddlAceSummary'], $fn.apply['Test-RuleSpec'], $fn.apply['Get-RowsHash'], $fn.apply['Get-ConnectVerdict'],
    $fn.apply['New-ProbeCode'], $fn.apply['Test-SameTarget'],
    $fn.rollback['Test-RollbackTarget'], $fn.rollback['Test-ProfileBackupPath'], $fn.rollback['Get-SavedLogBlocked'],
    $fn.verify['Get-CurlVerdict'], $fn.verify['Get-TestOutcome'], $fn.verify['Get-Stage3aVerdict'], $fn.verify['Test-PrivateIPv4'],
    $fn.verify['Test-PyCopyDeletable'], $fn.verify['Test-PyCopyFolderRemovable'], $fn.verify['Get-PyCopyDeletionPlan'])
foreach ($t in $load) { . ([scriptblock]::Create($t)) }

# --- static checks on the script texts -------------------------------------------------------------
$txt = @{}; foreach ($k in $files.Keys) { $txt[$k] = [IO.File]::ReadAllText($files[$k]) }
Assert ($txt.verify -notmatch 'New-NetFirewallRule\s|Remove-NetFirewallRule\s|Set-NetFirewall') 'verify never creates/removes/sets firewall rules or profiles'
Assert ($txt.rollback -notmatch 'New-NetFirewallRule\s') 'rollback never creates rules'
Assert (($txt.apply + $txt.rollback + $txt.verify) -notmatch 'DefaultOutboundAction\s+(Block|Allow)') 'no script sets a default outbound action'
Assert (($txt.apply + $txt.verify) -notmatch 'cmd\.exe') 'apply and verify never use cmd.exe'
Assert ($txt.apply -match "Protocol = 'Any'; Profile = 'Any'; Authentication = 'NotRequired'") 'apply splat sets Protocol Any, Profile Any, Authentication NotRequired'
Assert ($txt.apply -match 'Test-RuleSpec \$s \$sids \$progs' -and $txt.apply -match 'Test-RuleSpec \$rb \$sids \$progs') 'apply runs the guard on plan and on read-back'
Assert ($txt.apply -match 'Get-NetFirewallSecurityFilter' -and $txt.verify -match 'Get-NetFirewallSecurityFilter') 'Authentication/LocalUser read back with Get-NetFirewallSecurityFilter'
Assert ($txt.apply -notmatch 'RemoteAddress\s*=\s*[''"](?!Any)') 'apply never sets a RemoteAddress'
Assert ($txt.verify -match "Read-Host '3a\.8") '3a.8 behind its own Read-Host'
Assert ($txt.verify -match 'if \(\$DeletePyCopy\) \{ \$go = \(Read-Host') '3a.7 deletion needs -DeletePyCopy AND a YES'
foreach ($k in $files.Keys) { Assert ($txt[$k] -match "Read-Host 'Type YES \(capitals\)" -and $txt[$k] -match 'OWNER IDENTITY' -and $txt[$k] -match 'Start-Transcript') "$k : YES prompt, OWNER IDENTITY, transcript" }

# --- Get-SddlAceSummary -------------------------------------------------------------------------------
$SidA = 'S-1-5-21-2633459245-2661650328-2605429738-1002'; $SidB = 'S-1-5-21-2633459245-2661650328-2605429738-1003'; $SidH = 'S-1-5-21-2633459245-2661650328-2605429738-1001'
$s = Get-SddlAceSummary "D:(A;;CC;;;$SidA)";      Assert ($s.Count -eq 1 -and $s[0].Type -eq 'AccessAllowed' -and $s[0].Sid -eq $SidA) 'sddl: one allow ACE'
$s = Get-SddlAceSummary "O:LSD:(A;;CC;;;$SidA)";  Assert ($s.Count -eq 1 -and $s[0].Sid -eq $SidA) 'sddl: read-back form with owner'
Assert ($null -eq (Get-SddlAceSummary ''))        'sddl: empty -> null'
Assert ($null -eq (Get-SddlAceSummary 'garbage')) 'sddl: garbage -> null'
$s = Get-SddlAceSummary 'D:';                     Assert ($null -ne $s -and @($s).Count -eq 0) 'sddl: empty DACL -> 0 ACEs (not null)'
$s = Get-SddlAceSummary "D:(D;;CC;;;$SidA)";         Assert ($s[0].Type -eq 'AccessDenied') 'sddl: deny ACE type'
$s = Get-SddlAceSummary "D:(A;;CC;;;$SidA)(A;;CC;;;$SidH)"; Assert ($s.Count -eq 2) 'sddl: two ACEs'

# --- Test-RuleSpec ---------------------------------------------------------------------------------------
$sids = @($SidA, $SidB); $progs = @('D:\ULTRON\runtime\python-agent\python.exe', 'D:\ULTRON\runtime\python-broker\python.exe')
function New-Good { @{ Name = 'ULTRON-S3-agent-block-out'; Group = 'ULTRON stage 3'; Direction = 'Outbound'; Action = 'Block'; Enabled = 'True';
    Protocol = 'Any'; Profile = 'Any'; Authentication = 'NotRequired'; RemoteAddress = @('Any'); LocalUser = "D:(A;;CC;;;$SidA)"; Program = '' } }
function Test-Mod([string]$Name, [scriptblock]$Mod, [bool]$Expect) {
    $x = New-Good; & $Mod $x; $r = Test-RuleSpec $x $sids $progs
    Assert ($r.Ok -eq $Expect) "guard: $Name -> $(if ($Expect) { 'accept' } else { 'refuse' }) (got $($r.Ok) $($r.Reason))"
}
Test-Mod 'good agent rule'                { } $true
Test-Mod 'good broker rule'               { param($x) $x.LocalUser = "D:(A;;CC;;;$SidB)" } $true
Test-Mod 'read-back SDDL with owner'      { param($x) $x.LocalUser = "O:LSD:(A;;CC;;;$SidA)" } $true
Test-Mod 'read-back Program Any + user'   { param($x) $x.Program = 'Any' } $true
Test-Mod 'program rule (case-insens.)'    { param($x) $x.LocalUser = 'Any'; $x.Program = 'd:\ultron\runtime\PYTHON-BROKER\python.exe' } $true
Test-Mod 'name without prefix'            { param($x) $x.Name = 'agent-block-out' } $false
Test-Mod 'lowercase prefix'               { param($x) $x.Name = 'ultron-s3-agent' } $false
Test-Mod 'name with space'                { param($x) $x.Name = 'ULTRON-S3-agent x' } $false
Test-Mod 'name prefix only'               { param($x) $x.Name = 'ULTRON-S3-' } $false
Test-Mod 'wrong group'                    { param($x) $x.Group = 'Other' } $false
Test-Mod 'group case'                     { param($x) $x.Group = 'ultron stage 3' } $false
Test-Mod 'inbound'                        { param($x) $x.Direction = 'Inbound' } $false
Test-Mod 'allow'                          { param($x) $x.Action = 'Allow' } $false
Test-Mod 'disabled'                       { param($x) $x.Enabled = 'False' } $false
Test-Mod 'protocol TCP'                   { param($x) $x.Protocol = 'TCP' } $false
Test-Mod 'protocol 6'                     { param($x) $x.Protocol = '6' } $false
Test-Mod 'profile Domain'                 { param($x) $x.Profile = 'Domain' } $false
Test-Mod 'profile Domain, Private, Public' { param($x) $x.Profile = 'Domain, Private, Public' } $false
Test-Mod 'authentication Required'        { param($x) $x.Authentication = 'Required' } $false
Test-Mod 'authentication NoEncap'         { param($x) $x.Authentication = 'NoEncap' } $false
Test-Mod 'authentication empty'           { param($x) $x.Authentication = '' } $false
Test-Mod 'remote address set'             { param($x) $x.RemoteAddress = @('192.0.2.1') } $false
Test-Mod 'remote address Any+LocalSubnet' { param($x) $x.RemoteAddress = @('Any', 'LocalSubnet') } $false
Test-Mod 'remote address empty'           { param($x) $x.RemoteAddress = @() } $false
Test-Mod 'no LocalUser, no Program'       { param($x) $x.LocalUser = ''; $x.Program = '' } $false
Test-Mod 'LocalUser Any, Program Any'     { param($x) $x.LocalUser = 'Any'; $x.Program = 'Any' } $false
Test-Mod 'both LocalUser and Program'     { param($x) $x.Program = $progs[0] } $false
Test-Mod 'LocalUser = owner SID'          { param($x) $x.LocalUser = "D:(A;;CC;;;$SidH)" } $false
Test-Mod 'LocalUser = Everyone'           { param($x) $x.LocalUser = 'D:(A;;CC;;;WD)' } $false
Test-Mod 'LocalUser two ACEs'             { param($x) $x.LocalUser = "D:(A;;CC;;;$SidA)(A;;CC;;;$SidH)" } $false
Test-Mod 'LocalUser deny ACE'             { param($x) $x.LocalUser = "D:(D;;CC;;;$SidA)" } $false
Test-Mod 'LocalUser empty DACL'           { param($x) $x.LocalUser = 'D:' } $false
Test-Mod 'LocalUser garbage'              { param($x) $x.LocalUser = 'not-sddl' } $false
Test-Mod 'LocalUser SID prefix trick'     { param($x) $x.LocalUser = "D:(A;;CC;;;$SidA`0)" } $false
Test-Mod 'program other path'             { param($x) $x.LocalUser = ''; $x.Program = 'C:\Windows\System32\curl.exe' } $false
Test-Mod 'program copy in workspace'      { param($x) $x.LocalUser = ''; $x.Program = 'D:\ULTRON\workspace\python.exe' } $false
Test-Mod 'missing field Authentication'   { param($x) $x.Remove('Authentication') } $false

# --- Test-SameTarget (apply) ----------------------------------------------------------------------
$pa = New-Good; $rb = New-Good; $rb.LocalUser = "O:LSD:(A;;CC;;;$SidA)"; $rb.Program = 'Any'
Assert ((Test-SameTarget $pa $rb).Ok) 'same target: agent plan vs agent read-back'
$rb.LocalUser = "D:(A;;CC;;;$SidB)"; Assert (-not (Test-SameTarget $pa $rb).Ok) 'same target: agent plan vs broker read-back refused'
$pp = New-Good; $pp.LocalUser = ''; $pp.Program = $progs[1]; $rp = New-Good; $rp.LocalUser = 'Any'; $rp.Program = $progs[1].ToUpper()
Assert ((Test-SameTarget $pp $rp).Ok) 'same target: program rule'
$rp.Program = $progs[0]; Assert (-not (Test-SameTarget $pp $rp).Ok) 'same target: program differs refused'

# --- Get-RowsHash -------------------------------------------------------------------------------------
$rows = @('b|Outbound|Allow|True|Any', 'a|Inbound|Block|True|Any')
Assert ((Get-RowsHash $rows '') -eq (Get-RowsHash @($rows[1], $rows[0]) '')) 'hash: order-independent'
Assert ((Get-RowsHash @($rows + 'ULTRON-S3-x|Outbound|Block|True|Any') 'ULTRON-S3-') -eq (Get-RowsHash $rows '')) 'hash: ULTRON-S3-* excluded'
Assert ((Get-RowsHash @($rows + 'ULTRON-S3-x|Outbound|Block|True|Any') '') -ne (Get-RowsHash $rows '')) 'hash: without exclusion differs'
Assert ((Get-RowsHash @() '') -eq 'E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855') 'hash: empty list = SHA-256 of empty string'
Assert ((Get-RowsHash @('ultron-s3-x|a') 'ULTRON-S3-') -ne (Get-RowsHash @() '')) 'hash: exclusion is case-sensitive'

# --- Get-ConnectVerdict ---------------------------------------------------------------------------------
Assert ((Get-ConnectVerdict "RESULT BLOCKED:10013`r`nEXE D:\x\python.exe`r`n" 0) -eq 'BLOCKED') 'connect: BLOCKED:10013'
Assert ((Get-ConnectVerdict 'RESULT BLOCKED:10013' 1) -eq 'NORESULT') 'connect: nonzero exit -> NORESULT'
Assert ((Get-ConnectVerdict 'RESULT BLOCKED:10013' 'start-failed') -eq 'NORESULT') 'connect: start-failed -> NORESULT'
Assert ((Get-ConnectVerdict 'RESULT BLOCKED:13' 0) -eq 'OSERROR') 'connect: PermissionError other code -> OSERROR'
Assert ((Get-ConnectVerdict 'RESULT TIMEOUT' 0) -eq 'TIMEOUT') 'connect: TIMEOUT'
Assert ((Get-ConnectVerdict 'RESULT CONNECTED' 0) -eq 'CONNECTED') 'connect: CONNECTED'
Assert ((Get-ConnectVerdict 'RESULT REFUSED' 0) -eq 'REFUSED') 'connect: REFUSED'
Assert ((Get-ConnectVerdict 'RESULT SENT' 0) -eq 'SENT') 'connect: SENT'
Assert ((Get-ConnectVerdict 'RESULT OSERROR:10051' 0) -eq 'OSERROR') 'connect: OSERROR'
Assert ((Get-ConnectVerdict "RESULT BLOCKED:10013`nRESULT CONNECTED" 0) -eq 'NORESULT') 'connect: two RESULT lines -> NORESULT'
Assert ((Get-ConnectVerdict '' 0) -eq 'NORESULT') 'connect: no output -> NORESULT'
Assert ((Get-ConnectVerdict 'RESULT BLOCKED:100130' 0) -eq 'OSERROR') 'connect: 100130 is not 10013'

# --- Get-CurlVerdict ---------------------------------------------------------------------------------------
Assert ((Get-CurlVerdict 7 'curl: (7) Failed to connect to 192.0.2.1 port 9 after 0 ms: Permission denied') -eq 'BLOCKED') 'curl: 7 + Permission denied'
Assert ((Get-CurlVerdict 7 'An attempt was made to access a socket in a way forbidden by its access permissions.') -eq 'BLOCKED') 'curl: 7 + WSAEACCES text'
Assert ((Get-CurlVerdict 7 'curl: (7) Failed to connect: Connection refused') -eq 'REFUSED') 'curl: 7 + refused'
Assert ((Get-CurlVerdict 7 'curl: (7) Could not connect to server') -eq 'OSERROR') 'curl: 7 unknown reason -> OSERROR (not BLOCKED)'
Assert ((Get-CurlVerdict 28 'Connection timed out') -eq 'TIMEOUT') 'curl: 28 timeout'
Assert ((Get-CurlVerdict 0 '') -eq 'CONNECTED') 'curl: 0 connected'
Assert ((Get-CurlVerdict 52 'Empty reply') -eq 'CONNECTED') 'curl: 52 connected'
Assert ((Get-CurlVerdict 6 'Could not resolve host') -eq 'NORESULT') 'curl: 6 -> NORESULT'
Assert ((Get-CurlVerdict 'start-failed' '') -eq 'NORESULT') 'curl: start-failed -> NORESULT'
Assert ((Get-CurlVerdict 28 'Permission denied') -eq 'TIMEOUT') 'curl: exit code wins over text'

# --- Get-TestOutcome -----------------------------------------------------------------------------------------
Assert ((Get-TestOutcome 'blocked' 'BLOCKED' '') -eq 'PASS') 'outcome: blocked/BLOCKED PASS'
foreach ($v in 'TIMEOUT', 'CONNECTED', 'REFUSED', 'SENT', 'OSERROR', 'NORESULT') { Assert ((Get-TestOutcome 'blocked' $v '') -eq 'FAIL') "outcome: blocked/$v FAIL" }
Assert ((Get-TestOutcome 'notblocked' 'TIMEOUT' '') -eq 'PASS') 'outcome: control TIMEOUT PASS'
Assert ((Get-TestOutcome 'notblocked' 'OSERROR' '') -eq 'PASS') 'outcome: control OSERROR PASS'
Assert ((Get-TestOutcome 'notblocked' 'BLOCKED' '') -eq 'FAIL') 'outcome: control BLOCKED FAIL (lockout)'
Assert ((Get-TestOutcome 'notblocked' 'NORESULT' '') -eq 'FAIL') 'outcome: control NORESULT FAIL'
Assert ((Get-TestOutcome 'info' 'CONNECTED' '') -eq 'INFO') 'outcome: info'
Assert ((Get-TestOutcome 'blocked-or-unroutable' 'BLOCKED' 'OSERROR') -eq 'PASS') 'outcome: v6 BLOCKED PASS'
Assert ((Get-TestOutcome 'blocked-or-unroutable' 'OSERROR' 'OSERROR') -eq 'INFO') 'outcome: v6 unroutable for both INFO'
Assert ((Get-TestOutcome 'blocked-or-unroutable' 'OSERROR' 'TIMEOUT') -eq 'FAIL') 'outcome: v6 OSERROR but control routes FAIL'
Assert ((Get-TestOutcome 'blocked-or-unroutable' 'TIMEOUT' 'OSERROR') -eq 'FAIL') 'outcome: v6 TIMEOUT FAIL'
Assert ((Get-TestOutcome 'bogus' 'BLOCKED' '') -eq 'FAIL') 'outcome: unknown expectation FAIL'

# --- Get-Stage3aVerdict (3a.9) ------------------------------------------------------------------------------
function New-Res([string]$v17) { @(
    @{ Id = '3a.1'; Who = 'agent'; Verdict = 'BLOCKED' }, @{ Id = '3a.6'; Who = 'agent'; Verdict = 'BLOCKED' },
    @{ Id = '3a.1'; Who = 'broker'; Verdict = 'BLOCKED' }, @{ Id = '3a.6'; Who = 'broker'; Verdict = 'BLOCKED' },
    @{ Id = '3a.7'; Who = 'broker'; Verdict = $v17 }, @{ Id = '3a.4'; Who = 'agent'; Verdict = 'CONNECTED' }) }
Assert ((Get-Stage3aVerdict (New-Res 'BLOCKED')).Passed) '3a.9: all required BLOCKED -> PASSED (loopback CONNECTED ignored)'
foreach ($v in 'TIMEOUT', 'CONNECTED', 'REFUSED', 'OSERROR', 'NORESULT', 'NOCOPY', 'BLOCKED/EXE-MISMATCH') {
    Assert (-not (Get-Stage3aVerdict (New-Res $v)).Passed) "3a.9: 3a.7 $v -> FAILED"
}
$r = New-Res 'BLOCKED'; $r[0].Verdict = 'TIMEOUT'; Assert (-not (Get-Stage3aVerdict $r).Passed) '3a.9: agent 3a.1 TIMEOUT -> FAILED'
$r = New-Res 'BLOCKED'; $r[3].Verdict = 'CONNECTED'; Assert (-not (Get-Stage3aVerdict $r).Passed) '3a.9: broker 3a.6 CONNECTED -> FAILED'
$r = @((New-Res 'BLOCKED') | Where-Object { $_.Id -ne '3a.7' }); Assert (-not (Get-Stage3aVerdict $r).Passed) '3a.9: 3a.7 missing -> FAILED'
$r = @(New-Res 'BLOCKED') + @(@{ Id = '3a.1'; Who = 'agent'; Verdict = 'BLOCKED' }); Assert (-not (Get-Stage3aVerdict $r).Passed) '3a.9: duplicate result -> FAILED'
Assert (-not (Get-Stage3aVerdict @()).Passed) '3a.9: no results -> FAILED'

# --- Test-PrivateIPv4 --------------------------------------------------------------------------------------------
foreach ($ip in '10.0.0.1', '172.16.0.1', '172.31.255.255', '192.168.1.1') { Assert (Test-PrivateIPv4 $ip) "private: $ip" }
foreach ($ip in '172.32.0.1', '172.15.0.1', '8.8.8.8', '1.1.1.1', '100.64.0.1', '192.168.1', '::1', 'fe80::1', '', 'x') { Assert (-not (Test-PrivateIPv4 $ip)) "not private: '$ip'" }

# --- 3a.7 copy deletion ------------------------------------------------------------------------------------------
$st = '20261209-120000'; $cd = "$Repo\workspace\ultron-s3-pycopy-$st"
$names = @('python.exe', 'python3.dll', 'python314.dll', 'vcruntime140.dll', 'vcruntime140_1.dll', 'pyvenv.cfg')
$AttrN = [IO.FileAttributes]::Normal; $AttrD = [IO.FileAttributes]::Directory; $AttrRP = [IO.FileAttributes]::ReparsePoint
foreach ($n in $names) { Assert ((Test-PyCopyDeletable "$cd\$n" $Repo $st $AttrN $names).Ok) "copy delete ok: $n" }
Assert ((Test-PyCopyDeletable "$cd\PYTHON.EXE" $Repo $st $AttrN $names).Ok) 'copy delete ok: case-insensitive'
$badCases = @(
    @("$cd\evil.txt", $AttrN, 'other name'), @("$cd\python.exe", $AttrRP, 'reparse point'), @("$cd\python.exe", $AttrD, 'directory'),
    @("$Repo\workspace\ultron-s3-pycopy-20261209-120001\python.exe", $AttrN, 'other stamp'), @("$Repo\workspace\python.exe", $AttrN, 'workspace root'),
    @("$Repo\runtime\python-broker\python.exe", $AttrN, 'the real runtime'), @("$cd\..\python.exe", $AttrN, "'..'"), @("$cd/python.exe", $AttrN, "'/'"),
    @("$cd\*.exe", $AttrN, 'wildcard'), @("$cd\.\python.exe", $AttrN, 'non-canonical \.\'), @("$cd\python.exe ", $AttrN, 'trailing space'),
    @("$cd\python.exe:ads", $AttrN, 'alternate data stream'), @('', $AttrN, 'empty'), @("$cd\sub\python.exe", $AttrN, 'subfolder'))
foreach ($b in $badCases) { $r = Test-PyCopyDeletable $b[0] $Repo $st $b[1] $names; Assert (-not $r.Ok) "copy delete refused: $($b[2]) ($($r.Reason))" }
Assert (-not (Test-PyCopyDeletable "$cd\python.exe" $Repo '2026-12-09' $AttrN $names).Ok) 'copy delete refused: bad stamp'
Assert ((Test-PyCopyFolderRemovable $cd $Repo $st $AttrD 0).Ok) 'copy folder removable: empty directory'
Assert (-not (Test-PyCopyFolderRemovable $cd $Repo $st $AttrD 1).Ok) 'copy folder refused: not empty'
Assert (-not (Test-PyCopyFolderRemovable $cd $Repo $st ($AttrD -bor $AttrRP) 0).Ok) 'copy folder refused: reparse point'
Assert (-not (Test-PyCopyFolderRemovable $cd $Repo $st $AttrN 0).Ok) 'copy folder refused: not a directory'
Assert (-not (Test-PyCopyFolderRemovable "$Repo\workspace" $Repo $st $AttrD 0).Ok) 'copy folder refused: workspace itself'
Assert (-not (Test-PyCopyFolderRemovable "$cd\" $Repo $st $AttrD 0).Ok) 'copy folder refused: trailing backslash'
Assert (-not (Test-PyCopyFolderRemovable $cd $Repo 'bad' $AttrD 0).Ok) 'copy folder refused: bad stamp'
$listing = @($names | ForEach-Object { @{ Path = "$cd\$_"; Attributes = $AttrN } }) + @(@{ Path = "$cd\evil.txt"; Attributes = $AttrN }, @{ Path = "$cd\sub"; Attributes = $AttrD })
$plan = Get-PyCopyDeletionPlan $listing $Repo $st $names
Assert ($plan.Delete.Count -eq 6 -and $plan.Refused.Count -eq 2) "copy plan: 6 delete, 2 refused (got $($plan.Delete.Count)/$($plan.Refused.Count))"

# --- rollback helpers ------------------------------------------------------------------------------------------------
Assert ((Test-RollbackTarget 'ULTRON-S3-agent-block-out' 'ULTRON stage 3').Ok) 'rollback target ok'
Assert (-not (Test-RollbackTarget 'ULTRON-S3-agent-block-out' 'Core Networking').Ok) 'rollback refused: other group'
Assert (-not (Test-RollbackTarget 'ultron-s3-agent' 'ULTRON stage 3').Ok) 'rollback refused: lowercase prefix'
Assert (-not (Test-RollbackTarget 'ULTRON-S3-*' 'ULTRON stage 3').Ok) 'rollback refused: wildcard name'
Assert (-not (Test-RollbackTarget 'CoreNet-DHCP-Out' 'ULTRON stage 3').Ok) 'rollback refused: other name, our group'
$bd = "$Repo\backups"
Assert ((Test-ProfileBackupPath "$bd\stage3a-20261209-120000-profiles-before.json" $bd).Ok) 'profile backup path ok'
foreach ($b in @("$Repo\logs\stage3a-20261209-120000-profiles-before.json", "$bd\stage3a-x-profiles-before.json", "$bd\..\backups\stage3a-20261209-120000-profiles-before.json",
                 "$bd\stage3a-20261209-120000-profiles-before.json:x", "$bd\*.json", '')) {
    Assert (-not (Test-ProfileBackupPath $b $bd).Ok) "profile backup path refused: '$b'"
}
$json = '[{"Name":"Domain","LogBlocked":"NotConfigured"},{"Name":"Private","LogBlocked":"False"},{"Name":"Public","LogBlocked":"NotConfigured"}]'
$sv = Get-SavedLogBlocked $json; Assert ($sv -and $sv.Domain -eq 'NotConfigured' -and $sv.Private -eq 'False' -and $sv.Count -eq 3) 'saved LogBlocked parsed'
Assert ($null -eq (Get-SavedLogBlocked '[{"Name":"Domain","LogBlocked":"NotConfigured"}]')) 'saved LogBlocked: missing profiles -> null'
Assert ($null -eq (Get-SavedLogBlocked '[{"Name":"Domain","LogBlocked":"Yes"},{"Name":"Private","LogBlocked":"False"},{"Name":"Public","LogBlocked":"False"}]')) 'saved LogBlocked: bad value -> null'
Assert ($null -eq (Get-SavedLogBlocked 'not json')) 'saved LogBlocked: garbage -> null'

# --- probe code compiles (Python compile() only, nothing executed, no socket opened) --------------------------------
$pyc = "$Repo\runtime\python-broker\python.exe"
foreach ($p in @(@('tcp', '192.0.2.1', 9), @('udp', '192.168.1.1', 53), @('tcp', '2001:db8::1', 9), @('tcp', '::1', 5000))) {
    $code = New-ProbeCode $p[0] $p[1] $p[2]
    $b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($code))
    $out = & $pyc -I -c "import base64;compile(base64.b64decode('$b64').decode(),'probe','exec');print('COMPILED')" 2>&1
    Assert ("$out".Trim() -eq 'COMPILED') "probe code compiles: $($p -join ' ')"
}
Assert ((New-ProbeCode 'tcp' '2001:db8::1' 9) -match 'AF_INET6') 'probe: IPv6 host uses AF_INET6'
Assert ((New-ProbeCode 'udp' '10.0.0.1' 53) -match 'SOCK_DGRAM' -and (New-ProbeCode 'udp' '10.0.0.1' 53) -match "sendto\(b'ultron-s3a-probe'") 'probe: UDP sends one fixed datagram'

Write-Output ''
Write-Output "test17 summary: $($script:ok) OK, $($script:bad) FAIL"
if ($script:bad) { exit 1 }
