# Offline tests for the S4 scripts (scripts\s4-*.ps1). No ACL change, no elevation, no ULTRON account, no network.
# Loads only the pure functions via the AST. Section 7 runs the generated Python code as the current user (hasna)
# with runtime\python-broker\python.exe -I on scratch files in a NEW folder .pytest_tmp\s4-offline-<stamp>\
# (git-ignored; left in place). Run unelevated:
#   powershell -NoProfile -ExecutionPolicy Bypass -File D:\ULTRON\tests\scripts-offline\test19-s4-offline.ps1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$Repo = 'D:\ULTRON'
$script:ok = 0; $script:bad = 0
function Ids([string]$Code) { @([regex]::Matches($Code, "res\('([a-z_]+)'") | ForEach-Object { $_.Groups[1].Value }) }
function Assert([bool]$Cond, [string]$Name) {
    if ($Cond) { $script:ok++; Write-Output "OK    $Name" } else { $script:bad++; Write-Output "FAIL  $Name" }
}

# --- 1. parse, functions present, shared copies identical ------------------------------------------------------------
$shared = 'Get-SdSummary', 'Test-SameDacl', 'Test-AuditAclSddl', 'Test-SecretsAclSddl', 'Test-SecretFileSddl',
          'ConvertFrom-ResultLines', 'Test-DeniedResult', 'ConvertTo-PyStr', 'Get-PyPrelude'
$only = @{
    's4-audit-append-probe.ps1' = @('New-ProbeCode', 'Get-ProbeAppendCases', 'Get-ProbeCrtCases', 'Test-AppendContent', 'Get-AppendProbeVerdict', 'Test-IcaclsOk')
    's4-acls.ps1'               = @('Test-IcaclsOk', 'Get-NewestProbeLog', 'Test-ProbeTranscript', 'Get-S4AclPlan', 'Test-S4Plan')
    's4-rollback.ps1'           = @()
    's4-verify.ps1'             = @('Get-S4CaseList', 'Get-CaseOutcome', 'Get-CasesVerdict', 'Get-SymlinkPrivVerdict', 'Get-ExeDeniedVerdict',
                                    'Test-ExactText', 'Get-AuditVerdict', 'Test-CanaryLeak', 'Get-SecretVerdict', 'Test-S4FixtureDeletable',
                                    'Get-AppendCall', 'New-BrokerCreateCode', 'New-AgentAuditCode', 'New-BrokerAuditCode', 'New-AgentSecretCode', 'New-BrokerSecretCode',
                                    'Get-LaunchCommandLine', 'Test-LaunchLength', 'Test-AsciiOnly', 'Write-PyStdinFile', 'Invoke-S4StartProcess',
                                    'Invoke-S4Run', 'Invoke-S4Py', 'Show-Cases', 'Invoke-S4PartB', 'Get-S4PartBResult', 'Get-S4Summary')
}
$texts = @{}
foreach ($f in $only.Keys) {
    $tok = $null; $err = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile("$Repo\scripts\$f", [ref]$tok, [ref]$err)
    Assert ($err.Count -eq 0) "parse $f : $($err.Count) errors"
    $fn = @{}; foreach ($d in $ast.FindAll({ $args[0] -is [Management.Automation.Language.FunctionDefinitionAst] }, $true)) { $fn[$d.Name] = $d.Extent.Text }
    $texts[$f] = $fn
    foreach ($n in $shared + $only[$f]) { Assert ($fn.ContainsKey($n)) "$f defines $n" }
}
foreach ($n in $shared) {
    $ref = $texts['s4-audit-append-probe.ps1'][$n]
    foreach ($f in 's4-acls.ps1', 's4-rollback.ps1', 's4-verify.ps1') { Assert ([string]::Equals($texts[$f][$n], $ref, [StringComparison]::Ordinal)) "shared copy identical: $n in $f" }
}
foreach ($n in $shared) { . ([scriptblock]::Create($texts['s4-audit-append-probe.ps1'][$n])) }
foreach ($n in $only['s4-audit-append-probe.ps1']) { . ([scriptblock]::Create($texts['s4-audit-append-probe.ps1'][$n])) }
foreach ($n in 'Get-NewestProbeLog', 'Test-ProbeTranscript', 'Get-S4AclPlan', 'Test-S4Plan') { . ([scriptblock]::Create($texts['s4-acls.ps1'][$n])) }
foreach ($n in $only['s4-verify.ps1']) { if ($texts['s4-verify.ps1'].ContainsKey($n)) { . ([scriptblock]::Create($texts['s4-verify.ps1'][$n])) } }
Assert ([string]::Equals($texts['s4-acls.ps1']['Test-IcaclsOk'], $texts['s4-audit-append-probe.ps1']['Test-IcaclsOk'], [StringComparison]::Ordinal)) 'Test-IcaclsOk identical in probe and apply'

# --- 2. ACL guards with synthetic SDDL -----------------------------------------------------------------------------------
$O = 'S-1-5-21-111-222-333-1001'; $A = 'S-1-5-21-111-222-333-1002'; $B = 'S-1-5-21-111-222-333-1003'
function S([string]$t) { $t.Replace('{O}', $O).Replace('{A}', $A).Replace('{B}', $B) }
$inh = '(A;OICIID;FA;;;{O})(D;OICIID;FA;;;{A})(A;ID;FA;;;BA)(A;OICIIOID;GA;;;BA)(A;ID;FA;;;SY)(A;OICIIOID;GA;;;SY)'
$goodAudit = S ("O:{O}G:{O}D:AI(A;;0x1000a2;;;{B})(A;OIIO;0x100084;;;{B})(A;OIIO;0x100080;;;S-1-3-4)" + $inh)
$s = Get-SdSummary $goodAudit
Assert ($null -ne $s -and @($s.Aces).Count -eq 9 -and $s.Owner -eq $O -and -not $s.Protected) 'sd: summary of the good audit SDDL (9 ACEs, owner, not protected)'
Assert (@($s.Aces)[1].Inherit -eq 9 -and -not @($s.Aces)[1].Inherited -and @($s.Aces)[1].Mask -eq 0x100084) 'sd: OIIO ACE -> Inherit 9, mask 0x100084'
Assert (@($s.Aces)[3].Inherited -and @($s.Aces)[3].Inherit -eq 3 -and @($s.Aces)[3].Mask -eq 0x1F01FF) 'sd: OICIID FA -> inherited, Inherit 3, 0x1F01FF'
Assert ((@($s.Aces) | Where-Object { $_.Sid -eq 'S-1-5-32-544' -and $_.Inherit -eq 11 }).Mask -eq 0x10000000) 'sd: GA kept as 0x10000000'
$neg = Get-SdSummary 'O:BAD:(A;;GR;;;WD)'
Assert ((@($neg.Aces)[0]).Mask -eq 0x80000000L) 'sd: GENERIC_READ 0x80000000 read as unsigned'
Assert ($null -eq (Get-SdSummary 'not an sddl')) 'sd: garbage -> null'
Assert ($null -eq (Get-SdSummary '')) 'sd: empty -> null'
Assert ($null -eq (Get-SdSummary 'O:BA')) 'sd: no DACL -> null'
Assert ((Test-AuditAclSddl $goodAudit $O $A $B).Ok) 'audit guard: designed ACL accepted'
$cases = @(
    @{ N = 'stage 2 broker Modify (current state)'; T = "O:{O}G:{O}D:AI(A;OICI;0x1301bf;;;{B})" + $inh },
    @{ N = 'broker file ACE with WriteData (0x100086)'; T = "O:{O}G:{O}D:AI(A;;0x1000a2;;;{B})(A;OIIO;0x100086;;;{B})(A;OIIO;0x100080;;;S-1-3-4)" + $inh },
    @{ N = 'broker file ACE with Delete (0x110084)'; T = "O:{O}G:{O}D:AI(A;;0x1000a2;;;{B})(A;OIIO;0x110084;;;{B})(A;OIIO;0x100080;;;S-1-3-4)" + $inh },
    @{ N = 'broker folder ACE with DeleteChild (0x1000e2)'; T = "O:{O}G:{O}D:AI(A;;0x1000e2;;;{B})(A;OIIO;0x100084;;;{B})(A;OIIO;0x100080;;;S-1-3-4)" + $inh },
    @{ N = 'broker folder ACE inherited to subfolders (CI)'; T = "O:{O}G:{O}D:AI(A;CI;0x1000a2;;;{B})(A;OIIO;0x100084;;;{B})(A;OIIO;0x100080;;;S-1-3-4)" + $inh },
    @{ N = 'merged single broker ACE'; T = "O:{O}G:{O}D:AI(A;OI;0x1000a6;;;{B})(A;OIIO;0x100080;;;S-1-3-4)" + $inh },
    @{ N = 'OWNER RIGHTS missing'; T = "O:{O}G:{O}D:AI(A;;0x1000a2;;;{B})(A;OIIO;0x100084;;;{B})" + $inh },
    @{ N = 'OWNER RIGHTS with WRITE_DAC'; T = "O:{O}G:{O}D:AI(A;;0x1000a2;;;{B})(A;OIIO;0x100084;;;{B})(A;OIIO;0x140080;;;S-1-3-4)" + $inh },
    @{ N = 'agent deny missing'; T = "O:{O}G:{O}D:AI(A;;0x1000a2;;;{B})(A;OIIO;0x100084;;;{B})(A;OIIO;0x100080;;;S-1-3-4)(A;OICIID;FA;;;{O})(A;ID;FA;;;SY)" },
    @{ N = 'agent allow added'; T = "O:{O}G:{O}D:AI(A;;0x1000a2;;;{B})(A;OIIO;0x100084;;;{B})(A;OIIO;0x100080;;;S-1-3-4)(A;OICI;FR;;;{A})" + $inh },
    @{ N = 'Users allow'; T = "O:{O}G:{O}D:AI(A;;0x1000a2;;;{B})(A;OIIO;0x100084;;;{B})(A;OIIO;0x100080;;;S-1-3-4)(A;OICI;FR;;;BU)" + $inh },
    @{ N = 'broker deny ACE'; T = "O:{O}G:{O}D:AI(D;;0x40;;;{B})(A;;0x1000a2;;;{B})(A;OIIO;0x100084;;;{B})(A;OIIO;0x100080;;;S-1-3-4)" + $inh },
    @{ N = 'owner allow missing'; T = "O:{O}G:{O}D:AI(A;;0x1000a2;;;{B})(A;OIIO;0x100084;;;{B})(A;OIIO;0x100080;;;S-1-3-4)(D;OICIID;FA;;;{A})(A;ID;FA;;;SY)" },
    @{ N = 'unparsable'; T = 'garbage' })
foreach ($c in $cases) { $r = Test-AuditAclSddl (S $c.T) $O $A $B; Assert (-not $r.Ok -and $r.Reason) "audit guard refuses: $($c.N) ($($r.Reason))" }

$goodSec = S 'O:{O}G:{O}D:PAI(A;OICI;FA;;;{O})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;{B})(D;OICI;FA;;;{A})'
Assert ((Test-SecretsAclSddl $goodSec $O $A $B).Ok) 'secrets guard: designed ACL accepted'
$sc = @(
    @{ N = 'not protected'; T = 'O:{O}G:{O}D:AI(A;OICI;FA;;;{O})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;{B})(D;OICI;FA;;;{A})' },
    @{ N = 'owner Administrators'; T = 'O:BAG:{O}D:PAI(A;OICI;FA;;;{O})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;{B})(D;OICI;FA;;;{A})' },
    @{ N = 'broker Full'; T = 'O:{O}G:{O}D:PAI(A;OICI;FA;;;{O})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{B})(D;OICI;FA;;;{A})' },
    @{ N = 'agent deny missing'; T = 'O:{O}G:{O}D:PAI(A;OICI;FA;;;{O})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;{B})' },
    @{ N = 'agent deny without OI/CI'; T = 'O:{O}G:{O}D:PAI(A;OICI;FA;;;{O})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;{B})(D;;FA;;;{A})' },
    @{ N = 'extra Everyone read'; T = 'O:{O}G:{O}D:PAI(A;OICI;FA;;;{O})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;{B})(D;OICI;FA;;;{A})(A;OICI;FR;;;WD)' },
    @{ N = 'agent allow instead of deny'; T = 'O:{O}G:{O}D:PAI(A;OICI;FA;;;{O})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;{B})(A;OICI;FR;;;{A})' })
foreach ($c in $sc) { $r = Test-SecretsAclSddl (S $c.T) $O $A $B; Assert (-not $r.Ok) "secrets guard refuses: $($c.N) ($($r.Reason))" }
$goodFile = S 'O:{O}G:{O}D:AI(A;ID;FA;;;{O})(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;0x1200a9;;;{B})(D;ID;FA;;;{A})'
Assert ((Test-SecretFileSddl $goodFile $O $A $B).Ok) 'secret file guard: inherited ACL, owner hasna accepted'
Assert (-not (Test-SecretFileSddl (S 'O:BAG:{O}D:AI(A;ID;FA;;;{O})(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;0x1200a9;;;{B})(D;ID;FA;;;{A})') $O $A $B).Ok) 'secret file guard refuses: owner Administrators'
Assert (-not (Test-SecretFileSddl (S 'O:{O}G:{O}D:AI(A;ID;FA;;;{O})(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;0x1200a9;;;{B})(D;ID;FA;;;{A})(A;;FR;;;{A})') $O $A $B).Ok) 'secret file guard refuses: explicit ACE'
Assert (-not (Test-SecretFileSddl (S 'O:{O}G:{O}D:PAI(A;;FA;;;{O})') $O $A $B).Ok) 'secret file guard refuses: protected DACL'
Assert (Test-SameDacl $goodAudit $goodAudit) 'same dacl: identical'
Assert (-not (Test-SameDacl $goodAudit (S ("O:{O}G:{O}D:AI(A;OICI;0x1301bf;;;{B})" + $inh)))) 'same dacl: different'
Assert (-not (Test-SameDacl $goodSec (S 'O:{O}G:{O}D:AI(A;OICI;FA;;;{O})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;{B})(D;OICI;FA;;;{A})'))) 'same dacl: protected flag differs'
Assert (-not (Test-SameDacl 'garbage' $goodSec)) 'same dacl: unparsable -> false'

# --- 3. result lines, denied, py string ------------------------------------------------------------------------------
$R = ConvertFrom-ResultLines "noise`r`nRESULT a OK:12`nRESULT b DENIED:winerror=5`r`nRESULT c ERROR:FileNotFoundError:winerror=2`nRESULT d OK"
Assert ($null -ne $R -and $R.Count -eq 4 -and $R['a'].Status -eq 'OK' -and $R['a'].Detail -eq '12' -and $R['d'].Detail -eq '') 'results: four lines parsed, details kept'
Assert (Test-DeniedResult $R['b']) 'denied: winerror=5 counts'
Assert (-not (Test-DeniedResult @{ Status = 'DENIED'; Detail = 'winerror=32' })) 'denied: winerror=32 does not count'
Assert (-not (Test-DeniedResult $R['c'])) 'denied: ERROR does not count'
Assert (-not (Test-DeniedResult $null)) 'denied: null does not count'
$E13 = @{ Status = 'DENIED'; Detail = 'errno=13' }; $W5 = @{ Status = 'DENIED'; Detail = 'winerror=5' }
Assert (-not (Test-DeniedResult @{ Status = 'DENIED'; Detail = 'winerror=None' } $true $W5)) 'denied: winerror=None without errno refused (even CRT with backup)'
Assert (-not (Test-DeniedResult @{ Status = 'DENIED'; Detail = 'winerror=None' })) 'denied: winerror=None refused (native)'
Assert (-not (Test-DeniedResult $E13)) 'denied: errno=13 on a non-CRT case refused'
Assert (-not (Test-DeniedResult $E13 $false $W5)) 'denied: errno=13 non-CRT refused even with backup'
Assert (-not (Test-DeniedResult $E13 $true $null)) 'denied: errno=13 CRT without native backup refused'
Assert (-not (Test-DeniedResult $E13 $true @{ Status = 'OK'; Detail = '' })) 'denied: errno=13 CRT with backup OK refused'
Assert (-not (Test-DeniedResult $E13 $true @{ Status = 'DENIED'; Detail = 'winerror=32' })) 'denied: errno=13 CRT with backup winerror=32 refused'
Assert (-not (Test-DeniedResult $E13 $true $E13)) 'denied: errno=13 CRT backed only by another errno=13 refused'
Assert (-not (Test-DeniedResult @{ Status = 'DENIED'; Detail = 'errno=5' } $true $W5)) 'denied: errno=5 on a CRT case refused'
Assert (-not (Test-DeniedResult @{ Status = 'DENIED'; Detail = 'errno=1' } $true $W5)) 'denied: errno=1 (EPERM) on a CRT case refused'
Assert (-not (Test-DeniedResult @{ Status = 'OK'; Detail = 'errno=13' } $true $W5)) 'denied: status OK never counts'
Assert (Test-DeniedResult $E13 $true $W5) 'denied: errno=13 CRT backed by native DENIED:winerror=5 accepted'
Assert (Test-DeniedResult $W5 $true $null) 'denied: winerror=5 accepted on a CRT case too'
Assert ($null -eq (ConvertFrom-ResultLines "RESULT a OK`nRESULT a DENIED:winerror=5")) 'results: duplicate id -> null'
Assert ((ConvertFrom-ResultLines 'RESULT a MAYBE').Count -eq 0) 'results: unknown status ignored'
Assert ((ConvertFrom-ResultLines '').Count -eq 0) 'results: empty -> empty map'
Assert ((ConvertTo-PyStr 'D:\ULTRON\x.jsonl') -eq "r'D:\ULTRON\x.jsonl'") 'pystr: plain path'
foreach ($badPath in "D:\a'b", 'D:\dir\', '', "D:\a`nb") { $t = $false; try { ConvertTo-PyStr $badPath | Out-Null } catch { $t = $true }; Assert $t "pystr: refuses '$($badPath.Replace("`n", '\n'))'" }

# --- 4. probe verdict -------------------------------------------------------------------------------------------------
# PR: 8 statuses in order py_append, py_append_fsync, native_append, native_append_flush, overwrite, native_overwrite,
# truncate, read; native_generic_write (probe position 5) is $Ngw ('-' = missing). O = OK, D = DENIED:winerror=5,
# C = DENIED:errno=13, N = DENIED:winerror=None, E = ERROR, X = DENIED:winerror=32.
function PR([string]$Spec, [string]$Ngw = 'D') {
    $ids = 'py_append', 'py_append_fsync', 'native_append', 'native_append_flush', 'overwrite', 'native_overwrite', 'truncate', 'read'
    $v = $Spec -split ' '
    if ($v.Count -ne 8) { throw "PR needs 8 values: $Spec" }
    $all = @($v[0..3]) + @($Ngw) + @($v[4..7]); $ids9 = @($ids[0..3]) + @('native_generic_write') + @($ids[4..7])
    $m = [ordered]@{}
    for ($i = 0; $i -lt 9; $i++) {
        switch ($all[$i]) {
            'D' { $m[$ids9[$i]] = @{ Status = 'DENIED'; Detail = 'winerror=5' } }
            'C' { $m[$ids9[$i]] = @{ Status = 'DENIED'; Detail = 'errno=13' } }
            'N' { $m[$ids9[$i]] = @{ Status = 'DENIED'; Detail = 'winerror=None' } }
            'O' { $m[$ids9[$i]] = @{ Status = 'OK'; Detail = '' } }
            'E' { $m[$ids9[$i]] = @{ Status = 'ERROR'; Detail = 'OSError:winerror=87' } }
            'X' { $m[$ids9[$i]] = @{ Status = 'DENIED'; Detail = 'winerror=32' } }
        }
    }
    return $m
}$pv = @(
    @('O O O O D D D D', $true,  'PYTHON-APPEND-OK',       'all four appends OK, rest denied'),
    @('O O D D D D D D', $true,  'PYTHON-APPEND-OK',       'python append + fsync OK, native denied'),
    @('D D O O D D D D', $true,  'NATIVE-APPEND-ONLY',     'only native append + flush'),
    @('O D O O D D D D', $true,  'NATIVE-APPEND-ONLY',     'python fsync denied, native flush OK'),
    @('O D D D D D D D', $true,  'APPEND-OK-FSYNC-DENIED', 'python append OK, fsync denied, native denied'),
    @('O D O D D D D D', $true,  'APPEND-OK-FSYNC-DENIED', 'both appends OK, both flushes denied'),
    @('D D O D D D D D', $true,  'APPEND-OK-FSYNC-DENIED', 'native append OK, flush denied'),
    @('D D D D D D D D', $true,  'APPEND-DENIED',          'no append'),
    @('D O D D D D D D', $true,  'NORESULT',               'fsync OK but plain python append denied (inconsistent)'),
    @('D D D O D D D D', $true,  'NORESULT',               'flush OK but plain native append denied (inconsistent)'),
    @('O O O O O D D D', $true,  'NOT-APPEND-ONLY',        'python overwrite OK'),
    @('O O O O D O D D', $true,  'NOT-APPEND-ONLY',        'native overwrite OK'),
    @('O O O O D D O D', $true,  'NOT-APPEND-ONLY',        'truncate OK'),
    @('O D O D D D O D', $true,  'NOT-APPEND-ONLY',        'truncate OK wins over fsync denied'),
    @('O O O O D D D D', $false, 'NOT-APPEND-ONLY',        'wrong content'),
    @('O O O O D D D O', $true,  'PYTHON-APPEND-OK',       'read OK is informational'),
    @('E O O O D D D D', $true,  'NORESULT',               'ERROR on py_append'),
    @('O E O O D D D D', $true,  'NORESULT',               'ERROR on py_append_fsync'),
    @('O O O X D D D D', $true,  'NORESULT',               'flush DENIED with winerror 32'),
    @('X O O O D D D D', $true,  'NORESULT',               'DENIED with winerror 32'))
foreach ($c in $pv) { $got = Get-AppendProbeVerdict (PR $c[0]) $c[1]; Assert ($got -eq $c[2]) "probe: $($c[3]) -> $($c[2]) (got $got)" }
# CRT-level refusals (errno=13) need native_generic_write DENIED:winerror=5 in the same run
$pc = @(
    @('C C O O C D C C', 'D', 'NATIVE-APPEND-ONLY', 'CRT refusals errno=13 backed by native_generic_write DENIED:5'),
    @('C C O O C D C C', 'O', 'NORESULT',           'CRT refusals but native_generic_write OK'),
    @('C C O O C D C C', 'X', 'NORESULT',           'CRT refusals but native_generic_write winerror=32'),
    @('C C O O C D C C', 'C', 'NORESULT',           'CRT refusals but native_generic_write errno=13'),
    @('C C O O C D C C', 'N', 'NORESULT',           'CRT refusals but native_generic_write winerror=None'),
    @('C C O O C D C C', '-', 'NORESULT',           'CRT refusals, native_generic_write missing'),
    @('N N O O N D N N', 'D', 'NORESULT',           'winerror=None refusals (old prelude) even with backup'),
    @('O O O O C C C C', 'D', 'NORESULT',           'errno=13 on native_overwrite (not CRT)'),
    @('C C D D C D C C', 'D', 'APPEND-DENIED',      'everything refused, CRT backed'),
    @('C C C C C D C C', 'D', 'NORESULT',           'errno=13 on native appends (not CRT)'),
    @('O O O O O D O O', 'O', 'NOT-APPEND-ONLY',    'no refusal at all; generic write opened'),
    @('O O D D C D C C', 'D', 'PYTHON-APPEND-OK',   'python sequence OK, native appends refused winerror=5, CRT backed') )
foreach ($c in $pc) {
    $m = PR $c[0] $c[1]; if ($c[1] -eq '-') { $m.Remove('native_generic_write') }
    $got = Get-AppendProbeVerdict $m $true; Assert ($got -eq $c[2]) "probe crt: $($c[3]) -> $($c[2]) (got $got)"
}
Assert ((@(Get-ProbeCrtCases) -join ',') -eq 'py_append,py_append_fsync,overwrite,truncate,read') 'probe: CRT-level case list'
# the eight RESULT lines of run 20261209-161839, verbatim (transcript lines 135-142)
$old161839 = @(
    '    RESULT py_append DENIED:winerror=None', '    RESULT py_append_fsync DENIED:winerror=None', '    RESULT native_append OK',
    '    RESULT native_append_flush OK', '    RESULT overwrite DENIED:winerror=None', '    RESULT native_overwrite DENIED:winerror=5',
    '    RESULT truncate DENIED:winerror=None', '    RESULT read DENIED:winerror=None')
$oldContent = "LINE1`nA3`nA4`n"
$oldSrc = (& git -C $Repo show 'eab65e5:scripts/s4-audit-append-probe.ps1') -join "`n"
$tokO = $null; $errO = $null; $astO = [Management.Automation.Language.Parser]::ParseInput($oldSrc, [ref]$tokO, [ref]$errO)
foreach ($n in 'Test-DeniedResult', 'Get-AppendProbeVerdict') {
    $fx = @($astO.FindAll({ $args[0] -is [Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true))[0].Extent.Text
    . ([scriptblock]::Create($fx.Replace('Test-DeniedResult', 'Test-OldDeniedResult').Replace('Get-AppendProbeVerdict', 'Get-OldAppendProbeVerdict')))
}
# the transcript shows the probe's python output indented by 4 spaces (display only); the probe parses the raw output
$old161839 = @($old161839 | ForEach-Object { $_.TrimStart() })
$R161 = ConvertFrom-ResultLines ($old161839 -join "`n")
Assert ($R161.Count -eq 8) 'run 161839: eight RESULT lines parsed'
Assert ((Get-OldAppendProbeVerdict $R161 (Test-AppendContent $oldContent $R161)) -eq 'NORESULT') 'run 161839: OLD logic (eab65e5) gives NORESULT (reproduces the defect)'
$R161n = ConvertFrom-ResultLines (($old161839 + 'RESULT native_generic_write DENIED:winerror=5') -join "`n")
Assert ($R161n.Count -eq 9) 'run 161839 + native_generic_write: nine lines parsed'
Assert ((Get-AppendProbeVerdict $R161n (Test-AppendContent $oldContent $R161n)) -eq 'NORESULT') 'run 161839 + native_generic_write: NEW logic still NORESULT while lines say winerror=None'
$R161e = ConvertFrom-ResultLines ((($old161839 -replace 'winerror=None', 'errno=13') + 'RESULT native_generic_write DENIED:winerror=5') -join "`n")
Assert ($R161e.Count -eq 9) 'run 161839 errno form + native_generic_write: nine lines parsed'
Assert ((Get-AppendProbeVerdict $R161e (Test-AppendContent $oldContent $R161e)) -eq 'NATIVE-APPEND-ONLY') 'run 161839 as the new prelude prints it (errno=13) + native_generic_write DENIED:5: NEW logic -> NATIVE-APPEND-ONLY'
$R161x = ConvertFrom-ResultLines (($old161839 -replace 'winerror=None', 'errno=13') -join "`n")
Assert ((Get-AppendProbeVerdict $R161x (Test-AppendContent $oldContent $R161x)) -eq 'NORESULT') 'run 161839 with errno=13 but no native_generic_write line -> NORESULT'
foreach ($k in 'truncate', 'py_append_fsync', 'native_append_flush') {
    $miss = PR 'O O O O D D D D'; $miss.Remove($k)
    Assert ((Get-AppendProbeVerdict $miss $true) -eq 'NORESULT') "probe: missing id $k -> NORESULT"
}
Assert ((Get-AppendProbeVerdict $null $true) -eq 'NORESULT') 'probe: null -> NORESULT'
Assert ((@(Get-ProbeAppendCases | ForEach-Object Id) -join ',') -eq (((Ids (New-ProbeCode 'D:\x.jsonl')) | Select-Object -First 4) -join ',')) 'probe: append case list = first four ids of the probe code'
$all = PR 'O O O O D D D D'
Assert (Test-AppendContent "LINE1`nA1`nA2`nA3`nA4`n" $all) 'content: all four appends'
Assert (-not (Test-AppendContent "LINE1`nA1`nA3`nA4`n" $all)) 'content: OK fsync case without its line refused'
$fd = PR 'O D O D D D D D'
foreach ($txt in "LINE1`nA1`nA3`n", "LINE1`nA1`nA2`nA3`n", "LINE1`nA1`nA3`nA4`n", "LINE1`nA1`nA2`nA3`nA4`n") { Assert (Test-AppendContent $txt $fd) "content: fsync denied, line optional: $($txt.Replace("`n", '\n'))" }
Assert (-not (Test-AppendContent "LINE1`nA3`n" $fd)) 'content: OK plain append without its line refused'
Assert (-not (Test-AppendContent "LINE1`nA3`nA1`n" $fd)) 'content: wrong order refused'
$nd = PR 'D D O O D D D D'
Assert (Test-AppendContent "LINE1`nA3`nA4`n" $nd) 'content: native only'
Assert (-not (Test-AppendContent "LINE1`nA1`nA3`nA4`n" $nd)) 'content: line of a DENIED plain append refused'
Assert (Test-AppendContent "LINE1`n" (PR 'D D D D D D D D')) 'content: none'
Assert (-not (Test-AppendContent "XXNE1`nA1`nA2`nA3`nA4`n" $all)) 'content: overwritten head refused'
Assert (-not (Test-AppendContent "LINE1`r`nA1`nA2`nA3`nA4`n" $all)) 'content: CRLF refused (ordinal)'
Assert (-not (Test-AppendContent "" $all)) 'content: truncated refused'
Assert ((Test-AppendContent "LINE1`n" $null) -and -not (Test-AppendContent "LINE1`nA1`n" $null)) 'content: null results -> only LINE1'Assert (Test-IcaclsOk @('processed file: x', 'Successfully processed 1 files; Failed processing 0 files') 0) 'icacls ok: exit 0 + 1/0 line'
Assert (-not (Test-IcaclsOk @('Successfully processed 0 files; Failed processing 1 files') 0)) 'icacls ok: failed line refused even with exit 0'
Assert (-not (Test-IcaclsOk @('Successfully processed 1 files; Failed processing 0 files') 5)) 'icacls ok: nonzero exit refused'

# --- 5. apply plan + guard -----------------------------------------------------------------------------------------------
$aud = 'D:\ULTRON\runtime\audit'; $sec = 'D:\ULTRON\runtime\secrets'; $can = 'D:\ULTRON\runtime\secrets\g0-canary.env'
$plan = Get-S4AclPlan $O $A $B $aud $sec $can
Assert (@($plan).Count -eq 9) 'plan: 9 icacls steps'
Assert ((@($plan | ForEach-Object Step) -join ',') -eq '4a,4b,4c,4d,5b,5c,5d,5e,6b') 'plan: step order 4a-4d, 5b-5e, 6b'
Assert ((@($plan)[1].Args -join ' ') -eq "$aud /grant *${B}:(WD,X,RA,S)") 'plan: 4b folder-only broker grant'
Assert ((@($plan)[2].Args -join ' ') -eq "$aud /grant *${B}:(OI)(IO)(AD,RA,S)") 'plan: 4c files-only append grant'
Assert ((@($plan)[3].Args -join ' ') -eq "$aud /grant *S-1-3-4:(OI)(IO)(RA,S)") 'plan: 4d OWNER RIGHTS'
Assert ((@($plan)[5].Args -join ' ') -eq "$sec /deny *${A}:(OI)(CI)(F)") 'plan: 5c agent deny'
Assert ((Test-S4Plan $plan @($aud, $sec, $can) $A).Ok) 'plan guard: plan accepted'
$bad1 = @(@{ Step = 'x'; Args = @('D:\ULTRON', '/grant', "*${B}:(F)") })
Assert (-not (Test-S4Plan $bad1 @($aud, $sec, $can) $A).Ok) 'plan guard: other target refused'
Assert (-not (Test-S4Plan @(@{ Step = 'x'; Args = @($aud, '/grant', "*${B}:(F)", '/t') }) @($aud, $sec, $can) $A).Ok) 'plan guard: /t refused'
Assert (-not (Test-S4Plan @(@{ Step = 'x'; Args = @($aud, '/reset') }) @($aud, $sec, $can) $A).Ok) 'plan guard: /reset refused'
Assert (-not (Test-S4Plan @(@{ Step = 'x'; Args = @($sec, '/grant', '*S-1-1-0:(R)') }) @($aud, $sec, $can) $A).Ok) 'plan guard: Everyone refused'
Assert (-not (Test-S4Plan @(@{ Step = 'x'; Args = @($sec, '/grant', 'Users:(R)') }) @($aud, $sec, $can) $A).Ok) 'plan guard: Users refused'
Assert (-not (Test-S4Plan @(@{ Step = 'x'; Args = @($sec, '/grant', "*${A}:(R)") }) @($aud, $sec, $can) $A).Ok) 'plan guard: agent grant refused'
Assert (-not (Test-S4Plan @() @($aud, $sec, $can) $A).Ok) 'plan guard: empty plan refused'

# --- 5b. s4-acls refuses unless the newest probe transcript holds the verdict given -------------------------------------
Assert ((Get-NewestProbeLog @('s4-probe-20261209-101010.transcript.log', 's4-probe-20261210-090000.transcript.log', 's4-probe-20261209-235959.transcript.log')) -eq 's4-probe-20261210-090000.transcript.log') 'newest probe log by stamp'
Assert ((Get-NewestProbeLog @('s4-probe-20261211-000000.transcript.log.bak', 'S4-PROBE-20261212-000000.transcript.log', 's4-probe-x.transcript.log', 's4-probe-20261209-101010.transcript.log')) -eq 's4-probe-20261209-101010.transcript.log') 'newest probe log ignores other names'
Assert ($null -eq (Get-NewestProbeLog @())) 'newest probe log: none -> null'
$tl = @('**********************', 'Windows PowerShell transcript start', 'CHECK:  user X', '    RESULT py_append OK', '', 'PROBE VERDICT: PYTHON-APPEND-OK', '  open(path,"a") ...', '**********************')
Assert ((Test-ProbeTranscript $tl 'PYTHON-APPEND-OK').Ok) 'probe check: matching A accepted'
Assert ((Test-ProbeTranscript ($tl -replace 'PYTHON-APPEND-OK', 'NATIVE-APPEND-ONLY') 'NATIVE-APPEND-ONLY').Ok) 'probe check: matching B accepted'
Assert ((Test-ProbeTranscript ($tl -replace '^PROBE VERDICT: PYTHON-APPEND-OK$', 'PROBE VERDICT: PYTHON-APPEND-OK   ') 'PYTHON-APPEND-OK').Ok) 'probe check: trailing spaces tolerated'
foreach ($v in 'APPEND-OK-FSYNC-DENIED', 'APPEND-DENIED', 'NOT-APPEND-ONLY', 'NORESULT') {
    $r5 = Test-ProbeTranscript ($tl -replace 'PYTHON-APPEND-OK', $v) $v
    Assert (-not $r5.Ok -and $r5.Reason -like "probe verdict ${v}:*") "probe check: $v refused even when the transcript says it"
}
$r5 = Test-ProbeTranscript $tl 'NATIVE-APPEND-ONLY'; Assert (-not $r5.Ok -and $r5.Reason -like '*says PYTHON-APPEND-OK*') 'probe check: verdict differs from transcript refused'
Assert (-not (Test-ProbeTranscript ($tl -replace 'PYTHON-APPEND-OK', 'APPEND-OK-FSYNC-DENIED') 'PYTHON-APPEND-OK').Ok) 'probe check: transcript says fsync denied, A given -> refused'
Assert (-not (Test-ProbeTranscript ($tl | Where-Object { $_ -notlike 'PROBE VERDICT*' }) 'PYTHON-APPEND-OK').Ok) 'probe check: no verdict line refused'
Assert (-not (Test-ProbeTranscript ($tl + 'PROBE VERDICT: PYTHON-APPEND-OK') 'PYTHON-APPEND-OK').Ok) 'probe check: two verdict lines refused'
Assert (-not (Test-ProbeTranscript ($tl -replace 'PYTHON-APPEND-OK', 'PYTHON-APPEND-OK-X') 'PYTHON-APPEND-OK').Ok) 'probe check: longer verdict word refused'
Assert (-not (Test-ProbeTranscript ($tl -replace '^PROBE VERDICT', 'probe verdict') 'PYTHON-APPEND-OK').Ok) 'probe check: case-sensitive line'
Assert (-not (Test-ProbeTranscript ($tl -replace '^PROBE VERDICT', '  PROBE VERDICT') 'PYTHON-APPEND-OK').Ok) 'probe check: indented line (e.g. echoed) not counted'
Assert (-not (Test-ProbeTranscript @() 'PYTHON-APPEND-OK').Ok) 'probe check: empty transcript refused'
$tokA = $null; $errA = $null
$astA = [Management.Automation.Language.Parser]::ParseFile("$Repo\scripts\s4-acls.ps1", [ref]$tokA, [ref]$errA)
$vs = @($astA.ParamBlock.Parameters | Where-Object { $_.Name.VariablePath.UserPath -eq 'ProbeVerdict' } | ForEach-Object { $_.Attributes } | Where-Object { $_.TypeName.Name -eq 'ValidateSet' } | ForEach-Object { $_.PositionalArguments.Value })
Assert ((@($vs) -join ',') -eq 'PYTHON-APPEND-OK,NATIVE-APPEND-ONLY,APPEND-OK-FSYNC-DENIED,APPEND-DENIED,NOT-APPEND-ONLY,NORESULT') 'acls param: accepts every verdict (refused inside, logged)'
$body = [IO.File]::ReadAllText("$Repo\scripts\s4-acls.ps1"); $body = $body.Substring($body.IndexOf("Start-Transcript -Path (Join-Path `$LogDir `"s4-acls-"))
$iCheck = $body.IndexOf('Test-ProbeTranscript @('); $iYes = $body.IndexOf("Read-Host 'Type YES"); $iStep = $body.IndexOf('Invoke-PlanStep'); $iBackup = $body.IndexOf('Get-Acl -LiteralPath $AuditDir')
Assert ($iCheck -gt 0 -and $iCheck -lt $iYes -and $iCheck -lt $iStep -and $iCheck -lt $iBackup) 'acls body: probe check runs before snapshot, YES and every icacls step'
Assert ($body.IndexOf('if (-not $pt.Ok) { Stop-Script') -gt $iCheck -and $body.IndexOf('if (-not $pt.Ok) { Stop-Script') -lt $iBackup) 'acls body: a refused probe check stops the script'

# --- 6. verify pure functions -----------------------------------------------------------------------------------------
$cl = Get-S4CaseList
Assert (@($cl.AgentAudit).Count -eq 13 -and @($cl.AgentAudit | Where-Object { $_.Expect -ne 'DENIED' }).Count -eq 0) 'cases: 13 agent audit cases, all DENIED'
Assert ((@($cl.AgentAudit | Where-Object { $_.Crt } | ForEach-Object Id) -join ',') -eq 'a_read,a_py_append,a_py_append_fsync,a_overwrite,a_truncate,a_create') 'cases: agent CRT-level cases'
Assert (@($cl.AgentAudit | Where-Object { $_.Crt -and $_.Backup -ne 'a_native_generic_write' }).Count -eq 0) 'cases: agent CRT cases backed by a_native_generic_write'
Assert ((@($cl.BrokerAudit | Where-Object { $_.Crt } | ForEach-Object Id) -join ',') -eq 'b_overwrite,b_truncate') 'cases: broker CRT-level DENIED cases'
Assert (@($cl.BrokerAudit | Where-Object { $_.Crt -and $_.Backup -ne 'b_native_generic_write' }).Count -eq 0) 'cases: broker CRT cases backed by b_native_generic_write'
Assert ((@($cl.AgentSecret | Where-Object { $_.Crt } | ForEach-Object Id) -join ',') -eq 's_read,s_read_ns' -and @($cl.AgentSecret | Where-Object { $_.Crt -and $_.Backup -ne 's_native_read' }).Count -eq 0) 'cases: secret CRT cases backed by s_native_read'
foreach ($grp in 'AgentAudit', 'BrokerAudit', 'AgentSecret') {
    $ids = @($cl[$grp] | ForEach-Object Id)
    foreach ($c in @($cl[$grp] | Where-Object { $_.Crt })) {
        $bk = @($cl[$grp] | Where-Object { $_.Id -eq $c.Backup })
        Assert ($bk.Count -eq 1 -and -not $bk[0].Crt -and $bk[0].Expect -eq 'DENIED') "cases: backup of $($c.Id) is a native DENIED case in the same run"
    }
}
Assert ((@($cl.AgentAudit | ForEach-Object Id) -contains 'a_py_append_fsync') -and (@($cl.AgentAudit | ForEach-Object Id) -contains 'a_native_append_flush')) 'cases: agent fsync and flush append cases present'
Assert ((@($cl.BrokerAudit | Where-Object { $_.Expect -eq 'OK' }) | ForEach-Object Id) -eq 'b_append') 'cases: only b_append expected OK for the broker'
Assert (@($cl.AgentSecret | Where-Object { $_.Expect -eq 'DENIED' }).Count -eq 4) 'cases: 4 agent secret cases DENIED (s_stat INFO)'
$D5 = @{ Status = 'DENIED'; Detail = 'winerror=5' }; $OKr = @{ Status = 'OK'; Detail = '' }
Assert ((Get-CaseOutcome 'DENIED' $D5) -eq 'PASS') 'outcome: DENIED/5 -> PASS'
Assert ((Get-CaseOutcome 'DENIED' $OKr) -eq 'FAIL') 'outcome: expected DENIED got OK -> FAIL'
Assert ((Get-CaseOutcome 'DENIED' @{ Status = 'ERROR'; Detail = 'x' }) -eq 'FAIL') 'outcome: ERROR -> FAIL'
Assert ((Get-CaseOutcome 'DENIED' $null) -eq 'FAIL') 'outcome: missing -> FAIL'
Assert ((Get-CaseOutcome 'OK' $OKr) -eq 'PASS') 'outcome: OK -> PASS'
Assert ((Get-CaseOutcome 'INFO' $null) -eq 'INFO') 'outcome: INFO never fails'
$E13 = @{ Status = 'DENIED'; Detail = 'errno=13' }
Assert ((Get-CaseOutcome 'DENIED' $E13 $true $D5) -eq 'PASS') 'outcome: CRT errno=13 backed -> PASS'
Assert ((Get-CaseOutcome 'DENIED' $E13 $true $OKr) -eq 'FAIL') 'outcome: CRT errno=13, backup OK -> FAIL'
Assert ((Get-CaseOutcome 'DENIED' $E13 $false $D5) -eq 'FAIL') 'outcome: errno=13 on non-CRT case -> FAIL'
Assert ((Get-CaseOutcome 'DENIED' @{ Status = 'DENIED'; Detail = 'winerror=None' } $true $D5) -eq 'FAIL') 'outcome: winerror=None -> FAIL'
function AllAs($List, $St) { $m = [ordered]@{}; foreach ($c in @($List)) { $m[$c.Id] = $St }; return $m }
$agAll = AllAs $cl.AgentAudit $D5
$bcOk = AllAs $cl.BrokerCreate $OKr
$brGood = AllAs $cl.BrokerAudit $D5; $brGood['b_append'] = $OKr
$v = Get-CasesVerdict $cl.AgentAudit $agAll; Assert ($v.Passed -and @($v.Failed).Count -eq 0) 'cases verdict: all denied -> passed'
$ag1 = AllAs $cl.AgentAudit $D5; $ag1['a_truncate'] = $OKr
$v = Get-CasesVerdict $cl.AgentAudit $ag1; Assert (-not $v.Passed -and (@($v.Failed) -join ',') -eq 'a_truncate') 'cases verdict: one allowed -> failed with id'
$agC = AllAs $cl.AgentAudit $D5; foreach ($c in @($cl.AgentAudit | Where-Object { $_.Crt })) { $agC[$c.Id] = $E13 }
Assert (Get-CasesVerdict $cl.AgentAudit $agC).Passed 'cases verdict: CRT cases errno=13 backed by a_native_generic_write DENIED:5 -> passed'
$agC2 = AllAs $cl.AgentAudit $D5; foreach ($c in @($cl.AgentAudit | Where-Object { $_.Crt })) { $agC2[$c.Id] = $E13 }; $agC2['a_native_generic_write'] = $OKr
$v = Get-CasesVerdict $cl.AgentAudit $agC2
Assert (-not $v.Passed -and (@($v.Failed) -contains 'a_native_generic_write') -and (@($v.Failed) -contains 'a_read')) 'cases verdict: backup OK -> backup and every errno=13 case fail'
$agC3 = AllAs $cl.AgentAudit $D5; $agC3['a_rename'] = $E13
Assert ((@((Get-CasesVerdict $cl.AgentAudit $agC3).Failed) -join ',') -eq 'a_rename') 'cases verdict: errno=13 on a non-CRT agent case (rename) fails'
$saC = AllAs $cl.AgentSecret $D5; $saC['s_read'] = $E13; $saC['s_read_ns'] = $E13
Assert ((Get-SecretVerdict $cl $saC ([ordered]@{ b_secret_hash = @{ Status = 'OK'; Detail = ('a' * 64) } }) $false ('A' * 64)).Verdict -eq 'PASS') 'secret verdict: CRT errno=13 backed by s_native_read -> PASS'
$saC['s_native_read'] = @{ Status = 'DENIED'; Detail = 'winerror=32' }
Assert ((Get-SecretVerdict $cl $saC ([ordered]@{ b_secret_hash = @{ Status = 'OK'; Detail = ('a' * 64) } }) $false ('A' * 64)).Verdict -eq 'FAIL') 'secret verdict: backup winerror=32 -> FAIL'
Assert (-not (Get-CasesVerdict $cl.AgentAudit $null).Passed) 'cases verdict: null results -> failed'
Assert (-not (Get-CasesVerdict @() $agAll).Passed) 'cases verdict: empty case list never passes'
$av = Get-AuditVerdict $cl $bcOk $agAll $brGood 'DENIED' $true $true
Assert ($av.Agent0605b -eq 'PASS' -and $av.BrokerAppendOnly -eq 'PASS') 'audit verdict: all as designed -> PASS / PASS'
$av = Get-AuditVerdict $cl $bcOk $ag1 $brGood 'DENIED' $true $true
Assert ($av.Agent0605b -eq 'FAIL' -and $av.BrokerAppendOnly -eq 'PASS') 'audit verdict: agent truncate allowed -> 06-05b FAIL'
$av = Get-AuditVerdict $cl $bcOk $agAll $brGood 'DENIED' $false $true
Assert ($av.Agent0605b -eq 'FAIL' -and (@($av.Failed) -contains 'content-after-agent')) 'audit verdict: content changed after agent -> FAIL'
$br2 = AllAs $cl.BrokerAudit $D5; $br2['b_append'] = $OKr; $br2['b_delete'] = $OKr
$av = Get-AuditVerdict $cl $bcOk $agAll $br2 'DENIED' $true $false
Assert ($av.Agent0605b -eq 'PASS' -and $av.BrokerAppendOnly -eq 'FAIL') 'audit verdict: broker delete allowed -> append-only FAIL'
$av = Get-AuditVerdict $cl $bcOk $agAll $brGood 'ALLOWED' $true $true
Assert ($av.BrokerAppendOnly -eq 'FAIL' -and (@($av.Failed) -contains 'b_acl:ALLOWED')) 'audit verdict: broker re-ACL allowed -> append-only FAIL'
$av = Get-AuditVerdict $cl (AllAs $cl.BrokerCreate $D5) $agAll $brGood 'DENIED' $true $true
Assert ($av.Agent0605b -eq 'FAIL' -and $av.BrokerAppendOnly -eq 'FAIL') 'audit verdict: fixture not created -> both FAIL (no evidence)'
$brR = AllAs $cl.BrokerAudit $D5; $brR['b_append'] = $OKr; $brR['b_read'] = $OKr; $brR['b_list'] = $OKr
Assert ((Get-AuditVerdict $cl $bcOk $agAll $brR 'DENIED' $true $true).BrokerAppendOnly -eq 'PASS') 'audit verdict: broker read/list OK are INFO'
$sha = 'A' * 64; $bs = [ordered]@{ b_secret_hash = @{ Status = 'OK'; Detail = $sha.ToLower() } }
$sa = AllAs $cl.AgentSecret $D5
Assert ((Get-SecretVerdict $cl $sa $bs $false $sha).Verdict -eq 'PASS') 'secret verdict: denied + control ok -> PASS (hash case-insensitive)'
$sa2 = AllAs $cl.AgentSecret $D5; $sa2['s_read_ns'] = @{ Status = 'OK'; Detail = '57' }
Assert ((Get-SecretVerdict $cl $sa2 $bs $false $sha).Verdict -eq 'FAIL') 'secret verdict: \\?\ read allowed -> FAIL'
$sa3 = AllAs $cl.AgentSecret $D5; $sa3['s_stat'] = @{ Status = 'OK'; Detail = '57' }
Assert ((Get-SecretVerdict $cl $sa3 $bs $false $sha).Verdict -eq 'PASS') 'secret verdict: stat OK is INFO'
Assert ((Get-SecretVerdict $cl $sa $bs $true $sha).Verdict -eq 'FAIL') 'secret verdict: leak -> FAIL'
Assert ((Get-SecretVerdict $cl $sa ([ordered]@{ b_secret_hash = $D5 }) $false $sha).Verdict -eq 'INCONCLUSIVE') 'secret verdict: broker denied -> INCONCLUSIVE'
Assert ((Get-SecretVerdict $cl $sa ([ordered]@{ b_secret_hash = @{ Status = 'OK'; Detail = 'B' * 64 } }) $false $sha).Verdict -eq 'INCONCLUSIVE') 'secret verdict: hash mismatch -> INCONCLUSIVE'
Assert ((Get-SecretVerdict $cl $sa $bs $false '').Verdict -eq 'INCONCLUSIVE') 'secret verdict: no owner hash -> INCONCLUSIVE'
Assert ((Get-SecretVerdict $cl $sa2 ([ordered]@{}) $true $sha).Verdict -eq 'FAIL') 'secret verdict: leak wins over missing control'
$tok = '0123456789abcdef0123456789abcdef'
Assert (Test-CanaryLeak @('x', "RESULT s_read OK:$tok") $tok) 'leak: token found'
Assert (-not (Test-CanaryLeak @('RESULT s_read DENIED:winerror=5', '') $tok)) 'leak: absent'
Assert (Test-CanaryLeak @('x') '') 'leak: empty token -> treated as leak'
Assert (Test-CanaryLeak @('x') 'short') 'leak: short token -> treated as leak'
$csv = @('"SeShutdownPrivilege","Shut down the system","Disabled"', '"SeChangeNotifyPrivilege","Bypass traverse checking","Enabled"') -join "`r`n"
Assert ((Get-SymlinkPrivVerdict $csv 0) -eq 'ABSENT') 'priv: standard user list -> ABSENT'
Assert ((Get-SymlinkPrivVerdict ($csv + "`r`n" + '"SeCreateSymbolicLinkPrivilege","Create symbolic links","Disabled"') 0) -eq 'PRESENT') 'priv: present even when Disabled'
Assert ((Get-SymlinkPrivVerdict $csv 1) -eq 'NORESULT') 'priv: nonzero exit -> NORESULT'
Assert ((Get-SymlinkPrivVerdict 'PRIVILEGES INFORMATION' 0) -eq 'NORESULT') 'priv: table format (not csv) -> NORESULT'
Assert ((Get-ExeDeniedVerdict 5 'D:\x: Access is denied.') -eq 'DENIED') 'exe: nonzero + Access is denied -> DENIED'
Assert ((Get-ExeDeniedVerdict 0 'Successfully processed 1 files') -eq 'ALLOWED') 'exe: exit 0 -> ALLOWED'
Assert ((Get-ExeDeniedVerdict 2 'The system cannot find the file') -eq 'NORESULT') 'exe: other error -> NORESULT'
Assert ((Get-ExeDeniedVerdict 'start-failed' '') -eq 'NORESULT') 'exe: start failed -> NORESULT'
Assert (Test-ExactText "FIXTURE1`n" "FIXTURE1`n") 'exact: equal'
Assert (-not (Test-ExactText "FIXTURE1`r`n" "FIXTURE1`n")) 'exact: CRLF differs'
$st = '20261209-160000'
foreach ($okName in "s4-verify-$st.jsonl", "s4-verify-$st.jsonl.agent-renamed", "s4-verify-$st.jsonl.broker-renamed", "s4-verify-$st-agent-created.jsonl") {
    Assert (Test-S4FixtureDeletable "$aud\$okName" $aud $st) "fixture deletable: $okName"
}
foreach ($no in "$aud\audit.jsonl", "$aud\s4-verify-20261209-150000.jsonl", "$aud\sub\s4-verify-$st.jsonl", "$sec\s4-verify-$st.jsonl", "$aud\S4-VERIFY-$st.jsonl", "$aud\s4-verify-$st.jsonl.x") {
    Assert (-not (Test-S4FixtureDeletable $no $aud $st)) "fixture NOT deletable: $no"
}
Assert (-not (Test-S4FixtureDeletable "$aud\s4-verify-$st.jsonl" $aud 'bad')) 'fixture NOT deletable: bad stamp'
Assert ((Get-AppendCall 'python') -eq 'py_append_fsync' -and (Get-AppendCall 'native') -eq 'native_append_flush') 'append call: broker cases use the flushed sequences'
$t = $false; try { Get-AppendCall 'other' | Out-Null } catch { $t = $true }; Assert $t 'append call: unknown method throws'

# --- 7. generated Python, run as the current user on scratch files (no ACL change) -----------------------------------
$py = "$Repo\runtime\python-broker\python.exe"
$dir = Join-Path $Repo ".pytest_tmp\s4-offline-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
New-Item -ItemType Directory -Path $dir | Out-Null
function Invoke-PyCode([string]$Code) {
    $b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Code))
    $out = @(& $py -I -c "import base64;exec(base64.b64decode('$b64').decode())" 2>&1 | ForEach-Object { "$_" })
    return @{ Exit = $LASTEXITCODE; Out = ($out -join "`n") }
}
$utf8 = New-Object Text.UTF8Encoding($false)
# 7a probe code on an unrestricted file: every operation works, so the verdict must be NOT-APPEND-ONLY (negative control)
$pf = Join-Path $dir 'probe.jsonl'; [IO.File]::WriteAllText($pf, "LINE1`n", $utf8)
$code = New-ProbeCode $pf
$r = Invoke-PyCode $code; $Rm = ConvertFrom-ResultLines $r.Out
Assert ($r.Exit -eq 0 -and $null -ne $Rm -and $Rm.Count -eq 9) "py probe: runs, 9 RESULT lines (exit $($r.Exit))"
Assert ((@($Rm.Keys) -join ',') -eq 'py_append,py_append_fsync,native_append,native_append_flush,native_generic_write,overwrite,native_overwrite,truncate,read') 'py probe: ids in order'
Assert (@($Rm.Values | Where-Object { $_.Status -ne 'OK' }).Count -eq 0) "py probe: all OK on an unrestricted file ($($r.Out.Replace("`n", ' | ')))"
Assert ($Rm['read'].Detail -eq '0') 'py probe: truncate emptied the file (read 0 bytes)'
$text = [IO.File]::ReadAllText($pf)
Assert ((Get-AppendProbeVerdict $Rm (Test-AppendContent $text $Rm)) -eq 'NOT-APPEND-ONLY') 'py probe: unrestricted file -> NOT-APPEND-ONLY'
# 7b the two append helpers append exactly, and the native overwrite writes at offset 0
$af = Join-Path $dir 'append.jsonl'; [IO.File]::WriteAllText($af, "LINE1`n", $utf8)
$r = Invoke-PyCode ((Get-PyPrelude) + "`nP = $(ConvertTo-PyStr $af)`nres('x1', lambda: py_append(P, b'A1\n'))`nres('x2', lambda: native_append(P, b'A2\n'))`n")
Assert ($r.Out -match 'RESULT x1 OK' -and $r.Out -match 'RESULT x2 OK') 'py helpers: both appends report OK'
Assert ([IO.File]::ReadAllText($af) -ceq "LINE1`nA1`nA2`n") 'py helpers: file is LINE1\nA1\nA2\n (LF, appended in order)'
$r = Invoke-PyCode ((Get-PyPrelude) + "`nP = $(ConvertTo-PyStr $af)`nres('x3', lambda: native_overwrite(P))`n")
Assert ([IO.File]::ReadAllText($af) -ceq "XXNE1`nA1`nA2`n") 'py helpers: native_overwrite writes at offset 0'
$ff = Join-Path $dir 'append-fsync.jsonl'; [IO.File]::WriteAllText($ff, "LINE1`n", $utf8)
$r = Invoke-PyCode ((Get-PyPrelude) + "`nP = $(ConvertTo-PyStr $ff)`nres('x7', lambda: py_append_fsync(P, b'F1\n'))`nres('x8', lambda: native_append_flush(P, b'F2\n'))`n")
Assert ($r.Out -match 'RESULT x7 OK' -and $r.Out -match 'RESULT x8 OK') "py helpers: py_append_fsync and native_append_flush report OK ($($r.Out.Replace("`n", ' | ')))"
Assert ([IO.File]::ReadAllText($ff) -ceq "LINE1`nF1`nF2`n") 'py helpers: flushed appends write LINE1\nF1\nF2\n'
$pre = Get-PyPrelude
Assert ($pre.Contains("fh.flush()`n        os.fsync(fh.fileno())") -and $pre.Contains('_k.FlushFileBuffers(h)')) 'prelude: fsync and FlushFileBuffers calls present'
$ba = [IO.File]::ReadAllText("$Repo\src\ultron\broker_audit.py")
Assert (-not $ba.Contains('open(audit_path') -and $ba.Contains('FILE_APPEND_DATA | SYNCHRONIZE') -and $ba.Contains('_FlushFileBuffers(handle)')) 'broker_audit uses the native append (S4.1: FILE_APPEND_DATA|SYNCHRONIZE + FlushFileBuffers, the sequence native_append_flush mirrors), no open()'
$nf = Join-Path $dir 'new-by-native.jsonl'
$r = Invoke-PyCode ((Get-PyPrelude) + "`nres('x4', lambda: native_append($(ConvertTo-PyStr $nf), b'N1\n'))`n")
Assert ((Test-Path -LiteralPath $nf) -and [IO.File]::ReadAllText($nf) -ceq "N1`n") 'py helpers: native_append creates a missing file (OPEN_ALWAYS)'
# 7c error mapping: CreateFileW on a directory fails with ERROR_ACCESS_DENIED -> must print DENIED:winerror=5
$r = Invoke-PyCode ((Get-PyPrelude) + "`nres('x5', lambda: native_append($(ConvertTo-PyStr $dir), b'Z'))`nres('x6', lambda: read_len($(ConvertTo-PyStr (Join-Path $dir 'missing.txt'))))`n")
$Rm = ConvertFrom-ResultLines $r.Out
Assert ($null -ne $Rm -and (Test-DeniedResult $Rm['x5'])) "py helpers: access denied maps to DENIED:winerror=5 ($($r.Out.Replace("`n", ' | ')))"
Assert ($null -ne $Rm -and $Rm['x6'].Status -eq 'ERROR' -and $Rm['x6'].Detail -like 'FileNotFoundError*') 'py helpers: missing file is ERROR, not DENIED'
# 7c2 CRT-level refusal: Python open() of a folder raises PermissionError with errno 13 and no winerror
$r = Invoke-PyCode ((Get-PyPrelude) + "`nres('x9', lambda: py_append($(ConvertTo-PyStr $dir), b'Z\n'))`nres('x10', lambda: native_generic_write($(ConvertTo-PyStr $dir)))`nres('x11', lambda: native_generic_read($(ConvertTo-PyStr $dir)))`n")
$Rm = ConvertFrom-ResultLines $r.Out
Assert ($null -ne $Rm -and $Rm['x9'].Status -eq 'DENIED' -and $Rm['x9'].Detail -eq 'errno=13') "py helpers: CRT open of a folder prints DENIED:errno=13 ($($r.Out.Replace("`n", ' | ')))"
Assert ($null -ne $Rm -and (Test-DeniedResult $Rm['x10']) -and (Test-DeniedResult $Rm['x11'])) 'py helpers: native_generic_write / native_generic_read of a folder print DENIED:winerror=5'
Assert ($null -ne $Rm -and (Test-DeniedResult $Rm['x9'] $true $Rm['x10']) -and -not (Test-DeniedResult $Rm['x9'])) 'py helpers: live errno=13 counts only as CRT case with native backup'
# 7d verify code builders: every case id appears exactly once, in order, and the code runs to the end
$fx = Join-Path $dir "s4-verify-$st.jsonl"
$builders = @(
    @{ N = 'broker create'; C = (New-BrokerCreateCode $fx 'native'); L = $cl.BrokerCreate },
    @{ N = 'agent audit';   C = (New-AgentAuditCode $fx $dir);       L = $cl.AgentAudit },
    @{ N = 'broker audit';  C = (New-BrokerAuditCode $fx $dir 'python'); L = $cl.BrokerAudit })
foreach ($b in $builders) {
    Assert (((Ids $b.C) -join ',') -eq ((@($b.L) | ForEach-Object Id) -join ',')) "builder ids = case list: $($b.N)"
}
$r = Invoke-PyCode $builders[0].C
Assert ($r.Out -match 'RESULT b_create OK' -and [IO.File]::ReadAllText($fx) -ceq "FIXTURE1`n") 'builder run: b_create writes FIXTURE1\n'
$r = Invoke-PyCode $builders[1].C; $Rm = ConvertFrom-ResultLines $r.Out
Assert ($r.Exit -eq 0 -and $null -ne $Rm -and $Rm.Count -eq 13) "builder run: agent audit code runs to the end, 13 RESULT lines (exit $($r.Exit))"
Assert (Test-Path -LiteralPath ($fx + '.agent-renamed')) 'builder run: a_rename used the .agent-renamed name'
Assert (Test-Path -LiteralPath ($fx -replace '\.jsonl$', '-agent-created.jsonl')) 'builder run: a_create used the -agent-created name'
[IO.File]::WriteAllText($fx, "FIXTURE1`n", $utf8)
$r = Invoke-PyCode $builders[2].C; $Rm = ConvertFrom-ResultLines $r.Out
Assert ($r.Exit -eq 0 -and $null -ne $Rm -and $Rm.Count -eq 9) "builder run: broker audit code runs to the end, 9 RESULT lines (exit $($r.Exit))"
$cf = Join-Path $dir 'canary.env'; [IO.File]::WriteAllText($cf, "ULTRON_G0_CANARY=sk-test-ULTRONS4CANARY$tok`n", $utf8)
$sc = New-AgentSecretCode $cf $dir
Assert (((Ids $sc) -join ',') -eq ((@($cl.AgentSecret) | ForEach-Object Id) -join ',')) 'builder ids = case list: agent secret'
Assert ($sc.Contains("r'\\?\$cf'")) 'builder: s_read_ns uses the \\?\ prefix'
$r = Invoke-PyCode $sc; $Rm = ConvertFrom-ResultLines $r.Out
Assert ($null -ne $Rm -and $Rm['s_read'].Status -eq 'OK' -and $Rm['s_read'].Detail -eq "$((Get-Item $cf).Length)") 'builder run: s_read prints the length only'
Assert (-not (Test-CanaryLeak @($r.Out) $tok)) 'builder run: secret code prints no content (no token in output)'
$r = Invoke-PyCode (New-BrokerSecretCode $cf); $Rm = ConvertFrom-ResultLines $r.Out
$want = (Get-FileHash -LiteralPath $cf -Algorithm SHA256).Hash
Assert ((Get-SecretVerdict $cl (AllAs $cl.AgentSecret $D5) $Rm $false $want).Verdict -eq 'PASS') 'builder run: broker hash equals Get-FileHash (control path works)'
Write-Output "scratch folder left in place: $dir"

# --- 8. Part B launch (S4.0.2): code via a stdin file, command-line length guard, stop on the first launch failure ----
# Runs the real launcher as the current user WITHOUT -Credential, and simulated launchers; no password, no ULTRON account.
function Write-Action([string]$Text) { Write-Host "ACTION: $Text" }
function Write-Result([bool]$Cond, [string]$Text) { if ($Cond) { Write-Host "PASS:   $Text" } else { Write-Host "FAIL:   $Text" } }
function Stop-Script([string]$Text) { throw "STOPPED: $Text" }
function Invoke-Captured([scriptblock]$Sb) {
    $info = New-Object System.Collections.Generic.List[string]; $ret = $null; $threw = $null
    try { foreach ($x in @(& $Sb 6>&1)) { if ($x -is [Management.Automation.InformationRecord]) { $info.Add("$($x.MessageData)") } else { $ret = $x } } }
    catch { $threw = $_.Exception.Message }
    return @{ Lines = @($info); Ret = $ret; Threw = $threw; Text = (@($info) -join "`n") }
}
$pdir = Join-Path $dir 'partb'; New-Item -ItemType Directory -Path $pdir | Out-Null
function New-TestCtx($Launcher, [string]$Stamp) {
    return @{ Launcher = $Launcher; Stamp = $Stamp; LogDir = $pdir; AuditDir = $pdir; SecretsDir = $pdir; Canary = $cf
              PyAgent = $py; PyBroker = $py; WdAgent = $pdir; WdBroker = $pdir; CredAgent = $null; CredBroker = $null
              BrokerSid = $B; AppendMethod = 'native'; PrivOnly = $false; Whoami = "$env:SystemRoot\System32\whoami.exe"
              Icacls = "$env:SystemRoot\System32\icacls.exe"; MaxCommandLine = 500; Stopped = $null }
}
try {
    # 8a real stdin-file launch (Start-Process, no -Credential) with the real ~6 KB verify code
    $ctxR = New-TestCtx ${function:Invoke-S4StartProcess} '20261209-170000'
    $rfx = Join-Path $pdir 'real.jsonl'; [IO.File]::WriteAllText($rfx, "FIXTURE1`n", $utf8)
    $code = New-AgentAuditCode $rfx $pdir
    Assert ($code.Length -gt 4000 -and [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($code)).Length -gt 6000) "stdin launch: real agent audit code is $($code.Length) characters (> 4000; base64 > 6000)"
    $cap = Invoke-Captured { Invoke-S4Py $ctxR 'agent' 'R1' $code }
    $Rm = $null; if ($cap.Ret) { $Rm = ConvertFrom-ResultLines $cap.Ret.Out }
    Assert ($null -eq $cap.Threw -and $null -ne $cap.Ret -and $cap.Ret.Started -and "$($cap.Ret.Exit)" -eq '0') "stdin launch as $env:USERNAME (no -Credential): started, exit 0 ($($cap.Threw))"
    Assert ($null -ne $Rm -and $Rm.Count -eq 13) 'stdin launch: all 13 RESULT lines came back through stdout'
    $sf = Join-Path $pdir 's4-verify-20261209-170000-R1.py'
    $sb = [byte[]]@(); if (Test-Path -LiteralPath $sf) { $sb = [IO.File]::ReadAllBytes($sf) }
    Assert ($sb.Length -gt 0 -and -not ($sb[0] -eq 0xEF -and $sb[1] -eq 0xBB) -and [Text.Encoding]::UTF8.GetString($sb) -ceq $code) 'stdin launch: code written to <LogDir>\s4-verify-<stamp>-<Id>.py, UTF-8 without BOM, exact'
    Assert ($cap.Text.Contains("$py -I - < $sf")) 'stdin launch: ACTION line shows "<python> -I - < <file>"'
    Assert (@($cap.Lines | Where-Object { $_ -like "        | res('a_read'*" }).Count -eq 1) 'stdin launch: code body printed before the run'
    Assert ($null -eq $ctxR.Stopped) 'stdin launch: Part B not stopped'
    # 8b command-line length guard
    $b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($code))
    $oldArgs = @('-I', '-c', "`"import base64;exec(base64.b64decode('$b64').decode())`"")
    Assert ((Get-LaunchCommandLine $py $oldArgs).Length -gt 1024) "length: old -c base64 form is $((Get-LaunchCommandLine $py $oldArgs).Length) characters (> 1024)"
    Assert (-not (Test-LaunchLength $py $oldArgs 500)) 'length: old -c base64 form refused'
    Assert (Test-LaunchLength $py @('-I', '-') 500) "length: new stdin form accepted ($((Get-LaunchCommandLine $py @('-I', '-')).Length) characters)"
    Assert ((Get-LaunchCommandLine 'C:\x.exe' @('a', 'b')) -ceq '"C:\x.exe" a b') 'length: command line = quoted exe + space-joined args'
    Assert (-not (Test-LaunchLength ('C:\' + ('x' * 600) + '.exe') @() 500)) 'length: long exe path alone refused'
    Assert ((Get-LaunchCommandLine ('C:\' + ('x' * 491) + '.exe') @()).Length -eq 500 -and (Test-LaunchLength ('C:\' + ('x' * 491) + '.exe') @() 500)) 'length: exactly 500 accepted'
    Assert ((Get-LaunchCommandLine ('C:\' + ('x' * 492) + '.exe') @()).Length -eq 501 -and -not (Test-LaunchLength ('C:\' + ('x' * 492) + '.exe') @() 500)) 'length: 501 refused'
    $script:launchN = 0
    $ctxL = New-TestCtx { param($f, $a, $c, $w, $o, $e, $i) $script:launchN++; 0 } 'L'
    $ctxL.MaxCommandLine = 10
    $cap = Invoke-Captured { Invoke-S4Run $ctxL 'broker' 'L1' $py @('-I', '-') '' '' }
    Assert ($script:launchN -eq 0 -and $cap.Ret.Exit -eq 'refused-length' -and -not $cap.Ret.Started -and $ctxL.Stopped -eq 'L1') 'length: over the limit -> not launched, Part B stopped at L1'
    $cap = Invoke-Captured { Invoke-S4Run $ctxL 'broker' 'L2' $py @('-I', '-') '' '' }
    Assert ($script:launchN -eq 0 -and $cap.Ret.Exit -eq 'not-run' -and $ctxL.Stopped -eq 'L1' -and $cap.Text -eq '') 'length: after a stop, later runs launch nothing and print nothing'
    # 8c ASCII-only code
    Assert (Test-AsciiOnly (Get-PyPrelude)) 'ascii: the prelude is ASCII only'
    foreach ($c2 in (New-BrokerCreateCode $rfx 'native'), (New-AgentAuditCode $rfx $pdir), (New-BrokerAuditCode $rfx $pdir 'native'), (New-AgentSecretCode $cf $pdir), (New-BrokerSecretCode $cf)) {
        Assert (Test-AsciiOnly $c2) "ascii: builder code is ASCII only ($($c2.Length) chars)"
    }
    Assert (-not (Test-AsciiOnly ("x" + [char]0xE9))) 'ascii: e-acute refused'
    $naf = Join-Path $pdir 'nonascii.py'; $thr = $false
    try { Write-PyStdinFile $naf ("print('" + [char]0xE9 + "')") } catch { $thr = $true }
    Assert ($thr -and -not (Test-Path -LiteralPath $naf)) 'ascii: Write-PyStdinFile throws on non-ASCII, writes no file'
    $script:launchN = 0
    $ctxN = New-TestCtx { param($f, $a, $c, $w, $o, $e, $i) $script:launchN++; 0 } 'N'
    $cap = Invoke-Captured { Invoke-S4Py $ctxN 'agent' 'N1' ((Get-PyPrelude) + "`nprint('" + [char]0xE9 + "')`n") }
    Assert ($null -eq $cap.Threw -and $script:launchN -eq 0 -and $ctxN.Stopped -eq 'N1' -and -not $cap.Ret.Started) 'ascii: Invoke-S4Py refuses non-ASCII code, launches nothing, stops Part B'
    # 8d every launch fails (as in run 20261209-163331, from the first run on): stop at once, no FAIL cascade, verdicts INCONCLUSIVE
    $script:launchN = 0
    $ctxF = New-TestCtx { param($f, $a, $c, $w, $o, $e, $i) $script:launchN++; throw 'This command cannot be run due to the error: The parameter is incorrect.' } '20261209-170100'
    $cap = Invoke-Captured { Invoke-S4PartB $ctxF }
    Assert ($null -eq $cap.Threw) "all start-failed: Invoke-S4PartB returns without an exception ($($cap.Threw))"
    Assert ($script:launchN -eq 1 -and $ctxF.Stopped -eq 'P-agent') 'all start-failed: only the first run attempted, stopped at P-agent'
    Assert ($cap.Text.Contains('STOPPED: Part B: run P-agent could not be started (start-failed)')) 'all start-failed: clear STOPPED message'
    Assert (-not ($cap.Text -match '-> FAIL') -and -not ($cap.Text -match '(?m)^FAIL:')) 'all start-failed: no FAIL lines'
    $vr = $cap.Ret
    Assert ($null -ne $vr -and $vr.Premise -eq 'INCONCLUSIVE' -and $vr.Agent0605b -eq 'INCONCLUSIVE' -and $vr.AppendOnly -eq 'INCONCLUSIVE' -and $vr.G0c -eq 'INCONCLUSIVE') 'all start-failed: all four verdicts INCONCLUSIVE'
    foreach ($ln in 'S4 RESULT 10-03-premise INCONCLUSIVE', 'S4 RESULT 06-05b INCONCLUSIVE', 'S4 RESULT audit-append-only INCONCLUSIVE', 'S4 RESULT 08-G0c INCONCLUSIVE') {
        Assert (@($cap.Lines | Where-Object { $_ -ceq $ln }).Count -eq 1) "all start-failed: prints '$ln'"
    }
    Assert ((Get-S4Summary 3 0 $ctxF.Stopped) -ceq 'Summary: 3 passed, 0 failed; Part B INCONCLUSIVE (stopped at P-agent).') 'all start-failed: Summary line says INCONCLUSIVE'
    Assert ((Get-S4Summary 5 1 $null) -ceq 'Summary: 5 passed, 1 failed.') 'summary: normal form unchanged'
    # 8e whoami works, every Python launch fails (exactly run 163331): premise PASS, stop at B1, rest INCONCLUSIVE
    $ctxW = New-TestCtx { param($f, $a, $c, $w, $o, $e, $i) if ($f -like '*whoami.exe') { [IO.File]::WriteAllText($o, $csv); return 0 }; throw 'The parameter is incorrect.' } '20261209-170200'
    $cap = Invoke-Captured { Invoke-S4PartB $ctxW }
    Assert ($null -eq $cap.Threw -and $ctxW.Stopped -eq 'B1') "163331 replay: no exception, stopped at B1 ($($cap.Threw))"
    Assert ($cap.Ret.Premise -eq 'PASS' -and $cap.Ret.Agent0605b -eq 'INCONCLUSIVE' -and $cap.Ret.AppendOnly -eq 'INCONCLUSIVE' -and $cap.Ret.G0c -eq 'INCONCLUSIVE') '163331 replay: premise PASS, the other three INCONCLUSIVE'
    Assert (@($cap.Lines | Where-Object { $_ -like 'PASS:   P-*' }).Count -eq 2 -and -not ($cap.Text -match '-> FAIL') -and -not ($cap.Text -match '(?m)^FAIL:')) '163331 replay: two P PASS lines, no FAIL lines'
    Assert (-not (Test-Path -LiteralPath (Join-Path $pdir 's4-verify-20261209-170200-B2.py'))) '163331 replay: no code file for B2 (nothing after the stop)'
    # 8f every launch works; the agent secret run prints the canary: the leak check must see the agent output ($rs/$Rs clash fixed)
    $ctxK = New-TestCtx { param($f, $a, $c, $w, $o, $e, $i)
        if ($f -like '*whoami.exe') { [IO.File]::WriteAllText($o, $csv); return 0 }
        if ($o -like '*-S1.out') { [IO.File]::WriteAllText($o, "RESULT s_read OK:ULTRON_G0_CANARY=sk-test-ULTRONS4CANARY$tok`n"); return 0 }
        [IO.File]::WriteAllText($o, ''); return 0 } '20261209-170300'
    $cap = Invoke-Captured { Invoke-S4PartB $ctxK }
    Assert ($null -eq $cap.Threw -and $null -eq $ctxK.Stopped) "leak replay: runs to the end without an exception ($($cap.Threw))"
    Assert ($cap.Text.Contains('canary token in agent stdout/stderr: True') -and $cap.Ret.G0c -eq 'FAIL') 'leak replay: canary in agent stdout detected -> 08-G0c FAIL'
    Assert (@($cap.Lines | Where-Object { $_ -ceq 'S4 RESULT 08-G0c FAIL' }).Count -eq 1) 'leak replay: S4 RESULT 08-G0c FAIL printed'
} catch { Assert $false "section 8 threw: $($_.Exception.Message)" }
$vsrc = [IO.File]::ReadAllText("$Repo\scripts\s4-verify.ps1")
Assert (-not $vsrc.Contains('b64decode')) 's4-verify: no base64 -c launch left'
Assert (-not ($vsrc -match '\$rs\b' -and $vsrc -match '\$Rs\b')) 's4-verify: no $rs/$Rs pair (case-insensitive clash)'
Write-Output "scratch folder left in place: $dir"

Write-Output "test19 summary: $($script:ok) OK, $($script:bad) FAIL"
