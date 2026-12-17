# Offline tests for scripts\kill-task-harden.ps1 (DL-087: ULTRON\KillSwitch runs the admin-only copy and hasna keeps read + run only), scripts\kill-task-probe.ps1 and the stage4-kill-verify changes.
# No elevation, no password, no scheduled task is touched, nothing outside D:\ULTRON is written. Static (AST/text) checks and pure functions only.
# NOT owner evidence: re-registering the task, the SD Windows really applies and the unelevated denial can only be proven by the owner run.
# Run unelevated:  powershell -NoProfile -ExecutionPolicy Bypass -File D:\ULTRON\tests\scripts-offline\test30-killtask-harden-offline.ps1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$Repo = 'D:\ULTRON'
$script:ok = 0; $script:bad = 0
function Assert([bool]$Cond, [string]$Name) { if ($Cond) { $script:ok++; Write-Output "OK    $Name" } else { $script:bad++; Write-Output "FAIL  $Name" } }
function Finish { Write-Output ''; Write-Output "test30: $($script:ok) OK, $($script:bad) FAIL"; if ($script:bad -gt 0) { exit 1 }; exit 0 }
$SH = "$Repo\scripts\kill-task-harden.ps1"; $SPR = "$Repo\scripts\kill-task-probe.ps1"; $SVK = "$Repo\scripts\stage4-kill-verify.ps1"; $STK = "$Repo\scripts\stage4-kill-task.ps1"; $SCV = "$Repo\scripts\kill-copy-verify.ps1"
foreach ($p in $SH, $SPR, $SVK, $STK, $SCV) { if (-not (Test-Path -LiteralPath $p)) { Assert $false "exists: $p" } }
if ($script:bad -gt 0) { Finish }
function Get-Parsed([string]$Path) {
    $tok = $null; $err = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tok, [ref]$err)
    $fn = @{}; foreach ($d in $ast.FindAll({ $args[0] -is [Management.Automation.Language.FunctionDefinitionAst] }, $true)) { $fn[$d.Name] = $d.Extent.Text }
    return @{ Errors = $err.Count; Fn = $fn; Ast = $ast }
}
function Same($P, $Src, [string]$n) { return ($P.Fn.ContainsKey($n) -and $Src.Fn.ContainsKey($n) -and [string]::Equals($P.Fn[$n], $Src.Fn[$n], [StringComparison]::Ordinal)) }
$PH = Get-Parsed $SH; $PPR = Get-Parsed $SPR; $PVK = Get-Parsed $SVK; $PTK = Get-Parsed $STK; $PCV = Get-Parsed $SCV
$TH = [IO.File]::ReadAllText($SH); $TPR = [IO.File]::ReadAllText($SPR); $TVK = [IO.File]::ReadAllText($SVK)

# --- 1. static checks ------------------------------------------------------------------------------------------------------------------
$badCmd = '^(cmd|cmd\.exe|Invoke-Expression|iex|Add-Type|ConvertFrom-SecureString|Invoke-Command|Remove-Item|Set-Acl|icacls|takeown|python|python\.exe|Stop-Process|Register-ScheduledTask|Set-ScheduledTask|Enable-ScheduledTask|Disable-ScheduledTask|Unregister-ScheduledTask|Start-ScheduledTask|Stop-ScheduledTask|secedit|Get-Credential|Read-Host)$'
foreach ($x in @(@('harden', $PH, $TH), @('probe', $PPR, $TPR))) {
    $n = $x[0]; $p = $x[1]; $t = $x[2]
    Assert ($p.Errors -eq 0) "${n} parse: $($p.Errors) errors"
    Assert ($t -cmatch '^[\x00-\x7F]*$' -and $t -notmatch "`r") "${n}: ASCII only, LF line endings"
    Assert ($t.Contains('#Requires -Version 5.1') -and $t.Contains('#Requires -PSEdition Desktop') -and $t.Contains('Set-StrictMode -Version Latest') -and $t.Contains("`$ErrorActionPreference = 'Stop'")) "${n}: Requires 5.1 Desktop, StrictMode Latest, ErrorActionPreference Stop"
    $b = @($p.Ast.FindAll({ $args[0] -is [Management.Automation.Language.CommandAst] }, $true) | Where-Object { $c = $_.GetCommandName(); $c -and $c -match $badCmd -and -not ($n -ceq 'harden' -and $c -ceq 'Read-Host') })
    Assert ($b.Count -eq 0) "${n}: no cmd, iex, Add-Type, Remove-Item, ACL command, Stop-Process, scheduled-task cmdlet, password prompt"
    Assert ($t -notmatch '(?i)-AsPlainText|GetNetworkCredential|SetOwner|SetAccessControl|-Recurse|ULTRON\\Broker|ULTRON\\Engine') "${n}: no plaintext password, no ACL/owner change, never mentions the Broker or Engine task"
}
$mainH = $TH.Substring($TH.LastIndexOf('# ---- main'))
Assert ($mainH.IndexOf('IsInRole') -ge 0 -and $mainH.IndexOf('YES') -gt $mainH.IndexOf('IsInRole') -and $TH.Contains('\hasna$')) 'harden main: elevation guard and hasna check before the YES'
Assert ($TH -match "'/create'" -and $TH -match "'/query'" -and $TH -notmatch "'/(run|delete|change|end|disable|enable)'") 'harden: schtasks verbs are only /create and /query (it never runs, deletes, ends or disables a task)'
Assert ($TH.Contains("`$ExpectedKillSha256 = 'B028940066B373C57DC6EB66E8111C47534DBCBB6FFE9F0CB4BEA47974E3E113'")) 'harden: pins the SHA-256 of the admin-only copy (same value as kill-copy-*, stage4-kill-verify)'
Assert ($TH.Contains('backups') -and $TH.Contains('RESTORE')) 'harden: backs up the old task XML and SD to backups\ and prints how to restore'
Assert ($TH.IndexOf('Get-KillHardenDecision') -lt $TH.IndexOf("'/create'") -and $TH.IndexOf("Read-Host") -lt $TH.IndexOf("'/create'")) 'harden: the decision and the YES come before the /create'
Assert ($TH.Contains('S4 KILLTASK HARDEN RESULT:')) 'harden: prints a result line'
$mainP = $TPR.Substring($TPR.LastIndexOf('# ---- main'))
Assert ($mainP.IndexOf('IsInRole') -ge 0 -and $TPR.Contains('\hasna$') -and $TPR -match 'elevated') 'probe main: refuses to run ELEVATED and checks hasna'
Assert ($TPR -match "'/change'" -and $TPR -match "'/disable'" -and $TPR -match "'/enable'" -and $TPR -match "'/query'" -and $TPR -notmatch "'/(tr|delete|run|end|create)'" -and $TPR -notmatch '(?i)Register-|/tr\b') 'probe: schtasks verbs are only /query and /change /disable (+ /enable to restore) (never /tr, /delete, /run, /end, /create)'
Assert ($TPR.IndexOf('$disableRan') -ge 0 -and $TPR.LastIndexOf("'/enable'") -gt $TPR.LastIndexOf('finally')) 'probe: /enable restore sits in the finally block'
Assert ($TPR.Contains('S4 KILLTASK PROBE RESULT:')) 'probe: prints a result line'

# --- 2. copies identical to the originals ----------------------------------------------------------------------------------------------
foreach ($n in 'Invoke-Native', 'Test-TaskExists', 'Test-KillTaskXml') { Assert (Same $PH $PTK $n) "$n in harden identical to stage4-kill-task.ps1" }
foreach ($n in 'Test-KillCopySddl', 'Get-BytesSha256Hex') { Assert (Same $PH $PCV $n) "$n in harden identical to kill-copy-verify.ps1" }
foreach ($n in 'Invoke-Native', 'Test-TaskExists') { Assert (Same $PPR $PTK $n) "$n in probe identical to stage4-kill-task.ps1" }
foreach ($n in 'New-KillSwitchXml', 'Test-KillSwitchXml', 'New-KillSwitchSddl', 'Test-KillSwitchSddl', 'Test-KillSwitchOwner') { Assert ($PH.Fn.ContainsKey($n)) "harden defines $n" }
foreach ($n in 'Test-KillSwitchXml', 'Test-KillSwitchSddl', 'Test-KillSwitchOwner') { Assert (Same $PVK $PH $n) "$n in stage4-kill-verify identical to harden" }
Assert ($TVK -match '\$xc = Test-KillSwitchXml' -and $TVK -match '\$sdc = Test-KillSwitchSddl' -and $TVK -match '\$ownc = Test-KillSwitchOwner') 'stage4-kill-verify checks the KillSwitch task with the hardened functions (hasna read + run only, admin-only copy)'
Assert ($TVK -notmatch '\$sdc = Test-KillTaskSddl' -and $TVK -notmatch '\$c = Test-KillTaskXml \$qx') 'stage4-kill-verify no longer accepts the old shape (hasna full control, repo path) for the KillSwitch task'
Assert ($TVK.Contains('kill-task-harden.ps1')) 'stage4-kill-verify tells the owner which script fixes a FAIL (kill-task-harden.ps1)'

# --- load the functions under test -------------------------------------------------------------------------------------------------------
foreach ($n in 'New-KillSwitchXml', 'Test-KillSwitchXml', 'New-KillSwitchSddl', 'Test-KillSwitchSddl', 'Test-KillSwitchOwner', 'Get-KillHardenDecision', 'Test-KillTaskXml', 'Test-KillCopySddl') { if ($PH.Fn.ContainsKey($n)) { . ([scriptblock]::Create($PH.Fn[$n])) } else { Assert $false "harden defines $n" } }
. ([scriptblock]::Create($PTK.Fn['New-KillTaskXml'])); . ([scriptblock]::Create($PCV.Fn['Get-KillCopyTaskState']))
foreach ($n in 'Get-KillTaskProbeVerdict') { if ($PPR.Fn.ContainsKey($n)) { . ([scriptblock]::Create($PPR.Fn[$n])) } else { Assert $false "probe defines $n" } }
if ($script:bad -gt 0) { Finish }

# --- 3. the task XML ---------------------------------------------------------------------------------------------------------------------
$H = 'S-1-5-21-1-2-3-1001'; $A = 'S-1-5-21-1-2-3-1002'; $B = 'S-1-5-21-1-2-3-1003'
$x = New-KillSwitchXml $H
Assert ((Test-KillSwitchXml $x $H).Ok) 'XML: the built hardened XML passes its own check'
Assert ($x.Contains('-File "C:\Program Files\ULTRON\kill.ps1"') -and $x -notmatch 'D:\\ULTRON') 'XML: the action runs the quoted admin-only copy and names no repo path'
Assert ((Get-KillCopyTaskState $x 'C:\Program Files\ULTRON') -ceq 'copy') 'XML: kill-copy-verify classifies it as "copy" (K7 PASS, -RequireTaskRepoint satisfied)'
$old = New-KillTaskXml $H
Assert ((Get-KillCopyTaskState $old 'C:\Program Files\ULTRON') -ceq 'repo' -and -not (Test-KillSwitchXml $old $H).Ok) 'XML: the old repo-path XML is "repo" and FAILS the hardened check'
Assert ((Test-KillTaskXml $old $H).Ok -and -not (Test-KillTaskXml $x $H).Ok) 'XML: the baseline check (copy of the old one) accepts the old shape and refuses the new one'
$cases = [ordered]@{
    'repo path'            = $x.Replace('C:\Program Files\ULTRON\kill.ps1', 'D:\ULTRON\scripts\kill.ps1')
    'other file'           = $x.Replace('C:\Program Files\ULTRON\kill.ps1', 'C:\Program Files\ULTRON\evil.ps1')
    'unquoted path'        = $x.Replace('"C:\Program Files\ULTRON\kill.ps1"', 'C:\Program Files\ULTRON\kill.ps1')
    'extra argument'       = $x.Replace('kill.ps1"', 'kill.ps1" -x')
    'wrong SID'            = $x.Replace($H, $A)
    'limited run level'    = $x.Replace('HighestAvailable', 'LeastPrivilege')
    'password logon'       = $x.Replace('InteractiveToken', 'Password')
    'a trigger'            = $x.Replace('<Actions', '<Triggers><TimeTrigger><StartBoundary>2026-12-12T00:00:00</StartBoundary></TimeTrigger></Triggers><Actions')
    'second action'        = $x.Replace('</Actions>', '<Exec><Command>C:\Windows\System32\cmd.exe</Command></Exec></Actions>')
    'other command'        = $x.Replace('C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe', 'C:\Windows\System32\cmd.exe')
    'long time limit'      = $x.Replace('PT1M', 'PT72H')
}
foreach ($k in $cases.Keys) { Assert (-not (Test-KillSwitchXml $cases[$k] $H).Ok) "XML: refused: $k" }
Assert (-not (Test-KillSwitchXml 'not xml' $H).Ok) 'XML: junk is refused'

# --- 4. the task SD ----------------------------------------------------------------------------------------------------------------------
$sd = New-KillSwitchSddl $H
Assert ($sd -ceq "D:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;0x1200a9;;;$H)") 'SD: Administrators and SYSTEM full control, hasna read + execute (0x1200a9) only, protected'
Assert ((Test-KillSwitchSddl $sd $H).Ok) 'SD: the built SD passes its own check'
Assert ((Test-KillSwitchSddl "$sd(A;;0x120089;;;$H)" $H).Ok) 'SD: an extra READ ACE for hasna (Task Scheduler adds one) is accepted'
$sdc = [ordered]@{
    'hasna full control (the hole)' = "D:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;FA;;;$H)"
    'hasna read+write'              = "D:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;0x1201bf;;;$H)"
    'hasna WRITE_DAC'               = "D:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;0x1600a9;;;$H)"
    'hasna DELETE'                  = "D:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;0x1300a9;;;$H)"
    'hasna WRITE_OWNER'             = "D:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;0x1a00a9;;;$H)"
    'hasna generic all'             = "D:P(A;;GA;;;BA)(A;;FA;;;SY)(A;;GA;;;$H)"
    'hasna read only (cannot run)'  = "D:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;0x120089;;;$H)"
    'hasna execute only (no read)'  = "D:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;0x120020;;;$H)"
    'hasna missing'                 = 'D:P(A;;FA;;;BA)(A;;FA;;;SY)'
    'Administrators missing'        = "D:P(A;;FA;;;SY)(A;;0x1200a9;;;$H)"
    'SYSTEM missing'                = "D:P(A;;FA;;;BA)(A;;0x1200a9;;;$H)"
    'Administrators not full'       = "D:P(A;;0x1200a9;;;BA)(A;;FA;;;SY)(A;;0x1200a9;;;$H)"
    'agent ACE'                     = "$sd(A;;0x120089;;;$A)"
    'broker ACE'                    = "$sd(A;;0x120089;;;$B)"
    'Everyone ACE'                  = "$sd(A;;0x120089;;;WD)"
    'Users ACE'                     = "$sd(A;;0x120089;;;BU)"
    'a deny ACE'                    = "D:P(D;;FA;;;$A)(A;;FA;;;BA)(A;;FA;;;SY)(A;;0x1200a9;;;$H)"
    'inherit flags'                 = "D:P(A;CI;FA;;;BA)(A;;FA;;;SY)(A;;0x1200a9;;;$H)"
}
foreach ($k in $sdc.Keys) { Assert (-not (Test-KillSwitchSddl $sdc[$k] $H).Ok) "SD: refused: $k" }
Assert (-not (Test-KillSwitchSddl 'junk' $H).Ok -and -not (Test-KillSwitchSddl 'O:BA' $H).Ok) 'SD: junk and a missing DACL are refused'
Assert ((Test-KillSwitchOwner "O:BA$sd" $H).Ok -and (Test-KillSwitchOwner "O:SY$sd" $H).Ok) 'owner: Administrators or SYSTEM is accepted'
Assert (-not (Test-KillSwitchOwner "O:$H$sd" $H).Ok -and -not (Test-KillSwitchOwner "O:$B$sd" $H).Ok -and -not (Test-KillSwitchOwner "O:$A$sd" $H).Ok -and -not (Test-KillSwitchOwner $sd $H).Ok) 'owner: hasna (implicit WRITE_DAC), an ULTRON account or no owner is refused'

# --- 5. the decision -----------------------------------------------------------------------------------------------------------------------
function Dc([hashtable]$m) { $f = @{ TaskExists = $true; XmlKind = 'repo'; SdOk = $false; CopyOk = $true; CopyReason = 'ok' }; foreach ($k in $m.Keys) { $f[$k] = $m[$k] }; return (Get-KillHardenDecision $f) }
Assert ((Dc @{}).Action -ceq 'change' -and (Dc @{ XmlKind = 'copy' }).Action -ceq 'change' -and (Dc @{ XmlKind = 'copy'; SdOk = $true }).Action -ceq 'none' -and (Dc @{ XmlKind = 'repo'; SdOk = $true }).Action -ceq 'change') 'decision: old shape -> change; copy + weak SD -> change; copy + hardened SD -> none (idempotent)'
Assert ((Dc @{ TaskExists = $false }).Action -ceq 'stop' -and (Dc @{ CopyOk = $false; CopyReason = 'hash' }).Action -ceq 'stop' -and (Dc @{ XmlKind = 'other' }).Action -ceq 'stop') 'decision: no task, an unsafe copy or an unknown task shape -> stop, nothing changed'
Assert ((Dc @{ CopyOk = $false; CopyReason = 'hash differs' }).Reason -match 'hash differs' -and (Dc @{ TaskExists = $false }).Reason -match 'stage4-kill-task') 'decision: the stop reason says why and what to run first'

# --- 6. the unelevated probe verdict ----------------------------------------------------------------------------------------------------
function Pv([hashtable]$m) { $f = @{ Exit = 1; Output = 'ERROR: Access is denied.'; XmlSame = $true; SdSame = $true; EnabledSame = $true }; foreach ($k in $m.Keys) { $f[$k] = $m[$k] }; return (Get-KillTaskProbeVerdict $f) }
Assert ((Pv @{}).Verdict -ceq 'PASS') 'probe verdict: /disable failed (non-zero) and nothing changed -> PASS'
Assert ((Pv @{ Exit = 0; Output = 'SUCCESS: The parameters of scheduled task "ULTRON\KillSwitch" have been changed.' }).Verdict -ceq 'FAIL' -and (Pv @{ Exit = 0; Output = 'x' }).Detail -match 'CRITICAL') 'probe verdict: /disable SUCCEEDED -> critical FAIL (unelevated hasna can still modify the task)'
Assert ((Pv @{ XmlSame = $false }).Verdict -ceq 'FAIL' -and (Pv @{ SdSame = $false }).Verdict -ceq 'FAIL' -and (Pv @{ EnabledSame = $false }).Verdict -ceq 'FAIL') 'probe verdict: the XML, SD or Enabled flag changed -> FAIL'
Assert ((Pv @{ Exit = 1; Output = 'ERROR: Zugriff verweigert (localized text)' }).Verdict -ceq 'PASS' -and (Pv @{ Exit = 1; Output = 'ERROR: The system cannot find the file specified.' }).Verdict -ceq 'PASS' -and (Pv @{ Exit = $null }).Verdict -ceq 'INCONCLUSIVE') 'probe verdict: the message text does not decide (any non-zero exit passes); no run -> INCONCLUSIVE'
Assert ((Pv @{}).Detail -match 'not tested' -or (Pv @{}).Detail -match 'run') 'probe verdict: the detail states the run right is not exercised (running it would execute the kill switch)'
Finish
