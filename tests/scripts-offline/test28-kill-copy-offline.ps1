# Offline tests for the admin-only kill.ps1 copy scripts (DL-053 i, pre-G3): scripts\kill-copy-apply.ps1, kill-copy-verify.ps1, kill-copy-rollback.ps1.
# No elevation, no ULTRON account, no password, no ACL/task change, nothing outside D:\ULTRON. The default destination C:\Program Files\ULTRON is NEVER touched:
# the file operations run in a throw-away folder under .pytest_tmp. Run unelevated:
#   powershell -NoProfile -ExecutionPolicy Bypass -File D:\ULTRON\tests\scripts-offline\test28-kill-copy-offline.ps1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$Repo = 'D:\ULTRON'
$script:ok = 0; $script:bad = 0
function Assert([bool]$Cond, [string]$Name) { if ($Cond) { $script:ok++; Write-Output "OK    $Name" } else { $script:bad++; Write-Output "FAIL  $Name" } }
function Finish { Write-Output ''; Write-Output "test28: $($script:ok) OK, $($script:bad) FAIL"; if ($script:bad -gt 0) { exit 1 }; exit 0 }
$paths = @{ apply = "$Repo\scripts\kill-copy-apply.ps1"; verify = "$Repo\scripts\kill-copy-verify.ps1"; rb = "$Repo\scripts\kill-copy-rollback.ps1" }
$missing = 0
foreach ($k in $paths.Keys) { $e = Test-Path -LiteralPath $paths[$k]; if (-not $e) { $missing++ }; Assert $e "exists: $($paths[$k])" }
if ($missing -gt 0) { Finish }
function Get-Parsed([string]$Path) {
    $tok = $null; $err = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tok, [ref]$err)
    $fn = @{}; foreach ($d in $ast.FindAll({ $args[0] -is [Management.Automation.Language.FunctionDefinitionAst] }, $true)) { $fn[$d.Name] = $d.Extent.Text }
    return @{ Errors = $err.Count; Fn = $fn; Ast = $ast }
}
$PA = @{}; $RW = @{}
foreach ($k in $paths.Keys) {
    $PA[$k] = Get-Parsed $paths[$k]; $RW[$k] = [IO.File]::ReadAllText($paths[$k])
    Assert ($PA[$k].Errors -eq 0) "parse $k : $($PA[$k].Errors) errors"
    Assert ($RW[$k] -cmatch '^[\x00-\x7F]*$' -and $RW[$k] -notmatch "`r") "$k : ASCII only, LF line endings"
    Assert ($RW[$k].Contains('#Requires -Version 5.1') -and $RW[$k].Contains('Set-StrictMode -Version Latest') -and $RW[$k].Contains("`$ErrorActionPreference = 'Stop'")) "$k : house style"
    $badc = @($PA[$k].Ast.FindAll({ $args[0] -is [Management.Automation.Language.CommandAst] }, $true) | Where-Object { $n = $_.GetCommandName(); $n -and $n -match '^(cmd|cmd\.exe|Invoke-Expression|iex|Add-Type|ConvertFrom-SecureString|Invoke-Command|Remove-Item|Remove-NetFirewallRule|Set-Acl|takeown|python|python\.exe|Unregister-ScheduledTask|Register-ScheduledTask|Set-ScheduledTask|Start-ScheduledTask)$' })
    Assert ($badc.Count -eq 0) "$k : no cmd, iex, Add-Type, Remove-Item, Set-Acl, python, task changes"
    Assert ($RW[$k] -notmatch '(?i)-AsPlainText|shell\s*=\s*True|\.bat\b|\.cmd\b|GetNetworkCredential|\.Password\b|Get-Credential|Read-Host\s+-AsSecureString|\[IO\.File\]::Replace|Directory\]::Delete\([^)]*,\s*\$true') "$k : no password handling, no File.Replace, no recursive delete"
}
foreach ($k in 'apply', 'rb') { Assert ($RW[$k].Contains('Start-Transcript') -and $RW[$k].Contains('-cne ''YES''') -and $RW[$k].Contains('IsInRole')) "$k : transcript, exact YES, elevation guard" }
Assert ($RW.verify.Contains('Summary: ')) 'verify : prints a Summary line'
# default destination and parameter
foreach ($k in 'apply', 'verify', 'rb') {
    $pb = $PA[$k].Ast.ParamBlock; $d = $null
    if ($pb) { $d = $pb.Parameters | Where-Object { $_.Name.VariablePath.UserPath -eq 'Dest' } }
    Assert ($d -ne $null -and $d.DefaultValue.Extent.Text -eq "'C:\Program Files\ULTRON'") "$k : -Dest parameter defaults to 'C:\Program Files\ULTRON'"
}
# deletions: only File.Delete and non-recursive Directory.Delete, only in rollback
foreach ($k in 'apply', 'verify') { Assert ($RW[$k] -notmatch '\]::Delete\(') "$k : performs no deletion" }
Assert (([regex]::Matches($RW.rb, '\[IO\.File\]::Delete\(')).Count -ge 1 -and ([regex]::Matches($RW.rb, '\[IO\.Directory\]::Delete\(')).Count -eq 1) 'rb : File.Delete and exactly one (non-recursive) Directory.Delete'
# pins
$pins = @{}
foreach ($k in 'apply', 'verify') { $m = [regex]::Match($RW[$k], "\`$ExpectedKillSha256 = '([0-9A-F]{64})'"); $pins[$k] = if ($m.Success) { $m.Groups[1].Value } else { '' } }
$real = (Get-FileHash -LiteralPath "$Repo\scripts\kill.ps1" -Algorithm SHA256).Hash
$vk = [IO.File]::ReadAllText("$Repo\scripts\stage4-kill-verify.ps1"); $vm = [regex]::Match($vk, "\`$ExpectedKillSha256 = '([0-9A-F]{64})'")
$rbm = [regex]::Match($RW.rb, "\` = '([0-9A-F]{64})'"); Assert ($rbm.Success -and $rbm.Groups[1].Value -ceq $real) 'rollback pin = SHA-256 of scripts\kill.ps1'
Assert ($pins.apply -ceq $real -and $pins.verify -ceq $real -and $vm.Success -and $vm.Groups[1].Value -ceq $real) 'apply pin = verify pin = stage4-kill-verify pin = SHA-256 of scripts\kill.ps1'
# shared copies identical
$TK = Get-Parsed "$Repo\scripts\stage4-kill-task.ps1"
$RB4 = Get-Parsed "$Repo\scripts\stage4-kill-rollback.ps1"
Assert ([string]::Equals($PA.rb.Fn['Get-AclSaveText'], $RB4.Fn['Get-AclSaveText'], [StringComparison]::Ordinal)) 'rb : Get-AclSaveText identical to stage4-kill-rollback.ps1'
Assert ([string]::Equals($PA.rb.Fn['Invoke-Native'], $TK.Fn['Invoke-Native'], [StringComparison]::Ordinal)) 'rb : Invoke-Native identical to stage4-kill-task.ps1'
foreach ($k in 'apply', 'verify') { Assert ($PA[$k].Fn.ContainsKey('Invoke-Native') -and [string]::Equals($PA[$k].Fn['Invoke-Native'], $TK.Fn['Invoke-Native'], [StringComparison]::Ordinal)) "$k : Invoke-Native identical to stage4-kill-task.ps1" }
foreach ($n in 'Test-KillCopySddl', 'Get-BytesSha256Hex', 'Test-KillCopyDest') { Assert ($PA.apply.Fn.ContainsKey($n) -and $PA.verify.Fn.ContainsKey($n) -and [string]::Equals($PA.apply.Fn[$n], $PA.verify.Fn[$n], [StringComparison]::Ordinal)) "$n identical in apply and verify" }
Assert ($PA.rb.Fn.ContainsKey('Test-KillCopyDest') -and [string]::Equals($PA.rb.Fn['Test-KillCopyDest'], $PA.apply.Fn['Test-KillCopyDest'], [StringComparison]::Ordinal) -and [string]::Equals($PA.rb.Fn['Get-BytesSha256Hex'], $PA.apply.Fn['Get-BytesSha256Hex'], [StringComparison]::Ordinal)) 'rb : Test-KillCopyDest and Get-BytesSha256Hex identical to apply'

# --- load all functions (apply + verify + rb, later definitions equal) ----------------------------------------------------------
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'; $Tmp = "$Repo\.pytest_tmp\killcopy-$stamp"; New-Item -ItemType Directory -Path $Tmp -Force | Out-Null
$t = ''; $seen = @{}
foreach ($k in 'apply', 'verify', 'rb') { foreach ($n in $PA[$k].Fn.Keys) { if ($n -in 'Write-Action', 'Write-Check', 'Stop-Script' -or $seen.ContainsKey($n)) { continue }; $seen[$n] = 1; $t += $PA[$k].Fn[$n] + "`n" } }
[IO.File]::WriteAllText("$Tmp\fns.ps1", $t); . "$Tmp\fns.ps1"

# --- Test-KillCopySddl ------------------------------------------------------------------------------------------------------------
$H = 'S-1-5-21-1-2-3-1001'; $AG = 'S-1-5-21-1-2-3-1002'; $BR = 'S-1-5-21-1-2-3-1003'
$goodDir = "O:BAG:SYD:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;$H)"
$goodFile = "O:BAG:SYD:PAI(A;;FA;;;BA)(A;;FA;;;SY)(A;;0x1200a9;;;$H)"
Assert ((Test-KillCopySddl $goodDir $H 'Folder').Ok) 'accepts the exact folder SDDL'
Assert ((Test-KillCopySddl $goodFile $H 'File').Ok) 'accepts the exact file SDDL'
Assert (-not (Test-KillCopySddl $goodFile $H 'Folder').Ok -and -not (Test-KillCopySddl $goodDir $H 'File').Ok) 'folder SDDL is not accepted for a file and vice versa (inherit flags)'
$bads = [ordered]@{
  'owner is hasna'                 = $goodFile.Replace('O:BA', "O:$H")
  'owner is SYSTEM'                = $goodFile.Replace('O:BA', 'O:SY')
  'hasna has modify (0x1301bf)'    = $goodFile.Replace('0x1200a9', '0x1301bf')
  'hasna has WRITE_DAC'            = $goodFile.Replace('0x1200a9', '0x1600a9')
  'hasna has DELETE'               = $goodFile.Replace('0x1200a9', '0x1300a9')
  'hasna has full control'         = $goodFile.Replace('0x1200a9', 'FA')
  'hasna ACE missing'              = "O:BAG:SYD:PAI(A;;FA;;;BA)(A;;FA;;;SY)"
  'BA ACE missing'                 = "O:BAG:SYD:PAI(A;;FA;;;SY)(A;;0x1200a9;;;$H)"
  'SY ACE missing'                 = "O:BAG:SYD:PAI(A;;FA;;;BA)(A;;0x1200a9;;;$H)"
  'BA not full control'            = $goodFile.Replace('(A;;FA;;;BA)', '(A;;0x1200a9;;;BA)')
  'Users read ACE added'           = $goodFile + '(A;;0x1200a9;;;BU)'
  'Authenticated Users added'      = $goodFile + '(A;;0x1200a9;;;AU)'
  'Everyone added'                 = $goodFile + '(A;;0x1200a9;;;WD)'
  'INTERACTIVE added'              = $goodFile + '(A;;0x1200a9;;;IU)'
  'agent read ACE added'           = $goodFile + "(A;;0x1200a9;;;$AG)"
  'broker write ACE added'         = $goodFile + "(A;;0x1301bf;;;$BR)"
  'a deny ACE added'               = $goodFile.Replace('D:PAI', "D:PAI(D;;FA;;;$AG)")
  'duplicate hasna ACE'            = $goodFile + "(A;;0x1200a9;;;$H)"
  'DACL not protected'             = $goodFile.Replace('D:PAI', 'D:AI')
  'inherited ACE (ID)'             = $goodFile.Replace('(A;;FA;;;BA)', '(A;ID;FA;;;BA)')
  'callback ACE'                   = $goodFile.Replace('(A;;FA;;;SY)', '(XA;;FA;;;SY;(Member_of{SID(BU)}))')
  'no DACL'                        = 'O:BAG:SY'
  'garbage'                        = 'not sddl'
  'no owner'                       = 'D:PAI(A;;FA;;;BA)(A;;FA;;;SY)(A;;0x1200a9;;;' + $H + ')'
}
foreach ($n in $bads.Keys) { $r = Test-KillCopySddl $bads[$n] $H 'File'; Assert (-not $r.Ok) "refuses file SDDL: $n ($($r.Reason))" }
Assert (-not (Test-KillCopySddl ($goodDir + '(A;OICI;0x1200a9;;;BU)') $H 'Folder').Ok -and -not (Test-KillCopySddl $goodDir.Replace('OICI;0x1200a9', ';0x1200a9') $H 'Folder').Ok) 'refuses a folder with an extra Users ACE or with hasna not inheriting'

# --- Test-KillCopyDest ----------------------------------------------------------------------------------------------------------------
foreach ($d in 'C:\Program Files\ULTRON', 'C:\Program Files\ULTRON-kill', 'C:\Windows\ULTRON') { Assert ((Test-KillCopyDest $d $Repo).Ok) "dest accepted: $d" }
foreach ($d in 'D:\ULTRON.\scripts', 'D:\ULTRON \logs', 'C:\Program Files\ULTRON.', 'C:\Program Files\ULTRON ', 'C:\Program Files.\ULTRON', '', 'ULTRON', '.\ULTRON', 'C:\', 'C:', 'C:\Program Files\..\Users\x', 'D:\ULTRON', 'D:\ULTRON\scripts', 'd:\ultron\runtime', 'C:\Program Files\ULTRON\', '\\server\share\x', 'C:\Program Files\ULTRON\a\b', 'C:\ProgramData\Claude\x', 'C:\Users\hasna\x', 'C:\Program Files\UL*ON', 'C:\Program Files\ULTRON:ads', 'D:\other') {
    Assert (-not (Test-KillCopyDest $d $Repo).Ok) "dest refused: '$d'"
}

# --- Get-BytesSha256Hex ---------------------------------------------------------------------------------------------------------------
Assert ((Get-BytesSha256Hex ([Text.Encoding]::ASCII.GetBytes('abc'))) -ceq 'BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD') 'Get-BytesSha256Hex: SHA-256 of abc, upper case'

# --- Get-KillCopyPlan -----------------------------------------------------------------------------------------------------------------
$pin = 'A' * 64
Assert ((Get-KillCopyPlan $false $false '' $pin) -ceq 'create-install') 'plan: no folder -> create-install'
Assert ((Get-KillCopyPlan $true $false '' $pin) -ceq 'install') 'plan: folder without file -> install'
Assert ((Get-KillCopyPlan $true $true $pin $pin) -ceq 'same') 'plan: file equals pin -> same'
Assert ((Get-KillCopyPlan $true $true ('B' * 64) $pin) -ceq 'update') 'plan: file differs -> update (previous copy kept)'

# --- real file operations in a throw-away folder ----------------------------------------------------------------------------------------
$d1 = "$Tmp\dest"; New-Item -ItemType Directory -Path $d1 | Out-Null
$b1 = [Text.Encoding]::ASCII.GetBytes("one`n"); $b2 = [Text.Encoding]::ASCII.GetBytes("two`n")
$st1 = "$d1\kill.ps1.staging-20260101-000001"
Write-KillCopyFile $b1 $st1
Assert ([IO.File]::Exists($st1) -and [IO.File]::ReadAllBytes($st1).Length -eq 4) 'Write-KillCopyFile writes the bytes'
$threw = $false; try { Write-KillCopyFile $b2 $st1 } catch { $threw = $true }
Assert ($threw -and [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($st1)) -eq "one`n") 'Write-KillCopyFile refuses an existing file (CreateNew) and leaves it unchanged'
$prev = Move-KillCopyInstall $d1 $st1 '20260101-000001'
Assert ($prev -eq '' -and [IO.File]::Exists("$d1\kill.ps1") -and -not [IO.File]::Exists($st1)) 'Move-KillCopyInstall first install: kill.ps1 present, staging gone, no prev'
$st2 = "$d1\kill.ps1.staging-20260101-000002"; Write-KillCopyFile $b2 $st2
$prev = Move-KillCopyInstall $d1 $st2 '20260101-000002'
Assert ($prev -ceq 'kill.ps1.prev-20260101-000002' -and [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes("$d1\kill.ps1")) -eq "two`n" -and [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes("$d1\$prev")) -eq "one`n") 'Move-KillCopyInstall update: new content in kill.ps1, old content kept as prev, nothing deleted'
$threw = $false; try { Move-KillCopyInstall $d1 "$d1\notthere" '20260101-000003' | Out-Null } catch { $threw = $true }
Assert ($threw) 'Move-KillCopyInstall refuses a missing staging file'
$st3 = "$d1\kill.ps1.staging-20260101-000002"; Write-KillCopyFile $b1 $st3
$threw = $false; try { Move-KillCopyInstall $d1 $st3 '20260101-000002' | Out-Null } catch { $threw = $true }
Assert ($threw -and [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes("$d1\kill.ps1")) -eq "two`n") 'Move-KillCopyInstall refuses to overwrite an existing prev (same stamp) and keeps kill.ps1'

# --- record round trip and rollback plan -----------------------------------------------------------------------------------------------
$script:ExpectedKillSha256 = $pin
$rec = @{ Stamp = '20260101-000002'; Dest = 'C:\Program Files\ULTRON'; Created = '1'; FileExisted = '0'; Prev = ''; Staging = 'kill.ps1.staging-20260101-000002'; Sha256 = $pin; AclBackup = '' }
$txt = Format-KillCopyRecord $rec
Assert ($txt -cmatch '^[\x00-\x7F]*$' -and $txt -notmatch "`r" -and $txt.EndsWith("`n")) 'record: ASCII, LF'
$back = ConvertFrom-KillCopyRecord $txt $Repo
Assert ($back.Ok -and $back.Rec.Dest -ceq $rec.Dest -and $back.Rec.Created -ceq '1' -and $back.Rec.Sha256 -ceq $pin -and $back.Rec.Stamp -ceq $rec.Stamp) 'record round trip'
foreach ($mut in @(@('dest=C:\Program Files\ULTRON', 'dest=D:\ULTRON\scripts'), @('dest=C:\Program Files\ULTRON', 'dest=C:\Users'), @('staging=kill.ps1.staging-20260101-000002', 'staging=..\evil.ps1'), @(('sha256=' + $pin), 'sha256=xyz'), @('stamp=20260101-000002', 'stamp=bad'), @('created=1', 'created=2'))) {
    Assert (-not (ConvertFrom-KillCopyRecord $txt.Replace($mut[0], $mut[1]) $Repo).Ok) "record refused: $($mut[1])"
}
Assert (-not (ConvertFrom-KillCopyRecord ($txt + "extra=1`n") $Repo).Ok -and -not (ConvertFrom-KillCopyRecord '' $Repo).Ok) 'record refused: unknown key, empty'
$rec2 = @{} + $rec; $rec2.Prev = 'kill.ps1.prev-20260101-000002'; $rec2.Created = '0'; $rec2.FileExisted = '1'
Assert ((ConvertFrom-KillCopyRecord (Format-KillCopyRecord $rec2) $Repo).Ok) 'record with a prev name accepted'
$p = Get-KillCopyRollbackPlan $rec @{ FileHash = $pin; PrevExists = $false; StagingExists = $false }
Assert ($p.Ok -and $p.DeleteFile -and -not $p.RestorePrev -and -not $p.DeleteStaging) 'rollback plan: first install -> delete our file only'
$p = Get-KillCopyRollbackPlan $rec2 @{ FileHash = $pin; PrevExists = $true; StagingExists = $true; StagingHash = $pin }
Assert ($p.Ok -and $p.DeleteFile -and $p.RestorePrev -and $p.DeleteStaging) 'rollback plan: update -> delete ours, restore prev, delete staging'
$p = Get-KillCopyRollbackPlan $rec @{ FileHash = ('C' * 64); PrevExists = $false; StagingExists = $false }
Assert (-not $p.Ok -and -not $p.DeleteFile) 'rollback plan: file content is not what apply installed -> STOP, delete nothing'
$p = Get-KillCopyRollbackPlan $rec2 @{ FileHash = $pin; PrevExists = $false; StagingExists = $false }
Assert (-not $p.Ok) 'rollback plan: record says prev exists but it is gone -> STOP'
$p = Get-KillCopyRollbackPlan $rec @{ FileHash = ''; PrevExists = $false; StagingExists = $false }
Assert ($p.Ok -and -not $p.DeleteFile) 'rollback plan: file already absent -> nothing to delete'
$p = Get-KillCopyRollbackPlan $rec2 @{ FileHash = $pin; PrevExists = $true; StagingExists = $true; StagingHash = ('D' * 64) }
Assert (-not $p.Ok -and -not $p.DeleteStaging) 'rollback plan: staging file with other bytes -> STOP, nothing deleted'
$aclGood = "scripts\
" + 'x'
$goodAcl = "ULTRON
D:PAI(A;OICI;FA;;;BA)
ULTRON\kill.ps1
D:PAI(A;;FA;;;BA)
ULTRON\kill.ps1.prev-20260101-000002
D:AI(A;;FA;;;BA)
"
Assert ((Test-KillCopyAclSave $goodAcl 'ULTRON').Ok) 'acl save: accepted (leaf, kill.ps1, kill.ps1.prev-*)'
foreach ($badAcl in @("ULTRON
D:P(A;;FA;;;BA)
Other\x
D:P(A;;FA;;;BA)
", "Foo
D:P(A;;FA;;;BA)
", "ULTRON
ULTRON\evil.dll
D:P(A;;FA;;;BA)
", "ULTRON\sub\kill.ps1
D:P(A;;FA;;;BA)
", "ULTRON
", '')) { Assert (-not (Test-KillCopyAclSave $badAcl 'ULTRON').Ok) 'acl save refused: forged/foreign/empty content' }
Assert ((Test-KillCopyFolderRemovable $rec 0) -and -not (Test-KillCopyFolderRemovable $rec 1) -and -not (Test-KillCopyFolderRemovable $rec2 0)) 'folder removable only if apply created it and it is empty'

# --- owner scripts started unelevated stop at the guard -------------------------------------------------------------------------------
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    foreach ($k in 'apply', 'rb') {
        $argl = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $paths[$k]); if ($k -eq 'rb') { $argl += @('-Stamp', '20260101-000001') }
        $out = (& powershell.exe @argl 2>&1 | Out-String)
        Assert ($out -match 'not elevated') "$k : started unelevated stops at 'not elevated' (nothing changed)"
    }
    $ver = (& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $paths.verify -Dest "$Tmp\nonexistent" 2>&1 | Out-String)
    Assert ($ver -match 'Summary: ' -and $ver -match 'failed') 'verify : runs unelevated on a missing destination and prints a Summary (read-only)'
    Assert (-not (Test-Path "$Tmp\nonexistent")) 'verify : created nothing'
}
Finish
