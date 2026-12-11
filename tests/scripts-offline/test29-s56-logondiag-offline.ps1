# Offline tests for scripts\s56-logon-diag.ps1 (S5.6 logon diagnostic: why RegisterTask fails with 0x8007052E / 0x80070005; DL pending).
# Design: architect review 2026-12-11. No elevation, no ULTRON account, no password, no LogonUser call, no task, nothing outside D:\ULTRON.
# Pure functions are loaded and checked against tables; the script itself is checked by AST/text. The LogonUser P/Invoke is NOT run here (UNVERIFIED until the owner runs it).
# Run unelevated:  powershell -NoProfile -ExecutionPolicy Bypass -File D:\ULTRON\tests\scripts-offline\test29-s56-logondiag-offline.ps1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$Repo = 'D:\ULTRON'
$script:ok = 0; $script:bad = 0
function Assert([bool]$Cond, [string]$Name) { if ($Cond) { $script:ok++; Write-Output "OK    $Name" } else { $script:bad++; Write-Output "FAIL  $Name" } }
function Finish { Write-Output ''; Write-Output "test29: $($script:ok) OK, $($script:bad) FAIL"; if ($script:bad -gt 0) { exit 1 }; exit 0 }
$SD = "$Repo\scripts\s56-logon-diag.ps1"
if (-not (Test-Path -LiteralPath $SD)) { Assert $false "exists: $SD"; Finish }
$tok = $null; $err = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($SD, [ref]$tok, [ref]$err)
$fn = @{}; foreach ($d in $ast.FindAll({ $args[0] -is [Management.Automation.Language.FunctionDefinitionAst] }, $true)) { $fn[$d.Name] = $d.Extent.Text }
$T = [IO.File]::ReadAllText($SD)

# --- 1. static checks ---------------------------------------------------------------------------------------------------------------
Assert ($err.Count -eq 0) "parse: $($err.Count) errors"
Assert ($T -cmatch '^[\x00-\x7F]*$' -and $T -notmatch "`r") 'ASCII only, LF line endings'
Assert ($T.Contains('#Requires -Version 5.1') -and $T.Contains('#Requires -PSEdition Desktop') -and $T.Contains('Set-StrictMode -Version Latest') -and $T.Contains("`$ErrorActionPreference = 'Stop'") -and $T.Contains('Start-Transcript')) 'house style'
$cmds = @($ast.FindAll({ $args[0] -is [Management.Automation.Language.CommandAst] }, $true))
$badAll = '^(cmd|cmd\.exe|Invoke-Expression|iex|ConvertFrom-SecureString|Invoke-Command|Remove-Item|Remove-NetFirewallRule|Set-Acl|icacls|takeown|Set-NetFirewallRule|Enable-ScheduledTask|Disable-ScheduledTask|Unregister-ScheduledTask|Register-ScheduledTask|schtasks|python|python\.exe|Set-ItemProperty|New-ItemProperty|Set-LocalUser|New-LocalUser|Enable-LocalUser|Disable-LocalUser|Add-LocalGroupMember|Stop-Process|Start-Process|Set-Content|Out-File|Add-Content|New-Item)$'
$bd = @($cmds | Where-Object { $c = $_.GetCommandName(); $c -and $c -match $badAll })
Assert ($bd.Count -eq 0) "no cmd, iex, Remove-Item, Set-Acl, icacls, task, account, registry or file-write command ($(($bd | ForEach-Object { $_.GetCommandName() }) -join ','))"
$nat = @($cmds | Where-Object { $_.GetCommandName() -and $_.GetCommandName() -match '^(net|net\.exe|secedit|secedit\.exe)$' })
Assert (@($nat | Where-Object { $_.Extent.Text -match '(?i)/add|/delete|/active|/passwordreq|/configure|/import|\bset\b|\bstart\b|\bstop\b' }).Count -eq 0) 'net and secedit are only used read-only (no /add /delete /active /configure /import)'
Assert ($T -notmatch '(?i)-AsPlainText|GetNetworkCredential|SecureStringToBSTR|PtrToStringAuto|PtrToStringUni|PtrToStringBSTR|\.Password\b|RegisterTask|\.Delete\(|SetAccessControl|WriteAllText|net\s+localgroup\s+\S+\s+\S+\s+/add') 'no plaintext password handling, no RegisterTask, no delete, no ACL or file write'
$adds = @($cmds | Where-Object { $_.GetCommandName() -eq 'Add-Type' })
Assert ($adds.Count -eq 1) 'exactly one Add-Type'
$td = @($ast.FindAll({ $args[0] -is [Management.Automation.Language.CommandParameterAst] -and $args[0].ParameterName -eq 'TypeDefinition' }, $true))
Assert ($td.Count -eq 1) 'Add-Type has -TypeDefinition'
$sc = @($ast.FindAll({ $args[0] -is [Management.Automation.Language.StringConstantExpressionAst] -and $args[0].StringConstantType -eq 'SingleQuotedHereString' }, $true))
$cs = ''; foreach ($s in $sc) { if ($s.Value -match 'DllImport') { $cs = $s.Value } }
Assert ($cs.Length -gt 0) 'the C# source is a single-quoted here-string (constant, no expansion)'
$dl = @([regex]::Matches($cs, 'DllImport\("([a-z0-9]+\.dll)"[^\]]*\]\s*(?:public\s+)?(?:static\s+)?extern\s+\w+\s+(\w+)') | ForEach-Object { "$($_.Groups[1].Value):$($_.Groups[2].Value)" } | Sort-Object)
Assert (($dl -join '|') -ceq 'advapi32.dll:LogonUserW|kernel32.dll:CloseHandle') "DllImport set is exactly advapi32 LogonUserW and kernel32 CloseHandle ($($dl -join ','))"
Assert ($cs -match 'SecureStringToGlobalAllocUnicode' -and $cs -match 'finally\s*\{[^}]*ZeroFreeGlobalAllocUnicode' -and $cs -match 'finally\s*\{[^}]*CloseHandle') 'C#: password via SecureStringToGlobalAllocUnicode freed in a finally; token closed in a finally'
Assert ($cs -notmatch 'PtrToString|Marshal\.PtrTo|Console\.|WriteLine') 'C# never turns the password into a managed string and prints nothing'
Assert ($cs -match 'GetLastWin32Error') 'C# returns the Win32 error'
$main = $T.Substring($T.LastIndexOf('# ---- main'))
$iG = $main.IndexOf('IsInRole'); $iH = $main.IndexOf('\hasna$'); $iF = $main.IndexOf('Get-LocalUser'); $iY = $main.IndexOf("-cne 'YES'"); $iC = $main.IndexOf('Get-Credential'); $iP = $main.IndexOf('[S56Logon]::Try')
Assert ($iG -ge 0 -and $iH -gt $iG -and $iF -gt $iH -and $iY -gt $iF -and $iC -gt $iY -and $iP -gt $iC) 'main: elevation guard -> hasna -> read-only facts -> YES -> Get-Credential -> probe'
Assert (([regex]::Matches($T, '\[S56Logon\]::Try')).Count -eq 3) 'exactly three LogonUser call sites (interactive, batch, network)'
Assert ($main.Contains('Test-LockoutHeadroom') -and $main.IndexOf('Test-LockoutHeadroom') -lt $iP) 'the lockout headroom check precedes the first LogonUser call'
Assert ($T.Contains('$credBroker = $null') -and $T.Contains('S56 DIAG VERDICT:')) 'credential dropped; prints a verdict line'
Assert ($T.Contains('LimitBlankPasswordUse') -and $T.Contains('SeBatchLogonRight') -and $T.Contains('SeDenyBatchLogonRight') -and $T.Contains('SeInteractiveLogonRight') -and $T.Contains('SeDenyInteractiveLogonRight') -and $T.Contains('SeDenyNetworkLogonRight')) 'reads LimitBlankPasswordUse and the five user rights'

# --- 2. load the pure functions -------------------------------------------------------------------------------------------------------
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'; $Tmp = "$Repo\.pytest_tmp\s56diag-$stamp"; New-Item -ItemType Directory -Path $Tmp -Force | Out-Null
$t = ''; foreach ($n in 'ConvertFrom-SeceditRights', 'Get-RightSidSet', 'Test-RightHolds', 'Test-LockoutHeadroom', 'Get-LogonVerdict') { if (-not $fn.ContainsKey($n)) { Assert $false "function $n exists" } else { $t += $fn[$n] + "`n" } }
if ($script:bad -gt 0) { Finish }
[IO.File]::WriteAllText("$Tmp\fns.ps1", $t); . "$Tmp\fns.ps1"
$B = 'S-1-5-21-111-222-333-1003'

# --- 3. secedit parser -----------------------------------------------------------------------------------------------------------------
$inf = "[Unicode]`nUnicode=yes`n[Version]`nsignature=`"`$CHICAGO`$`"`n[Privilege Rights]`nSeBatchLogonRight = *S-1-5-32-544,*S-1-5-32-551,*S-1-5-32-559`nSeDenyBatchLogonRight = `nSeInteractiveLogonRight = Guest,*S-1-5-32-544,ultron-broker`nSeDenyNetworkLogonRight = *S-1-5-113,*$B`n[Other]`nSeDenyInteractiveLogonRight = *S-1-1-0`n"
$r = ConvertFrom-SeceditRights $inf
Assert (@($r['SeBatchLogonRight']).Count -eq 3 -and $r['SeBatchLogonRight'][0].Sid -ceq 'S-1-5-32-544') 'parser: three SIDs for SeBatchLogonRight'
Assert (@($r['SeDenyBatchLogonRight']).Count -eq 0) 'parser: an empty right line gives no entries'
Assert (@($r['SeInteractiveLogonRight'] | Where-Object { $_.Sid -eq '' -and $_.Name -ceq 'ultron-broker' }).Count -eq 1) 'parser: a bare name is kept as a name (no SID)'
Assert (-not $r.ContainsKey('SeDenyInteractiveLogonRight')) 'parser: only the [Privilege Rights] section counts'
Assert (-not $r.ContainsKey('SeMissingRight') -and (ConvertFrom-SeceditRights '').Count -eq 0) 'parser: missing right and empty text give nothing'
Assert (Test-RightHolds $r['SeDenyNetworkLogonRight'] @($B) 'ultron-broker') 'right holds: the broker SID is listed'
Assert (-not (Test-RightHolds $r['SeBatchLogonRight'] @($B) 'ultron-broker')) 'right holds: Administrators and others do not include the broker'
Assert (Test-RightHolds $r['SeBatchLogonRight'] @($B, 'S-1-5-32-544') 'ultron-broker') 'right holds: broker via a group SID in the set'
Assert (Test-RightHolds $r['SeInteractiveLogonRight'] @($B) 'ultron-broker') 'right holds: the broker by bare name'
Assert (-not (Test-RightHolds $null @($B) 'ultron-broker') -and -not (Test-RightHolds @() @($B) 'ultron-broker')) 'right holds: null or empty list is false'

# --- 4. lockout headroom ---------------------------------------------------------------------------------------------------------------
Assert ((Test-LockoutHeadroom 10 2).Ok) 'headroom: threshold 10, 2 used -> ok'
Assert (-not (Test-LockoutHeadroom 10 8).Ok -and -not (Test-LockoutHeadroom 10 7).Ok) 'headroom: fewer than 3 attempts left -> refused'
Assert ((Test-LockoutHeadroom 10 3).Ok -eq $true -and (Test-LockoutHeadroom 0 99).Ok) 'headroom: 3 used ok; threshold 0 (no lockout) ok'
Assert ((Test-LockoutHeadroom 10 6).Ok -and -not (Test-LockoutHeadroom 10 7).Ok) 'headroom: 4 left ok, 3 left refused (the run needs up to 3 and keeps one spare)'
Assert (-not (Test-LockoutHeadroom 10 $null).Ok -and -not (Test-LockoutHeadroom $null 2).Ok) 'headroom: an unreadable count or threshold fails closed'

# --- 5. verdicts -----------------------------------------------------------------------------------------------------------------------
function Fx([hashtable]$o) {
    $f = @{ Locked = $false; Threshold = 10; BadCount = 2; LimitBlank = 0; Interactive = 0; Batch = 0; Network = 0; HoldsBatch = $true; DenyBatch = $false; HoldsInteractive = $true; DenyInteractive = $false; DenyNetwork = $false; Tried = $true; PwBlank = $true }
    foreach ($k in $o.Keys) { $f[$k] = $o[$k] }; return $f
}
function V([hashtable]$o) { return (Get-LogonVerdict (Fx $o)) }
Assert ((V @{}).Code -ceq 'CREDENTIALS_OK') 'verdict: interactive 0, batch 0 -> CREDENTIALS_OK'
Assert ((V @{ Locked = $true; Tried = $false; Interactive = $null; Batch = $null; Network = $null }).Code -ceq 'LOCKED') 'verdict: locked -> LOCKED'
Assert ((V @{ Tried = $false; Interactive = $null; Batch = $null; Network = $null }).Code -ceq 'NOT_TESTED') 'verdict: probe skipped (headroom) -> NOT_TESTED'
Assert ((V @{ Interactive = 1326; Batch = $null; Network = $null }).Code -ceq 'PASSWORD_WRONG') 'verdict: interactive 1326 -> PASSWORD_WRONG'
Assert ((V @{ Interactive = 1327; LimitBlank = 1; Batch = $null; Network = $null }).Code -ceq 'BLANK_PASSWORD') 'verdict: interactive 1327 with LimitBlankPasswordUse=1 -> BLANK_PASSWORD'
Assert ((V @{ Interactive = 1327; LimitBlank = 0; Batch = $null; Network = $null }).Code -ceq 'ACCOUNT_RESTRICTED') 'verdict: 1327 without the blank-password limit -> ACCOUNT_RESTRICTED'
Assert ((V @{ Interactive = 1331; Batch = $null; Network = $null }).Code -ceq 'DISABLED') 'verdict: 1331 -> DISABLED'
Assert ((V @{ Interactive = 1909; Batch = $null; Network = $null }).Code -ceq 'LOCKED') 'verdict: 1909 -> LOCKED'
foreach ($e in 1330, 1907) { Assert ((V @{ Interactive = $e; Batch = $null; Network = $null }).Code -ceq 'PASSWORD_EXPIRED') "verdict: $e -> PASSWORD_EXPIRED" }
Assert ((V @{ Interactive = 1385; Batch = $null; Network = $null }).Code -ceq 'INTERACTIVE_RIGHT') 'verdict: interactive 1385 -> INTERACTIVE_RIGHT'
Assert ((V @{ Batch = 1385; HoldsBatch = $false }).Code -ceq 'BATCH_RIGHT_MISSING') 'verdict: batch 1385, no allow -> BATCH_RIGHT_MISSING'
Assert ((V @{ Batch = 1385; HoldsBatch = $true; DenyBatch = $true }).Code -ceq 'DENY_BATCH') 'verdict: batch 1385, deny entry -> DENY_BATCH'
Assert ((V @{ Batch = 1327; LimitBlank = 1 }).Code -ceq 'BATCH_BLANK_RESTRICTED') 'verdict: interactive OK, batch 1327 under LimitBlankPasswordUse=1 -> BATCH_BLANK_RESTRICTED'
Assert ((V @{ Batch = 1326 }).Code -ceq 'UNKNOWN') 'verdict: interactive OK but batch 1326 (impossible if the password is right) -> UNKNOWN'
Assert ((V @{ Batch = 4711 }).Code -ceq 'UNKNOWN') 'verdict: any other code -> UNKNOWN'
Assert ((V @{ Network = 1385; DenyNetwork = $true }).Code -ceq 'CREDENTIALS_OK') 'verdict: network denied by right does not change the credentials verdict'
foreach ($o in @(@{}, @{ Interactive = 1326; Batch = $null; Network = $null }, @{ Batch = 1385; HoldsBatch = $false }, @{ Batch = 1385; DenyBatch = $true }, @{ Interactive = 1327; LimitBlank = 1; Batch = $null; Network = $null }, @{ Batch = 4711 }, @{ Locked = $true; Tried = $false })) {
    $v = V $o
    Assert ($v.Code -cmatch '^[A-Z_]+$' -and $v.Text.Length -gt 10 -and $v.Action.Length -gt 10) "verdict $($v.Code): has a plain text and an owner action"
    Assert ("$($v.Text) $($v.Action)" -notmatch '(?i)LimitBlankPasswordUse\s*=?\s*0|set .*LimitBlankPasswordUse|add .*Administrators|Users group|remove .*deny|disable .*policy') "verdict $($v.Code): never recommends weakening a control"
}
Assert ((V @{ Interactive = 1326; Batch = $null; Network = $null }).Action -match '(?i)password') 'PASSWORD_WRONG action is about the password'
Assert ((V @{ Interactive = 1327; LimitBlank = 1; Batch = $null; Network = $null }).Action -match '(?i)real password|set a password') 'BLANK_PASSWORD action: set a real password'
Assert ((V @{ Batch = 1385; HoldsBatch = $false }).Action -match 'SeBatchLogonRight' -and (V @{ Batch = 1385; HoldsBatch = $false }).Action -match '(?i)ultron-broker only') 'BATCH_RIGHT_MISSING action: grant the batch right to ultron-broker only'
# QC fixes (verifier 2026-12-11): well-known token SIDs, 1385 on interactive, blank-typed-password, $pw handling, unknown lock state
$T = [IO.File]::ReadAllText($SD)   # $t (functions source) shadowed $T above: variable names are case-insensitive
$ss = @(Get-RightSidSet 'SeDenyBatchLogonRight' @($B, 'S-1-5-113'))
Assert ($ss -contains 'S-1-5-3' -and $ss -contains $B -and (Get-RightSidSet 'SeDenyNetworkLogonRight' @($B)) -contains 'S-1-5-2' -and (Get-RightSidSet 'SeDenyInteractiveLogonRight' @($B)) -contains 'S-1-5-4' -and (Get-RightSidSet 'SeDenyInteractiveLogonRight' @($B)) -contains 'S-1-2-0') 'token SID sets: batch adds S-1-5-3, network S-1-5-2, interactive S-1-5-4 and S-1-2-0'
$hardened = ConvertFrom-SeceditRights "[Privilege Rights]`nSeDenyBatchLogonRight = *S-1-5-113`nSeDenyNetworkLogonRight = *S-1-5-3`n"
Assert (Test-RightHolds $hardened['SeDenyBatchLogonRight'] (Get-RightSidSet 'SeDenyBatchLogonRight' @($B, 'S-1-5-113')) 'ultron-broker') 'a hardened deny for Local account (S-1-5-113) covers the broker'
Assert (-not (Test-RightHolds $hardened['SeDenyNetworkLogonRight'] (Get-RightSidSet 'SeDenyNetworkLogonRight' @($B, 'S-1-5-113')) 'ultron-broker')) 'a deny for the BATCH SID does not cover a network logon'
Assert ((V @{ Batch = 1385; HoldsBatch = $false; DenyBatch = $true }).Code -ceq 'DENY_BATCH') 'verdict: deny wins over a missing allow'
Assert ((V @{ Interactive = 1385; Batch = 0 }).Code -ceq 'CREDENTIALS_OK' -and (V @{ Interactive = 1385; Batch = 1385; HoldsBatch = $false }).Code -ceq 'BATCH_RIGHT_MISSING' -and (V @{ Interactive = 1385; Batch = $null }).Code -ceq 'INTERACTIVE_RIGHT') 'verdict: interactive 1385 does not hide the batch result'
Assert ((V @{ Interactive = 1327; LimitBlank = 1; PwBlank = $false; Batch = $null; Network = $null }).Code -ceq 'ACCOUNT_RESTRICTED') 'verdict: 1327 with a NON-blank typed password is never called a blank password'
Assert ((V @{ Batch = 1327; LimitBlank = 1; PwBlank = $false }).Code -ceq 'UNKNOWN') 'verdict: batch 1327 with a non-blank typed password -> UNKNOWN'
Assert ($T.Contains('$locked -eq $false') -and $T.Contains('$locked = $null') -and $T.Contains('$pw.Length')) 'unknown lock state fails closed; blank typed password is detected by length only'
$pwl = @($T -split "`n" | Where-Object { $_ -match '\$pw\b' -and $_ -notmatch '^\s*#' })
Assert (@($pwl | Where-Object { $_ -notmatch 'S56Logon\]::Try|ExpandProperty Password|\$pw = \$null|\$pw\.Length|\$pw = \$null' }).Count -eq 0) 'the SecureString $pw is used only to read it from the credential, to call Try, to test its length and to drop it'
$sentinel ='S3ntinel-Pa55'; $o = (Get-LogonVerdict (Fx @{})) | ConvertTo-Json -Compress
Assert ($o -notmatch [regex]::Escape($sentinel)) 'verdict output holds only codes and text'
Write-Output "scratch folder left in place: $Tmp"
Finish
