# Read-only: list paths under a root that have an EXPLICIT (non-inherited) Allow ACE
# granting write-type rights to Everyone, Users or Authenticated Users.
param([string]$Root = 'D:\')
$broad = @{ 'S-1-1-0' = 'Everyone'; 'S-1-5-32-545' = 'BUILTIN\Users'; 'S-1-5-11' = 'Authenticated Users' }
# WriteData|AppendData|WriteEA|DeleteChild|WriteAttributes|Delete|WRITE_DAC|WRITE_OWNER|GENERIC_ALL|GENERIC_WRITE
$writeMask = 0x2 -bor 0x4 -bor 0x10 -bor 0x40 -bor 0x100 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000
$hits = [System.Collections.Generic.List[string]]::new()
$skipped = [System.Collections.Generic.List[string]]::new()
$count = 0
function Test-Path1([string]$p) {
    try {
        $acl = Get-Acl -LiteralPath $p -ErrorAction Stop
        foreach ($r in $acl.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier])) {
            $sid = $r.IdentityReference.Value
            if ($r.AccessControlType -eq 'Allow' -and $broad.ContainsKey($sid) -and (([int64]$r.FileSystemRights) -band $writeMask)) {
                $script:hits.Add(("{0} | {1} | {2} | inherit={3}" -f $p, $broad[$sid], $r.FileSystemRights, $r.InheritanceFlags))
            }
        }
    } catch { $script:skipped.Add("$p :: $($_.Exception.Message)") }
}
Test-Path1 $Root
Get-ChildItem -LiteralPath $Root -Recurse -Force -ErrorAction SilentlyContinue -ErrorVariable enumErr | ForEach-Object {
    $count++
    Test-Path1 $_.FullName
}
foreach ($e in $enumErr) { $skipped.Add("ENUM :: $($e.TargetObject) :: $($e.Exception.Message)") }
"items scanned: $count"
"--- explicit broad write ACEs ($($hits.Count)) ---"
$hits
"--- skipped ($($skipped.Count)) ---"
$skipped
