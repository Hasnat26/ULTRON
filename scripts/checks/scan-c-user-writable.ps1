# Read-only: locations on C: where Everyone/Users/Authenticated Users/INTERACTIVE/CREATOR OWNER-style
# broad groups hold write-type rights (explicit OR inherited). Limited depth.
$broad = @{ 'S-1-1-0' = 'Everyone'; 'S-1-5-32-545' = 'BUILTIN\Users'; 'S-1-5-11' = 'Authenticated Users'; 'S-1-5-4' = 'INTERACTIVE' }
$writeMask = 0x2 -bor 0x4 -bor 0x10 -bor 0x40 -bor 0x100 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000
$targets = [System.Collections.Generic.List[string]]::new()
'C:\', 'C:\Users\Public', 'C:\Windows\Temp', 'C:\Windows\Tasks', 'C:\Windows\tracing', 'C:\Windows\System32\spool\drivers\color' | ForEach-Object { $targets.Add($_) }
Get-ChildItem 'C:\Users\Public' -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object { $targets.Add($_.FullName) }
Get-ChildItem 'C:\ProgramData' -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object {
    $targets.Add($_.FullName)
    Get-ChildItem $_.FullName -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object { $targets.Add($_.FullName) }
}
Get-ChildItem 'C:\' -Directory -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -notin 'Windows','Users','ProgramData','Program Files','Program Files (x86)' } | ForEach-Object { $targets.Add($_.FullName) }
$skipped = 0
foreach ($p in $targets) {
    try { $acl = Get-Acl -LiteralPath $p -ErrorAction Stop } catch { $skipped++; continue }
    $found = foreach ($r in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
        $sid = $r.IdentityReference.Value
        if ($r.AccessControlType -eq 'Allow' -and $broad.ContainsKey($sid) -and (([int64]$r.FileSystemRights) -band $writeMask)) {
            "{0}:{1}{2}" -f $broad[$sid], $r.FileSystemRights, $(if ($r.IsInherited) {'(I)'} else {''})
        }
    }
    if ($found) { "{0}`n    {1}" -f $p, (($found | Sort-Object -Unique) -join '; ') }
}
"checked: $($targets.Count) folders; skipped (access denied): $skipped"
