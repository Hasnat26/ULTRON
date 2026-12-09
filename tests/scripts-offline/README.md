# Offline tests for the stage 3a PowerShell scripts

Copied 2026-12-09 from `.pytest_tmp\stage3a\` (the originals stay there). Byte-identical copies.
They load only the pure functions of `scripts\stage3a-firewall-*.ps1` via the PowerShell AST: no firewall change,
no elevation, no ULTRON account, no network. Not collected by pytest (`.ps1`).

Run (unelevated, as `hasna`, from any folder; paths inside are absolute `D:\ULTRON\...`):
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File D:\ULTRON\tests\scripts-offline\test17-stage3a-offline.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File D:\ULTRON\tests\scripts-offline\test18-stage3a-classification.ps1
```

| File | SHA-256 | Expected result (run 2026-12-09 from this folder) |
|---|---|---|
| `test17-stage3a-offline.ps1` | `B1BE1A42D623622A78E34E0AFDE3341E01753D9210FF44DCBFD79A079CF6B710` | `test17 summary: 192 OK, 0 FAIL` |
| `test18-stage3a-classification.ps1` | `8A7240A6B034546AC85ABB3BD16FD9D9986F54C70B50E9B9AE3A19ACC460BF4F` | `test18 summary: 63 OK, 0 FAIL` |
| `test19-s4-offline.ps1` (written 2026-12-09, not a copy) | `AB24B02C02DFA0BC2F1D48C46D0A6A316E82CBC98B933630171A5F19F85C9EF2` | `test19 summary: 424 OK, 0 FAIL` |
| `test20-s5-spike-offline.ps1` (written 2026-12-09, not a copy) | `2497A585F75F46D28764581317519D5B7CDA71123433A0C74D6242AE0902B155` | `test20: 142 OK, 0 FAIL` |

test20 covers `scripts\s5-pipe-spike.ps1` (guards, verdicts, generated Python compiles, length guard, copies of the S4
shared block and launch helpers identical to s4-verify) and runs the real server/client pair as the current user on a
throw-away pipe without -Credential (a logic check and negative control, not spike evidence).
test19 covers `scripts\s4-*.ps1` (pure functions via the AST, shared copies identical). Its section 7 also runs the
generated Python code as the current user with `runtime\python-broker\python.exe -I` on scratch files in a new
`.pytest_tmp\s4-offline-<stamp>\` folder (no ACL change, no ULTRON account; the folder is left in place). Section 4 also reads the probe script of commit
`eab65e5` with `git show` (read-only) to show that the pre-S4.0.1 verdict logic gives NORESULT on the run 161839 lines.
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File D:\ULTRON\tests\scripts-offline\test19-s4-offline.ps1
```

S4.0.2 (2026-12-09): section 8 tests the s4-verify Part B launcher: code through a stdin file (real Start-Process as the
current user, no -Credential, no password), the 500-character command-line guard (the old -c base64 form is 6602
characters), ASCII-only code, and simulated launchers (every start fails; run 163331 replayed; canary leak) that must
reach the verdict lines without an exception. Its scratch files stay in `.pytest_tmp\s4-offline-<stamp>\partb`.