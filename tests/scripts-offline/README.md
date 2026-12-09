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
| `test19-s4-offline.ps1` (written 2026-12-09, not a copy) | `8AA5AADC0C79649AF8E980D3A33AEA585CAE637FB309064C67D3F282A8A951C5` | `test19 summary: 368 OK, 0 FAIL` |

test19 covers `scripts\s4-*.ps1` (pure functions via the AST, shared copies identical). Its section 7 also runs the
generated Python code as the current user with `runtime\python-broker\python.exe -I` on scratch files in a new
`.pytest_tmp\s4-offline-<stamp>\` folder (no ACL change, no ULTRON account; the folder is left in place). Section 4 also reads the probe script of commit
`eab65e5` with `git show` (read-only) to show that the pre-S4.0.1 verdict logic gives NORESULT on the run 161839 lines.
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File D:\ULTRON\tests\scripts-offline\test19-s4-offline.ps1
```
