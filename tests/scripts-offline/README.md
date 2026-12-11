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
| `test22-s5-ipc-offline.ps1` (written 2026-12-11, not a copy) | `4A570485A9962DDC8ABDE34B53317E4331C0ACE127063AAFAE4DE56EE1D9C763` | `test22: 233 OK, 0 FAIL` |
| `test23-s4kill-offline.ps1` (written 2026-12-11, not a copy) | `F96C27E6649556B7D46456E51FAE03DEB31BBD6B1F21423EE221E58600881B80` | `test23: 181 OK, 0 FAIL` |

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
test22 covers the S5.5 owner-run scripts `s5-sidfile.ps1`, `s5-sidfile-rollback.ps1`, `s5-ipc-verify.ps1`, `s5-ipc-owner-kill.ps1` and
`tests\ipc\g0_cases.json`: pure guards and verdicts via the AST, shared copies identical (S4 block, launch helpers, spike/harden preludes,
`tests\security\pipe_client.py`), SID file text accepted/rejected by the broker's own `parse_sid_file`, ACL guards, rollback plans, preflight,
every G0 case in-process against a temporary Broker, mutation test of the expectation table, generated Python compiled with `-I` on both
interpreters, the scripts started unelevated stop at `not elevated`, and a REAL end-to-end run of `Invoke-IpcVerify` as the current user in
broker TEST MODE (throw-away pipe, root `.pytest_tmp\s55-offline-<stamp>\s55-<stamp>`, no -Credential): it is a logic check and negative
control, not S5.5 evidence (agent = broker = hasna, so the identity checks must not pass). Scratch folders stay in `.pytest_tmp`.

test23 covers Stage 4 `scripts\kill.ps1` and `scripts\stage4-kill-{apply,task,verify,rollback}.ps1` (design `docs\architecture\stage4-kill-design-v1.md`): AST scans, process-selection filter on fake lists, KILL flag in a temp folder, firewall plan on fake rules, SDDL builder/checker, task XML builder/checker, and the owner scripts started unelevated stop at `not elevated`. kill.ps1 itself is never executed there (it would write the real KILL).

Since 2026-12-11 test23 also runs REAL read-only Windows commands (two owner-run bugs were missed by hand-made fixtures): icacls /save of a throwaway folder (UTF-16LE), schtasks /query of a missing task under EAP Stop in a child powershell.exe 5.1, a real icacls-protected folder through the SDDL checker, Schedule.Service COM (connect, missing folder throws, in-memory `NewTask(0).XmlText` parse of the generated task XML).

test26 covers the S5 state-folder owner scripts `scripts\s5-state-apply.ps1`, `s5-state-rollback.ps1` and `s5-state-verify.ps1` (plan `docs\architecture\s5-state-acl-plan-v1.md`, DL-063): AST/house-style scans, copies byte-identical to the s4 originals (helpers, production broker bootstrap, `Start-E2EBroker`), the state SDDL checker and the `logs\` default-deny allowlist against refusal cases (also on the Windows read-back form), phase A/B/D verdict tables with canned facts, rollback decision (empty folder only), the generated probe code RUN as the current user against a throw-away fixture (nothing created or changed; a read-only file gives a real DENIED winerror=5), and a REAL phase B in broker TEST MODE as the current user (real chain-ON broker start, real audit file, real state file, the real verifier on `.venv`, plus a chain-OFF negative control). Logic check only, not owner evidence (agent = broker = hasna). Scratch folders stay in `.pytest_tmp\s5state-<stamp>`. Run unelevated.
