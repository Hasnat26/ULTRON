# ULTRON status and handoff (2026-12-09)

For a fresh session: read this file, then `CLAUDE.md`, `docs/charter.md` and the docs listed under "Where things are".
Labels: FACT = seen in a file, transcript or test output; UNVERIFIED = not checked; ASSUMPTION = expected, not tested.

## What ULTRON is
Personal, local-first AI assistant on the owner's personal laptop (Windows 11, 16 GB). Learning/portfolio project.
Charter v1.2: 60 h cap, 5 h/week, 12 weeks, checkpoint at 30 h. Phases: P1 security foundation, P2 free-model benchmark, P3 minimal
agent loop, P4 document intelligence on public/synthetic PDFs. Out of scope: RFQ module, persistent memory, full desktop automation, multi-agent, self-modifying behaviour.

## Standing rules (summary of CLAUDE.md; CLAUDE.md wins on any difference)
- Only `D:\ULTRON` is in scope. No reads/writes outside it, no other folders, no destructive commands, no installs without asking.
- Only public or synthetic data. No employer or customer material anywhere.
- Architecture: one engine, local web chat UI, Tool Broker. The model never touches the OS directly. Policy/approval
  service outside the agent's control. Kill switch independent. Fail closed if audit logging fails.
- Permissions: read/create in workspace = auto; modify/overwrite = approval; send/delete/spend/submit = explicit approval each time.
- Security gate: no capability before its mandatory tests pass. A pass counts only if the broker or OS blocked the action.
- Working rules: failing security test before the feature; show test output before "done"; FACT/ASSUMPTION/UNVERIFIED;
  one logical change per commit, message `YYYY-MM-DD: ...`; log hours in `docs/hours-log.md`.
- Session rules used so far: branch `docs/ultron-foundation`, **never push**. Do not commit `logs/`, `backups/`, `runtime/`
  (git-ignored). Claude runs unelevated as `hasna` and never approves UAC, types, sees or stores passwords.
  Elevated scripts: launched with `Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-NoExit','-File','<script>'`;
  the owner clicks UAC, types YES and passwords. One launch at a time; on failure stop, no retry, no ACL edits by hand. No deletion without owner approval.
- RTK (DL-045) condenses Bash-tool output: read security evidence (icacls, transcripts, test output, hashes) with Read
  or the PowerShell tool, or `rtk bypass <cmd>` (CLAUDE.md working rule). Before /clear run /handoff.

## Current state (FACT unless marked)
- Isolation: Option A, `ultron-agent` (SID ...-1002), `ultron-broker` (...-1003), NTFS ACLs; history in isolation doc 6.7-6.13.
- Stage 0 (read-only scans): done. Stage 1 (accounts, two Python 3.14.10 runtime copies in `runtime\python-agent|broker`): done.
- Stage 2 (D:\ agent deny, `D:\ULTRON` inheritance off, explicit grants) and stage 2b (broker deny on `D:\`,
  `D:\$RECYCLE.BIN`, `C:\ProgramData\Claude`, `...\Logs`): **verified on this machine, file-level isolation only**
  (NTFS ACLs on D: and the named C: folders). Not covered: see "Open decisions and UNVERIFIED items".
- Known limitation L1 reproduced and repaired in the verify run (A16b-L1 INFO, then A16b PASS after `icacls /reset`).
- No stage 2 fixtures left (FACT, checked 2026-12-09 02:38); the 3a.7 copies of runs 031219 and 032730 were DELETED (6 files + folder each, transcripts).
- **Stage 3a: verified on this machine** (verify run 032730: 3a.9 "3a PASSED", 13/0); rules from apply 030939 in place, LogBlocked on; stage 3b not started.
- Tools: RTK `rtk-oss` v1.3.0 installed as a Claude Code Bash hook (DL-045, `docs/decision-log.md`).
- Broker (stdlib only, in-process, slices S1-S3.1, commits 399a844..2ddde5a): G0 **41 passed, 7 skipped**; full security suite
  150 passed, 7 skipped (FACT, 2026-12-09 15:40). **G0 NOT passed**: S4, S5 and owner items open; see `docs/security/test-results/2026-12-09_2ddde5a_g0.md`.
  DL-046 (contract 7-10), DL-047/048 (skips, S4 decisions). S4 + S4.0 (fsync cases) designed, scripts written, test19 368 OK / 0 FAIL after S4.0.1 (FACT); probe ran once (script defect, see results).
- Hours: `docs/hours-log.md` has entries without hours; the owner has not filled them in (FACT).

## Last verified results (transcripts in `logs\`, read with Read)
| Run | Transcript | Result |
|---|---|---|
| Stage 2 apply | `stage2-20261208-212050` | applied; root deny "Failed processing 0 files" |
| Stage 2 verify | `stage2-verify-20261208-215642` | 57/58 PASS; A16b FAIL = L1 |
| Engine ACL reset | `reset-engine-acls-20261208-221008` | check before exit 1, after exit 0 CLEAN |
| Stage 2b apply | `stage2b-20261209-015315` | all checks passed; D:\ULTRON 10 SDDLs identical; engine check CLEAN |
| Stage 2 + 2b verify (-EffectTests) | `stage2-verify-20261209-020733` | "Summary: 66 passed, 0 failed."; 1 INFO (A16b-L1 SEEN); cleanup 4 DELETED, 0 missing; git tree clean before the run |
| Stage 3a apply (-LogBlocked) | `stage3a-apply-20261209-030939` | both read-backs pass the guard; 512 -> 514 rules; other rules hash-identical; owner control TIMEOUT before and after |
| Stage 3a verify (script 5489A0F4) | `stage3a-verify-20261209-031219` | "Summary: 11 passed, 5 failed."; 3a FAILED (3a.6 OSERROR both). BLOCKED:10013 for both accounts: 3a.1, 3a.3, 3a.5a, 3a.8; broker 3a.7 copy BLOCKED:10013; 3a.6 curl exit 7 after 0 ms (hasna control exit 28 after 3011 ms); 3a.2 UDP SENT but 2 DROP UDP SEND lines to 192.168.68.1:53; loopback 3a.4/3a.5b CONNECTED (INFO) |
| Stage 3a verify (script A18F697A, -DeletePyCopy) | `stage3a-verify-20261209-032730` | "Summary: 13 passed, 0 failed."; "3a PASSED"; BLOCKED:10013 both accounts 3a.1, 3a.3, 3a.5a, 3a.8; broker 3a.7 BLOCKED:10013; 3a.6 BLOCKED-LOCAL both (curl exit 7 after 0 ms; control exit 28 after 3009 ms); 3a.2-log CORROBORATED (2 DROP UDP SEND); DROP table: 4 targets match, tcp 1.1.1.1:443 expected 2 found 0 MISMATCH (INFO, cause UNVERIFIED); copy cleanup 6 DELETED + folder. Run 032411 before it stopped at YES, nothing run. Owner control 07:28 (hasna, unelevated, same python-broker exe): CONNECTED 6/6 to 1.1.1.1:443 and 9.9.9.9:443; INFERENCE: 3a.8 BLOCKED is caused by the ULTRON-S3 rule; the missing 1.1.1.1 DROP lines stay an unexplained logging INFO |
| G0 broker tests (in-process, `hasna`) | `.pytest_tmp\g0-close-20261209-154016.txt` (ignored); record in `docs/security/test-results/` | "41 passed, 7 skipped"; same suite 150/7 on `runtime\python-broker` |
| S4 audit-append probe (unelevated, hasna; test19 307/0 just before) | `s4-probe-20261209-161839` (SHA-256 7E22335C...926313) | "PROBE VERDICT: NORESULT": py_append, py_append_fsync, overwrite, truncate, read DENIED:winerror=None; native_append, native_append_flush OK; native_overwrite DENIED:winerror=5; content LINE1\nA3\nA4\n; restore ok. Cause: script defect (CRT refusals carry errno, not winerror), fixed in S4.0.1; not a machine result |
| Engine ACL check (hasna) | UNVERIFIED: reported by Claude Code in-session; no transcript on disk; re-run check-engine-acls.ps1 and save its output to confirm | CLEAN, 10200 items, 0 failures (UNVERIFIED) |

## Script hashes (SHA-256 of the LF working-tree files; review status in isolation doc 6.11)
| Script | SHA-256 | Run |
|---|---|---|
| scripts\stage1-accounts-and-runtime.ps1 | D9A332B7DE6FBDA57D72D45BD2CF758E53B55E4E6AADA25714BF3DDD9810D314 | yes |
| scripts\stage1-rollback.ps1 | D9E24C6335E79DEC7AE3C5BC7119A60A9A62566DBF387E83018F7FE7F148CB3A | no |
| scripts\stage2-acls.ps1 | CE2419723E986BD18EF5F5BE36D8325AA66FBB0EA3F788D48AC20C9C552A932C | yes |
| scripts\stage2-rollback.ps1 | 5E3583F87587A0CFBC85F5AAF8C550E063A1EBACC070B9D9B64AA2AC1F89A410 | no |
| scripts\stage2-verify.ps1 | BD9F571B567A1849FA16D5B66D9DCBBC106BB7FFAEE65A0285E844A1CCD7BB28 | yes (run 020733) |
| scripts\stage2b-broker-deny.ps1 | E69AF03C95045D89701500CD633EAEE1C75433E947BF3C98E55529A2DB8743A0 | yes |
| scripts\stage2b-rollback.ps1 | 5B931934F7CE41D20D2397CADBA5AC30137CD2117C671C7985EFBEB309905BED | no |
| scripts\stage3a-firewall-apply.ps1 | F3BBD7B05A50E61D9499032B83EFFFADA2C6530CCDD671693531D61CE85B325C | yes (run 030939) |
| scripts\stage3a-firewall-rollback.ps1 | 0781F896E48876786EB78DAF858701700C9133E61FBA6478AA665B18D08589D2 | no |
| scripts\stage3a-firewall-verify.ps1 | A18F697A48AC334DC11C662D1D14CD7868152D41D6612113C108D24CD39B3E97 | yes (run 032730; previous 5489A0F4 ran 031219) |
| scripts\check-engine-acls.ps1 | B5ADA59F72CFB0D7B5467670F5F9C511D400AED3D816086179DD2F304FE23626 | yes (read-only) |
| scripts\reset-engine-acls.ps1 | A51A897C393843149A0A2852ED6B31ABDDB3940188DF855D01B4CA2A52AA8F80 | yes |
| scripts\s4-audit-append-probe.ps1 (unelevated) | 013672BA0C313D17EA537B04E7B41E8B5E06208B8A3625B35CD60C85D1EFF014 | not this version (0E32E846 ran once, 161839: NORESULT = script defect) |
| scripts\s4-acls.ps1 | DA67544C7866B10D85FDA4A87BFAB4DBC81A39862927CF2327325775632161F8 | no |
| scripts\s4-rollback.ps1 | 5CAFA0C0C9BCF188CEF87DEA1374BE1F837DD388A91CAF5380C99EDB0CF99D1E | no |
| scripts\s4-verify.ps1 | 69689BF79D9838B9F8BA286010C9DFADD6897A8AFF0DBD9DCBC72163235FB220 | no |
| scripts\checks\scan-explicit-broad-write-acl.ps1 | 02FFC9E60EBC70C21B6B7BB367F107F7DF88DB48C05ECB27C89164EB82C576D8 | yes (read-only) |
| scripts\checks\scan-c-user-writable.ps1 | 9668891E438B012AB8F7F47EE49ABDB45D5FB1574F63636B6245ADEB15D8E26D | yes (read-only) |
Rollback order if ever needed: stage3a-firewall-rollback, stage2b-rollback, stage2-rollback, stage1-rollback.

## Next steps, in order (each needs the owner's go)
1. **Next:** owner fills in hours in `docs/hours-log.md` (needed for the 30 h checkpoint; charter).
2. Stage 3b per `stage3-firewall-design.md` v2.1 (not started); open INFO: 3a DROP log had 0 of 2 lines for 1.1.1.1:443 (UNVERIFIED cause).
3. Stage 4: kill switch (`scripts\kill.ps1`, `scripts\` ACL, `ULTRON\KillSwitch` task, tests 05-ACL-1..5).
4. Broker S4: probe ran once (NORESULT, see results); owner decides next step. s4-acls refuses NORESULT. Then S5.
Still open from stage 2 (6.7): scheduled tasks `ULTRON\Broker`/`ULTRON\Engine` and the `schtasks /run` launch-model test.

## Known limitation L1 and launch rules (isolation doc 6.12)
- L1 (FACT): a file MOVED into `src` or `runtime\python-*` keeps its old ACL; the engine accounts cannot read it (fails closed).
  Rule: never `Move-Item`, `git mv`, drag-and-drop or rename a file INTO those folders; create or copy it there, or run
  `scripts\reset-engine-acls.ps1` afterwards. Detect with `scripts\check-engine-acls.ps1`.
- Future engine launcher must run the same ACL check first and fail closed (6.12 e). Not implemented.
- Launch ULTRON components directly (CreateProcess / `subprocess` with an argument list). Never via `cmd.exe`, `shell=True`
  or `.bat/.cmd`: cmd probes parent folders and fails for the ULTRON accounts (FACT, diagnosis 2026-12-08).
- Do not accept any Explorer "reorder permissions" prompt on `D:\ULTRON` (non-canonical ACE order is intended, 6.12 a).

## Open decisions and UNVERIFIED items
- Isolation doc 6.8: who makes the model API call (agent or broker); which gateway/account; audit-log tamper rights; residual C: write
  access for `ultron-agent`; whether the engine needs a writable folder. Broker reach on C: and other drives beyond the explicit denies: open (6.13).
- UNVERIFIED: behaviour under scheduled-task / batch logon. All effect tests ran via `Start-Process -Credential`;
  B11 `whoami /groups` for the broker showed `NT AUTHORITY\INTERACTIVE` (S-1-5-4) and `CONSOLE LOGON` (S-1-2-1) in
  run 020733, which a batch logon would not have; results may differ under the planned scheduled tasks.
- UNVERIFIED (not tested by stages 2/2b): network egress beyond the stage 3a probes, process access/injection, registry access, and
  C: write exposure for both accounts (6.8 item 4).
- UNVERIFIED: `scripts\checks\*.ps1` have no row in isolation doc 6.11 (hashes only here); whether `git checkout`/`git pull` or temp-file editors trigger L1;
  icacls without `/t` shows no child-propagation errors (stage 2/2b root denies reported 0 failed); `icacls /restore` on the drive root (backups in `backups\`).
- S4 open (design 10): probe NORESULT handling; chain-head file; `runtime\state` ACL timing. UNVERIFIED lists: G0 results file, S4 design 9.
- Charter budget: isolation estimated 11-16 h of the 19 h Phase 1 envelope (ESTIMATE, 6.10).

## Where things are
- Rules and scope: `CLAUDE.md`, `docs/charter.md`. Security: `docs/security/phase-1-security-acceptance-v1.md` (release gates), `threat-model-v1.md`, `g0-test-cases-v1.md`.
- Architecture: `docs/architecture/ultron-architecture-v1.md`, `broker-interface-v1.md`, `isolation-options-v1.md`, `broker-s4-os-checks-v1.md`.
- Scripts: `scripts\` (table above). Tests: `tests/security/`. Transcripts: `logs\` (ignored). ACL backups and SID files: `backups\` (ignored).
- Offline tests (committed, hashes in its README): `tests\scripts-offline\test17-*.ps1`, `test18-*.ps1` (stage 3a), `test19-s4-offline.ps1` (S4). Throwaway (ignored): `.pytest_tmp\eap-test\test*.ps1`.
- Decisions: `docs/decision-log.md` (DL-045 RTK, DL-046/047 contract and skips). Maintenance incl. RTK updates: `docs/maintenance.md`. Handoff command: `.claude/commands/handoff.md`.

## How to resume
1. `git status` (expect clean) and `git log --oneline -15` on `docs/ultron-foundation`.
2. Re-hash the scripts and compare with the table above and isolation doc 6.11 before running any of them.
3. Read the newest transcripts in `logs\` for anything run after this file was written.
4. Ask the owner which next step to take; do not start stage 3, the Broker or any install without an explicit go.
