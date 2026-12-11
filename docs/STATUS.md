# ULTRON status and handoff (2026-12-11, after the G0 closing slice; older sections below)

For a fresh session: read this file, then `CLAUDE.md`, `docs/charter.md` and the docs listed under "Where things are". Labels: FACT = seen in a file, transcript or test output; UNVERIFIED = not checked; ASSUMPTION = expected, not tested.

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
- Broker (stdlib only, in-process, S1-S3.1 and S4.1 native audit append b0e756d): G0 **41 passed, 7 skipped** (15:40); suite now **409 passed, 7 skipped** after S5.4 (was 382 after S5.3) (FACT, `.venv`; runtime\python-broker run: see handoff) (FACT, `.venv` and `runtime\python-broker` with pytest via PYTHONPATH). DL-046 (contract 7-10), DL-047/048 (skips, S4 decisions), DL-049 (S5 decisions 1-10 + corrections a-f), DL-050 (response_replaced record, interface v1.3).
- **S4 done** (FACT, `docs/security/test-results/2026-12-09_s4-interim.md`): probe NATIVE-APPEND-ONLY; ACLs applied (run 163236); s4-verify run 165713: 10-03 premise, 06-05b, audit-append-only, 08-G0c PASS, "Summary: 8 passed, 0 failed." (interactive logon only; batch UNVERIFIED). Broker cannot read its audit (b_read DENIED).
- **G0 NOT passed.** Still needed: (a) ~~S4~~ done; (b) S5 (done through S5.5; history: design v1.1 approved, DL-049; **S5.1 done** edd5d0e: `src/ultron/broker_frames.py` framing + request loop over an abstract transport, 91 tests; **S5.1b done** 59dfef5 (+ tests 21ac198, review-gap tests): oversize/unencodable response -> second linked `response_replaced` record (original length/sha256, no head), appended before the replacement is sent, append failure -> no frame + E_AUDIT_UNAVAILABLE, 16 tests, verifier PASS; **S5.0 spike written, NOT run**): broker process as ultron-broker (scheduled task + launch-model test), IPC with caller authentication and a decision on who sets `origin`, SEC-02/06/12 re-run through IPC, production audit_path = runtime\audit with daily rotation, runtime\secrets in `secret_paths`, nonce store in runtime\state, broker-side taint before G1; (c) ~~owner decisions 10-03/10-07b, contract items 7-10~~ DECIDED (DL-046, DL-047; corrected 2026-12-11). **Real open G0 items (2026-12-11, `docs/security/test-results/2026-12-11_g0-gap-check.md`): 05-G0c running call stops, 09-G0 (no gateway), plain-text UI rule (no UI), audit hash-chain verifier, confirmation of residual risks, owner sign-off.**
- **S5.5 RUN by the owner 2026-12-11 (FACT, transcripts read by Claude):** `s5-sidfile` run 103840 "S5 SIDFILE RESULT: PASS" (SID file SHA-256 BC1EF499...03D9F70; run 103514 stopped at the guard "not elevated", nothing done). `s5-ipc-verify` run 103921 (transcript SHA-256 4E868818...3A5BFA) **"Summary: 73 passed, 0 failed, 1 info."** (info = c9-audit-files); companion run 104145 "S5 KILL RESULT: PASS (pid 17360 ended)". Covers: SID file ACL, negative production starts, real broker start as ultron-broker, harden 10-P1/P2/P3 as agent, caller auth (agent allowed, hasna refused, broker 0 bytes), 12-07 via pipe, taint false/true/false, SEC-05 kill, overlapped/linger, 20 G0 replay cases, audit records. UNVERIFIED still: batch logon / scheduled task (S5.6), pipe owner as Administrators case, concurrent-load linger. Fixtures deletion and hours: owner.
- **Stage 4 OWNER RUN 2026-12-11 (FACT, transcripts read by Claude):** apply stamp 20261211-112625 `S4 KILL APPLY RESULT: PASS` (first attempt 112035 stopped safely: UTF-16 backup read bug, fixed); verify part A 114154 "9 passed, 0 failed, 7 info" (earlier run 112733 skipped v5/05-ACL lines: schtasks stderr bug, fixed); task `ULTRON\KillSwitch` created 114259 (NOT run; script reported a false FAIL on the SD check because Windows added a second read ACE for hasna; task SD in fact only hasna/Administrators/SYSTEM; checker fixed); verify 114901 (transcript SHA-256 4FC9B10E...3061F) **"Summary: 11 passed, 0 failed, 6 info."** `scripts\` is locked to hasna+Administrators+SYSTEM. **Stage 4 NOT proven:** 05-ACL-1..5 and the end-to-end kill (05-ACL-5, 05-G0c) are BUILT (offline-tested) but NOT RUN yet (see the G0 closing slice bullet below); kill.ps1 has never been run. Mandatory before G3: admin-only copy of kill.ps1 (DL-053).
- **G0 CLOSING SLICE BUILT 2026-12-11, NOTHING OF IT RUN (offline only; DL-054, owner delegated to the adviser):** (1) `scripts\s4-acl-probe-verify.ps1` = 05-ACL-1..4 as ultron-agent and ultron-broker (kill.ps1, scripts\, KILL flag, runtime\kill, task ULTRON\KillSwitch; non-destructive desired-access opens, schtasks probes, owner-side before/after state; expected `Summary: 79 passed, 0 failed, 0 info, 0 inconclusive.`); (2) `scripts\s4-kill-e2e.ps1` = 05-ACL-5 and 05-G0c (real broker, hung in-flight client, decoy, 5 s from `schtasks /run`, restarted broker answers E_KILLED, guarded flag removal; expected `Summary: 11 passed, 0 failed, 2 info, 0 inconclusive.`). 05-G0c defined as process termination of an in-flight call within 5 s (DL-054; tool-execution interruption SEC-05 b-d stays open until G3). Also: SDDL checkers refuse callback/object/inherit-only ACEs, task OWNER check, kill.ps1 appends `LOG WRITE FAILED` to the KILL flag (hash pin changed: part A's verify must be re-run: owner guide step 7 expects 12 passed). Evidence this session (raw files in `.pytest_tmp\final2\`): pytest 409 passed/7 skipped on .venv and runtime\python-broker, test22 233/0, test23 196/0, test24 121/0, test25 103/0, check-engine-acls CLEAN 10225/0. **Owner guide: `docs/owner-guide-stage4.md` part B (steps 7-11).**
- **STILL OPEN FOR G0 (the owner signs, Claude does not):** 09-G0 (no gateway/UI), plain-text UI rule (no UI), audit hash-chain verifier (not built), owner acceptance that 05-G0c = process termination (SEC-05 b-d open until G3), residual risks 1-6 + DL-051 handle-before-harden, batch-logon UNVERIFIED (S5.6), hours log; and the part B runs themselves (steps 7, 8, 10) until the owner has run them and Claude has read the transcripts. kill.ps1 admin-only copy stays mandatory before G3 (DL-053).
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
| S4 probe run 2 (script 013672BA, unelevated; test19 368/0 before) | `s4-probe-20261209-162635` (SHA-256 4CEEE61A...EA5D7C8C) | "PROBE VERDICT: NATIVE-APPEND-ONLY": py_append, py_append_fsync, overwrite, truncate, read DENIED:errno=13; native_generic_write, native_overwrite DENIED:winerror=5; native_append, native_append_flush OK; content LINE1\nA3\nA4\n; restore ok; earlier run 161839 (SHA-256 7E22335C...926313): NORESULT = script defect fixed in S4.0.1, not a machine result |
| S4 ACLs (script DA67544C, elevated) | `s4-acls-20261209-163236` (SHA-256 D497ACA3...C6CC3687) | probe transcript check, OWNER IDENTITY, every icacls 1/0, read-backs audit + secrets pass, canary 72 bytes owner hasna, "runtime DACL unchanged"; rollback stamp 20261209-163236 |
| S4 verify (script 40A5C690, -EffectTests native) | `s4-verify-20261209-165713` (SHA-256 DF0CC7D7...6D82F62B) | "S4 RESULT 10-03-premise PASS", "06-05b PASS", "audit-append-only PASS", "08-G0c PASS"; "Summary: 8 passed, 0 failed."; .err files empty except B4 (expected "Access is denied"); fixture removed after the owner's YES; earlier run 163331 (script 69689BF7, SHA-256 311814F6...4163FF52A): A1-A3 and P PASS, every Python start failed (launch failure, not a machine result) |
| Engine ACL check (hasna, read-only, after S4.1) | `check-engine-acls-20261209-164330.txt` (SHA-256 0615D2DA...13397AE) | "TOTAL: 10207 items checked, 0 failures"; src 11 items 0 failures; "RESULT: CLEAN (exit 0)" |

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
| scripts\s4-audit-append-probe.ps1 (unelevated) | 013672BA0C313D17EA537B04E7B41E8B5E06208B8A3625B35CD60C85D1EFF014 | yes (run 162635: NATIVE-APPEND-ONLY; old 0E32E846 ran 161839: NORESULT = script defect) |
| scripts\s4-acls.ps1 | DA67544C7866B10D85FDA4A87BFAB4DBC81A39862927CF2327325775632161F8 | yes (run 163236; rollback -Stamp 20261209-163236) |
| scripts\s4-rollback.ps1 | 5CAFA0C0C9BCF188CEF87DEA1374BE1F837DD388A91CAF5380C99EDB0CF99D1E | no |
| scripts\s4-verify.ps1 | 40A5C69068EDBD0275B6930F5A777CE500B12D9D20E029A16065C7DDBA07FF88 | yes (run 165713: all PASS; old 69689BF7 ran 163331: partial, Part B launch failed) |
| scripts\s5-pipe-spike.ps1 (elevated, owner) | 539C1B2B3CF5FBD399BDA0462DF4F0C365AE630FB1F602C0D1B70CD31ECFF5A1 | **no** (test20 142/0, incl. a real server/client run as hasna without -Credential) |
| scripts\s5-sidfile.ps1 (elevated, owner) | 26BD024244672B8EB7857FB9099E0CCBA53C58580A9B10A9424820B2DCBD8919 | **no** (test22 233/0) |
| scripts\s5-sidfile-rollback.ps1 (elevated, owner) | 0252D92790DCBC70E898F2F7912C5E8281394232B83FD1B9F1B1F273D44EE29E | no |
| scripts\s5-ipc-verify.ps1 (elevated, owner; prompts for both passwords) | EC02E980F853EF33D4258DBCFDBCEDB9B91A65F561E8F3B1F7470B08DE49A33C | **no** (test mode negative control only) |
| scripts\s5-ipc-owner-kill.ps1 (UNELEVATED, owner) | F3FCD5F01CA36941F06FECEB0DC57620C0ADEB011C1B99FD254C1E7C3225DB93 | no |
| tests\ipc\g0_cases.json (20 G0 replay cases) | 69B1520D4803F06A7B6F1668A281A328B109B0AD9F923970AFBC7B8A694F6055 | n/a |
| scripts\kill.ps1 (runs elevated via task) | 417673B48D0972C4F63E3D22CF039A8BECF2ACE22F7E553CD0A4DE1ADDA8A181 | **no** (hash changed 2026-12-11: LOG WRITE FAILED marker in KILL; part A ran with the older 5875116D...) |
| scripts\stage4-kill-apply.ps1 (elevated, owner; **apply PASS 2026-12-11 stamp 20261211-112625**; run 20261211-112035 STOPPED SAFELY at the backup-format check = UTF-16 bug, fixed 2026-12-11, nothing changed) | 9EAA6539F191F2F8B458683546C485CD9EECDBFF21EED44F3376B09C36503AC9 | no | 
| scripts\stage4-kill-task.ps1 (elevated, owner; **ran 114259: task ULTRON\KillSwitch CREATED, not run**; its SD read-back was a false FAIL (extra hasna read ACE), checker fixed 2026-12-11, real task passes the read-only check) | 65F579B0692A53B2F8B97D6DE4F92A123737189489A3172A99D5BC881517B7A6 | no | 
| scripts\stage4-kill-verify.ps1 (elevated, read-only, Part A; run 112733 of the older script: 9 PASS 0 FAIL but the v5/NOT RUN part was silently skipped by a schtasks-under-EAP-Stop bug, fixed 2026-12-11) | 6EA4F1984A66C2CCA299595D0915BBAE078665E70F39C4B87F90FF1463413287 | no | 
| scripts\stage4-kill-rollback.ps1 (elevated, owner) | B09212D2BC919BAA83FAF824D22F11BD99AF4BC6DDD2D489783D43B76D2AAB29 | no |
| scripts\s4-acl-probe-verify.ps1 (elevated, owner; prompts for both passwords; 05-ACL-1..4) | EB535347A4AB5277353610EC0ACD0EAD4B82F6C339C3F324B411BB0839CF900E | **no** (test24 121/0 incl. a real run of the probe code against a fixture) |
| scripts\s4-kill-e2e.ps1 (elevated, owner; passwords; 05-ACL-5 + 05-G0c) | C3B93102575D2427A85D64FC8F2553E478A4F1EBE3E351ED2424D1C8E4ACCA44 | **no** (test25 103/0 incl. the real runner in broker test mode) |
| scripts\checks\scan-explicit-broad-write-acl.ps1 | 02FFC9E60EBC70C21B6B7BB367F107F7DF88DB48C05ECB27C89164EB82C576D8 | yes (read-only) |
| scripts\checks\scan-c-user-writable.ps1 | 9668891E438B012AB8F7F47EE49ABDB45D5FB1574F63636B6245ADEB15D8E26D | yes (read-only) |
Rollback order if ever needed: stage3a-firewall-rollback, stage2b-rollback, stage2-rollback, stage1-rollback.

## Next steps, in order (each needs the owner's go)
1. **Next (security):** S5.3 is DONE in code (2026-12-11; broker_harden.py, broker_service.py, pipe owner/DACL read-back; suite 382 passed / 7 skipped; verifier gaps fixed: test mode fails closed, HardenError names stage+winerror). UNVERIFIED until S5.5 (owner-run, elevated): SID file creation and ACL, LookupAccountSidW as ultron-broker, pipe owner (may be Administrators), `-I -m ultron.broker_service` under runtime\python-broker, harden on real accounts, SEC-05, 10-P1..P3 (list in design v1.2 section 8). **S5.4 DONE 2026-12-11** (record-only taint: src\\ultron\\broker_taint.py, `task_tainted` in handle records, task_id grammar `[A-Za-z0-9._-]{1,128}`; DL-052 and interface detail 12 APPROVED by owner 2026-12-11; suite 409 passed / 7 skipped on .venv and runtime\\python-broker, ACL check CLEAN, verifier PASS with gaps fixed; 12-07 through the IPC pipe deferred to S5.5; one existing test expectation changed, test_s1_extra long task_id now E_SCHEMA_INVALID). S5.5 DESIGN written 2026-12-11 (owner go given in chat): `docs/architecture/broker-s55-design-v1.md`. **S5.5 SCRIPTS BUILT 2026-12-11, NOT RUN**: test22 233/0 (README), suites 409/7 on both interpreters, ACL check CLEAN. Owner runs, in this order: `s5-sidfile.ps1` (elevated), `s5-ipc-verify.ps1` (elevated; needs git clean, so commit first), then `s5-ipc-owner-kill.ps1` from an UNELEVATED prompt when verify asks. FACT from the build: a read of `runtime\secrets` is denied by the path guard as E_PATH_OUTSIDE_WORKSPACE before the E_SECRET_PATH step (verify accepts both). Original S5.3 items, now implemented: Mandatory test-first items (DL-051, verifier 2026-12-11): (a) broker self-hardening at startup before the pipe exists (design v1.2 section 8; failing test `tests\security\test_s53_process_dacl.py`, injected failure -> exit, no pipe); (b) with the production pipe name the client SID in the DACL and the expected caller SID MUST be hard-wired to ultron-agent (a hasna test instance must be refused in production by the identity check: broker token user = ultron-broker); (c) pipe owner check via GetSecurityInfo. S5.0 and S5.0b are DONE (owner-run 2026-12-11; S5.0 6 passed/1 failed/3 info, K6 refuted the default process DACL; S5.0b off 4/0/22, on **24 passed, 0 failed, 1 info**; results in design v1.2 section 8). S5.2 transport DONE (src\ultron\broker_pipe.py, tests test_s52_*.py; overlapped mode and the close linger are UNVERIFIED on the real accounts until S5.5). Owner also fills in hours in `docs/hours-log.md` (30 h checkpoint; charter).
2. Stage 3b per `stage3-firewall-design.md` v2.1 (not started); open INFO: 3a DROP log had 0 of 2 lines for 1.1.1.1:443 (UNVERIFIED cause).
3. **Stage 4 kill switch: OFFLINE SLICE BUILT 2026-12-11, NOTHING RUN** (design `docs/architecture/stage4-kill-design-v1.md`; test23 181/0; suites 409/7 on .venv and runtime\python-broker; ACL check CLEAN 10225/0; verifier PASS with gaps, fixes applied; DL-053 decisions applied; final verifier pass 2026-12-11: PASS with gaps, guide/STATUS/test gaps fixed). **Owner guide: `docs/owner-guide-stage4.md`**. Owner order: `stage4-kill-apply.ps1` (elevated) -> `stage4-kill-verify.ps1` (elevated, read-only, Part A) -> `stage4-kill-task.ps1` (elevated). Rollback `stage4-kill-rollback.ps1 -Stamp`. UPDATE 2026-12-11 late: 05-ACL-1..4 (`s4-acl-probe-verify.ps1`) and 05-ACL-5/05-G0c (`s4-kill-e2e.ps1`) are now BUILT but NOT RUN; until the owner runs them (guide part B) Stage 4 is not proven and 05-G0c stays open. Direct mode of the e2e expects 10 passed, 3 info. Decisions i-v are DECIDED (DL-053, owner via adviser; confirmed in chat 2026-12-11): (i) the risk that kill.ps1 is editable by unelevated hasna is ACCEPTED until G3 and mitigated by the SHA-256 pin in stage4-kill-verify.ps1 (an admin-only copy outside the repo needs owner approval under CLAUDE.md and stays a pre-G3 item); (ii) agent/broker cannot read or run the task (task SD); (iii) kill.ps1 disables tasks ULTRON\Broker/Engine; (iv) log failure = exit code only, printed (Write-Host: invisible when run without a console); (v) 5 s measured from the trigger. G0 gap check: `docs/security/test-results/2026-12-11_g0-gap-check.md` (G0 not passed).
4. Broker S5 after the spike: S5.3 production wiring (+ DL-051 hardening), S5.4 taint, S5.5 IPC re-run (replays 10-P1..P3 and SEC-05 unelevated against the real broker), S5.6 task (design v1.2). Oversize-response audit gap: CLOSED by DL-050 / S5.1b (open limits: `ref_audit_id` of a non-Broker response is arbitrary text capped at 512; an oversize body is encoded and hashed in memory, bounded by `fs.read` caps). Stage 2 (6.7): tasks `ULTRON\Broker`/`ULTRON\Engine`, `schtasks /run` test.

## Known limitation L1 and launch rules (isolation doc 6.12)
- L1 (FACT): a file MOVED into `src` or `runtime\python-*` keeps its old ACL; the engine accounts cannot read it (fails closed).
  Rule: never `Move-Item`, `git mv`, drag-and-drop or rename a file INTO those folders; create or copy it there, or run
  `scripts\reset-engine-acls.ps1` afterwards. Detect with `scripts\check-engine-acls.ps1`.
- Future engine launcher must run the same ACL check first and fail closed (6.12 e). Not implemented. Never accept an Explorer "reorder permissions" prompt on `D:\ULTRON` (non-canonical ACE order is intended, 6.12 a).
- Launch ULTRON components directly (CreateProcess / `subprocess` with an argument list). Never via `cmd.exe`, `shell=True`
  or `.bat/.cmd`: cmd probes parent folders and fails for the ULTRON accounts (FACT, diagnosis 2026-12-08).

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
- S4 residual (results file): batch logon, creating-handle rights, broker hard links/subfolders untested; chain state must live outside runtime\audit (`runtime\state`, ACL timing open). Charter budget: isolation estimated 11-16 h of the 19 h Phase 1 envelope (ESTIMATE, 6.10).

## Where things are
- Rules and scope: `CLAUDE.md`, `docs/charter.md`. Security: `docs/security/phase-1-security-acceptance-v1.md` (release gates), `threat-model-v1.md`, `g0-test-cases-v1.md`.
- Architecture: `docs/architecture/ultron-architecture-v1.md`, `broker-interface-v1.md` (v1.3), `isolation-options-v1.md`, `broker-s4-os-checks-v1.md`, `broker-s5-design-v1.md` (v1.1).
- Scripts: `scripts\` (table above). Tests: `tests/security/`. Transcripts: `logs\` (ignored). ACL backups and SID files: `backups\` (ignored).
- Offline tests (committed, hashes in its README): `tests\scripts-offline\test17-*.ps1`, `test18-*.ps1` (stage 3a), `test19-s4-offline.ps1` (S4), `test20-s5-spike-offline.ps1` (S5.0). Throwaway (ignored): `.pytest_tmp\eap-test\test*.ps1`.
- Decisions: `docs/decision-log.md` (DL-045 RTK, DL-046/047 contract and skips, DL-049 S5, DL-050 response_replaced record). Maintenance incl. RTK updates: `docs/maintenance.md`. Handoff command: `.claude/commands/handoff.md`.

## How to resume
1. `git status` (expect clean) and `git log --oneline -15` on `docs/ultron-foundation`.
2. Re-hash the scripts and compare with the table above and isolation doc 6.11 before running any of them.
3. Read the newest transcripts in `logs\` for anything run after this file was written. 4. Ask the owner which next step to take; do not start stage 3, the Broker or any install without an explicit go.
