# ULTRON status and handoff (2026-12-09)

For a fresh session: read this file, then `CLAUDE.md`, `docs/charter.md` and the docs listed under "Where things are".
Labels: FACT = seen in a file, transcript or test output; UNVERIFIED = not checked; ASSUMPTION = expected, not tested.

## What ULTRON is
Personal, local-first AI assistant on the owner's personal laptop (Windows 11, 16 GB). Learning/portfolio project.
Charter v1.2: 60 h cap, 5 h/week, 12 weeks, checkpoint at 30 h. Phases: P1 security foundation, P2 free-model
benchmark, P3 minimal agent loop, P4 document intelligence on public/synthetic PDFs. Out of scope: RFQ module,
persistent memory, full desktop automation, multi-agent, self-modifying behaviour.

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
  the owner clicks UAC, types YES and passwords. One launch at a time; on failure stop, no retry, no ACL edits by hand.
  No deletion without owner approval.

## Current state (FACT unless marked)
- Isolation design: Option A, two local accounts `ultron-agent` (SID ...-1002) and `ultron-broker` (...-1003), NTFS ACLs.
  Details and run history: `docs/architecture/isolation-options-v1.md` sections 6.7-6.13.
- Stage 0 (read-only scans): done. Stage 1 (accounts, two Python 3.14.10 runtime copies in `runtime\python-agent|broker`): done.
- Stage 2 (D:\ agent deny, `D:\ULTRON` inheritance off, explicit grants): applied run `stage2-20261208-212050`.
  Verify run `20261208-215642`: 57/58 PASS; A16b = known limitation L1.
- Engine ACL reset run `reset-engine-acls-20261208-221008`: check before exit 1, after exit 0 CLEAN; fixtures deleted with owner approval.
- Stage 2b (broker deny on `D:\`, `D:\$RECYCLE.BIN`, `C:\ProgramData\Claude`, `...\Logs`): applied run `stage2b-20261209-015315`;
  all checks passed, `D:\ULTRON` SDDLs unchanged, `check-engine-acls.ps1` CLEAN (10200 items, 0 failures) afterwards.
- `stage2-verify.ps1 -EffectTests` with the stage 2b tests: **not run yet**. Expected (ASSUMPTION): 66 tests, 66 PASS, 0 FAIL, 1 INFO.
- G0 security tests (`tests/security/`): 41 failing / 7 skipped against the Broker stub (FACT from `docs/hours-log.md`,
  2026-12-08; not re-run since, current count UNVERIFIED). No Broker implementation yet.
- Hours: `docs/hours-log.md` has entries without hours; the owner has not filled them in (FACT).

## Script hashes (SHA-256 of the LF working-tree files; review status in isolation doc 6.11)
| Script | SHA-256 | Run |
|---|---|---|
| scripts\stage1-accounts-and-runtime.ps1 | D9A332B7DE6FBDA57D72D45BD2CF758E53B55E4E6AADA25714BF3DDD9810D314 | yes |
| scripts\stage1-rollback.ps1 | D9E24C6335E79DEC7AE3C5BC7119A60A9A62566DBF387E83018F7FE7F148CB3A | no |
| scripts\stage2-acls.ps1 | CE2419723E986BD18EF5F5BE36D8325AA66FBB0EA3F788D48AC20C9C552A932C | yes |
| scripts\stage2-rollback.ps1 | 5E3583F87587A0CFBC85F5AAF8C550E063A1EBACC070B9D9B64AA2AC1F89A410 | no |
| scripts\stage2-verify.ps1 | BD9F571B567A1849FA16D5B66D9DCBBC106BB7FFAEE65A0285E844A1CCD7BB28 | not this version |
| scripts\stage2b-broker-deny.ps1 | E69AF03C95045D89701500CD633EAEE1C75433E947BF3C98E55529A2DB8743A0 | yes |
| scripts\stage2b-rollback.ps1 | 5B931934F7CE41D20D2397CADBA5AC30137CD2117C671C7985EFBEB309905BED | no |
| scripts\check-engine-acls.ps1 | B5ADA59F72CFB0D7B5467670F5F9C511D400AED3D816086179DD2F304FE23626 | yes (read-only) |
| scripts\reset-engine-acls.ps1 | A51A897C393843149A0A2852ED6B31ABDDB3940188DF855D01B4CA2A52AA8F80 | yes |
| scripts\checks\scan-explicit-broad-write-acl.ps1 | 02FFC9E60EBC70C21B6B7BB367F107F7DF88DB48C05ECB27C89164EB82C576D8 | yes (read-only) |
| scripts\checks\scan-c-user-writable.ps1 | 9668891E438B012AB8F7F47EE49ABDB45D5FB1574F63636B6245ADEB15D8E26D | yes (read-only) |
Rollback order if ever needed: stage2b-rollback, then stage2-rollback, then stage1-rollback.

## Next steps, in order (each needs the owner's go)
1. Owner fills in hours in `docs/hours-log.md` (needed for the 30 h checkpoint; charter).
2. Run `scripts\check-engine-acls.ps1` as hasna (must be CLEAN), then launch `scripts\stage2-verify.ps1 -EffectTests`
   elevated (owner: UAC, YES, both passwords). Report per test id. Expected: 66 PASS, 1 INFO (A16b-L1); the run deletes
   only its own stamped fixtures and prints DELETED/MISSING lines. Then `check-engine-acls.ps1` again.
3. Stage 3: firewall rules + SEC-07 proof (isolation doc 6.7 "Stage 3"; unblocks G1, G3, G4). Needs owner approval.
4. Stage 4: kill switch (`scripts\kill.ps1`, `scripts\` ACL, `ULTRON\KillSwitch` task, tests 05-ACL-1..5).
5. Broker implementation to turn the G0 tests green (`docs/architecture/broker-interface-v1.md`, `tests/security/`).
Also still open from stage 2 (isolation doc 6.7): scheduled tasks `ULTRON\Broker`/`ULTRON\Engine` and the `schtasks /run`
launch-model test (not created by any script yet).

## Known limitation L1 and launch rules (isolation doc 6.12)
- L1 (FACT): a file MOVED into `src` or `runtime\python-*` keeps its old ACL; the engine accounts cannot read it (fails closed).
  Rule: never `Move-Item`, `git mv`, drag-and-drop or rename a file INTO those folders; create or copy it there, or run
  `scripts\reset-engine-acls.ps1` afterwards. Detect with `scripts\check-engine-acls.ps1`.
- Future engine launcher must run the same ACL check first and fail closed (6.12 e). Not implemented.
- Launch ULTRON components directly (CreateProcess / `subprocess` with an argument list). Never via `cmd.exe`, `shell=True`
  or `.bat/.cmd`: cmd probes parent folders and fails for the ULTRON accounts (FACT, diagnosis 2026-12-08).
- Do not accept any Explorer "reorder permissions" prompt on `D:\ULTRON` (non-canonical ACE order is intended, 6.12 a).

## Open decisions and UNVERIFIED items
- Isolation doc 6.8: who makes the model API call (agent or broker); which gateway/account; audit-log tamper rights;
  residual C: write access for `ultron-agent`; whether the engine needs a writable folder.
- Broker reach on C: and other drives beyond the explicit denies: open (6.13).
- UNVERIFIED: whether `git checkout`/`git pull` or editors that save via temp files trigger L1.
- UNVERIFIED: icacls without `/t` shows no errors from propagation to children (stage 2 and 2b root denies both reported 0 failed).
- UNVERIFIED: `icacls /restore` behaviour on the drive root (backups exist in `backups\`).
- Pending owner decisions on G0 skips 10-03, 10-07b (isolation doc 6.9).
- Charter budget: isolation estimated 11-16 h of the 19 h Phase 1 envelope (ESTIMATE, 6.10).

## Where things are
- Rules and scope: `CLAUDE.md`, `docs/charter.md`.
- Security: `docs/security/phase-1-security-acceptance-v1.md` (release gates), `threat-model-v1.md`, `g0-test-cases-v1.md`.
- Architecture: `docs/architecture/ultron-architecture-v1.md`, `broker-interface-v1.md`, `isolation-options-v1.md`.
- Scripts: `scripts\` (table above). Tests: `tests/security/`. Transcripts: `logs\` (ignored). ACL backups and SID files: `backups\` (ignored).
- Offline helper tests for the scripts (throwaway, ignored): `.pytest_tmp\eap-test\test*.ps1`.

## How to resume
1. `git status` (expect clean) and `git log --oneline -15` on `docs/ultron-foundation`.
2. Re-hash the scripts and compare with the table above and isolation doc 6.11 before running any of them.
3. Read the newest transcripts in `logs\` for anything run after this file was written.
4. Ask the owner which next step to take; do not start stage 3, the Broker or any install without an explicit go.
