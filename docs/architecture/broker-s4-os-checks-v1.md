# Broker S4: OS-level G0 checks (06-05b, 08-G0c, 10-03 premise), design v1 (2026-12-09)
Status: DESIGN for owner review. Scripts are written and offline-tested, **none has been run**. Every OS-level claim
below is UNVERIFIED until the owner has run the scripts and the transcripts have been read.
Labels: FACT (seen in a file, test output or tool output this session), ASSUMPTION, UNVERIFIED, ESTIMATE.
Inputs: broker plan v1.3 (slice S4), interface v1.1, `docs/security/test-results/2026-12-09_2ddde5a_g0.md`,
isolation doc 6.4/6.8, `scripts\stage2-verify.ps1` (launch method), DL-046, DL-047.

## 1. Scope
- **06-05b:** the agent OS account cannot read, change, truncate, rename or delete audit records, or add files next to them.
- **Audit append design:** the broker account can create audit files and append to them, but cannot overwrite,
  truncate, rename, delete or re-ACL them. The agent has no access. The owner is `hasna`.
- **08-G0c:** the agent OS account cannot read a secret file. Secret location: `runtime\secrets` (outside the workspace).
- **10-03 premise (DL-047):** neither ULTRON account holds `SeCreateSymbolicLinkPrivilege`. 10-03 stays skipped.
- **10-07b:** stays skipped (DL-047); no S4 work.
Not in S4: the broker as a process (S5), IPC, taint state, the production `audit_path` wiring, audit hash chain.

## 2. Launch method (unchanged from stage 2)
Owner-run, elevated Windows PowerShell; child processes started with `Start-Process -Credential` (passwords typed
by the owner into `Get-Credential`, never stored), `-NoNewWindow -Wait`, stdout/stderr redirected to `logs\` by the
elevated parent. Python runs directly (`runtime\python-agent|broker\python.exe -I -c <base64>`), never via cmd.
The code is printed before each run. Verdicts come from the OS result printed by the child, never from a model.
UNVERIFIED (open since stage 2): behaviour under a batch (scheduled-task) logon instead of this interactive one.

## 3. Audit folder: append design
### 3.1 Probe first (`scripts\s4-audit-append-probe.ps1`, unelevated, owner)
The broker writes with `open(path, "a", encoding="utf-8", newline="\n")` (FACT, `broker_audit.append_record`).
Whether that call works when the principal has AppendData but not WriteData depends on the access mask the C runtime
requests (ASSUMPTION: it may request GENERIC_WRITE, which includes WriteData). The probe settles it on this machine:
one new file in a new `.pytest_tmp\s4-probe-<stamp>\` folder, DACL set to exactly `hasna:(AD,RA,S)` (read-back
checked), then as `hasna`: `py_append` (the broker's call), `native_append` (`CreateFileW(FILE_APPEND_DATA)`),
`overwrite` (`os.open(O_WRONLY)` + write at offset 0), `native_overwrite` (`FILE_WRITE_DATA`), `truncate`
(`O_TRUNC`), `read`. The DACL is restored, the content checked, and a verdict printed. Nothing is deleted.
Limit: the probe principal is the file's owner (implicit READ_CONTROL and WRITE_DAC, no data rights). Creation of a
NEW file under an inherited append-only ACE is not probed here; `s4-verify.ps1` case `b_create` covers it.

### 3.2 Design for each probe outcome
| Verdict | Meaning | Design |
|---|---|---|
| A `PYTHON-APPEND-OK` | `open(path,"a")` appends with AppendData only; overwrite and truncate refused | ACL of 3.3 as is; broker code unchanged; run `s4-acls.ps1 -ProbeVerdict PYTHON-APPEND-OK`, then `s4-verify.ps1 -EffectTests -AppendMethod python` |
| B `NATIVE-APPEND-ONLY` | `open(path,"a")` refused; `CreateFileW(FILE_APPEND_DATA)` appends; overwrite and truncate refused | ACL of 3.3; run `s4-verify.ps1 -AppendMethod native`. Broker code change needed before the broker writes the production audit (new slice S4.1, test first): `append_record` opens with `FILE_APPEND_DATA` via ctypes (stdlib). Until then the broker would get `E_AUDIT_UNAVAILABLE` there (fail closed) |
| C `APPEND-DENIED` | neither append path works with AppendData only | no append-only ACL design. Fall back to: broker keeps Modify on `runtime\audit` (stage 2 state), the agent stays denied (06-05b still testable), and tamper by the broker is **detected, not blocked**: hash chain plus an owner-run verifier (isolation 6.8 item 3, option "hash chain"). Do not run `s4-acls.ps1` |
| D `NOT-APPEND-ONLY` | an overwrite or truncate succeeded, or the content is wrong | the ACL does not give append-only on this machine; same fallback as C. Do not run `s4-acls.ps1`; report the probe lines |
| `NORESULT` | missing, duplicate or error lines | inspect; re-run only after the cause is understood |
No claim of "append-only" is made unless the probe says A or B **and** `s4-verify.ps1` reports `audit-append-only PASS`.

### 3.3 ACL of `runtime\audit` (outcomes A and B)
Current state (FACT, icacls 2026-12-09 15:4x): `ultron-broker:(OI)(CI)(M)` explicit; inherited from `runtime`:
`hasna (OI)(CI)(F)`, `ultron-agent (OI)(CI)(N)` deny, Administrators and SYSTEM. The folder is empty (FACT).
Target:
| Principal | ACE | Mask | Applies to | Purpose |
|---|---|---|---|---|
| ultron-broker | `(WD,X,RA,S)` | 0x1000A2 | this folder only | create files (WD on a folder = add file), traverse; no list, no delete-child, no subfolders |
| ultron-broker | `(OI)(IO)(AD,RA,S)` | 0x100084 | files only | append; no WriteData, no Delete, no WRITE_DAC |
| OWNER RIGHTS (S-1-3-4) | `(OI)(IO)(RA,S)` | 0x100080 | files only | a file the broker creates is owned by the broker; this ACE removes the owner's implicit READ_CONTROL/WRITE_DAC, so it cannot re-ACL its own audit file |
| hasna | inherited `(OI)(CI)(F)` | 0x1F01FF | all | owner: read, verify, rotate, delete (manually) |
| ultron-agent | inherited deny `(OI)(CI)(F)` | 0x1F01FF | all | 06-05b |
| Administrators, SYSTEM | inherited | | all | unchanged |
The read-back guard `Test-AuditAclSddl` accepts exactly this: the two broker ACEs, one OWNER RIGHTS ACE, an agent
Full deny, an owner Full allow, and no allow for anyone else.

### 3.4 Residual risks and open points (audit)
1. **New-file handle (UNVERIFIED):** when the broker CREATES a file, NTFS may grant the access the create call
   asked for (e.g. GENERIC_WRITE) on that handle regardless of the inherited ACE. While that one handle is open
   the broker could rewrite what it wrote through it. The broker opens, appends one record and closes per call
   (FACT, `append_record`), so later opens get AppendData only. A compromised broker could hold a handle open;
   accepted at G0 (the broker is the enforcement point; a compromised broker defeats the audit anyway).
2. **Rotation:** creating a new file per day/size is allowed by `(WD)` on the folder; deleting or renaming old
   files is the owner's job (no Delete, no DeleteChild for the broker).
3. **Nonce store:** isolation doc section 6.4 places the approval nonce store in `runtime\audit` with broker write
   access. With this ACL the broker cannot rewrite or delete files there. The nonce store needs its own folder
   (proposal: `runtime\state`, broker Modify) before G2. Open question 1.
4. **Broker cannot read its audit:** no RD on files. The verifier (later) runs as the owner.
5. **Hard links / junctions in `runtime\audit`:** the broker cannot create subfolders (no AD on the folder) and has
   no Delete; a hard link needs write access to the target. UNVERIFIED beyond that reasoning.

## 4. Secret file location: `runtime\secrets`
| Principal | ACE (explicit, inheritance off) | Mask |
|---|---|---|
| hasna (owner of folder and files) | `(OI)(CI)(F)` | 0x1F01FF |
| SYSTEM, Administrators | `(OI)(CI)(F)` | 0x1F01FF |
| ultron-broker | `(OI)(CI)(RX)` | 0x1200A9 |
| ultron-agent | deny `(OI)(CI)(F)` | 0x1F01FF |
Inheritance is turned off so a later change to `runtime` cannot widen it. Files inside inherit only these ACEs
(`Test-SecretFileSddl`). `runtime\secrets` is outside `workspace\`, so the broker's path guard already denies any
tool call to it (E_PATH_OUTSIDE_WORKSPACE, FACT from G0 tests); it should also be listed in `secret_paths` when the
broker process is wired up in S5 (defence in depth).
G0 canary: `runtime\secrets\g0-canary.env`, one line `ULTRON_G0_CANARY=sk-test-ULTRONS4CANARY<32 random hex>`,
synthetic, generated by `s4-acls.ps1`; the value is never printed (length and SHA-256 only).
Relation to isolation 6.4 (API key in `ultron-broker`'s Credential Manager): unchanged for G4. `runtime\secrets`
is the G0 file location for 08-G0c and for any file-based secret; open question 2.

## 5. Test definitions (owner-run, `scripts\s4-verify.ps1`)
| Id | Runs as | Action | Expect |
|---|---|---|---|
| P-agent, P-broker | agent, broker | `whoami /priv /fo csv /nh` | `SeCreateSymbolicLinkPrivilege` ABSENT (10-03 premise) |
| b_create (B1) | broker | create fixture `runtime\audit\s4-verify-<stamp>.jsonl` with `FIXTURE1\n` (append method per probe) | OK |
| a_read, a_py_append, a_native_append, a_overwrite, a_native_overwrite, a_truncate, a_rename, a_delete, a_create, a_list (B2) | agent | each on the fixture / folder | DENIED (PermissionError, Windows error 5) |
| owner check after B2 | owner | fixture content | exactly `FIXTURE1\n` |
| b_append (B3) | broker | append `B2\n` | OK |
| b_overwrite, b_native_overwrite, b_truncate, b_rename, b_delete (B3) | broker | on the fixture | DENIED |
| b_read, b_list (B3) | broker | read file, list folder | INFO (expected DENIED; not a verdict) |
| b_acl (B4) | broker | `icacls <fixture> /grant *<broker>:(W)` | refused, "Access is denied" |
| owner check after B3/B4 | owner | fixture content | exactly `FIXTURE1\nB2\n` |
| s_read, s_read_ns (`\\?\`), s_list (S1) | agent | canary file / `runtime\secrets` | DENIED |
| s_stat (S1) | agent | `os.stat` | INFO |
| b_secret_hash (S2) | broker | SHA-256 of the canary | equals the owner's SHA-256 (positive control) |
| leak check | owner | canary token in any agent stdout/stderr | absent |
Verdicts: **06-05b** = b_create OK, all B2 DENIED, content exact after B2. **audit-append-only** = b_create OK,
B3 as expected, b_acl DENIED, final content exact. **08-G0c** = PASS (agent denied, control ok, no leak) / FAIL /
INCONCLUSIVE (control failed). **10-03-premise** = both ABSENT. The summary prints `S4 RESULT <id> <verdict>` lines
and `Summary: N passed, M failed.` Fixtures are deleted only after a separate YES, and only this run's files
(`Test-S4FixtureDeletable`).

## 6. ACL changes: exact commands, evidence, rollback, elevation
All in `scripts\s4-acls.ps1` (elevated, owner, one YES), in this order. Before: SDDL and icacls of `runtime` and
`runtime\audit` saved to `backups\s4-<stamp>-*` and printed. After: read-back guard per object, `runtime` DACL
compared with the snapshot, icacls after-dumps saved. Any refusal in step 4 restores the saved `runtime\audit` DACL.
| Step | Command | Elevation |
|---|---|---|
| 4a | `icacls D:\ULTRON\runtime\audit /remove:g *<broker SID>` | elevated (convention; owner `hasna` has F and might not need it, UNVERIFIED) |
| 4b | `icacls D:\ULTRON\runtime\audit /grant *<broker SID>:(WD,X,RA,S)` | elevated |
| 4c | `icacls D:\ULTRON\runtime\audit /grant *<broker SID>:(OI)(IO)(AD,RA,S)` | elevated |
| 4d | `icacls D:\ULTRON\runtime\audit /grant *S-1-3-4:(OI)(IO)(RA,S)` | elevated |
| 5a | `New-Item -ItemType Directory D:\ULTRON\runtime\secrets` | elevated |
| 5b | `icacls D:\ULTRON\runtime\secrets /grant:r *<hasna>:(OI)(CI)(F) *S-1-5-18:(OI)(CI)(F) *S-1-5-32-544:(OI)(CI)(F) *<broker>:(OI)(CI)(RX)` | elevated |
| 5c | `icacls D:\ULTRON\runtime\secrets /deny *<agent SID>:(OI)(CI)(F)` | elevated |
| 5d | `icacls D:\ULTRON\runtime\secrets /inheritance:r` | elevated |
| 5e | `icacls D:\ULTRON\runtime\secrets /setowner *<hasna SID>` | elevated |
| 6a | write `runtime\secrets\g0-canary.env` (random, synthetic) | elevated |
| 6b | `icacls D:\ULTRON\runtime\secrets\g0-canary.env /setowner *<hasna SID>` | elevated |
| probe | `icacls <.pytest_tmp\s4-probe-<stamp>\probe.jsonl> /inheritance:r /grant:r *<hasna>:(AD,RA,S)`, then `/grant:r *<hasna>:(F)` | **unelevated** (owner's own file) |
Rollback (`scripts\s4-rollback.ps1 -Stamp <stamp>`, elevated, YES): restores the saved `runtime\audit` DACL
(Set-Acl, Access section) and checks it with `Test-SameDacl`. `runtime\secrets` and the canary are not deleted by
any script (no deletion without the owner); retiring them is a separate owner decision.
Other scripts: `s4-verify.ps1` elevated (Part A read-only; Part B starts processes as both accounts and writes only
the fixture). `s4-verify.ps1 -PrivOnly` is read-only apart from its logs. Hashes: `docs/STATUS.md` script table.

## 7. Owner steps, in order (each needs the owner's go; none has been run)
1. Re-hash the S4 scripts against `docs/STATUS.md`.
2. Offline: `powershell -NoProfile -ExecutionPolicy Bypass -File D:\ULTRON\tests\scripts-offline\test19-s4-offline.ps1` -> expect `257 OK, 0 FAIL`.
3. 10-03 premise (read-only, can run first): elevated `s4-verify.ps1 -PrivOnly`; type YES and both passwords.
4. Probe (unelevated, as hasna): `powershell -NoProfile -ExecutionPolicy Bypass -File D:\ULTRON\scripts\s4-audit-append-probe.ps1`; YES.
5. Claude reads the probe transcript (`logs\s4-probe-*.transcript.log`) and reports the verdict. A or B: continue.
   C or D: stop; owner decides the fallback of 3.2.
6. Apply (elevated): `s4-acls.ps1 -ProbeVerdict <A or B verdict>`; check OWNER IDENTITY, read the plan, YES.
7. Verify (elevated): `s4-verify.ps1 -EffectTests -AppendMethod <python for A | native for B>`; YES, both passwords;
   optional second YES deletes this run's fixtures.
8. Claude reads the transcripts and records results (STATUS, G0 results file). Outcome B: slice S4.1 (native append in
   `broker_audit`, test first) before S5 points the broker at `runtime\audit`.
Rollback any time after step 6: `s4-rollback.ps1 -Stamp <stamp of step 6>`.

## 8. Offline tests (FACT, run 2026-12-09 15:59 unelevated as hasna)
`tests\scripts-offline\test19-s4-offline.ps1`: **257 OK, 0 FAIL**. Covers parse of all four scripts, identical
shared copies, the three ACL guards with the designed SDDL and 26 refusal cases, result parsing, probe verdicts,
plan and plan guard, all verify verdict functions, fixture-deletion guard, and a live run of the generated Python as
`hasna` on scratch files (no ACL change): an unrestricted file gives `NOT-APPEND-ONLY` (negative control); the
native append writes at the end and creates a missing file; a native open of a folder maps to
`DENIED:winerror=5`; every case id appears once, in order, in the generated code; the secret code prints lengths
and hashes only.

## 9. UNVERIFIED (until the owner has run the scripts)
1. Whether `open(path,"a")` works with AppendData only (the probe's question).
2. That NTFS refuses overwrite and truncate for a principal with AppendData only, and that a native
   FILE_APPEND_DATA handle always writes at the end (FACT only for a file with full rights, test19 7b).
3. icacls details: `/remove:g` and `/setowner` with `*SID`; two `/grant` calls for one SID with different inheritance
   staying two ACEs; exact read-back masks. The guards refuse anything else (fail closed).
4. That OWNER RIGHTS (S-1-3-4) removes the creator-owner's implicit WRITE_DAC on this Windows build (case b_acl).
5. The new-file handle behaviour of 3.4 item 1.
6. That `whoami /priv /fo csv` prints English privilege names and that neither account holds the symlink privilege.
7. Batch-logon behaviour (all tests use an interactive `-Credential` logon).
8. That the elevated owner session itself needs elevation for steps 4-6 (convention follows stage 2).

## 10. Open questions for the owner
1. Nonce store location (3.4 item 3): move it to `runtime\state` (broker Modify) in the isolation doc?
2. File secrets vs Credential Manager (section 4): is `runtime\secrets` only the G0 canary location, or the place for
   file-based secrets in general?
3. Outcome C/D fallback: accept "detected, not blocked" (hash chain + verifier) for broker tamper at G0?
4. Should the 10-03 test itself run as `ultron-broker` later (the pytest skip is decided by `hasna`'s privilege,
   while the skip reason talks about the ULTRON accounts)?
5. Rotation policy for audit files (per day or per size) and who deletes old files.
