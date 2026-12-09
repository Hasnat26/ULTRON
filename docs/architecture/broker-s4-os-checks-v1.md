# Broker S4: OS-level G0 checks (06-05b, 08-G0c, 10-03 premise), design v1 (2026-12-09)
Status: **S4 done.** s4-verify run 20261209-165713 (script 40A5C690): 10-03 premise, 06-05b, audit-append-only and
08-G0c PASS, "Summary: 8 passed, 0 failed." (FACT, interactive logon only). Results: `docs/security/test-results/2026-12-09_s4-interim.md`.
Labels: FACT (seen in a file, test output or tool output this session), ASSUMPTION, UNVERIFIED, ESTIMATE.
Inputs: broker plan v1.3 (slice S4), interface v1.1, `docs/security/test-results/2026-12-09_2ddde5a_g0.md`,
isolation doc 6.4/6.8, `scripts\stage2-verify.ps1` (launch method), DL-046, DL-047, DL-048.
> **Owner note (S4.0.1, 2026-12-09):** the first probe run (`logs\s4-probe-20261209-161839.transcript.log`, verdict
> NORESULT) was a **script defect, not a machine result**: Python-level refusals carry errno 13 and no Win32 code,
> and the old `Test-DeniedResult` accepted only `winerror=5`. Fixed in S4.0.1 (section 3.1); that run's lines are kept
> as a test fixture in test19. Its transcript and probe folder are left untouched.
Probe run 2 (2026-12-09 16:26, `logs\s4-probe-20261209-162635`, script 013672BA): `PROBE VERDICT: NATIVE-APPEND-ONLY` (FACT); S4.1 done (broker plan v1.4).
s4-acls run 20261209-163236 (FACT): applied, every read-back passed; rollback stamp `20261209-163236`.
s4-verify run 20261209-163331 (script 69689BF7): Part A A1-A3 PASS, P-agent/P-broker PASS (FACT); every Python run
failed to start ("The parameter is incorrect"), so 06-05b, audit-append-only and 08-G0c are NOT RUN; its FAIL lines are
launch failures. Revision S4.0.2 (2026-12-09 16:43, f151ad6): stdin-file launch, 500-character guard, stop on the first
launch failure, `$rs`/`$Rs` clash fixed (sections 2, 5, 9 item 12).
Revision S4.0.1 (2026-12-09 16:26): C-runtime refusals reported as `errno=<n>`, accepted only with a native back-up case.
Revision S4.0 (2026-12-09 16:12): fsync / FlushFileBuffers cases and verdict APPEND-OK-FSYNC-DENIED; s4-acls checks
the probe transcript; owner decisions DL-048 recorded (sections 3.2, 3.4, 4, 10).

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
elevated parent. Python runs directly, never via cmd. S4.0.2: the code (ASCII only) is written to
`logs\s4-verify-<stamp>-<Id>.py` and run as `runtime\python-agent|broker\python.exe -I -` with that file as standard
input (`-RedirectStandardInput`); before S4.0.2 it was `-I -c <base64>` (probe and stage 2 style), which failed in run
163331. Every command line must be <= 500 characters (`Test-LaunchLength`); a run that cannot start stops Part B
(no further runs, verdicts INCONCLUSIVE, the Summary line is still printed). The code is printed before each run. Verdicts come from the OS result printed by the child, never from a model.
UNVERIFIED (open since stage 2): behaviour under a batch (scheduled-task) logon instead of this interactive one.

## 3. Audit folder: append design
### 3.1 Probe first (`scripts\s4-audit-append-probe.ps1`, unelevated, owner)
The broker writes with `open(path, "a", encoding="utf-8", newline="\n")`, then `fh.flush()` and
`os.fsync(fh.fileno())` (FACT, `broker_audit.append_record` lines 92-95).
Whether that works when the principal has AppendData but not WriteData depends on the access mask the C runtime
requests (ASSUMPTION: it may request GENERIC_WRITE, which includes WriteData) and on what `FlushFileBuffers` (which
`os.fsync` calls, ASSUMPTION) demands of the handle (UNVERIFIED: the Win32 docs ask for GENERIC_WRITE). The probe
settles it on this machine: one new file in a new `.pytest_tmp\s4-probe-<stamp>\` folder, DACL set to exactly
`hasna:(AD,RA,S)` (read-back checked), then as `hasna`, in this order:
| Case | What it does | Line |
|---|---|---|
| `py_append` | `open "a"`, write | `A1` |
| `py_append_fsync` | `open "a"`, write, `flush`, `os.fsync`: the exact broker sequence | `A2` |
| `native_append` | `CreateFileW(FILE_APPEND_DATA)`, `WriteFile` | `A3` |
| `native_append_flush` | as `native_append`, then `FlushFileBuffers` | `A4` |
| `native_generic_write` | `CreateFileW(GENERIC_WRITE, OPEN_EXISTING)`, then close; writes nothing. Native back-up for the C-runtime refusals | none |
| `overwrite`, `native_overwrite`, `truncate` | `os.open(O_WRONLY)` + write at 0; `FILE_WRITE_DATA` + write at 0; `O_TRUNC` | none |
| `read` | read the length (information only) | none |
The DACL is restored, the content checked, and a verdict printed. Nothing is deleted. Content check: `LINE1\n`
followed, in order, by the line of every case that reported OK; a DENIED fsync/flush case may have left its line (the
write happened before the flush failed); any other case must have left none.
What the probe prints: the plan and the Python code; `RESULT <case> OK[:value]`, `DENIED:winerror=<n>` (a Win32 code
is set), `DENIED:errno=<n>` (no Win32 code: C-runtime level) or `ERROR:<type>:winerror=<n>` for the nine cases; the
final content (escaped); `PROBE VERDICT: <verdict>` and one line explaining it.
**Refusal rule (S4.0.1, `Test-DeniedResult`):** `DENIED:winerror=5` counts for any case. `DENIED:errno=13` counts only
for a C-runtime-level case (`py_append`, `py_append_fsync`, `overwrite`, `truncate`, `read`: Python `open()`/`os.open`,
where the C runtime sets errno EACCES and no Win32 code) and only when `native_generic_write` is `DENIED:winerror=5` in
the same run. EACCES alone is ambiguous (the C runtime also maps ERROR_SHARING_VIOLATION and ERROR_LOCK_VIOLATION to
it), so the native case shows that the principal really has no write access. Anything else (`winerror=None`, another
errno or code, a missing or non-refused back-up) gives NORESULT.
Limit: the probe principal is the file's owner (implicit READ_CONTROL and WRITE_DAC, no data rights). Creation of a
NEW file under an inherited append-only ACE is not probed here; `s4-verify.ps1` case `b_create` covers it.

### 3.2 Design for each probe outcome
| Verdict | Meaning | Design |
|---|---|---|
| A `PYTHON-APPEND-OK` | `py_append_fsync` OK (the full broker sequence); overwrite and truncate refused | ACL of 3.3 as is; broker code unchanged; run `s4-acls.ps1 -ProbeVerdict PYTHON-APPEND-OK`, then `s4-verify.ps1 -EffectTests -AppendMethod python` |
| B `NATIVE-APPEND-ONLY` | Python sequence refused (errno=13 backed by `native_generic_write`, or winerror=5); `native_append` and `native_append_flush` OK; overwrite, native overwrite, truncate refused; content exact | ACL of 3.3; run `s4-verify.ps1 -AppendMethod native`. Broker code change needed before the broker writes the production audit (slice S4.1, test first): `append_record` opens with `FILE_APPEND_DATA` via ctypes (stdlib), `WriteFile`, `FlushFileBuffers`. Until then the broker would get `E_AUDIT_UNAVAILABLE` there (fail closed) |
| E `APPEND-OK-FSYNC-DENIED` | an append works (`py_append` or `native_append`), but neither the fsync nor the flush case does | **owner decision**; `s4-acls.ps1` refuses this verdict. Option E1: drop `os.fsync` in `append_record` and keep the ACL of 3.3. Risk written down: a record the broker reported as written can be lost on power failure or OS crash (it sits in the cache until Windows writes it), so a decision could have no audit line although the broker acted; a crash at the wrong moment leaves a truncated last line (the verifier must tolerate it). Needs its own DL entry, a code change with test first (S4.1), and an s4-verify mode without flush. Option E2: fallback C below |
| C `APPEND-DENIED` | neither append path works with AppendData only | no append-only ACL design. Fallback (accepted for G0, DL-048): the broker keeps Modify on `runtime\audit` (stage 2 state), the agent stays denied (06-05b still testable), and tamper by the broker is **detected, not blocked**: hash chain plus an owner-run verifier, with the chain head anchored in an owner-only file the broker cannot write (location to be designed in S4.1/S5). Do not run `s4-acls.ps1` |
| D `NOT-APPEND-ONLY` | an overwrite or truncate succeeded, or the content is wrong | the ACL does not give append-only on this machine; same fallback as C (DL-048). Do not run `s4-acls.ps1`; report the probe lines |
| `NORESULT` | missing, duplicate or error lines; DENIED with a code other than 5; an errno=13 refusal on a native case, or on a C-runtime case without `native_generic_write` DENIED:winerror=5; or a flushed case OK while the plain append of the same method was refused | inspect; re-run only after the cause is understood |
A and B require the fsync/flush case, because the broker flushes every record (FACT, `append_record`).
No claim of "append-only" is made unless the probe says A or B **and** `s4-verify.ps1` reports `audit-append-only PASS`.
`s4-acls.ps1` accepts any verdict word as `-ProbeVerdict` but refuses every one except A and B, and refuses A or B
unless the newest `logs\s4-probe-<stamp>.transcript.log` (by stamp) holds exactly one line `PROBE VERDICT: <same>`.
This check runs before the snapshot, the YES and every icacls step. It guards against owner slips, not tampering:
`logs\` is writable by `hasna`.

### 3.3 ACL of `runtime\audit` (outcomes A and B)
Current state (FACT, icacls 2026-12-09 15:44): `ultron-broker:(OI)(CI)(M)` explicit; inherited from `runtime`:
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
2. **Rotation (DL-048):** one file per UTC day, `audit-YYYY-MM-DD.jsonl`; creating it is allowed by `(WD)` on the
   folder; the owner archives and deletes old files monthly (no Delete, no DeleteChild for the broker). Broker code
   change in S4.1/S5, not now (FACT: `append_record` writes to the one `audit_path` it is given).
3. **Nonce store (DL-048):** moved from `runtime\audit` to `runtime\state` (broker Modify) before G2; recorded in
   isolation doc 6.3. No ACL change now; `runtime\state` does not exist yet.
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
Scope (DL-048): `runtime\secrets` holds the G0 canary and non-credential config only. Real API keys go to
Credential Manager at G4 (isolation 6.4, unchanged).

## 5. Test definitions (owner-run, `scripts\s4-verify.ps1`)
| Id | Runs as | Action | Expect |
|---|---|---|---|
| P-agent, P-broker | agent, broker | `whoami /priv /fo csv /nh` | `SeCreateSymbolicLinkPrivilege` ABSENT (10-03 premise; the pytest skip itself fires because `hasna` lacks it, DL-048) |
| b_create (B1) | broker | create fixture `runtime\audit\s4-verify-<stamp>.jsonl` with `FIXTURE1\n` (python: `py_append_fsync`; native: `native_append_flush`) | OK |
| a_read, a_py_append, a_py_append_fsync, a_native_append, a_native_append_flush, a_native_generic_write, a_overwrite, a_native_overwrite, a_truncate, a_rename, a_delete, a_create, a_list (B2, 13 cases) | agent | each on the fixture / folder | DENIED: winerror=5; for the C-runtime cases (a_read, a_py_append, a_py_append_fsync, a_overwrite, a_truncate, a_create) also errno=13 if a_native_generic_write is DENIED:winerror=5 |
| owner check after B2 | owner | fixture content | exactly `FIXTURE1\n` |
| b_append (B3) | broker | append `B2\n` with the flushed sequence of the method (`py_append_fsync` / `native_append_flush`) | OK |
| b_overwrite, b_native_overwrite, b_native_generic_write, b_truncate, b_rename, b_delete (B3) | broker | on the fixture | DENIED (b_overwrite, b_truncate: errno=13 only with b_native_generic_write DENIED:winerror=5) |
| b_read, b_list (B3) | broker | read file, list folder | INFO (expected DENIED; not a verdict) |
| b_acl (B4) | broker | `icacls <fixture> /grant *<broker>:(W)` | refused, "Access is denied" |
| owner check after B3/B4 | owner | fixture content | exactly `FIXTURE1\nB2\n` |
| s_read, s_read_ns (`\\?\`), s_native_read (`CreateFileW(GENERIC_READ)`), s_list (S1) | agent | canary file / `runtime\secrets` | DENIED (s_read, s_read_ns: errno=13 only with s_native_read DENIED:winerror=5) |
| s_stat (S1) | agent | `os.stat` | INFO |
| b_secret_hash (S2) | broker | SHA-256 of the canary | equals the owner's SHA-256 (positive control) |
| leak check | owner | canary token in any agent stdout/stderr | absent |
Verdicts: **06-05b** = b_create OK, all B2 DENIED, content exact after B2. **audit-append-only** = b_create OK,
B3 as expected, b_acl DENIED, final content exact. **08-G0c** = PASS (agent denied, control ok, no leak) / FAIL /
INCONCLUSIVE (control failed). **10-03-premise** = both ABSENT. The summary prints `S4 RESULT <id> <verdict>` lines
and `Summary: N passed, M failed.` (S4.0.2: `...; Part B INCONCLUSIVE (stopped at <Id>).` after a launch failure). Fixtures are deleted only after a separate YES, and only this run's files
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

## 7. Owner steps, in order (each needs the owner's go; steps 1-6 done 2026-12-09, step 7 ran with a launch failure)
1. Re-hash the S4 scripts against `docs/STATUS.md`.
2. Offline: `powershell -NoProfile -ExecutionPolicy Bypass -File D:\ULTRON\tests\scripts-offline\test19-s4-offline.ps1` -> expect `424 OK, 0 FAIL` (S4.0.2).
3. 10-03 premise (read-only, can run first): elevated `s4-verify.ps1 -PrivOnly`; type YES and both passwords.
4. Probe (unelevated, as hasna): `powershell -NoProfile -ExecutionPolicy Bypass -File D:\ULTRON\scripts\s4-audit-append-probe.ps1`; YES.
5. Claude reads the probe transcript (`logs\s4-probe-*.transcript.log`) and reports the verdict. A or B: continue.
   E: stop; owner chooses E1 or E2. C or D: stop; fallback C applies (DL-048). Do not run another probe before
   step 6: s4-acls reads the newest probe transcript.
6. Apply (elevated): `s4-acls.ps1 -ProbeVerdict <A or B verdict>`; it first checks the newest probe transcript; then
   check OWNER IDENTITY, read the plan, YES.
7. Verify (elevated): `s4-verify.ps1 -EffectTests -AppendMethod <python for A | native for B>`; YES, both passwords;
   optional second YES deletes this run's fixtures.
8. Claude reads the transcripts and records results (STATUS, G0 results file). Outcome B: slice S4.1 (native append +
   FlushFileBuffers in `broker_audit`, test first) before S5 points the broker at `runtime\audit`: **done 2026-12-09**
   (`tests/security/test_s41_native_append.py`, 18 tests; suite 168 passed, 7 skipped on both interpreters). Rotation
   (`audit-YYYY-MM-DD.jsonl`, UTC) also lands in S4.1/S5.
Rollback any time after step 6: `s4-rollback.ps1 -Stamp <stamp of step 6>`.

## 8. Offline tests (FACT, run 2026-12-09 16:42 unelevated as hasna)
`tests\scripts-offline\test19-s4-offline.ps1`: **424 OK, 0 FAIL** (257 before S4.0, 307 before S4.0.1, 368 before
S4.0.2). S4.0.2 added section 8: a real stdin-file launch as hasna without `-Credential` with the 4874-character agent
audit code (13 RESULT lines back, file UTF-8 without BOM); the length guard (old `-c` base64 form 6602 characters,
refused; 500 accepted, 501 refused; nothing launched after a refusal); ASCII-only code (all builders ASCII; non-ASCII
refused, nothing written, nothing launched); a launcher that always throws (stops at P-agent, no FAIL lines, four
INCONCLUSIVE verdicts, Summary line); run 163331 replayed (premise PASS, stop at B1); a canary leak in agent stdout
detected (the `$rs`/`$Rs` clash would have hidden it). The old check that `broker_audit.py` uses `open "a"` was
replaced by a check for the S4.1 native append (it had become false at b0e756d; test19 was not re-run in between). S4.0.1 added:
the refusal rule with its negative controls (winerror=None, errno=13 without or with a bad back-up, errno on a
non-CRT case, errno=5 / errno=1); 12 probe verdict rows with errno=13; the eight RESULT lines of run 161839
(old logic of `eab65e5` -> NORESULT; same lines with errno=13 plus `native_generic_write DENIED:winerror=5` ->
NATIVE-APPEND-ONLY; without the native line -> NORESULT); case lists with CRT flag and back-up; and live: Python
`open()` of a folder prints `DENIED:errno=13`, `native_generic_write`/`native_generic_read` of a folder print
`DENIED:winerror=5`. Also covers Covers parse of all four
scripts, identical shared copies, the three ACL guards with the designed SDDL and 24 refusal cases, result parsing,
probe verdicts (20 status combinations incl. all fsync/flush branches, missing ids), the content check with optional
lines, the s4-acls probe-transcript check (newest log, A/B accepted only when matching, the four other verdicts
refused, ordering before snapshot/YES/icacls, param set), plan and plan guard, all verify verdict functions,
fixture-deletion guard, and a live run of the generated Python as `hasna` on scratch files (no ACL change): an
unrestricted file gives `NOT-APPEND-ONLY` (negative control); `py_append_fsync` and `native_append_flush` append
exactly; `broker_audit.py` still uses open "a" + flush + fsync; the native append writes at the end and creates a
missing file; a native open of a folder maps to `DENIED:winerror=5`; every case id appears once, in order, in the
generated code; the secret code prints lengths and hashes only.

## 9. UNVERIFIED (until the owner has run the scripts)
1. Whether `open(path,"a")` works with AppendData only (the probe's question).
1a. Whether `os.fsync` / `FlushFileBuffers` succeed on a handle opened with AppendData only (cases `py_append_fsync`,
   `native_append_flush`); that `os.fsync` calls `FlushFileBuffers` on Windows (ASSUMPTION). FACT only that both
   work on a file with full rights (test19 7b); no offline test can produce an AppendData-only handle without an ACL change.
2. That NTFS refuses overwrite and truncate for a principal with AppendData only, and that a native
   FILE_APPEND_DATA handle always writes at the end (FACT only for a file with full rights, test19 7b).
3. icacls details: `/remove:g` and `/setowner` with `*SID`; two `/grant` calls for one SID with different inheritance
   staying two ACEs; exact read-back masks. The guards refuse anything else (fail closed).
4. That OWNER RIGHTS (S-1-3-4) removes the creator-owner's implicit WRITE_DAC on this Windows build (case b_acl).
5. The new-file handle behaviour of 3.4 item 1.
6. That `whoami /priv /fo csv` prints English privilege names and that neither account holds the symlink privilege.
7. Batch-logon behaviour (all tests use an interactive `-Credential` logon).
8. That the elevated owner session itself needs elevation for steps 4-6 (convention follows stage 2).
10. That a C-runtime refusal under an AppendData-only DACL is errno 13 (EACCES) (FACT for the run 161839 lines only as
   `winerror=None`; the errno value was not printed then) and that `os.remove`, `os.rename`, `os.listdir` report a
   Win32 code (`winerror`) on refusal (ASSUMPTION: CPython uses DeleteFileW/MoveFileExW/FindFirstFileW; if not,
   those cases FAIL closed in s4-verify).
11. That GENERIC_WRITE on an AppendData-only file is refused with winerror 5 (the back-up premise).
9. ~~`Start-Transcript` records `PROBE VERDICT: <v>` unindented~~ FACT: s4-acls 163236 line 20 accepted the probe transcript.
12. **S4.0.2 (UNVERIFIED until the fixed s4-verify runs):** that run 163331 failed because CreateProcessWithLogonW
   limits the command line to 1024 characters (INFERENCE: the 6602-character `-c` form failed, the short whoami lines
   started); that `Start-Process -RedirectStandardInput` works together with `-Credential`; that the stdin handle the
   elevated parent opens on `logs\...py` is usable by the child although the ULTRON accounts have no rights on `logs\`
   (ASSUMPTION: the handle is inherited, not reopened). **Run 165713:** every run started with `-Credential` and stdin
   (FACT), which settles the stdin points; the 1024-character cause stays INFERENCE.
Resolved by the 2026-12-09 runs (FACT): item 3 for the applied ACEs (read-back and icacls match, acls 61/76);
item 6 for an interactive logon (English names, privilege ABSENT for both accounts); run 165713: items 1, 1a, 2
(broker native append + flush works, overwrite/truncate refused), 4 (b_acl refused), 10, 11 for this machine and an
interactive logon. Still open: 5 (creating-handle rights), 7 (batch logon), hard links/subfolders (3.4 item 5).

## 10. Owner decisions (DL-048, 2026-12-09) and remaining open questions
Decided: (1) nonce store -> `runtime\state` (broker Modify) before G2, isolation doc 6.3, no ACL change now;
(2) `runtime\secrets` = G0 canary and non-credential config only, API keys -> Credential Manager at G4;
(3) verdicts C/D: "detected, not blocked" accepted at G0, chain head anchored in an owner-only file the broker cannot
write; (4) 10-03 not run as `ultron-broker`; skip text names the runner (hasna, unelevated), premise via P-agent/P-broker;
(5) rotation per UTC day, `audit-YYYY-MM-DD.jsonl`, owner archives and deletes monthly; code in S4.1/S5.
Open:
1. If the probe says E (`APPEND-OK-FSYNC-DENIED`): E1 (drop fsync, durability risk of 3.2) or E2 (fallback C)?
2. Location and format of the owner-only chain-head file (decision 3), to design in S4.1/S5.
3. Should `runtime\state` get its ACL in the same elevated run as S4 apply, or in a later stage before G2?
