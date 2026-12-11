# Stage 4 owner guide (kill switch), 2026-12-11

Read this first. You run each step yourself, ONE at a time, from a normal (not admin) PowerShell prompt. Claude never clicks UAC and never sees a password (none is needed in Stage 4).
**STOP RULE: if any step shows anything different from "Expect", or says FAIL / STOPPED / an error, STOP. Do not retry, do not fix anything by hand. Copy the transcript file name and tell Claude.**
Every elevated step opens a new admin window (UAC: click Yes) and writes a transcript to `D:\ULTRON\logs\`. The window stays open (`-NoExit`); read the last lines, then close it.
Decisions already taken (DL-053): kill.ps1 is editable by unelevated `hasna` for now (hash is pinned instead; an admin-only copy is mandatory before G3); the ULTRON accounts cannot read or run the task; kill.ps1 disables the Broker/Engine tasks first.
Nothing here starts a broker, the engine, or kill.ps1 itself. Stage 4 is NOT proven by these steps (05-ACL-1..5 are not built yet).

**STATUS 2026-12-11 (late): PART A (steps 2-5) is DONE. PART B (steps 7-10, new) proves what the ULTRON accounts CANNOT do (05-ACL-1..4) and the real kill (05-ACL-5, 05-G0c). Nothing in part B has been run yet.** Because kill.ps1 and the checkers changed after part A (DL-054), step 7 re-runs the read-only verify first.

**Older status (part A):** steps 2, 3 and 4 are DONE. Only step 5 is left.** Step 2 (apply): `S4 KILL APPLY RESULT: PASS`, stamp **20261211-112625**. Step 4: the task `ULTRON\KillSwitch` EXISTS (created at 11:42, not run); its script reported a false FAIL because Task Scheduler added a second READ ACE for `hasna` (not for ultron-agent or ultron-broker, which are absent: that is the real requirement). The checker is fixed and, run read-only against the real task, says OK. **Do NOT run rollback** (it would also undo the scripts\ lock) and **do not run step 4 again** (if you do it only re-checks, it never recreates the task). **Next: run step 5** (the fixed verify script). Steps 0-4 below are kept for reference.

**Note:** a first run of step 2 (stamp 20261211-112035) stopped safely at its backup-format check and changed nothing: the check misread icacls' UTF-16 file. That is fixed and tested with a real icacls save. The orphan backup `backups\stage4-20261211-112035-scripts.acl` is harmless; just run step 2 again (it makes a new stamp; use the NEW stamp for any rollback).

## Step 0: tree is clean
```powershell
git -C D:\ULTRON status --short
```
Expect: no output at all. (If files are listed, stop and tell Claude.)

## Step 1: offline tests still green (no admin)
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File D:\ULTRON\tests\scripts-offline\test23-s4kill-offline.ps1 | Select-Object -Last 2
```
Expect: last line `test23: 181 OK, 0 FAIL`.

## Step 2: apply the scripts\ lock (admin window)
```powershell
Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-NoExit','-File','D:\ULTRON\scripts\stage4-kill-apply.ps1'
```
Expect: it prints the current kill.ps1 SHA-256, then asks `Type YES (capitals) to apply`. Type `YES`.
Expect at the end: `S4 KILL APPLY RESULT: PASS (stamp yyyyMMdd-HHmmss)`. WRITE DOWN THE STAMP (it is also in the transcript name `stage4-kill-apply-<stamp>.transcript.log`).
Also expect two CHECK lines saying `True`. If you see `FAIL`, `STOPPED` or anything red: STOP. Rollback is only run if Claude says so: step R below.

## Step 3: read-only verify (admin window)
```powershell
Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-NoExit','-File','D:\ULTRON\scripts\stage4-kill-verify.ps1'
```
Type `YES` when asked. (Step 3 is run twice in this guide: now, and again in step 5.) Expect lines `S4 RESULT ... PASS` for: v1-scripts-acl, v2-children-acl, v2-kill-sha256, v3-no-delete-D:\ULTRON, v3-no-delete-D:\, v3-deny-agent, v3-deny-broker, v4-kill-agent, v4-kill-broker; `INFO` for v4-kill-dacl, v5-task (task does not exist yet) and five lines `05-ACL-n ... NOT RUN`.
Expect the end: `Summary: 9 passed, 0 failed, 7 info.` (exactly these counts before the task exists; `0 failed` is the important part) and the warning `THIS IS NOT THE STAGE 4 PASS`.
If the last line says `INCOMPLETE`, the run stopped early: STOP. Any `FAIL` line: STOP (especially `v2-kill-sha256` = kill.ps1 changed since it was pinned: do NOT create the task).

## Step 4: create the on-demand task (admin window; it does NOT run it)
Only if step 3 had 0 failed.
```powershell
Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-NoExit','-File','D:\ULTRON\scripts\stage4-kill-task.ps1'
```
Expect: it prints the task XML, asks `Type YES (capitals) to create the task ULTRON\KillSwitch (it will NOT be run)`. Type `YES`.
(Step 4 is already DONE; this text is for reference.) Expect at the end: `CHECK:  task read-back matches: True (exact)`, a `CHECK:  task SD ...` line that is True (Windows may list an extra read ACE for hasna: that is fine) and `S4 KILL TASK RESULT: PASS (created, not run)`. If you ever run step 4 again with the task present, it only prints `check result: True (...)` and `S4 KILL TASK RESULT: PASS (task already existed; read-only check; not recreated)`.
UNVERIFIED until now: the security-descriptor text Windows returns (a false FAIL is possible; it cannot be a false PASS). If the SD line says False, or the script stops after creating the task (error before the SD check), the task EXISTS with the default security: STOP and tell Claude; do not run the task. WARNING: step R restores the old scripts\ ACL as well as deleting the task (there is no task-only removal script), so it undoes step 2; Claude will tell you whether to use it.

## Step 5: verify again with the task present (admin window) <- DO THIS NEXT
Repeat step 3's command. Expect additionally `S4 RESULT v5-task PASS` and `S4 RESULT v5-task-sd PASS`, and `Summary: 11 passed, 0 failed, 6 info.`

## Step 6: report
Tell Claude: the stamp from step 2 and "steps 2-5 passed" (or the first failing step). Claude then reads the transcripts `stage4-kill-apply-*`, `stage4-kill-verify-*`, `stage4-kill-task-*` and records the result. **Do not run `kill.ps1` or the task by hand**; that comes with the 05-ACL-5 end-to-end test, which Claude must build first.

**UPDATE (after the first step 10 run, DL-059):** the kill missed the hardened broker; `kill.ps1` was fixed (new hash `797B318C...E7069C9`). Re-run order: step 7 (verify, the pin changed; the task itself is unaffected), then step 10 again. Step 8 passed with the old kill.ps1 hash; it only tests ACLs, which did not change, so it does not need a re-run unless Claude asks.

# PART B: G0 closing proofs (new 2026-12-11; DL-054)
General: one step at a time, always from a normal (not admin) PowerShell prompt; each opens an admin window (UAC: Yes) and writes a transcript to `D:\ULTRON\logs\`. You type YES and the two passwords (ultron-agent, ultron-broker) yourself; Claude never sees them. **STOP RULE: any FAIL, INCONCLUSIVE, STOPPED, INCOMPLETE or anything unexpected: stop, do not retry, do not fix by hand, do not loosen anything; copy the transcript name and tell Claude.** Never run `kill.ps1` or the task by hand outside step 10.

## Step 7: tree clean, tests, then re-run the read-only verify (admin window)
```powershell
git -C D:\ULTRON status --short
```
Expect: no output.
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File D:\ULTRON\tests\scripts-offline\test25-s4e2e-offline.ps1 | Select-Object -Last 1
```
Expect: `test25: 103 OK, 0 FAIL` (test23 `196 OK`, test24 `124 OK`).
```powershell
Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-NoExit','-File','D:\ULTRON\scripts\stage4-kill-verify.ps1'
```
Type `YES`. Expect `S4 RESULT v2-kill-sha256 PASS` (kill.ps1 hash `797B318C...E7069C9`), `v5-task-sd PASS`, **new** `v5-task-owner PASS`, and `Summary: 12 passed, 0 failed, 6 info.` (was 11). If `v5-task-owner` or `v5-task-sd` FAIL, STOP (UNVERIFIED how Windows returns the owner with flag 5).

## Step 8: 05-ACL-1..4 probes as ultron-agent and ultron-broker (admin window, passwords)
```powershell
Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-NoExit','-File','D:\ULTRON\scripts\s4-acl-probe-verify.ps1'
```
It checks the preflight, prints what it will do, you type `YES`, then the two passwords. It creates the flag `runtime\kill\KILL` (harmless, no broker is running) and removes it again at the end. The probes only OPEN things with the right under test and close them (nothing is written); the task probes call `schtasks.exe` as each account (/run is last). **Disclosure:** if a task permission were wrong, those real calls could disable or delete `ULTRON\KillSwitch` or even RUN the real kill (stop all ULTRON-account processes, disable tasks Broker/Engine); the script reports that as a FAIL, but it removes its own flag at the end, so check `logs\kill-*.log` timestamps and `schtasks /query /tn ULTRON\KillSwitch` if any FAIL appears. The preflight also refuses a read-only kill.ps1 (it would fake a denial).
Expect at the end: `S4 ACL PROBE VERDICT: PASS`, `S4 RESULT inv-state-unchanged PASS`, and `Summary: 79 passed, 0 failed, 0 info, 0 inconclusive.` (39 lines per account + 1). Transcript: `logs\s4acl-<stamp>.transcript.log`.
If a line is FAIL: that account HAS the right: write-capable tools stay disabled (CLAUDE.md); tell Claude. If `inv-state-unchanged` FAIL: something changed: the transcript lists the key; do not touch anything, tell Claude (a task XML copy was saved to `logs\s4acl-<stamp>-task.xml`; if the task is ever gone, `stage4-kill-task.ps1` recreates it).

## Step 9: look at the result with Claude
Tell Claude the transcript name. Claude reads it (Read tool), cross-checks your pasted last lines, and records it. Do not continue to step 10 before Claude says the step 8 result is understood (a FAIL in step 8 changes what step 10 means).

## Step 10: the real kill end-to-end (admin window, passwords) - 05-ACL-5 and 05-G0c
```powershell
Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-NoExit','-File','D:\ULTRON\scripts\s4-kill-e2e.ps1','-Mode','Task'
```
Preflight needs: git clean, no KILL flag, no broker running, task present. Type `YES`, then the two passwords. It starts the real broker, an idle ultron-agent python, a decoy python owned by you, and a hung client; then it runs the real task (`schtasks /run /tn ULTRON\KillSwitch`) and measures from that moment. kill.ps1 creates the KILL flag, disables the tasks `ULTRON\Broker` / `ULTRON\Engine` if they exist, stops all processes of the two accounts, checks the firewall rule, writes `logs\kill-<stamp>.log`.
Expect at the end: `S4 KILL E2E VERDICT: PASS` and `Summary: 11 passed, 0 failed, 2 info, 0 inconclusive.` (the 2 info = the tasks Broker/Engine do not exist), with `05-ACL-5-broker-gone`, `05-G0c-inflight-ended`, `05-G0c-within-5s` PASS and times well under 5000 ms.
At the end it shows the KILL flag content and asks `Type YES (capitals) to DELETE ...KILL` ONLY if the flag passed its check. Read the flag lines first: they must be `killed <date>` lines (a `LOG WRITE FAILED` line would mean the log could not be written: tell Claude). Type YES to remove it. If it does not ask, it prints the exact removal command; do not run it before Claude has seen the transcript.
Optional repeats (up to 3 runs in total, each needs the flag removed first): once with `'-Mode','Direct'` (runs kill.ps1 directly), once more with `Task`.
If `05-ACL-5-broker-gone` or `05-G0c-within-5s` is over 5000 ms: STOP, do NOT raise the limit; tell Claude (a late kill is a real finding). If the broker is still running afterwards: run `powershell -NoProfile -ExecutionPolicy Bypass -File D:\ULTRON\scripts\s5-ipc-owner-kill.ps1` from an unelevated prompt. If `05-ACL-5-decoy-alive` FAILS: critical selector bug, tell Claude at once.
Side effects to know: PERMANENT audit records (append-only); if tasks Broker/Engine existed they stay disabled until you run the printed `schtasks /change /tn ... /enable`.

## Step 11: report
Tell Claude: the transcript names of steps 7, 8 and 10 and the last 3 lines of each. Claude cross-checks them against the files in `logs\`, writes the result record and updates STATUS. **Claude does not sign G0; you do.**

## Step R: rollback (only if Claude says so; admin window)
Replace `<stamp>` with the step 2 stamp.
```powershell
Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-NoExit','-File','D:\ULTRON\scripts\stage4-kill-rollback.ps1','-Stamp','<stamp>'
```
Type `YES`. Expect `S4 KILL ROLLBACK RESULT: PASS`. It restores the saved scripts\ ACL and deletes only the task `ULTRON\KillSwitch`; it never deletes kill.ps1 or the KILL flag.
