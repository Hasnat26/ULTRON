# S5 state folder, anchor and real-chain proof: owner guide (2026-12-11; plan `docs/architecture/s5-state-acl-plan-v1.md`; DL-061/062/063)

Goal: make SEC-06 provable. Create `runtime\state` with the planned ACL, then prove on this machine that a REAL production broker start records `"audit_chain":"on"`, the verifier PASSes with an anchor kept in `logs\`, and neither `ultron-agent` nor `ultron-broker` can touch the anchor. **Status: the three scripts are built and offline-tested only. NOTHING of this has been run by you yet. SEC-06 stays OPEN until step S4 passes AND Claude has read the transcript.**

General rules (same as the stage 4 guide): one step at a time, always from a normal (not admin) PowerShell prompt; each admin step opens an admin window (UAC: Yes) and writes a transcript to `D:\ULTRON\logs\`. You type `YES` (capitals) and, in step S4 only, the two passwords (ultron-agent, ultron-broker) yourself; Claude never sees them. **STOP RULE: any FAIL, INCONCLUSIVE, STOPPED, INCOMPLETE or anything unexpected: stop, do not retry, do not fix by hand, do not loosen an ACL, do not edit a script; paste the last lines and the transcript name to Claude.**

## Step S1: tree clean and offline tests (normal prompt)
```powershell
git -C D:\ULTRON status --short
```
Expect: no output.
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File D:\ULTRON\tests\scripts-offline\test26-s5-state-offline.ps1 | Select-Object -Last 1
```
Expect: `test26: 282 OK, 0 FAIL` (the count may differ by a few if Claude added tests later; 0 FAIL is what matters).

## Step S2: create runtime\state and set its ACL (admin window, no password)
```powershell
Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-NoExit','-File','D:\ULTRON\scripts\s5-state-apply.ps1'
```
It checks the preflight (elevated, you are hasna, both accounts exist, `runtime` exists, `runtime\state` does NOT exist yet), prints the folder and the exact SDDL, you type `YES`. It creates the empty folder, sets a protected ACL (deny ultron-agent; full control for hasna, Administrators, SYSTEM; Modify for ultron-broker without WRITE_DAC/WRITE_OWNER/DELETE_CHILD; OWNER RIGHTS Modify inherit-only), reads the ACL and the owner back and checks them against the exact expectation. It changes nothing else.
Expect at the end: `CHECK:  ACL check: True (exact); owner check: True (...)` and `S5 STATE APPLY RESULT: PASS ...`. Transcript: `logs\s5state-apply-<stamp>.transcript.log`.
If it says `STOPPED: ... already exists`: nothing was changed; tell Claude. If it says `S5 STATE APPLY RESULT: FAIL`: the folder is empty; run step R, then tell Claude.

## Step S3: look at the result with Claude
Tell Claude the transcript name and paste the `read-back DACL`, `read-back owner` and result lines. Claude reads the transcript. **Do not continue to S4 before Claude says S2 is understood.**

## Step S4: the real proof (admin window, passwords)
```powershell
Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-NoExit','-File','D:\ULTRON\scripts\s5-state-verify.ps1'
```
Preflight needs: git clean, `runtime\state` exists, `broker-sids.txt` present, no KILL flag, no `ultron-broker` pipe, no broker python running, `.venv` present. Then **phase A** (read-only, before any YES): the ACL and owner of `runtime\state`, the ACL and owner of `logs\` (default-deny allowlist: only hasna, Administrators, SYSTEM and CREATOR OWNER may have allow rights; an allow for Users, Authenticated Users, Everyone, Interactive, Batch, Service, the broker or the agent is a FAIL), and that `runtime\state` holds only chain files. **If phase A has any FAIL or INCONCLUSIVE, nothing is started and the run ends `INCOMPLETE (stopped at A ...)`: that is a real finding (for example `logs\` is writable by Users). Do not change the ACL of `logs\` yourself; tell Claude.**
If A passes it lists what it will do; you type `YES`, then the two passwords. It then:
1. **Phase B:** starts ONE real production broker as ultron-broker (the same bootstrap as the kill e2e), checks the READY line, that stderr has no `audit chain OFF`, that the `broker_start` record of that pid in the newest `runtime\audit\audit-*.jsonl` says `"audit_chain":"on"` and carries `chain` and `hash`, that `runtime\state\audit-chain.json` is owned by the broker SID and equals that record; stops only that pid; then runs the verifier (`.venv` python, as you) with `--update-anchor` (expect `ANCHOR_UPDATED` and `RESULT PASS`) and once more without the flag (`RESULT PASS`).
2. **Phase C:** probes as ultron-agent and ultron-broker (desired-access opens; only `winerror 5` counts as a pass). Agent: everything in `runtime\state` and on the chain file DENIED. Broker: creates, writes, `os.replace`s and locks its own `probe-<nonce>` files in `runtime\state` (ALLOWED; the broker deletes them again at the end), WRITE_DAC on its own file and on the folder DENIED. Both accounts against the anchor and `logs\`: open for read+write, append, delete, write-attributes, WRITE_DAC, WRITE_OWNER, add file, delete child, create file: all DENIED. Two probes create a file with delete-on-close (self-undoing; a FAIL if they succeed). Owner-side before/after: `runtime\state` listing and ACL, chain file SHA-256, anchor SHA-256 and ACL, `logs\` ACL must be identical.
3. **Phase D:** the verifier once more: `RESULT PASS`.
Expect at the end: `S5 STATE VERDICT: PASS ...` and, **first run** `Summary: 63 passed, 0 failed, 1 info, 0 inconclusive.` (the 1 info is `S5-A-anchor-sddl`: the anchor does not exist yet). A repeat run (anchor exists) gives `Summary: 64 passed, 0 failed, 0 info, 0 inconclusive.` Then the transcript SHA-256 line. Transcript: `logs\s5state-<stamp>.transcript.log`.
Side effects to know: ONE permanent audit record (`broker_start`, `runtime\audit` is append-only); the broker creates `runtime\state\audit-chain.json` (+ `.lock`); the verifier creates `logs\audit-anchor.json` (keep it; it is the owner-kept anchor, and keep the transcript with its SHA-256); probe files `logs\s5state-*`. **The script deletes nothing** (not an audit, state or anchor file). Running it again later starts one more broker and adds one more audit record; that is expected.
If a `S5-C-agent-*` or anchor line is FAIL: that account HAS the right: write-capable tools stay disabled (CLAUDE.md); tell Claude. If `S5-C-inv-unchanged` is FAIL: something changed; the transcript lists the key; touch nothing, tell Claude. If `S5-B-*` fails, the probes are skipped on purpose.
Known limit (FACT, DL-061): a keyless chain cannot detect an owner/admin who rewrites audit, state and anchor together, nor the broker appending valid records; detection is only below an anchor you keep elsewhere.
UNVERIFIED until you run it: the real `logs\` ACL, whether `msvcrt.locking` works for the broker account in `runtime\state`, the owner SID of a file the broker creates, whether a killed broker leaves `RESTART_FORK`.

## Step S5: report
Tell Claude: the transcript names of steps S2 and S4 and the last 3 lines of each (the result line, the `Summary:` line and the transcript hash line). Claude cross-checks them against the files in `logs\`, records the result (DL entry, STATUS). **Claude does not sign G0 or SEC-06; you do.**

## Step R: rollback (only if Claude says so; admin window)
```powershell
Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-NoExit','-File','D:\ULTRON\scripts\s5-state-rollback.ps1'
```
It removes `runtime\state` ONLY while it is completely empty (non-recursive). It refuses when the folder holds anything, in particular any chain file: removing those would reset the chain (the verifier then reports CHAIN_RESET or UNCHAINED), so that is an owner decision with a new DL entry, never a script step. After a rollback the next broker start runs unchained and says so (DL-062). It never touches the audit or the anchor.
Expect: `S5 STATE ROLLBACK RESULT: PASS`.
