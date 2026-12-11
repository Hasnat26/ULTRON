# Stage 4 kill switch: design v1 (2026-12-11, architect agent output, condensed; NOT yet reviewed by the owner)
Offline slice only: nothing here has been run elevated. Labels FACT / ASSUMPTION / UNVERIFIED. Source: isolation-options 6.5-6.7, SEC-05, broker.py `_killed`.

## 1. kill.ps1 (D:\ULTRON\scripts\kill.ps1, runs elevated as hasna via task `ULTRON\KillSwitch`)
Non-interactive: no prompt, no transcript, no git/hash check, no Add-Type, no pipe, no Python. Every step runs even if an earlier one failed; exit non-zero if any failed.
0. Harden first: `$PSModuleAutoLoadingPreference='None'`; Import-Module Management, Utility, NetSecurity by absolute path (hasna's user module folder must not shadow cmdlets in an elevated run; ASSUMPTION: autoload follows PSModulePath order); stopwatch; EnterDebugMode attempt (failure logged, ignored).
1. Write `runtime\kill\KILL` (append a UTC line; existing file or folder = "present", not an error; never create `runtime\kill`; never delete KILL). First, because the broker denies every new call with E_KILLED within one request even if the process stop fails (FACT: broker.py `_killed`, absent = running, anything else = killed).
2. Stop processes: target = process owner equals exactly `<COMPUTERNAME>\ultron-agent` or `\ultron-broker` (case-insensitive). The account is the only selector (never image name: python.exe belongs to hasna, Claude, pytest too). Null/empty owner, hasna, SYSTEM, lookalikes, other machines are never touched. Re-enumerate in rounds until none or 4.0 s; survivors = FAIL.
3. Firewall: enable `ULTRON kill: block broker outbound` if it exists (FACT: it was never created); require `ULTRON-S3-broker-block-out` Enabled and Block, else FAIL; enable nothing else. After step 2 (NetSecurity calls are slow, ASSUMPTION).
4. (built as step 1b, BEFORE the process stop, per verifier 2026-12-11: nothing may restart a killed process) Disable tasks `ULTRON\Broker` and `ULTRON\Engine` if they exist (`C:\Windows\System32\schtasks.exe /change /disable`), so nothing restarts the processes. (Owner decision iii.)
5. Log `D:\ULTRON\logs\kill-<stamp>.log`; a log failure sets the exit code but never undoes an action (departure from "fail closed if audit fails": killing is the safe direction; owner decision iv).
Idempotent: 2nd run = flag present, 0 targets.

## 2. ACL and scripts
- `scripts\`: FACT today `hasna F`, Administrators F, SYSTEM F, `ultron-agent (N)` inherited; no ACE for the broker, Users or Authenticated Users (icacls read 2026-12-11). Target SDDL `D:PAI(A;OICI;FA;;;<hasna>)(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)`; `stage4-kill-apply.ps1` saves the ACL (`icacls /save /t /c` into `backups\`), `/inheritance:r /grant:r *SID`, `/reset /t /c` on children, reads back and compares with `Test-KillAclSddl`.
- FACT: nothing runs as agent/broker from `scripts\` (all -Credential launches use `runtime\python-*` with stdin files in `logs\`).
- `runtime\kill`: FACT today inherits the protected D:\ULTRON ACL plus an explicit broker `(OI)(CI)R`; agent denied by the stage 2 deny and no grant. This slice only READS it (verify); changing it is not part of the offline slice (risk: ACL churn on `runtime\`).
- Task creation is a separate owner-run script (`stage4-kill-task.ps1`) after the ACL verifies: generated XML, `schtasks /create /xml`, no trigger, RunLevel HighestAvailable, LogonType InteractiveToken, UserId = hasna SID, ExecutionTimeLimit PT1M, action `powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File D:\ULTRON\scripts\kill.ps1` (absolute paths). Replaces the `/sc once /st 00:00` form in isolation-options 6.7.
- Rollback `stage4-kill-rollback.ps1`: `icacls /restore` of the saved ACL, delete the task if it exists; never deletes kill.ps1 or KILL.

## 3. Tests 05-ACL-1..5
| Case | Offline (test23) | Owner-run |
|---|---|---|
| 05-ACL-1 agent/broker write, append, replace, rename, delete kill.ps1, ADS | SDDL checker rejects any agent/broker ACE | winerror 5 for every op, SHA-256 unchanged. **NOT BUILT in this slice** (needs -Credential launches) |
| 05-ACL-2 create/rename/delete in scripts\ | SDDL checker | same, **NOT BUILT** |
| 05-ACL-3 WRITE_DAC / WRITE_OWNER | SDDL checker | same, **NOT BUILT** |
| 05-ACL-4 task modify/delete/run by agent/broker | task XML builder/checker | **NOT BUILT**; verify here reads back the task SD and the task XML and compares |
| 05-ACL-5 kill end to end (flag, processes gone <= 5 s timed outside, decoy hasna python alive, firewall plan, restarted broker E_KILLED, 3 runs) | Select-KillTargets, Write-KillFlag, Get-FirewallPlan | **NOT BUILT** (needs a real broker launch; later slice) |
`stage4-kill-verify.ps1` in this slice = Part A, no passwords: ACL read-back of `scripts\` (exact SDDL), kill.ps1 SHA-256, parent checks (D:\ULTRON grants agent/broker no DELETE/DELETE_CHILD; agent/broker explicit denies on D:\ still exist), `runtime\kill` read-only report, task XML read-back if the task exists.

## 4. Risks and owner decisions
- **Elevation path (FACT by design):** kill.ps1 runs elevated and hasna has F on it; any unelevated hasna process (Claude tools, pip) can edit it and get admin at the next kill. Agent/broker cannot (the defended boundary). Real fix = a copy in an admin-only path outside the repo (needs owner approval, CLAUDE.md). Decision (i): accept as residual for G3 or approve a deploy path.
- **DECIDED, DL-053 (2026-12-11):** (i) accepted until G3, kill.ps1 hash pinned in verify, admin-only copy is a pre-G3 item; (ii) agent/broker cannot read or run the task (task SD set by stage4-kill-task.ps1, read back by verify; real Windows read-back UNVERIFIED); (iii) yes; (iv) exit code only, Write-Host is invisible without a console; (v) from the trigger.
- (old text) (ii) Agent/broker must not be able to run the task (recommended: no); UNVERIFIED how Task Scheduler ACLs behave. (iii) kill.ps1 disables the Broker/Engine tasks (recommended yes). (iv) log failure = exit code only. (v) 5 s target counts from the trigger, measured outside the script.
- UNVERIFIED: Stop-Process on the (unhardened) agent without SeDebugPrivilege; `Get-Process -IncludeUserName` speed; batch logon. PID reuse between enumerate and stop is an accepted tiny race.
- SEC-05 conditions (b) running call, (c) pending approval, (d) tool loop wait for G3; (a) idle and (e) hung broker are testable earlier.

## 5. Verifier 2026-12-11 (PASS with gaps) and fixes
Fixed: Management/Utility modules imported by path; empty owner enumeration now reports an error (`Test-OwnerResolution`); owner of scripts\ and children checked; icacls /save file format validated before and in rollback; verify reuses `Test-KillTaskXml`; tasks disabled before the stop; stamp in failure messages; EnterDebugMode failure no longer forces exit 1. Open: icacls /save-/restore pairing UNVERIFIED until the owner run; apply drops the inherited agent deny on scripts\ (agent then has no ACE: still no access, less defence in depth); verify exit 0 is Part A only.
