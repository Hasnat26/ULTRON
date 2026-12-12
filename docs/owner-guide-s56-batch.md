# Owner guide: S5.6 batch-logon proof (you run it; Claude never does)

Status: written 2026-12-11, NOT RUN. Design: `docs/architecture/broker-s56-batch-design-v1.md`. Nothing below is a result until you have run it and Claude has read the transcript.
You need: the ultron-agent and ultron-broker passwords only if verify asks (it does, for the probes); with the default `S4U` apply asks for none.

## Before you start
1. Everything committed (`git status` clean): apply and verify refuse a dirty tree.
2. `runtime\state` exists (`s5-state-apply.ps1` done), the SID file exists (`s5-sidfile.ps1` done), the task folder `\ULTRON` exists (KillSwitch task made by `stage4-kill-task.ps1`).
3. No `runtime\kill\KILL`, no broker running, pipe `\\.\pipe\ultron-broker` absent.
4. Optional: note the SHA-256 lines the scripts print against the files.

## Run order (each from an unelevated prompt; the script opens its own elevated window)
```powershell
Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-NoExit','-File','D:\ULTRON\scripts\s56-batch-apply.ps1'
```
Read the XML it prints, type `YES`. Expect `S56 APPLY RESULT: PASS (created, not run; logon type S4U)`. The task is created but not started.

```powershell
Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-NoExit','-File','D:\ULTRON\scripts\s56-batch-verify.ps1'
```
Type `YES`, then the two passwords when prompted (not stored by the scripts; whether Get-Credential input stays out of the transcript is UNVERIFIED, so check the transcript before you share it). It starts the task once, probes the broker, then prints a yellow line asking you to run, from a NORMAL (unelevated) PowerShell:
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File D:\ULTRON\scripts\s5-ipc-owner-kill.ps1 -PidFile D:\ULTRON\logs\s56-batch-<stamp>.pid
```
(the exact path is printed). Type `YES` there. Since DL-081 that companion first DISABLES the task `\ULTRON\Broker`, then ends the pid and every visible process running the broker's python image; re-enable the task yourself afterwards (`schtasks /change /tn ULTRON\Broker /enable`) if you want to run verify or the broker again. It cannot see or end other processes run as ultron-broker (e.g. a leftover `cmd.exe`): verify's V15b looks for those with the elevated owner enumeration, and `schtasks /run /tn ULTRON\KillSwitch` (elevated `kill.ps1`) ends them. The verify window then finishes and prints `S56 RESULT ...` lines, `Summary: ...` and, only on success, `S56 BATCH PASSED`.

If the broker is still alive at the end, the script prints the same kill command; it never kills anything itself.

## If something fails
- `S56-V02-start FAIL` with `0x80070569`: the batch-logon right is missing. Do not grant "Allow log on locally". Tell Claude; the fallback is `s56-batch-rollback.ps1`, then `s56-batch-apply.ps1 -LogonType Password` and verify again.
- `S56-V06-batch-logon FAIL` or INCONCLUSIVE: the token is not (provably) a batch logon; do not loosen anything, give Claude the transcript.
- `S56-V13 FAIL` (an exit 0): the task may be changed or deleted by an ULTRON account: critical. Run `s56-batch-rollback.ps1`, then tell Claude before anything else.
- Rollback (removes only `\ULTRON\Broker`; stops it first if running; Task Scheduler ends the broker process if it is running; the script calls no kill itself):
```powershell
Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-NoExit','-File','D:\ULTRON\scripts\s56-batch-rollback.ps1'
```

## What stays behind
- Permanent audit records (`runtime\audit` is append-only): broker_start, one fs.list, kill-state calls.
- Task Scheduler may have granted ultron-broker the batch-logon right at registration (UNVERIFIED). Rollback does not revoke it; check `secpol.msc` > Local Policies > User Rights Assignment > Log on as a batch job and decide yourself.
- Logs in `logs\s56-batch-*` (transcripts, probe `.py/.out/.err`, `.pid`). Give Claude the transcripts to read; do not trust a PASS line you have not read.

## What it does not prove
Pre-G3 items remain separate: "Deny log on locally" for both accounts (set only after a PASS, then re-test), the admin-only copy of `kill.ps1`, the unchained-start hard fail. A PASS here covers this machine and logon type only.
