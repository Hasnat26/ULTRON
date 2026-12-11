# S5.6 batch-logon proof: design v1 (2026-12-11)

Source: architect hand-back of 2026-12-11 (read-only agent), implementing slice S5.6 of `broker-s5-design-v1.md` (section 6, UNVERIFIED item 5). Nothing here has been run.
Labels: FACT = read in the repo or an earlier owner run; ASSUMPTION; UNVERIFIED = only the owner run can settle it.

## Goal
Prove, with the owner-run scripts, that the real production broker (`runtime\python-broker\python.exe -I -c <production bootstrap>`, account ultron-broker) starts and serves when started
through the scheduled task `\ULTRON\Broker` (no interactive logon), with `audit_chain` on. Claude creates no task, runs nothing elevated and handles no password.

## Scripts (all owner-run, elevated, user hasna)
| Script | Does |
|---|---|
| `scripts\s56-batch-apply.ps1 [-LogonType S4U\|Password]` | registers `\ULTRON\Broker` through COM `Schedule.Service.RegisterTask` (TASK_CREATE, SDDL given in the same call), reads XML and SD back; never starts it |
| `scripts\s56-batch-verify.ps1 [-ReadyTimeout 30] [-KillWaitSec 90]` | starts the task once, cases S56-V01 .. V16, transcript `logs\s56-batch-<stamp>.transcript.log` |
| `scripts\s56-batch-rollback.ps1` | unregisters exactly `\ULTRON\Broker` (stops it first if running; never kills a process) |
Offline test: `tests\scripts-offline\test27-s56-batch-offline.ps1` (static AST/text checks, pure functions, generated Python compiles; owner evidence it is not).

## Decisions
1. **COM registration, not `schtasks /create` or `Register-ScheduledTask`.** `schtasks` needs `/rp <password>` on the command line for a Password logon; `Register-ScheduledTask -Password` takes a plain string and cannot set the SD. COM sets the SD at creation (no window with the inherited SD).
2. **Logon type S4U by default** ("run whether user is logged on or not", no stored password, no LSA secret, no prompt). Fallback `-LogonType Password`: `Get-Credential`, the password goes straight into `RegisterTask` and is freed in `finally` (one managed string stays until GC: ASSUMPTION, accepted). Use Password only if verify shows S4U gives no BATCH token or the broker cannot start.
3. **Action** `-I -c "<production bootstrap>"` (the exact string of `Get-BrokerBootstrap production`), working directory `runtime\python-broker`. A task has no stdin, so `-c`; `-m ultron.broker_service` is not used because `-I` implies `-P` and S5.5 launched through a `sys.path` bootstrap. In production the broker does not read stdin (stdin EOF stops the service only in test mode: FACT, `broker_service.py`).
4. **Principal / settings:** LeastPrivilege; no trigger (on demand); MultipleInstancesPolicy IgnoreNew; ExecutionTimeLimit PT0S; no restart.
5. **Task SD:** `D:P(A;;FA;;;<hasna>)(A;;FA;;;BA)(A;;FA;;;SY)` (same as KillSwitch). ultron-agent and ultron-broker get nothing: an agent that could change the task action would run code as ultron-broker (critical).

## Cases (verify)
V01 task XML and SD exact; V02 one new broker process after `Start-ScheduledTask` (LastTaskResult 0x80070569 = batch right missing); V03 pipe present; V04 one `broker_start` record of that pid, mode production, `audit_chain` "on", sid = broker;
V05 as ultron-agent: pipe server pid and the process token user = broker; V06 batch proof from the broker token groups read from outside (S-1-5-3 present, S-1-5-4 and S-1-2-1 absent, logon SID differs from every logon SID of the owner's token);
V07 INFO Win32_LogonSession LogonType (4 = batch); V08 DL-051 hardening under this logon (only QUERY_LIMITED, SYNCHRONIZE, TOKEN_QUERY open); V09 one read-only `fs.list` allowed; V10 one audit record for it; V11 hasna refused by the pipe;
V12 batch right derived from V02 + V06 (no secedit); V13 `schtasks /query /run /end /change /delete` on the task as agent and as broker must all fail, broker survives, V01 still holds; V14 KILL file: `deny:E_KILLED`, agent cannot delete it;
V15 the owner ends the broker with `s5-ipc-owner-kill.ps1 -PidFile` (unelevated; verify kills nothing); V16 INFO audit file SHA-256.
Output: `S56 RESULT <id> <PASS|FAIL|INFO|INCONCLUSIVE>`, `Summary: N passed, M failed, K info, J inconclusive.`, and `S56 BATCH PASSED` only when M = 0 and J = 0 and the run was not stopped early. If S4U fails (V02 or V06): rollback, apply with `-LogonType Password`, verify again; record both runs.

## UNVERIFIED (settled only by the owner run)
(a) S4U works for a local account on build 26300 and its token has BATCH; (b) `RegisterTask` honours the SDDL argument together with S4U/Password and a `$null` password; (c) the broker `harden()` succeeds on a batch token (it fails closed if not);
(d) Win32_LogonSession reports type 4; (e) Get-Credential input does not appear in the transcript; (f) whether Task Scheduler grants the batch-logon right silently at registration (rollback does not revoke it); (g) a batch logon gives the broker its own logon SID (would remove the DL-051 shared-logon-SID residual);
(h) the broker's stdout/stderr handles under a task (startup failures are invisible; diagnose with LastTaskResult, then `s5-ipc-verify.ps1`); (i) a V13 `/query` by the agent may or may not be refused (the design counts any exit 0 as FAIL).
Permanent effects: verify appends audit records (append-only folder). Pre-G3 item: after a PASS, "Deny log on locally" for both accounts (DL-049 decision 9) can be set and re-tested.
