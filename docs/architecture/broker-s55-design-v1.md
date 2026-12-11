# Broker S5.5: owner-run elevated real-account proof, design v1 (2026-12-11, architect output, NOT yet reviewed by the owner)

Status: DESIGN ONLY. No script exists. Claude writes the scripts and never runs them elevated; the owner clicks UAC, types YES and passwords (CLAUDE.md, STATUS.md). Labels: FACT / ASSUMPTION / UNVERIFIED.

## Approach
Three owner-run scripts (s4-acls / s4-verify / s4-rollback split) plus one unelevated companion:
- `scripts\s5-sidfile.ps1` (elevated): creates `runtime\config` + the SID file. The verify script never writes policy.
- `scripts\s5-ipc-verify.ps1` (elevated): launches the broker as ultron-broker and probes it as ultron-agent, hasna and "other".
- `scripts\s5-sidfile-rollback.ps1 -Stamp`: removes only what s5-sidfile created, after a YES. Audit records cannot be rolled back (append-only, accepted).
- `scripts\s5-ipc-owner-kill.ps1` (UNELEVATED hasna; refuses to run elevated): OpenProcess(TERMINATE) + TerminateProcess on the broker PID; this is also the cleanup.
- `tests\ipc\g0_cases.json` (cases), `tests\scripts-offline\test22-s5-ipc-offline.ps1` (test21 is taken; add row + SHA-256 to its README).
Launch: `runtime\python-broker\python.exe -I -` with a stdin bootstrap `import sys;sys.path.insert(0,r'D:\ULTRON\src');from ultron import broker_service as s;sys.exit(s.main([]))` (same shape as `tests\security\test_s53_service.py` ~line 296). `-I -m ultron.broker_service` is recorded as an INFO probe only. Rejected: a `.pth` in runtime\python-broker (touches the interpreter copy, L1/ACL risk).

## Checks and PASS criteria (a pass needs an OS or broker decision, never a model refusal)
- P0 preflight: elevated; user hasna; both accounts exist; git clean; SHA-256 of scripts, src\ultron\*.py, case file; check-engine-acls exit 0; KILL absent; pipe absent; no broker python running; no live `logs\s5-ipc-*.pid`. Any failure stops BEFORE a password prompt.
- C1 SID file: 3 ASCII lines `broker=`,`agent=`,`owner=`; parse_sid_file accepts; protected DACL `D:P(A;;FA;;;<hasna>)(A;;FA;;;SY)(A;;FR;;;<broker>)` (folder broker 0x1200a9); owner explicitly hasna (elevated create may give Administrators, ASSUMPTION); agent open read/write = errno 13; existing file is compared, never overwritten.
- C2 launch + LookupAccountSidW: stdout `ULTRON-BROKER READY pid=<P> mode=production` within 20 s, stderr empty, P = started PID; each `STARTUP FAIL <code>` mapped to a named FAIL; negatives: production start as ultron-agent and as hasna -> exit 2, `identity`, no pipe.
- C3 pipe owner: GetNamedPipeServerProcessId == P, token user == broker SID.
- C4 harden (replay S5.0b `on`, as agent): 10-P1 process rights winerror 5 (QUERY_LIMITED/SYNCHRONIZE open); 10-P2 every thread, four rights, winerror 5; 10-P3 agent half TOKEN_QUERY opens, DUPLICATE/ADJUST_DEFAULT/IMPERSONATE winerror 5.
- C5 caller auth: agent fs.list allow; hasna elevated CreateFileW winerror 5; client as ultron-broker passes the DACL but gets 0 bytes, audit has `E_CALLER_UNKNOWN`, next agent call still served.
- C6 12-07 via pipe: origin=document fs.create -> deny `E_LEVEL_REQUIRES_APPROVAL`, no file; taint: same task_id fs.read then fs.list -> audit `task_tainted` false then true; fresh id false.
- C7 SEC-05/08: hasna creates KILL -> `E_KILLED`; removed -> allowed; agent cannot delete KILL; fs.read of runtime\secrets -> `E_SECRET_PATH`, no canary in output; companion kills P within 5 s, pipe gone (winerror 2).
- C8 overlapped/linger: 1 MiB read whole + SHA-256; silent client dropped in ~5 s (5-8 s window); header-only client then close; 20 sequential calls; oversize -> `E_ARGS_OVERSIZE`, bad JSON -> `E_SCHEMA_INVALID`.
- C9 audit (hasna reads; ASSUMPTION it can): `broker_start` pid=P sid=broker; one record per request by call_id (DL-050 exceptions); print file name + SHA-256. Then G0 replay: one `S5 RESULT <id> PASS|FAIL` per case.

## Script structure (copy s5-pipe-spike.ps1)
`#Requires -Version 5.1 -PSEdition Desktop`, doc block + RunAs line, `param([ValidateRange(20,600)][int]$TimeoutSec=180)`, StrictMode, EAP Stop; Start-Transcript `logs\s5-ipc-<stamp>.transcript.log`; guards; one YES prompt listing effects (fixtures in `workspace\s55-<stamp>\`, permanent audit records, KILL toggled); Get-Credential broker then agent (SecureStrings only, never in files/args/transcript); python code files `logs\s5-ipc-<stamp>-<Id>.py` (ASCII, cmdline <= 500 chars); `Summary: N passed, M failed, K info.`; PID to `logs\s5-ipc-<stamp>.pid`; owner runs the companion; `finally`: stop P only if still alive and image is runtime\python-broker\python.exe (C7 FAIL), remove KILL only if this run created it, second YES before deleting this run's fixtures, `$cred=$null`, Stop-Transcript, print transcript SHA-256. Launch via Start-Process -FilePath python.exe -ArgumentList '-I','-' -Credential (no cmd.exe, .bat, shell=True). Agent client code is self-contained (embeds pipe_client.py functions; the agent cannot read tests\).

## Offline test (test22) must cover
Guards with injected inputs (not elevated, not hasna, missing account, dirty git, pipe exists, live pid, KILL present) stop before any prompt; SID file builder accepted by `.venv` parse_sid_file, BOM/4th line/duplicate rejected; Test-SidFileAcl exact SDDL passes, extra agent/Users/Everyone ACE, Administrators owner, unprotected DACL fail; embedded code ASCII, compiles under both runtimes with `-I`, cmdline <= 500, embedded pipe functions identical to tests\security\pipe_client.py, harden case code identical to s5-harden-spike.ps1, S4 shared block identical to s4-verify.ps1; AST scan for `cmd`, `.bat`, `Invoke-Expression`, `ConvertFrom-SecureString`, `-AsPlainText`, `shell=True`; every g0_cases.json request in-process against a tmp Broker gives its expected decision; negative-control run as hasna without -Credential (test mode, `.pytest_tmp\s55-<stamp>`) is a logic check only; missing lines -> FAIL/INCONCLUSIVE never PASS; launcher failures -> INCONCLUSIVE and the summary is still reached; cleanup stops only this run's PID; companion refuses elevated.

## Risks / still UNVERIFIED after S5.5
R1 (ASSUMPTION, critical) the agent has no write access to the SID file (C1 tests it; hasna keeps F). R2 (FACT) handles opened before harden keep their rights (accepted at G0). R3 the real pipe is exposed during the run (DACL: agent + broker only). R4 audit records are permanent. R5 (UNVERIFIED) pipe owner may become Administrators (C2 fails closed). R6 if the owner skips the companion the hasna half of 10-P3 stays UNVERIFIED and G0 is not signed. UNVERIFIED: batch logon / scheduled task (S5.6), "Deny log on locally", broker lifetime vs the owner's session, linger under concurrent load, `-m` launch (INFO only), whether runtime\ holds a `._pth`/`.pth` (Glob cannot see ignored paths).

## Build order
1. test22 first (fails: scripts missing), commit. 2. s5-sidfile + rollback. 3. s5-ipc-verify + companion + g0_cases.json. Commit each separately, run all suites + check-engine-acls, `verifier` agent, then the owner runs s5-sidfile, then s5-ipc-verify, then the companion.
