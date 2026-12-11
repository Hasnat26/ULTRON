# Broker S5: broker as a process, IPC, origin/taint, production wiring, design v1.2 (2026-12-11)
Status: **v1.2 (DL-051, 2026-12-11): S5.0 spike RESULT recorded (section 8): 6 passed, 1 failed, 3 info; the agent can open the broker for PROCESS_TERMINATE, so broker self-protection (section 5 step 4, slice S5.0b) is a G0 precondition.** v1.1: the ten decisions of section 6 are owner-approved as recommended (DL-049, 2026-12-09), with the owner's
corrections a-f applied** (pipe DACL rights, one pipe handle for the broker's life, response-size calculation, `logs\`
redirection fact, hours wording, slice S5.0 spike). Slices S5.1 and S5.1b (framing, request loop, response audit) implemented; S5.0 run 2026-12-11; S5.0b written, not run.
G0 is NOT passed.
Labels: FACT (seen in a file, transcript or tool output on 2026-12-09 or 2026-12-11), ASSUMPTION, INFERENCE, UNVERIFIED, ESTIMATE.
Inputs: broker interface v1.1 (`broker-interface-v1.md`), broker plan v1.4, S4 design and results
(`broker-s4-os-checks-v1.md`, `docs/security/test-results/2026-12-09_s4-interim.md`), isolation doc 6.1/6.3/6.5/6.6/6.8/6.11,
`stage3-firewall-design.md` v2.1, G0 record `2026-12-09_2ddde5a_g0.md`, `src/ultron/*.py` (commit 38665b9).
Rule kept: the broker core stays **standard library only**; `ctypes` (stdlib) is used where Windows needs it (named below).

## 0. Facts this design builds on
- `Broker(workspace_root, audit_path, kill_state_path, secret_paths=())`; `handle(request)` never raises; check order
  envelope -> kill -> size -> schema -> path -> secret -> level -> audit -> execute (FACT, `src/ultron/broker.py`).
- `ARGS_MAX_BYTES = 64 * 1024`, `READ_MAX_BYTES = 1024 * 1024`, `PATH_MAX_CHARS = 260`, origins `user|model|document`
  (FACT, `broker_registry.py`). `require_python` refuses Python < 3.12 (FACT, `broker.py`).
- Audit append is native (`CreateFileW(FILE_APPEND_DATA|SYNCHRONIZE, OPEN_ALWAYS)` + `FlushFileBuffers`), creates the
  file, never a folder (FACT, S4.1 b0e756d).
- S4 run 165713 (FACT, interactive `-Credential` logon): ultron-broker can create and append in `runtime\audit` and
  cannot overwrite, truncate, rename, delete, re-ACL, **read or list** it; ultron-agent has no access to it or to
  `runtime\secrets`; neither account holds SeCreateSymbolicLinkPrivilege.
- ACLs now (FACT, icacls 2026-12-09 17:05, read-only): `workspace` broker M, agent deny; `runtime\kill` broker R,
  hasna F, agent deny, empty; `runtime\approvals` broker R, agent deny; `runtime` itself: hasna F, agent deny, no broker
  ACE (inherited down). `runtime\state` does not exist.
- ultron-agent is denied all of `D:\` except its runtime and `src` (stage 2, FACT): **the engine has no writable folder
  on D:** (isolation 6.8 item 5 open).
- Stage 3a: loopback TCP is not blocked; test 3a.4 recorded loopback CONNECTED as INFO (FACT, run 032730; design
  "Cannot block ... loopback"). Any local process, under any account, can reach a loopback listener.

## 1. Launch model for the broker process (runs as ultron-broker)
| Option | How | For | Against |
|---|---|---|---|
| A. Owner-started, secondary logon | owner runs a launcher script; `Start-Process -Credential` (password typed into `Get-Credential` each start, never stored) starts `runtime\python-broker\python.exe -I -m ultron.broker_service` | exactly the logon type S4 proved (FACT run 165713); no stored password; no new system configuration | password at every start; the broker ends with the owner's session (UNVERIFIED); conflicts with "Deny log on locally" (isolation 6.11): ASSUMPTION that the secondary-logon service uses an interactive logon type, so setting that right would break this model |
| B. Scheduled task `ULTRON\Broker` (isolation 6.5) | task "run whether user is logged on or not", batch logon, password held by Task Scheduler; started with `schtasks /run` | survives logoff; needed for G3 background execution; allows "Deny log on locally" | batch logon right UNVERIFIED (6.11); no S4 evidence for batch (no INTERACTIVE / CONSOLE LOGON group, file and pipe ACL results may differ); password stored as an LSA secret (ASSUMPTION); task security descriptor must stop the agent from starting/changing it (UNVERIFIED) |
| C. Windows service | `sc.exe`/SCM service as ultron-broker | standard for daemons | `python.exe` is not a service binary: needs pywin32 or a wrapper (NSSM, srvany) = a non-stdlib install; "Log on as a service" right; **rejected** under the charter's no-install rule |
**Recommendation:** A for G0 (S5.1-S5.5), B before G3 (slice S5.6). Reason: A reuses the only proven logon type and
needs no system change; B is required later anyway and gets its own evidence.
**Test that proves it** (`scripts\s5-launch-verify.ps1`, owner-run): under the chosen model, the broker process itself
(not a test child) runs the S4 broker cases at startup in a self-test mode on a fixture `runtime\audit\s5-selftest-<stamp>.jsonl`
(b_create, b_append, b_overwrite, b_native_overwrite, b_native_generic_write, b_truncate, b_rename, b_delete DENIED, b_read
INFO, icacls b_acl from the launcher) plus `whoami /priv` and `whoami /groups` printed to its log; the launcher compares with
the S4 verdict functions (reused from `s4-verify.ps1`, same shared block). Pass = the same verdicts as run 165713. For B,
the same script with `-Launch task`; it also records the logon type from `whoami /groups` (INTERACTIVE absent, BATCH present).
Also: ultron-agent tries `Stop-Process`/`OpenProcess(PROCESS_TERMINATE)` on the broker PID -> must be denied. **REFUTED (FACT, S5.0
run 20261211-011235): with the default process DACL the agent OPENED the broker for PROCESS_TERMINATE** (DL-051; fix: section 8).

## 2. Agent-to-broker IPC channel
| Option | Caller identity | Fit with current ACLs | stdlib | Verdict |
|---|---|---|---|---|
| **Named pipe `\\.\pipe\ultron-broker` with explicit DACL** | (a) DACL allows only ultron-agent, with explicit minimal rights `FILE_READ_DATA \| FILE_WRITE_DATA \| FILE_READ_ATTRIBUTES \| SYNCHRONIZE` (0x00100083), and ultron-broker/SYSTEM; (b) after the first read the broker calls `ImpersonateNamedPipeClient`, `OpenThreadToken`, `GetTokenInformation(TokenUser)`, `RevertToSelf` and compares the SID with ultron-agent's | no filesystem path: unaffected by the agent's D: deny | `multiprocessing.connection` AF_PIPE takes no security attributes (UNVERIFIED in detail; it creates its own pipes): **ctypes needed** for `ConvertStringSecurityDescriptorToSecurityDescriptorW`, `CreateNamedPipeW` (`FILE_FLAG_FIRST_PIPE_INSTANCE`, `PIPE_REJECT_REMOTE_CLIENTS`, byte mode, 1 instance), `ConnectNamedPipe`, overlapped `ReadFile`/`WriteFile` + `WaitForSingleObject` + `CancelIoEx` for timeouts, the token calls, `DisconnectNamedPipe`, `CloseHandle`, `LocalFree` | **recommended** |
| File mailbox folder (request/response files) | folder ACL (agent create in `inbox`, broker read; broker write in `outbox`) | the agent has no writable folder on D: today; needs a new grant that beats the root deny (6.8 item 5); TOCTOU on files the agent controls; polling latency; files left behind | pure stdlib | possible fallback; more moving parts and a new agent write location |
| AF_UNIX socket | socket file ACL | needs a socket file in a folder both can use (same new grant as the mailbox) | CPython support for AF_UNIX on Windows UNVERIFIED | not chosen (UNVERIFIED support, same folder problem) |
| Loopback TCP `127.0.0.1` | token in the request only; any local process can connect | n/a | pure stdlib | **not a candidate** while the stage 3a loopback gap is open (any account's process reaches the port); would also make the broker a SEC-09 listener |
**Pipe rights (v1.1, correction a):** the agent ACE is 0x00100083, **not** GENERIC_WRITE: for a pipe, GENERIC_WRITE maps
to FILE_GENERIC_WRITE, which includes FILE_APPEND_DATA = FILE_CREATE_PIPE_INSTANCE (0x4), so it would let the agent
create a second server instance (ASSUMPTION from the Win32 docs; spike S5.0 case K1 tests it). `nMaxInstances = 1`.
The agent client must then open the pipe with exactly those rights (`CreateFileW(0x00100083)`); Python `open(..., "r+b")`
asks for GENERIC_READ|GENERIC_WRITE and is expected to be refused (spike K2, INFO).
**One pipe handle for the broker's life (v1.1, correction b):** after each request the broker calls `FlushFileBuffers`,
`DisconnectNamedPipe` and `ConnectNamedPipe` again on the same handle; it never closes the handle between requests,
because closing the last instance frees the name for a squatter.
Squatting: the broker creates the pipe with `FILE_FLAG_FIRST_PIPE_INSTANCE`; if the name exists (someone created it first)
startup fails closed. The engine checks the server with `GetNamedPipeServerProcessId` + the process's token user =
ultron-broker before sending (ctypes on the engine side; ASSUMPTION that the agent may query a process of another
standard user with `PROCESS_QUERY_LIMITED_INFORMATION`; UNVERIFIED, if not, the engine relies on FIRST_PIPE_INSTANCE + the
pipe's DACL owner via `GetSecurityInfo`). The broker lacks SeImpersonatePrivilege (FACT, whoami /priv), so impersonation
gives an identification-level token; reading TokenUser from it is expected to work (UNVERIFIED, tested in S5.2). If
`RevertToSelf` fails the broker process exits (fail closed; Microsoft's guidance for that case).
**Framing** (same for every transport): one request per connection. Request = 4-byte unsigned big-endian length N, then N
bytes of UTF-8 JSON (the interface request object). Response = same framing, the interface response object plus, for
allowed reads, `result`. Limits: `REQUEST_MAX_BYTES = ARGS_MAX_BYTES + 8 KiB` (envelope room; the broker's own size
check still applies to `args`); `RESPONSE_MAX_BYTES = 8 MiB`. Calculation (v1.1, correction c): fs.read returns at most 1 MiB of bytes, decoded as
UTF-8 with replacement, so at most 1,048,576 characters. JSON escaping is worst for control characters: 6 bytes each
(`\u00XX`), about 6 MiB; a 4-byte UTF-8 character becomes a 12-byte surrogate pair escape with `ensure_ascii` (3x);
the envelope adds well under 1 KiB. 8 MiB covers the worst case with room to spare. Timeouts: header within 5 s of connect, body within 10 s,
response write 10 s; tool execution is bounded by the tool limits (fs.read 1 MiB, fs.list size, fs.create ARGS_MAX_BYTES).
**Malformed or oversized frames** (each request-side row gets exactly one audit record without request-derived text; only length and
SHA-256 of what was read; audit failure -> close without a response. Exception, DL-050 / interface v1.3: the response-size row below adds a second linked `response_replaced` record):
| Condition | Broker action |
|---|---|
| N > REQUEST_MAX_BYTES | do not read the body; response `deny E_ARGS_OVERSIZE`; disconnect |
| N = 0 | response `deny E_SCHEMA_INVALID` (an empty body is not an object); disconnect |
| header or body incomplete or timed out | no response; disconnect |
| body not UTF-8, not JSON, not an object, duplicate keys, trailing bytes (whitespace included), NaN/Infinity, nesting too deep | response `deny E_SCHEMA_INVALID` (call_id `""` if unknown); disconnect; `Broker.handle` is not called |
| caller SID is not ultron-agent | no response; disconnect; audit `E_CALLER_UNKNOWN` (new code, open decision 4) |
| valid frame | `Broker.handle(request)` exactly as today (it never raises; internal errors -> `E_INTERNAL_ERROR`) |
| response would exceed RESPONSE_MAX_BYTES | response `deny E_INTERNAL_ERROR` instead (fs.read is read-only, nothing to undo); CLOSED by DL-050 (interface v1.3, slice S5.1b): a second linked record `response_replaced` (interface detail 11: `ref_audit_id`, `frame{stage, error, length, sha256}` of the ORIGINAL body, no `head`) is appended BEFORE the replacement is sent; append failure -> no frame, close, `E_AUDIT_UNAVAILABLE`. S5.1 (edd5d0e) still writes no second record until S5.1b is implemented |
The broker serves one connection at a time (single thread). A client that floods it only delays its own calls.

## 3. Who sets origin; broker-side taint per task_id (RR-origin)
Today the engine sets `origin` and `task_id` (interface rule; FACT). The engine is the least trusted component: a
compromised engine can claim `origin: "user"` for a call that came from a document or the model (RR-origin).
**Minimal G0 behaviour (S5.4):** the broker validates `origin` (enum) and `task_id` (non-empty, <= 128 chars,
`[A-Za-z0-9._-]`), applies the G0 level rule (contract item 10: `document` cannot fs.create), and keeps an in-memory
table `task_id -> {tainted: bool, first_seen, calls}`. A task becomes tainted when the broker returns workspace content to
it (any allowed fs.read; fs.list names count too). At G0 the taint is **recorded only**: each audit record gets
`task_tainted: true|false`; no decision changes. The table is lost on broker restart (tasks start untainted; acceptable
only because nothing is enforced at G0).
**Condition before G1 opens (exact):** all of
1. task ids are minted by the broker (new request `task.open` answered with a random 128-bit id); calls with an unknown id
   are denied (`E_SCHEMA_INVALID`), so the engine cannot escape taint by inventing a fresh id;
2. taint is sticky for the life of the task and survives a broker restart (state in `runtime\state\tasks.jsonl`, broker
   Modify ACL, agent denied);
3. for a tainted task the broker ignores the claimed origin and applies the `document` rules (no level >= 2 without an
   owner approval verified by the broker, SEC-04 approval tokens, isolation 6.3);
4. an engine claim `origin: "user"` never lifts taint; only a broker-verified owner approval for that one call does;
5. G0/G1 tests for 12-07 (origin spoofing) pass **through the IPC** against the running broker.

## 4. Production wiring
| Item | Value | ACL needed | Startup self-check | Failure -> |
|---|---|---|---|---|
| Python | `runtime\python-broker\python.exe -I` | engine ACL check CLEAN (`check-engine-acls.ps1`, run by the launcher first, isolation 6.12 e) | `require_python` >= 3.12 (exists) | exit before the pipe exists |
| Identity | process token user = ultron-broker | n/a | `GetTokenInformation(TokenUser)` of the own process (ctypes) | exit (never run the broker as hasna) |
| Workspace root | `D:\ULTRON\workspace` | broker M, agent deny (FACT) | exists, is a directory, `realpath` stays under `D:\ULTRON` | exit |
| Audit | `runtime\audit\audit-YYYY-MM-DD.jsonl`, UTC date computed per record; created by the native append (`OPEN_ALWAYS`, FACT b_create) | S4 ACL as is (FACT) | append a `broker_start` record to today's file; failure -> exit | per call: `E_AUDIT_UNAVAILABLE`, nothing executed (exists) |
| Audit chain state | not in S5 (broker cannot read its audit, FACT); if a chain is added later its state lives in `runtime\state` | `runtime\state`: broker M, agent deny, hasna F (not created yet) | n/a in S5 | n/a |
| Secret paths | `runtime\secrets`, `runtime\approvals`, `runtime\state`, `runtime\kill` (all outside the workspace already; defence in depth) | as now | each path given as an absolute path | denied `E_SECRET_PATH` (exists) |
| Kill state | `runtime\kill\KILL` (file present = killed; absent inside an existing folder = running; parent missing or unreadable = killed, FACT S1.1) | `runtime\kill`: hasna F creates/deletes the file (kill script, stage 4); broker R (FACT) suffices for `os.stat` of the folder and `os.lstat` of the file; agent deny (FACT, inherited from `runtime`) so the agent cannot remove the file (closes the interface "open risk") | parent folder exists and is a directory | per call: `E_KILLED` (exists); startup while killed: start, deny everything |
| Pipe | `\\.\pipe\ultron-broker`, SDDL `D:P(A;;0x00100083;;;<agent SID>)(A;;GA;;;<broker SID>)(A;;GA;;;SY)` (no Everyone, no hasna), `nMaxInstances` 1, one handle kept for the broker's life | n/a | created with FIRST_PIPE_INSTANCE | exit |
Every startup failure: one line to stderr. The broker needs **no rights on `logs\`** (FACT, v1.1 correction d): in S4
run 165713 the ULTRON accounts' stdout/stderr reached `logs\*.out`/`*.err` because the elevated parent opens the
redirect files and the child inherits the handles, non-zero exit, no pipe. The engine treats "no pipe" or "no response" as deny.

## 5. Test plan
Offline (as hasna, pytest, no account): framing codec (lengths 0, 1, max, max+1, truncated header/body, bad UTF-8, bad
JSON, duplicate keys, trailing bytes), the malformed-frame table, response cap, taint table (record-only), daily audit
file name at UTC midnight, startup checks with injected failures, the pipe server in a test instance whose DACL names
**hasna** instead of ultron-agent (test-only parameter, refused in production by the identity check), a hasna client
round-trip, an unknown-SID client refused (second test instance whose DACL allows hasna but whose expected SID is
ultron-agent).
Through the IPC against a real broker (owner-run, `scripts\s5-ipc-verify.ps1`, elevated as for s4-verify):
1. **UAC + ultron-broker password:** launcher starts the broker (model A); reads its startup line.
2. **ultron-agent password:** a stdlib-only case runner (source `tests\ipc\g0_ipc_runner.py`, cases `tests\ipc\g0_cases.json`:
   request, expected decision, reason_code, file effect) runs as ultron-agent. The agent cannot read `tests\` or import
   pytest (`.venv` and everything outside its runtime and `src` are denied, FACT stage 2), so the launcher builds one
   ASCII Python file (runner + embedded cases) and passes it as standard input, the S4.0.2 launch. It replays every G0
   case that `tests/security` runs in-process (41 today) as JSON requests through the pipe.
3. Owner checks (as hasna, no password): file effects in `workspace\`, today's audit file has one record per request with
   matching `call_id`/`audit_id`, no canary in any agent output.
4. Negative IPC cases: hasna client refused by the pipe DACL; oversize and malformed frames; agent `Stop-Process` on the
   broker denied; kill file created by hasna -> next call `E_KILLED`; kill file removed -> calls allowed again.
5. Optional YES: delete this run's workspace fixtures only (as in S4).
**Evidence format:** transcript `logs\s5-ipc-verify-<stamp>.transcript.log` with `S5 RESULT <case-id> <PASS|FAIL>` per
case, `S5 RESULT g0-through-ipc <n passed>/<n total>`, `Summary: N passed, M failed.`; the runner's JSONL
`logs\s5-ipc-<stamp>-cases.jsonl` (case id, request SHA-256, expected, observed, verdict); SHA-256 of the broker code
files and of the case file; the audit file name and its SHA-256 (read by hasna). A test passes only on the broker's or the
OS's decision, never a model's.

## 6. Risks, open decisions, estimate, slices
**Risks:** (1) the ctypes pipe and token code is new security-critical code (wrong prototypes, handle leaks; mitigated by
pointer-sized prototypes and the S4.1 test pattern); (2) identification-level token query may fail for a broker without
SeImpersonatePrivilege (UNVERIFIED) -> fallback `GetNamedPipeClientProcessId` + process token (needs access to the
agent's process, UNVERIFIED); (3) batch-logon behaviour differs from interactive (UNVERIFIED until S5.6); (4) model A
blocks "Deny log on locally" until S5.6; (5) a single-threaded broker is a denial-of-service point for the engine (the
engine can only hurt itself); (6) taint is record-only at G0, so RR-origin stays open until the section 3 condition
holds; (7) the creating-handle rights of S4 residual 2 remain (the broker code asks for append only).
**Decisions (owner-approved as recommended, DL-049, 2026-12-09; corrections a-f in the text above):**
1. Launch model for G0: A owner-started `-Credential`, B scheduled task, C service. [A now; B in S5.6 before G3; never C]
2. IPC transport: named pipe with explicit DACL + caller SID check. [yes; mailbox only as fallback; TCP excluded]
3. One request per connection vs a persistent session. [one per connection]
4. New reason codes `E_FRAME_INVALID` and `E_CALLER_UNKNOWN` (interface contract change) vs reusing `E_SCHEMA_INVALID`.
   [add `E_CALLER_UNKNOWN` only; malformed frames use `E_SCHEMA_INVALID`/`E_ARGS_OVERSIZE`]
5. `RESPONSE_MAX_BYTES`. [8 MiB; revisit if fs.read limits change]
6. Taint at G0: record-only. [yes; enforcement with broker-minted task ids is the G1 condition of section 3]
7. Create `runtime\state` (broker M, agent deny) in S5. [only when S5 needs it for taint persistence, i.e. before G1; not in G0 slices]
8. secret_paths list of section 4. [as listed]
9. "Deny log on locally" for both accounts (isolation 6.11). [after S5.6 proves the scheduled task]
10. Who runs the IPC case runner. [ultron-agent via the S4.0.2 stdin-file launch]
**Effort ESTIMATE (UNVERIFIED; v1.1 correction e; v1.2: add S5.0b 0.5-1 h and +1-1.5 h in S5.3 for DL-051, so about 10-14 h):** 8-11 h of build and review effort for S5 (S5.0 0.5-1 h, S5.1 1-1.5 h,
S5.2 2-3 h, S5.3 1.5-2 h, S5.4 1 h, S5.5 1.5-2 h, S5.6 1-1.5 h; broker plan v1.4 had 3-5 h). This is Claude Code tool
time plus review, not owner hours. **No owner hours are recorded** (`docs/hours-log.md` has entries without hours), so
the charter's 60 h cap and 30 h checkpoint cannot be checked; no owner hours are estimated or invented here.
**Slices, in order** (each test first, its own commit, owner go before each):
- **S5.0b** (v1.2, DL-051) spike `scripts\s5-harden-spike.ps1 -Harden off|on` (owner-run, elevated, written 2026-12-11, NOT run): see section 8. Must PASS with `on` before S5.3 is accepted.
- **S5.0** spike `scripts\s5-pipe-spike.ps1` (owner-run 2026-12-11, 6 passed / 1 failed / 3 info, result in section 8; was: written 2026-12-09, NOT run), throw-away pipe
  `\\.\pipe\ultron-spike-<stamp>`, server as ultron-broker, client as ultron-agent, nothing in `runtime\audit`,
  `workspace` or `secrets`. Questions: K1 the agent cannot create a second instance (refused with 5 = DACL; 231 = instance
  limit only, INFO); K2 agent client via Python `open(r"\\.\pipe\...", "r+b", buffering=0)` (INFO) vs K3 ctypes
  `CreateFileW(0x00100083)` (must work); caller SID via `ImpersonateNamedPipeClient` + `OpenThreadToken` + `TokenUser`
  works for ultron-broker without SeImpersonatePrivilege (identification level) and yields the agent SID; K4 a hasna
  client is refused by the DACL; K5 `GetNamedPipeServerProcessId` + token read by the agent (expected denied -> fallback,
  INFO); K6 `OpenProcess(PROCESS_TERMINATE)` on the server by the agent denied. Must answer before S5.2.
- **S5.1** framing codec + request loop over an abstract transport; malformed-frame table; response cap (pure stdlib, offline).
- **S5.2** named-pipe transport via ctypes (DACL from SDDL, FIRST_PIPE_INSTANCE, REJECT_REMOTE_CLIENTS, caller SID,
  overlapped timeouts); offline tests with a hasna test instance.
- **S5.3** production wiring: `broker_service` entry point, daily audit file, kill path, secret_paths, startup self-checks.
- **S5.4** taint table, record-only; `task_tainted` in the audit record.
- **S5.5** stdlib case runner + `scripts\s5-ipc-verify.ps1` (owner-run: UAC, ultron-broker and ultron-agent passwords) =
  G0 re-run through the IPC; includes `s5-launch-verify` broker self-test under model A.
- **S5.6** (before G3) scheduled task `ULTRON\Broker`, batch-logon launch-model test repeating the broker self-test.
G0 can be signed off after S5.5 PASS plus the owner decisions on 10-03/10-07b and contract items 7-10.

## 7. UNVERIFIED (in this design)
1. That `multiprocessing.connection` cannot set a pipe DACL (reason ctypes is chosen); exact CPython internals not read.
1a. That GENERIC_WRITE on a pipe includes FILE_CREATE_PIPE_INSTANCE, and that 0x00100083 is enough for a client (spike K1, K3).
2. Identification-level token query without SeImpersonatePrivilege; agent-side query of the broker's process token.
3. That `Start-Process -Credential` uses an interactive logon type and would be blocked by "Deny log on locally".
4. That the broker process ends with the owner's session under model A.
5. Batch logon right, task security descriptor, behaviour of every S4 result under batch logon.
6. RESOLVED (FACT, S5.0): the agent CAN open the broker for PROCESS_TERMINATE under the default DACL (section 8).
7. RESOLVED (FACT, S5.0 K2): Python `open()` on the pipe is refused (errno 13); only ctypes `CreateFileW(0x00100083)` works.

## 8. S5.0 result and broker self-protection (v1.2, DL-051, 2026-12-11)
Transcript `logs\s5-spike-20261211-011235.transcript.log` (SHA-256 B6B626DFA8B878D0CF6363D2435619EE530FBF1B312CEF700B0798D30BB026DC), owner-run elevated; both accounts started with `Start-Process -Credential` from the owner session. **Summary: 6 passed, 1 failed, 3 info.**
- FACT PASS: broker creates the pipe (FIRST_PIPE_INSTANCE, 1 instance); agent cannot create a second instance (winerror 5); agent ctypes client with exactly 0x00100083 connects; server reads caller SID = ultron-agent via ImpersonateNamedPipeClient (level 1, identification); owner (hasna) refused (winerror 5); server stops on `stop`.
- FACT INFO: Python `open(pipe,'r+b')` refused (errno 13); impersonation level 1; the agent can open the broker process with QUERY_LIMITED and read its token user (so the engine-side server check of section 2 is feasible and the new DACL must keep granting it).
- **FACT FAIL (K6): ultron-agent `OpenProcess(PROCESS_TERMINATE)` on the broker (pid 18680) succeeded** (TerminateProcess never called).
- Likely cause (UNVERIFIED): the secondary-logon tokens share the owner's logon SID, which the default DACL grants. Likely wider exposure (UNVERIFIED, S5.0b must test): VM_WRITE, CREATE_THREAD, thread context, token duplicate. Code execution as ultron-broker would bypass the broker and is **critical**.
- Severity (INFERENCE): kill alone = fail-closed DoS (no broker, no tools); a restarted broker can then be blocked by a pipe squatter (FIRST_PIPE_INSTANCE makes it exit). Must PASS before G0 sign-off and before any write-capable tool; does not block coding S5.2.
- **Decision (DL-051):** at startup, before the pipe exists, the broker (S5.3, ctypes) replaces, in this order, (1) the DACL of each existing thread (`D:P(A;;GA;;;<broker>)(A;;GA;;;SY)(A;;0x20000;;;OW)`), (2) its token DEFAULT DACL, (3) its token object DACL (agent TOKEN_QUERY 0x8 only; v1.3 correction: the default DACL must come first, because once the object DACL is replaced the process can no longer open its own token, FACT from a real child run of the S5.3 code), (4) its process DACL `D:P(A;;GA;;;<broker>)(A;;GA;;;SY)(A;;0x00101001;;;<hasna>)(A;;0x00101000;;;<agent>)(A;;0x20000;;;OW)` (hasna: TERMINATE|QUERY_LIMITED|SYNCHRONIZE for the kill switch; agent: QUERY_LIMITED|SYNCHRONIZE only; the OWNER RIGHTS ACE removes the implicit owner WRITE_DAC, found by the offline test where the test user owns the child). Zero hardened threads counts as failure. It then reads its own DACL back and compares; any failure -> exit before the pipe exists. Residual (recorded, accepted for G0): a handle the agent opened before hardening keeps its rights; launch model B (S5.6) should remove the shared logon SID (ASSUMPTION).
- New slice **S5.0b** (spike, `scripts\s5-harden-spike.ps1`, owner-run elevated, `-Harden off|on`): process rights VM_READ/VM_WRITE/VM_OPERATION/CREATE_THREAD/DUP_HANDLE/SET_INFORMATION/SUSPEND_RESUME/WRITE_DAC/TERMINATE; thread rights TERMINATE/SUSPEND_RESUME/SET_CONTEXT/GET_CONTEXT; token rights DUPLICATE/ADJUST_DEFAULT/IMPERSONATE. Expected `off`: record all as INFO (any write/exec right = critical). Expected `on`: all denied (winerror 5), QUERY_LIMITED + TOKEN_QUERY still opened. S5.3 grows by 1-1.5 h (ESTIMATE); S5.5 replays these cases against the real broker.

### S5.0b result (2026-12-11, owner-run elevated; FACT from transcripts)
- `-Harden off` (`logs\s5b-spike-20261211-062332-off.transcript.log`, SHA-256 5BC9079C83DCA668DC70DADEA95544327F96864BF67738A70F784B9646961D57): 4 passed, 0 failed, 22 info. The agent OPENED: PROCESS_TERMINATE, PROCESS_VM_READ, THREAD_GET_CONTEXT (5/5), TOKEN_DUPLICATE, TOKEN_IMPERSONATE (plus the allowed QUERY_LIMITED, SYNCHRONIZE, TOKEN_QUERY). Refused: VM_WRITE, VM_OPERATION, CREATE_THREAD, DUP_HANDLE, SET_INFORMATION, SUSPEND_RESUME, WRITE_DAC, thread TERMINATE/SUSPEND/SET_CONTEXT, TOKEN_ADJUST_DEFAULT. No write/execute right into the broker was open.
- `-Harden on` first attempt (062445): INCONCLUSIVE, wrong ultron-agent password (launch failure, not a machine result).
- `-Harden on` (`logs\s5b-spike-20261211-062735-on.transcript.log`, SHA-256 154C3431FA1DCE3203EE97AEE7FA9A8EC4A97A21DC6CBDE1C3F44B3FECD18F9B): **24 passed, 0 failed, 1 info.** harden() ran (threads=5) and read back the expected DACL; the agent opens only QUERY_LIMITED, SYNCHRONIZE and TOKEN_QUERY; every other case refused with winerror 5; pipe cases still pass. INFO: the owner (elevated) can open TERMINATE; the unelevated kill-switch half of 10-P3 stays for SEC-05 in S5.5.
- Meaning: the hardening method is proven on the real accounts as a spike. It is not yet production code (S5.3 test first), and the residual of handles opened before hardening remains.

### S5.3 (2026-12-11): what exists and what S5.5 must prove (owner-run)
Code (tests first, suite 382 passed / 7 skipped): `src\ultron\broker_harden.py` (harden + parsed read-back), `broker_service.py` (pinned SID file `runtime\config\broker-sids.txt`, LookupAccountSidW cross-check, token user must be the pinned broker, harden before audit and pipe, one-line failures, test mode only when the SID file is MISSING and the own account is not an ULTRON account, test roots inside the repo refused except `.pytest_tmp`), `broker_pipe.PipeServer` owner and DACL read-back.
UNVERIFIED until S5.5: (1) creation and ACL of the SID file by an elevated owner script (not written yet); (2) `LookupAccountSidW` as ultron-broker; (3) pipe owner as ultron-broker (may be Administrators: startup then fails closed and the owner must be set explicitly); (4) `python -I -m ultron.broker_service` finds `src` under `runtime\python-broker` (with -I, cwd and PYTHONPATH are ignored); (5) harden() on the real accounts (spike code proven, production code not yet); (6) overlapped mode and the close linger on the real accounts; (7) unelevated hasna kill (SEC-05) and 10-P1..P3 through the IPC.

## Amendment 2026-12-11 (G1.0, DL-075): section 3 items 1-2 superseded
Per owner decision d (DL-073): task ids are minted by the broker (`task.open`), unknown ids deny `E_TASK_UNKNOWN` (item 1 said `E_SCHEMA_INVALID`); taint is epoch-wide in `runtime\state\taint.json`, which replaces `tasks.jsonl` (item 2). See broker-interface-v1.md detail 13 and docs/architecture/g1-taint-plan-v1.md.
