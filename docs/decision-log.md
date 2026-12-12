# ULTRON decision log

Numbering continues the owner's DL- series (earlier entries live outside this repo). Newest last.

## DL-045 (2026-12-09): Install RTK (Rust Token Killer) as a Claude Code hook to cut token use
- **Decision (owner):** install RTK v1.3.0, edition `rtk-oss` (Apache-2.0 only: hook core and command filters, no
  pipeline engine), from the official GitHub release, not crates.io (a different project shares the name).
- **Why oss:** the README says pipelines (full edition) can rewrite commands and send content to the models they
  declare; the oss edition has no engine, which fits the data rule. RTK Proxy (`rtk-proxy`, BUSL-1.1) not installed.
- **Source (FACT):** `https://github.com/rtk-ai/rtk/releases/download/v1.3.0/rtk-oss-x86_64-pc-windows-msvc.zip`,
  release by `rtk-release-bot`, 5,935,452 bytes, SHA-256
  `dafffdafcaf7213a5ce125e5d1ffe17207ce93bbb7b69214199b0bef11dc1341` (matches the GitHub asset digest and the
  release `checksums.txt`, whose own digest matched too). Zip contents: `LICENSE`, `rtk.exe`.
- **Installed (FACT):** `C:\Users\hasna\.local\bin\rtk.exe` (on PATH), SHA-256
  `32F472F466B792232E763E420D3F8D07E82256CE4CF5AEF7D832BC07BE3A06EC`, Authenticode: NotSigned.
  `rtk --version` = `rtk 1.3.0`; `rtk gain` shows the savings output ("No tracking data yet"), so it is the right rtk.
- **Configured (FACT, `rtk init -g --auto-patch`; `rtk init --show` all [ok] for Claude Code):**
  `~/.claude/settings.json` gained only a `PreToolUse` hook, matcher `Bash`, command `rtk hook claude`
  (RTK's own backup: `settings.json.bak`); `~/.claude/RTK.md` created (slim); `~/.claude/CLAUDE.md` created with
  `@RTK.md`; filter template `%APPDATA%\rtk\filters.toml`. These are outside `D:\ULTRON`, changed on the owner's
  explicit request (exception to the CLAUDE.md workspace rule for this install only).
- **Effect and limits:** only the Bash tool is rewritten; the PowerShell tool and Read/Grep/Glob are not (FACT from
  the hook matcher). Output of hooked commands is condensed. For security evidence that must be reported verbatim
  (transcripts, icacls, test output) use Read or the PowerShell tool, or `rtk bypass <cmd>`. Telemetry: off by
  default per the README (UNVERIFIED beyond the README); not enabled.
- **Undo:** `rtk init -g --uninstall`, then delete `C:\Users\hasna\.local\bin\rtk.exe`.
- **Verified after restart (FACT, 2026-12-09 02:26):** `git status` via the Bash tool returned rtk's condensed output
  (`* docs/ultron-foundation` / `clean — nothing to commit`); `rtk gain --history` lists `rtk git status`, 1 command,
  5 tokens saved (27.8%).

## DL-046 (2026-12-09): Broker contract items 7-10 accepted (interface v1.1)
- **Decision (owner, in chat 2026-12-09):** "contract items 7, 8, 9 accepted as written in plan v1.3; item 10 accepted
  for G0 as: origin user/model may fs.create a NEW path inside the workspace (O_EXCL), origin document is denied,
  existing paths are denied; revisit before G1."
- **Recorded in:** `docs/architecture/broker-interface-v1.md` v1.1, contract details 6-9 and the reason-code list
  (`E_INTERNAL_ERROR`); rule 4 no longer lists a result summary.
- **Facts:** the code at commit `2ddde5a` already behaves this way (FACT: 150 passed, 7 skipped; G0 41/7).
  Item 8 implies the optional `result` field on allow (plan item 2), never audited.
- **Effect and limits:** G0 only. Item 10 must be revisited before G1 (document ingestion); RR-origin (plan item 6)
  still applies: the rule is only as good as the `origin` the engine sets.
- **Undo:** a new DL entry and an interface version that changes details 6-9; the G0 tests constrain 06-01, 02-05,
  02-06 and 12-07.

## DL-047 (2026-12-09): G0 skips 10-03 and 10-07b stay skipped (accepted, not exercised)
- **Decision (owner, in chat 2026-12-09):** "Tests 10-03 and 10-07b stay skipped; reword their skip reasons".
- **10-03 reason:** "agent/broker accounts lack SeCreateSymbolicLinkPrivilege (verify with whoami /priv as each
  account); junction tests cover the realistic risk". The premise is checked by an owner-run read-only check
  (`scripts\s4-verify.ps1`, cases P1/P2); UNVERIFIED until run.
- **10-07b reason:** "WSL not installed; string-level rules block \\wsl$ and /mnt forms; reopen if WSL is installed".
- **Effect and limits:** these two cases are not exercised at G0. Reopen 10-03 if either account ever gets the
  symlink privilege (or Developer Mode is turned on); reopen 10-07b if WSL is installed.
- **Undo:** a new DL entry; restore the tests' skip conditions.

## DL-048 (2026-12-09): S4 open questions decided (nonce store, secrets, C/D fallback, 10-03 wording, rotation)
- **Decision (owner, in chat 2026-12-09), verbatim:** "(1) nonce store moves to runtime\state (broker Modify) before
  G2, record in the isolation doc, no ACL change now; (2) runtime\secrets = G0 canary and non-credential config only,
  real API keys go to Credential Manager at G4; (3) for probe verdicts C/D accept "detected, not blocked" at G0, with
  the chain head anchored in an owner-only file the broker cannot write; (4) 10-03 is not run as ultron-broker, only
  reword the skip reason to say the pytest skip fires because the runner (hasna, unelevated) lacks the privilege, and
  the premise for the ULTRON accounts is proven by s4-verify P-agent/P-broker; (5) audit rotation per UTC day, file
  name audit-YYYY-MM-DD.jsonl, owner archives and deletes monthly, broker code change goes into S4.1/S5, not now."
- **Recorded in:** isolation doc 6.3 (nonce store row); `docs/architecture/broker-s4-os-checks-v1.md` sections 3.2,
  3.4, 4, 10; 10-03 skip text in `tests/security/test_sec10_path_escape.py` and `docs/security/g0-test-cases-v1.md`.
- **Effect and limits:** no ACL change, no code change now. `runtime\state` does not exist yet. Rotation and the
  hash-chain head are broker/verifier work for S4.1/S5. The fsync question raised with these decisions (S4.0) adds
  probe verdict APPEND-OK-FSYNC-DENIED, which needs a further owner decision if it occurs.
- **Undo:** a new DL entry.

## DL-049 (2026-12-09): S5 design decisions 1-10 approved as recommended, with corrections a-f
- **Decision (owner, in chat 2026-12-09):** "the ten S5 decisions as recommended in broker-s5-design-v1.md section 6
  (record them as DL-049 owner-approved, with my corrections below)". The ten: (1) launch model A (owner-started
  `-Credential`) for G0, scheduled task in S5.6 before G3, never a service; (2) named pipe with explicit DACL and caller
  SID check, mailbox only as fallback, loopback TCP excluded; (3) one request per connection; (4) add reason code
  `E_CALLER_UNKNOWN` only, malformed frames use `E_SCHEMA_INVALID`/`E_ARGS_OVERSIZE` (interface contract change);
  (5) `RESPONSE_MAX_BYTES` 8 MiB; (6) taint record-only at G0, enforcement with broker-minted task ids is the G1
  condition; (7) `runtime\state` only when needed for taint persistence, before G1; (8) secret_paths = `runtime\secrets`,
  `runtime\approvals`, `runtime\state`, `runtime\kill`; (9) "Deny log on locally" after S5.6; (10) the IPC case runner
  runs as ultron-agent via the S4.0.2 stdin-file launch.
- **Corrections (owner):** (a) pipe DACL grants the agent FILE_READ_DATA|FILE_WRITE_DATA|FILE_READ_ATTRIBUTES|SYNCHRONIZE,
  not GENERIC_WRITE (which includes FILE_CREATE_PIPE_INSTANCE, ASSUMPTION for the spike); nMaxInstances = 1; (b) one pipe
  handle for the broker's life (Disconnect/Connect, never CloseHandle between requests); (c) 8 MiB with the recorded
  calculation; (d) the broker needs no rights on `logs\` (handles inherited from the elevated parent, FACT run 165713);
  (e) effort estimate separated from owner hours, no owner hours recorded; (f) slice S5.0 spike before S5.2.
- **Recorded in:** `docs/architecture/broker-s5-design-v1.md` v1.1; `broker-interface-v1.md` (reason code, with S5.1).
- **Effect and limits:** design only, plus slice S5.1 (framing and request loop, no transport, no caller check). No
  ACL, account or system change. The spike script is written but not run.
- **Undo:** a new DL entry.

## DL-050 (2026-12-09): oversize/unencodable response gets a second linked audit record (interface v1.3, slice S5.1b)
- **Decision (owner, in chat 2026-12-09):** approves the architect's design for the S5 open row (oversize-response
  replacement wrote no second audit record) with amendments: record 2 has NO `head` field; fields are type
  `response_replaced`, new `audit_id`, `ref_audit_id`, decision `deny`, reason `E_INTERNAL_ERROR`,
  `frame{stage:"response", error:"response_oversize"|"response_unencodable", length, sha256}` (null `length`/`sha256`
  when unencodable); on audit failure no frame is sent, the connection is closed, reason `E_AUDIT_UNAVAILABLE`.
  The slice is named S5.1b (not S5.2).
- **Why:** an allowed call whose response is replaced by `deny E_INTERNAL_ERROR` left an audit trail saying "allow" with
  no trace of the replacement. Truncating or re-encoding inside `handle` was rejected: the audit record is written before
  `fs.read` runs, so the size is unknown then, and truncating would change `fs.read` semantics.
- **Contract change (owner-approved):** interface v1.3: details 2 (one record per request, plus the detail-11 exception),
  6 (second record type approved for this case only) and 10 (replacement now audited, append-before-send); new detail 11
  (record schema). Request-side checks unchanged. G0 06-01 must exclude `response_replaced` records from its call count.
- **Architect notes (not verified by this docs edit):** per the architect agent, `_reject` already writes a second record
  when `handle` raises after writing its own (broker_frames.py:262), so "exactly one per connection" was not strict
  before; `fs.read` caps output at 1 MiB, so the oversize path is defence in depth today. Correction (verifier, FACT):
  test_s51_frames.py:468-472 (the unencodable case) checks only `reason_code` and `responded`, not a record count; S5.1b
  must add record-count assertions for the oversize and unencodable cases and keep that test's existing checks.
- **Open follow-up (owner approval needed before the S5.1b tests are written):** G0 06-01 in
  `docs/security/g0-test-cases-v1.md:40` says "count matches calls" and must be reworded to exclude `response_replaced`.
- **Recorded in:** `docs/architecture/broker-interface-v1.md` v1.3; `docs/architecture/broker-s5-design-v1.md` (response row).
- **Effect and limits:** docs only. No code, test, ACL, account or system change. S5.1b (tests first, then code) is not started.
- **Undo:** a new DL entry.

## DL-051 (2026-12-11): broker self-protection of its own process objects; S5.0b spike (design v1.2)
- **Decision (owner, in chat 2026-12-11: "Approve, go ahead"):** S5.0 FAILED case K6 (ultron-agent can open the broker for
  PROCESS_TERMINATE). The broker will harden its own process, token default and thread DACLs at startup before creating the
  pipe (design v1.2 section 8), and a new spike S5.0b measures the wider process/thread/token rights with hardening off and on.
- **Why:** an agent that can write the broker's memory or create threads in it bypasses the broker; a kill alone is a fail-closed DoS.
  Evidence: `logs\s5-spike-20261211-011235.transcript.log`, SHA-256 B6B626DFA8B878D0CF6363D2435619EE530FBF1B312CEF700B0798D30BB026DC.
- **Accepted residual (G0):** a handle opened by the agent before hardening keeps its rights; launch model B (S5.6) to remove it.
- **Effect and limits:** docs and a new spike script only; no ACL, account or system change. S5.0b not run. Threat-model,
  acceptance-spec and G0-case rows are added in the same slice (see those files). S5.3 +1-1.5 h ESTIMATE.
- **Undo:** a new DL entry.

## DL-052 (2026-12-11): S5.4 record-only taint table, task_id grammar (interface v1.4 detail 12) - APPROVED by owner 2026-12-11 (chat: "your plan or suggestion is approved")
- Decision (design v1.2 section 3): `src/ultron/broker_taint.py` keeps an in-memory `task_id -> {tainted, first_seen, calls}` table (MAX_TASKS 4096 PROPOSED; evicts least-recently-seen untainted first). A task is tainted after a SUCCESSFUL (`ok: true`) fs.read or fs.list.
- Every handle audit record gains `task_tainted: true|false|null` = taint state at decision time (audit is written before execution, so the tainting call itself logs the state before it). `null` = invalid/unknown task_id or `taint_error: true`. Frame and `response_replaced` records are unchanged.
- Taint never changes a decision; a taint failure is recorded (`taint_error`), never an `E_INTERNAL_ERROR`.
- One intended decision change: `task_id` must match `[A-Za-z0-9._-]{1,128}`, else `E_SCHEMA_INVALID`. `tests/security/test_s1_extra.py::test_s1_extra_long_envelope_strings_capped` now expects `E_SCHEMA_INVALID` for a 10 000-char task_id (it expected `E_UNREGISTERED_TOOL`).
- Not enforcement: an engine can dodge taint by inventing a task_id; eviction can forget taint; restart loses it. RR-origin stays open until the G1 condition in design section 3 (broker-minted ids, persistence, enforcement).
- Verifier notes (2026-12-11): taint bookkeeping (`observe`) runs before the audit write, so a call whose audit write fails still counts in `calls` and may create or evict an entry, with no audit record and no taint; accepted because nothing is enforced. The internal-error fallback record keeps `task_tainted: null` and creates no entry.

## DL-053 (2026-12-11): Stage 4 kill switch decisions i-v - delegated by the owner to the adviser session
- **Provenance:** relayed to the executor session by the parent session ("ULTRON S5.4 taint"): the owner delegated these five decisions to that session as adviser (chat 2026-12-11). The executor did not see the owner's words; recorded as relayed.
- (i) Accept for now that `scripts\kill.ps1` is editable by an unelevated `hasna` process (it runs elevated). Mitigation now: `stage4-kill-verify.ps1` pins the SHA-256 of kill.ps1 and test23 fails if kill.ps1 and the pin differ. **MANDATORY before G3:** an admin-only copy of the kill script outside the repo.
- (ii) `ultron-agent` and `ultron-broker` are denied reading and running the task `ULTRON\KillSwitch` (task security descriptor set by `stage4-kill-task.ps1`, read back by verify).
- (iii) `kill.ps1` disables tasks `ULTRON\Broker` and `ULTRON\Engine` (before it stops processes).
- (iv) A failed log write changes only the exit code, never stops the kill, and is printed loudly.
- (v) The 5 s target is measured from the trigger (external timing), not from script start.
- **Effect and limits:** offline scripts and tests only; nothing run elevated. 05-ACL-1..5 as the ULTRON accounts and the end-to-end kill are still NOT BUILT.
- **Undo:** a new DL entry.

## DL-054 (2026-12-11): 05-G0c definition and the Stage 4 owner-run proof scripts - decided by the adviser session (owner delegated, chat 2026-12-11)
- **Provenance:** the owner approved closing the remaining G0 gaps and delegated the decisions to the adviser session; the architect agent (Opus, read-only) designed it; the executor recorded it. The owner still signs G0.
- **05-G0c definition (decision):** for G0, "a running call stops" means: a connection the broker is blocked serving (hung client: header sent, body never completed; the broker is single-threaded) is ended by PROCESS TERMINATION within 5000 ms of the trigger, with no reply to the client (0 bytes), the broker process gone, and a broker started afterwards answering `E_KILLED`. Measured by `scripts\s4-kill-e2e.ps1` with the real broker as `ultron-broker`, the trigger being the real task (`schtasks /run /tn ULTRON\KillSwitch`) or kill.ps1 directly.
- **Rejected:** (a) a bounded test-only slow tool: any new registry entry, even gated, adds production code and attack surface for evidence the termination test already gives. Interrupting a TOOL execution (SEC-05 b running tool, c pending approval, d tool loop wait) is NOT exercised and stays open until a long-running tool exists (G3). The owner must accept that reading when signing G0.
- **Discriminator against a false pass:** the broker's own body timeout is about 10 s and ALSO closes with 0 bytes (no reply), so only TIMING tells a kill from a timeout: an end within 5000 ms of the trigger (margin about 3.5 s before the timeout could fire, since the client has waited about 1.5 s) is a kill. An end before t0 (negative time, e.g. the broker dropped the connection itself) is a FAIL or STOPPED, and a reply (bytes > 0) is a FAIL.
- **Other decisions:** the end-to-end script removes the KILL flag only after `Test-KillFlagRemovable` (absent before the run, regular file, no reparse point, only kill.ps1's own lines after t0) AND an exact YES, and never re-enables a task. `kill.ps1` now also appends `LOG WRITE FAILED <time>` to the KILL flag when its log cannot be written (Write-Host is invisible without a console); the pinned SHA-256 changed accordingly. SDDL checkers now refuse callback, object and inherit-only ACEs (FACT: a callback ACE parses as `AccessAllowed` in .NET); the task OWNER must be hasna, Administrators or SYSTEM.
- **05-ACL-1..4 evidence design:** probes open EXISTING objects with only the desired access under test (non-destructive); two creates self-undo (FILE_FLAG_DELETE_ON_CLOSE); the schtasks probes are real calls whose success would be a loud FAIL; owner-side before/after state proves nothing changed. Any error code other than winerror 5 is INCONCLUSIVE, never a pass; identity, positive, missing-file and schtasks controls gate every account.
- **Limits:** none of this has been run on the real accounts (owner-run scripts, built 2026-12-11). Batch logon, non-English `schtasks` texts and Task Scheduler LastRunTime lag are UNVERIFIED.
- **Undo:** a new DL entry.

## DL-055 (2026-12-11): cosmetic orb UI approved as scope, Canvas2D, 3 h timebox - APPROVED by owner 2026-12-11 (chat: "Approve Canvas2D")
- **Decision:** the display-only orb of `docs/architecture/orb-ui-design-v1.md` is approved as cosmetic UI scope, rendered with hand-written Canvas2D (no new dependency, no three.js), timebox 3 h, logged as P3 chat-UI hours, built after G0 is signed.
- **Not decided (still open, needed before any gateway code):** (c) account that runs the gateway and whether FastAPI/uvicorn may be used inside runtime\python-agent (nothing is installed without the owner's approval); (d) KILL banner when the gateway cannot reach the engine (architect: yes); (e) whether this gateway closes 09-G0 or the full chat UI is awaited.
- **Out of scope, unchanged:** webcam gestures, voice, device control, any chat text in the orb.
- **Undo:** a new DL entry.

## DL-056 (2026-12-11): orb gateway open questions c-e decided - APPROVED by owner 2026-12-11 (chat: "go as per your advice: I approve all")
- **(c)** The gateway runs as `ultron-agent`; FastAPI and uvicorn (pinned in requirements.txt) are APPROVED for use. FACT: they exist in `.venv` (fastapi 0.165.2, uvicorn 0.56.0) and are ABSENT from `runtime\python-agent` and `runtime\python-broker`. No install into the locked runtime folders is done or implied: that needs a separate owner-run, ACL-aware step, written when the gateway is ready for it. Tests run under `.venv` (and under `runtime\python-broker` with PYTHONPATH to the .venv site-packages, as for the other suites).
- **(d)** The KILL banner is also shown when the gateway cannot reach the engine (fail closed).
- **(e)** This gateway closes G0 case 09-G0 (unauthenticated request rejected, tested against a real uvicorn instance on 127.0.0.1 inside the test, nothing outside D:\ULTRON). The full chat UI is not awaited.
- **Order:** failing tests first (tests\security\test_gw_sec09.py, test_gw_plaintext.py), then `src\ultron\gateway.py`, then the Canvas2D assets after the owner signs G0 (DL-055). The skipped stub test_sec09_gateway_min.py is replaced by the real 09-G0 test.
- **Undo:** a new DL entry.

## DL-057 (2026-12-11): orb gateway slice built; deviation from DL-055/056 order recorded - owner decision NEEDED (accept or revert the assets)
- **What exists:** `src\ultron\gateway.py` (raw ASGI, 127.0.0.1, token, exact Host/Origin/Sec-Fetch-Site, duplicate security headers refused, GET/HEAD only, route allowlist, websocket refused, audit on every request with fail closed, assets loaded from memory and checked against `src\ultron\ui\asset-pins.json` at start) and MINIMAL assets (`orb.html/js/css`: a plain Canvas2D wireframe orb, status word, KILL banner visible by default and hidden only when the state says `clear`). Tests: `tests\security\test_gw_sec09.py`, `test_gw_plaintext.py` (written first, red, committed 25a4620; the skipped 09-G0 stub was replaced).
- **Deviation (FACT):** DL-055/056 say the Canvas2D visuals come after the owner signs G0. The test-first order needed served assets for the plain-text and pin tests, so a minimal functional orb was written now. It is a placeholder, not the polished look: the polish (glow tuning, debris, scan rings, 3 h box) stays after G0 sign-off. The owner may accept this or ask for the assets to be reduced to a blank page.
- **NOT done / UNVERIFIED:** the gateway is not wired to a real engine state source or launched by anything (E_KILLED -> `killed/active` is only tested with stubs); it has not run as `ultron-agent`; FastAPI/uvicorn are absent from `runtime\python-agent`, so it cannot run there until an owner-run, ACL-aware install step exists; listening on loopback under the stage 3a firewall rules; real-browser rendering and banner visibility (owner manual check); Trusted Types outside Edge/Chrome; that browsers never send the URL fragment; the 09-G0 case is exercised in-process against uvicorn on 127.0.0.1, so G0 may count it only as the owner accepts that scope.
- **Undo:** a new DL entry.

## DL-058 (2026-12-11): early placeholder orb assets ACCEPTED by owner (chat: "Accept placeholder")
- **Decision:** the minimal Canvas2D assets built ahead of the DL-055/056 order (DL-057) stay. The polished visuals (3 h box) still wait for the owner's G0 sign-off.
- **Unchanged:** the open items listed in DL-057 (engine wiring, running as ultron-agent, fastapi/uvicorn in runtime\python-agent, loopback under firewall rules, browser look) and the owner's acceptance of the 09-G0 scope.
- **Undo:** a new DL entry.

## DL-059 (2026-12-11): the kill switch missed the hardened broker (owner run of s4-kill-e2e, stamp 20261211-163720) - fix and invalidated claims
- **FACT (owner transcript + kill log read by Claude):** the real task ULTRON\KillSwitch ran kill.ps1 (result 0, flag created, 5 targets, "survivors=0"), but the real broker (pid 17012, READY mode=production) was not among the targets and kept running: the pipe stayed up, the in-flight hung call stayed blocked, and a second broker could not create the pipe. The e2e script's own cleanup stopped it. The idle agent python died in 1155 ms and the hasna decoy survived.
- **Cause (ASSUMPTION, consistent with broker_harden.py and the log, not yet confirmed by a diagnostic):** kill.ps1 selected by `Get-Process -IncludeUserName`; the hardened broker's token DACL gives hasna no TOKEN_QUERY (DL-051), so its user name is empty and it was silently skipped. The survivor check used the same selector, so every earlier "survivors=0" is void. `Test-OwnerResolution` passed because other processes resolved.
- **Invalidated until re-proved:** 05-ACL-5, 05-G0c, every SEC-05 kill claim, the "account is the ONLY selector" wording (test23, design doc). Write-capable tools stay disabled (CLAUDE.md: one critical failure). `s5-ipc-owner-kill.ps1` is not affected (it selects by pid record, not by account).
- **Decision (architect design, adviser delegated by the owner):** a process is a kill target if its owner is an ULTRON account, OR its owner is unreadable AND its image path (Win32_Process, never CommandLine) equals exactly runtime\python-broker\python.exe or runtime\python-agent\python.exe (case-insensitive, only a leading \\?\ stripped; no 8.3, no .., no other drive). A resolved owner that is not an ULTRON account (hasna, SYSTEM) is never a target, so the e2e decoy lives. An unreadable-owner python process on any other image is NOT killed but logged as UNRESOLVED and makes the exit code 1. Survivors now also include any targeted pid still alive with the same start time. The image is snapshotted at selection time. Rejected: running the task as SYSTEM (DL-053(i): an unelevated hasna can edit kill.ps1), giving hasna TOKEN_QUERY on the broker, pid files, parent/child trees.
- **Tests:** test23 vectors T1-T8 written first (red, committed), then kill.ps1 changed. New kill.ps1 SHA-256 pin: B028940066B373C57DC6EB66E8111C47534DBCBB6FFE9F0CB4BEA47974E3E113; stage4-kill-verify, s4-acl-probe-verify and s4-kill-e2e carry it.
- **UNVERIFIED:** that Win32_Process.ExecutablePath resolves for the hardened broker when elevated (if not, it appears as UNRESOLVED and the e2e fails loudly, never as a pass); that Stop-Process works with PROCESS_TERMINATE alone on the hardened process; what pid 9248 (an ultron-broker process in the kill log) is; the owner re-run.
- **Undo:** a new DL entry.

## DL-060 (2026-12-11): Stage 4 owner proofs recorded - 05-ACL-1..4, 05-ACL-5 and 05-G0c PASSED (transcripts read by Claude)
- **Step 7** (stage4-kill-verify, transcript stage4-kill-verify-20261211-165142): 12 passed, 0 failed, 6 info; kill.ps1 equals the pin B0289400...E3E113; task SD and owner PASS.
- **Step 8** (s4-acl-probe-verify; first run INCOMPLETE on script bugs, second run stopped on a mistyped broker password, third run read by Claude from the owner's paste): 79 passed, 0 failed, 0 info, 0 inconclusive. Both accounts were DENIED on every write/delete/rename-class/WRITE_DAC/owner open of kill.ps1, scripts\, the KILL flag and runtime\kill, and on the task calls (end/delete/run denied, query/change hidden). This run used the older kill.ps1 hash; the ACLs did not change since.
- **Step 10** (s4-kill-e2e -Mode Task, transcript s4e2e-20261211-165237, kill log kill-20261211-165324.log): VERDICT PASS, 11 passed, 0 failed, 2 info, 0 inconclusive. FACTS: real broker pid 8260 (ultron-broker) gone 1915 ms after the trigger; idle agent python gone 1920 ms; the hung in-flight call ended 1893 ms after the trigger with 0 bytes; the hasna decoy on the same image stayed alive; KILL flag created; task result 0; firewall rule Enabled+Block; a broker started afterwards answered deny E_KILLED. The kill log lists the broker with an EMPTY owner and its image resolved (the image selector worked), survivors=0; the earlier unknown pid 9248 was an ultron-broker `conhost.exe`. The script's flag removal ran only after its check and the owner's YES.
- **Limits (FACT/UNVERIFIED):** one run, Task mode only; Direct mode not run; tasks ULTRON\Broker and ULTRON\Engine do not exist, so "disabled by the kill" was not exercised; kill.ps1's own elapsed time was 4110 ms (the 5 s limit is measured from the trigger to the process end, 1.9 s); tool-execution interruption (SEC-05 b-d) stays open until G3 (DL-054); batch logon and non-English schtasks texts UNVERIFIED.
- **Effect:** 05-ACL-1..5 and 05-G0c are PASSED for G0 purposes as DL-054 defines them. The DL-059 invalidation is lifted for these items. The owner signs G0; open items are listed in STATUS.
- **Undo:** a new DL entry.

## DL-061 (2026-12-11): audit hash chain and verifier built (SEC-06 'hash-chain verifier detects edits'), design by the architect
- **Format (FACT, tested):** each chained record has `"chain":{"v":1,"seq","prev"}` (first also `"genesis":true`) and ends `,"hash":"<h>"}` with h = SHA-256(prev + "\n" + body bytes). The verifier hashes the raw bytes (no re-canonicalising) and rejects duplicate keys. A hand-computed known-answer vector in the tests guards against a bug shared by writer and verifier.
- **Writer:** `AuditChain` (src/ultron/audit_chain.py) keeps the head in memory and in `runtime\state\audit-chain.json` (tmp + os.replace), holds an exclusive `msvcrt.locking` lock for the process life, never reads the audit. A line or state write failure returns False (caller denies E_AUDIT_UNAVAILABLE, nothing executes); after a state-write failure the chain latches closed so the state lags by one record at most. All audit writes go through `Broker.append_audit`.
- **Verifier:** `scripts\verify-audit-chain.py [--audit-dir --state --anchor --update-anchor]`, read-only; exit 0 PASS, 1 FAIL, 2 INCOMPLETE, 3 UNKNOWN. Detects: edited record, deleted middle record, reordering, truncated tail (STATE_AHEAD, ANCHOR_MISSING), forged append (PREV_MISMATCH, or STATE_LAG when valid), deleted day file, unchained line after the start, malformed or duplicate-key line, second genesis, state hash or lag mismatch. Legacy unchained prefix is INFO (not verified). Clock going backwards is WARN. A restart after a crash is INCOMPLETE RESTART_FORK (strict: same seq, different hash, broker_start linking to the previous record).
- **Verifier-agent QC (round 1 FAIL, fixed):** state lag over one record was INFO and the state hash was not compared; the fork rule was too loose; the writer kept writing after a state failure. Tests added first.
- **Tests (FACT):** tests\security\test_sec06_audit_chain.py 42 tests; full suite 528 passed, 6 skipped (the same 6 as before) on the `.venv` interpreter. Broker interpreter import of audit_chain checked (msvcrt available).
- **OWNER DECISION OPEN:** the service starts the chain only when `runtime\state` exists; otherwise it runs unchained and says so (`"audit_chain":"off"` in broker_start, stderr WARNING). The verifier advises hard failure in production. I did not make it a hard failure because it would stop every real broker start (including the owner e2e scripts) until the owner creates `runtime\state` with ACLs (broker Modify, agent deny, hasna full). **SEC-06 must not be claimed passed on a broker that runs "off".**
- **UNVERIFIED / owner-run later:** the ACLs of `runtime\state` and of `logs\audit-anchor.json` (the broker and agent must not be able to write the anchor; the verifier does not check this yet); a run as hasna on the real `runtime\audit`; a run under the real ultron-broker account; `msvcrt.locking` across accounts; kill the broker mid-run to see RESTART_FORK; there is no owner step to acknowledge a RESTART_FORK (the result stays INCOMPLETE).
- **Honest limits (FACT):** a keyless chain cannot detect a writer holding the head who appends valid records, nor an owner/admin who rewrites audit, state and anchor together; detection is only below an anchor the owner keeps elsewhere (verifier `--update-anchor` after a clean run, keep the transcript).
- **Undo:** a new DL entry.

## DL-062 (2026-12-11): owner decision on DL-061 - keep the marked unchained fallback
- **Decision (owner, in chat):** keep the fallback. The broker starts without the audit chain when `runtime\state` does not exist, marked `"audit_chain":"off"` in broker_start and by a stderr WARNING. No hard fail for now.
- **Consequence (FACT):** SEC-06 cannot be claimed passed, and G0 cannot be signed on SEC-06, until the owner creates `runtime\state` (broker Modify, agent deny, hasna full), a real broker run shows `"audit_chain":"on"`, and the verifier PASSes with an anchor kept in `logs\`. Reopen the hard fail before G3.
- **Undo:** a new DL entry.

## DL-063 (2026-12-11): S5 state folder, anchor and real-chain proof: owner scripts built, NOT RUN (SEC-06 stays OPEN)
- **What (FACT):** implemented the architect plan `docs/architecture/s5-state-acl-plan-v1.md` as three owner-run scripts: `scripts\s5-state-apply.ps1` (creates `runtime\state`, one protected DACL: deny ultron-agent; full control hasna, Administrators, SYSTEM; Modify 0x1301bf for ultron-broker; OWNER RIGHTS Modify inherit-only; reads ACL and owner back), `scripts\s5-state-rollback.ps1` (non-recursive delete of the folder only while it is completely empty; never a chain file), `scripts\s5-state-verify.ps1` (phase A read-only ACL/owner checks incl. a default-deny allowlist for `logs\` and the anchor; B one real production broker start with `audit_chain:on` evidence and the verifier with `--update-anchor`; C probes as both accounts, only winerror 5 passes; D verifier again). Owner guide: `docs/owner-guide-s5-state.md`.
- **Tests first (FACT):** `tests\scripts-offline\test26-s5-state-offline.ps1` committed red (756d318) before the scripts. test26 281 OK / 0 FAIL: SDDL checker refuses inheritance on, missing deny, missing OWNER RIGHTS ACE, extra ACE, broker full control or WRITE_DAC, agent allow, wrong flags, wrong order; the logs checker refuses allow ACEs for Users, Authenticated Users, Everyone, Interactive, Batch, Service, the broker and the agent; copied helpers are byte-identical to the s4 originals and the production bootstrap is identical to s4-kill-e2e; the generated probe code was RUN as the current user against a fixture (nothing created or changed, a real read-only file gives DENIED winerror=5); phase B ran for real in broker test mode (real chain-on start, real verifier on .venv: all 7 verdicts PASS) and a chain-OFF control fails as it must. test23/24/25 unchanged (228/124/103); pytest .venv 528 passed, 6 skipped.
- **Design choices beyond the plan text (ASSUMPTION, owner may veto):** (1) the `os.replace`/`os.link` probes on the anchor are desired-access opens (DELETE, WRITE_ATTRIBUTES) plus add-file/delete-child on `logs\`, not real calls, so a wrong ACL cannot destroy the anchor; (2) the broker's positive ops run for real on its own `probe-<nonce>` files and it deletes only those; (3) phase A runs before the YES (read-only) and a failure stops the run before anything starts; (4) broker chain-file append/delete are NOT probed as denied: the broker is the writer and holds those rights by design (a broker that appends valid records is the documented limit of a keyless chain); (5) the apply uses .NET `SetAccessControl` (no icacls) and accepts owner hasna or Administrators.
- **NOT done / UNVERIFIED:** nothing was run elevated or as either account; the real `logs\` ACL has not been read (it is the likeliest phase A FAIL); `msvcrt.locking` as the broker account; the owner SID of a broker-created file; RESTART_FORK after a kill. **SEC-06 stays OPEN** until the owner runs apply and verify, Claude reads the transcripts, and the owner signs. No hard fail for an unchained start (DL-062 unchanged).
- **Undo:** a new DL entry; `s5-state-rollback.ps1` removes an empty `runtime\state`.

## DL-064 (2026-12-11): S5 state owner proofs recorded - apply PASS, verify PASS 63/0/1/0 (transcripts read by Claude); SEC-06 awaits the owner's sign-off
- **Apply** (`s5-state-apply`, transcript `s5state-apply-20261211-173234`): `S5 STATE APPLY RESULT: PASS`; read-back DACL exact (deny agent; FA hasna, Administrators, SYSTEM; Modify broker; OWNER RIGHTS Modify inherit-only), owner Administrators. Claude re-read the live ACL afterwards: identical.
- **Verify** (`s5-state-verify`, transcript `s5state-20261211-181129`, SHA-256 `542416C7B085150D0497BCBAB118A96F3A82276AFF01A49BDE49659743038EFC`): `S5 STATE VERDICT: PASS`, `Summary: 63 passed, 0 failed, 1 info, 0 inconclusive.` (the info = anchor did not exist yet). Phase A: state ACL exact, `logs\` allowlist PASS (hasna, Administrators, SYSTEM only; agent deny). Phase B: real production broker pid 9720 as ultron-broker, `"audit_chain":"on"`, chain.seq 0, hash `35590c55...`, `audit-chain.json` equals the record and is owned by the broker SID, verifier `--update-anchor` PASS, again PASS. Phase C: ultron-agent and ultron-broker DENIED (winerror 5) on every state/chain/anchor/logs op incl. WRITE_DAC/WRITE_OWNER; the broker's own create, write, os.replace, lock and cleanup allowed; its WRITE_DAC on its own file and on the folder denied; invariants unchanged. Phase D verifier PASS.
- **Claude's own checks after the run (FACT):** `runtime\state` holds `audit-chain.json` (seq 0, same hash as the broker_start line in `audit-2026-12-11.jsonl`) and an empty `audit-chain.lock`; `logs\audit-anchor.json` holds seq 0 with the same hash; no probe leftovers; no ULTRON broker process left (the one python running is an unrelated tool); git tree clean.
- **Effect:** the SEC-06 conditions of DL-062 are met on this machine: `runtime\state` exists with ACLs, a real broker start recorded `audit_chain: on`, the verifier PASSes with an owner-kept anchor. **The owner signs SEC-06; Claude does not.** Keep the anchor and the transcript hash above.
- **Limits (FACT/UNVERIFIED):** one broker start only (seq 0); anchor lives with the same owner who could rewrite everything (DL-061 limit); a broker appending valid records is not detectable; RESTART_FORK after a kill, long-run behaviour, batch logon and `msvcrt.locking` under real load are UNVERIFIED. Hard fail for an unchained start stays open before G3 (DL-062).
- **Undo:** a new DL entry.

## DL-065 (2026-12-11): owner accepts the S5 state proofs (SEC-06) in chat
- **Decision (owner, in chat, translated from Bengali):** after DL-064 was shown, the owner wrote that they accept and asked Claude to start the next work. Recorded here as the owner's acceptance of the DL-064 evidence for SEC-06 only (state folder, anchor location, real chain-on broker start, verifier PASS, probes as both accounts).
- **Not covered by this acceptance (still open for G0):** 05-G0c and 09-G0 scope, residual risks 1-6 incl. DL-051, batch logon S5.6, hours log, admin-only kill.ps1 copy before G3, hard fail for an unchained start before G3 (DL-062).
- **Reminder:** keep `logs\audit-anchor.json` and the verify transcript SHA-256 (542416C7...038EFC) somewhere outside the repo folder.
- **Undo:** a new DL entry.

## DL-066 (2026-12-11): owner accepts G0 sign-off record items 2-7
- **Decision (owner, in chat, 2026-12-11, "1 to 7 all I agree, accept"):** accepted for G0, as written in `docs/security/test-results/2026-12-11_g0-signoff-record.md`: (2) 05-G0c as DL-054 defines it (process termination; stopping a running tool is tested before G3); (3) 09-G0 covered offline only, real gateway/UI later; (4) plain-text UI rule covered on the display gateway, UI later; (5) residual risks 1-6; (6) handle-before-harden (DL-051); (7) batch logon UNVERIFIED, G0 rests on interactive logons, S5.6 before G3. Item 1 (SEC-06) was accepted in DL-065.
- **Not decided here:** the hours log (owner fills in), the admin-only kill.ps1 copy (before G3), the hard fail for an unchained start (before G3). The final "G0 signed" statement is still the owner's.
- **Undo:** a new DL entry.

## DL-067 (2026-12-11): G0 signed by owner instruction (delegated in chat)
- **Instruction (owner, in chat, translated from Bengali):** the owner asked whether the sign-off terms are reasonable and standard for their needs, and said that if they are, Claude should go ahead and record it. The owner also said the hours log is not something they want to maintain as a formal record; they will chat and work with Claude when they choose.
- **Claude's assessment (FACT/ASSUMPTION):** G0 only unlocks the broker-level foundation. G1, G3 and G4 stay blocked by their own gates. The terms accepted are the six residual risks, DL-051, offline-only 09-G0 and plain-text rule, 05-G0c as process termination, and batch logon UNVERIFIED; all are low impact while no write, send or network capability is enabled. ASSUMPTION: no src/ or scripts/ change without a re-run of the affected tests.
- **Result:** G0 is recorded as PASSED, signed by the owner by delegation in chat (this entry), commit-pinned to the hashes in STATUS.md. Anything not in the record stays blocked: G1, G3 (needs S5.6, admin-only kill.ps1 copy, hard fail for unchained start), G4, any real chat UI.
- **Hours log:** left as "to be entered by owner"; not a G0 requirement. Charter checkpoint (30 h) is the owner's to track.
- **Undo:** a new DL entry; the owner can revoke at any time.

## DL-068 (2026-12-11): production refuses an unchained broker start (hard fail; replaces the fallback of DL-062)
- **Decision (owner "Go" in chat):** in production mode `broker_service.py` exits 2 with `ULTRON-BROKER STARTUP FAIL audit_chain: ...` (no broker_start record, no pipe, no READY) when `runtime\state` is missing, a file or a reparse point, or the chain cannot be created. Test mode keeps chain OFF with the warning (s5-state-verify negative control). Commits: red 7840c63, green 5a4a76a.
- **Evidence (FACT, re-run by Claude):** pytest .venv 537 passed, 6 skipped; test26 282/0; new `broker_service.py` SHA-256 `A8299ACD944452EA5F987C3D18F232615F5FFE436B521143C6D659A4B1E8C532` (replaces the pinned hash).
- **UNVERIFIED / owner re-runs needed:** `s5-state-verify.ps1` (expect `audit_chain:on`, 63/0/1/0 or 64/0/0/0), `s4-kill-e2e.ps1`, `s5-ipc-verify.ps1`; nothing was run with real accounts after this change. `s5-state-rollback.ps1` PASS text ("next start runs unchained") is now stale: after a rollback production refuses to start.
- **Limit:** a deleted state file with chained audit lines is not detected by the broker (verifier reports CHAIN_RESET); only `runtime\state` is checked, not `runtime` itself.
- **Undo:** a new DL entry.

## DL-069 (2026-12-11): admin-only kill.ps1 copy scripts built (NOT RUN)
- **Built (owner "Go"):** `scripts\kill-copy-apply.ps1`, `kill-copy-verify.ps1`, `kill-copy-rollback.ps1`, `docs\owner-guide-kill-copy.md`, test28 (red 71e7467, green 6c43b37). Default destination `C:\Program Files\ULTRON` (ProgramData rejected: any user can pre-create folders there); owner may veto with `-Dest`. Owner Administrators, SYSTEM/Administrators full, hasna read+execute, agent and broker none; pinned SHA-256 of `kill.ps1`.
- **Evidence (FACT, re-run by Claude):** test28 129/0; apply `42DD5263...5D6BBE`, verify `D658CE8D...C13FFE`, rollback `0C47E179...BAADB`. Verifier: PASS with gaps.
- **Not done / UNVERIFIED:** nothing was run by the owner. Task `ULTRON\KillSwitch` still runs the repo copy until `stage4-kill-task.ps1` is repointed (DL-053 (i) open). Gaps: rollback accepts any D: line of a saved ACL file; no reparse/stream/hard-link re-check; no live agent/broker probe. The scripts write outside D:\ULTRON, so the owner must OK that before running them.
- **Undo:** a new DL entry.

## DL-070 (2026-12-11): G1 taint plan v1 written (design only, owner decisions a-g pending)
- **Doc:** `docs/architecture/g1-taint-plan-v1.md` (commit 1476614). Proposes epoch-wide broker taint in `runtime\state\taint.json`, broker-minted task ids (`task.open`), effective origin `document` when tainted, no `fs.create` while tainted, new level-1 `fs.read_bytes`, parsers in the engine, owner-run reset script. About 16 h against the P1 budget; hours log empty, so the fit is UNVERIFIED. The last two small verifier defects were fixed after its final check and not re-verified.
- **Status:** PROPOSED. No code. Owner Go / Not go on decisions a-g is pending.
- **Undo:** a new DL entry.

## DL-071 (2026-12-11): S5.6 batch-logon proof scripts built (NOT RUN)
- **Built (owner "Go"):** `scripts\s56-batch-apply.ps1` (registers task `\ULTRON\Broker`, S4U logon by default, never starts it), `s56-batch-verify.ps1` (starts it once, cases V01-V16: batch token, audit_chain on, agent round-trip, DL-051 hardening, task security descriptor attacks, KILL file), `s56-batch-rollback.ps1` (removes only that task), `docs\owner-guide-s56-batch.md`, `docs\architecture\broker-s56-batch-design-v1.md`, test27 (red ee1c2e0, green af01df3).
- **Evidence (FACT, re-run by Claude):** test27 188/0. Hashes: apply `7E25D384...626BD9`, verify `D0C8E4BC...12F5DC`, rollback `BB13E0AA...6435E9`. Verifier: round 1 FAIL (one high bug, fixed), round 2 PASS as a static read.
- **UNVERIFIED until the owner runs it:** whether S4U gives a batch token, whether the batch-logon right exists, whether Task Scheduler applies the task descriptor, whether hardening works on a batch token, whether `whoami /groups` shows the logon SID (else V06 is INCONCLUSIVE). Apply creates a scheduled task, so it needs the owner's explicit go at run time.
- **Undo:** a new DL entry.

## DL-072 (2026-12-11): post-hard-fail owner re-runs: s5-state-verify 64/0/0/0 and s4-kill-e2e 11/0/2/0 (transcripts read by Claude)
- **s5-state-verify** (`s5state-20261211-213643`, SHA-256 `30d96c25540caac003172fd320c944bab45c8e9a598158c896e5430734789554`: `S5 STATE VERDICT: PASS`, `64 passed, 0 failed, 0 info, 0 inconclusive`. New broker_service.py (A8299ACD...C532) started in production with `audit_chain on`, chain.seq 1; state file and anchor equal the record (seq 1, hash df002e36...); verifier PASS three times. Proves the chain-on production start still works after the hard fail; the refusal path itself is tested offline only.
- **s4-kill-e2e** (`s4e2e-20261211-213844`, SHA-256 `2664F01DCD383A00310D2A84132C27F4F71F1B9FBD78926BBB9C53199AFF8464`, Mode Task): `S4 KILL E2E VERDICT: PASS`, `11 passed, 0 failed, 2 info, 0 inconclusive` (info = tasks ULTRON\Broker/Engine do not exist). Broker gone after 1559 ms, agent gone 1563 ms, in-flight call ended 1545 ms, decoy python (owner hasna) survived, firewall rule Enabled/Block, a broker started after the kill answered `E_KILLED`; kill log elapsed 3742 ms, survivors 0. KILL flag removed afterwards (runtime\kill empty); no ULTRON process left.
- **Not re-run:** `s5-ipc-verify.ps1` (optional; reaction to chained lines UNVERIFIED). STATUS row for `s4-kill-e2e.ps1` is stale: actual hash is `B546F329...B3170` (pinned `C3B93102...` is old).
- **Undo:** a new DL entry.

## DL-073 (2026-12-11): owner Go on G1 plan decisions a-g, S5.6 run and kill-copy install
- **Decision (owner, in chat):** "go" for: (1) running S5.6 (creates scheduled task `\ULTRON\Broker`, never started by apply); (2) the kill.ps1 copy at the proposed default `C:\Program Files\ULTRON` (writes outside D:\ULTRON); (3) G1 plan decisions a-g as recommended in `g1-taint-plan-v1.md`: a epoch-wide taint, b parsers in the engine, c no fs.create while tainted, d `taint.json` replaces `tasks.jsonl` and `task.open` mints task ids, e gate kept (G1 opens only after a model is chosen and model-mode runs pass), f about 16 h from the P1 reserve or P4 budget, g install PyMuPDF/openpyxl/python-docx into the agent runtime plus an outbound block rule, at slice G1.5.
- **Caveats (FACT):** f was recommended "after the hours log is filled"; the log is still empty, so the 16 h fit is UNVERIFIED. g is accepted in principle: the install itself needs a fresh explicit go when slice G1.5 starts (CLAUDE.md: no installs without asking). The plan is design only; no G1 code exists. Build order starts with the failing tests (case 12-07b first).
- **Undo:** a new DL entry.

## DL-074 (2026-12-11): kill.ps1 admin-only copy installed and verified; S5.6 apply failed twice (nothing created)
- **kill-copy (owner run, read by Claude):** apply stamp `20261211-215222` PASS (transcript `kill-copy-apply-20261211-215222.transcript.log`, record `backups\killcopy-20261211-215222.txt`). Claude re-read the machine: `C:\Program Files\ULTRON` owner Administrators, SYSTEM and Administrators full, hasna `0x1200a9` (read+execute), inheritance off; contains only `kill.ps1`, SHA-256 `B0289400...E3E113` = pin = repo copy. `kill-copy-verify.ps1` run by Claude unelevated: `Summary: 8 passed, 0 failed, 1 info` (info: the task still runs the repo copy). **DL-053 (i) stays OPEN** until `stage4-kill-task.ps1` repoints the task (quoted path, G3 item). The owner's earlier verify FAIL at 21:50 was only because apply had not run yet.
- **S5.6 apply, two failed attempts (owner run, nothing created, `\ULTRON\Broker` absent):** S4U: `RegisterTask` Access denied 0x80070005 (`s56-batch-apply-20261211-214243`); Password: `0x8007052E` user name or password incorrect, twice (`...-214415`, `...-214537`). Cause UNVERIFIED. FACT: `net user ultron-broker` shows `Password required: No`, minimum password length 0. ASSUMPTION: the broker account has a blank password; Task Scheduler refuses that for a Password logon, while `Start-Process -Credential` accepts it, which would explain why s4/s5 runs worked. Two wrong attempts of ten (lockout threshold 10 / 10 min) were used; no further attempts until resolved.
- **Open owner decision:** confirm whether the broker/agent passwords are blank; if so set real passwords (owner-typed, `net user <name> *`; Claude never sees them) and re-run S5.6 Password fallback. S5.6 is a pre-G3 item, not a G0 blocker.
- **Undo:** kill-copy via `kill-copy-rollback.ps1 -Stamp 20261211-215222`; otherwise a new DL entry.

## DL-075 (2026-12-11): G1.0 interface and s5-design amendment; G1 build runs ahead of P2 at the owner's instruction
- **Done (design only):** `broker-interface-v1.md` detail 13 (v1.5: `task.open`/`task.close`, `fs.read_bytes`, R1-R5, `E_TASK_UNKNOWN`, `E_STATE_UNAVAILABLE`, `E_RATE_LIMITED`, epoch taint, audit fields); `broker-s5-design-v1.md` amendment (tasks.jsonl replaced by taint.json). Architect design applied: R1 after kill/size/registry/schema; no constructor "lax" flag; `conftest` pre-registers `task-g0` via the non-wire `register`.
- **Charter ordering caveat (FACT, charter v1.2):** the 30 h checkpoint expects P1 and P2 done before P3; G1 ingestion belongs to the P4 document work and P2 has not started. The owner instructed (chat 2026-12-11) that G1 broker slices G1.0-G1.3 are built now. This is P1 security work (broker taint), not parser work; G1.5-G1.6 and the gate itself still follow DL-073 e (model chosen first). Hours: log empty, fit UNVERIFIED.
- **Consequences for owner proofs (to be handled in G1.4, NOT done here):** `s5-ipc-verify.ps1`, `s56-batch-verify.ps1` and `tests\ipc\g0_cases.json` use fixed or per-call task ids and would get `E_TASK_UNKNOWN`; C6 taint check becomes false,true,true; a production broker without `taint.json` starts tainted+unavailable and denies reads until the G1.4 init script exists.
- **Undo:** a new DL entry.

## DL-076 (2026-12-11): ULTRON v0.1 chat app: engine + chat server in one process as ultron-agent (architect decision, owner goal "a working product")
- **Decision:** one stdlib-only engine process (`python -I - ` bootstrap -> `ultron.engine_main`, run as `ultron-agent` from `runtime\python-agent`) hosts the chat server (`ultron.chat_server`, 127.0.0.1, ephemeral port, per-start token) and the turn loop (`ultron.engine`). Architecture v1 already puts the chat UI inside the engine process. The display-only orb gateway (`gateway.py`, uvicorn, no broker access) is UNCHANGED and not used by v0.1; the chat server serves the same orb assets plus a chat panel (own pins `chat-pins.json`). Tool calls reach the broker only through `ultron.broker_client` over `\\.\pipe\ultron-broker` (production pipe DACL: only ultron-agent). The model never touches the OS: `engine.py` and `models.py` import no os/subprocess/socket/pathlib/ctypes (static test).
- **Why not the gateway:** it has no broker access by design and needs uvicorn (not in `runtime\python-agent`; no installs allowed). The new chat server is the only network-facing component with an INDIRECT broker path; accepted because the pipe DACL, the broker policy/audit and the kill switch are enforced outside the engine, and the server accepts only loopback requests with exact Host, no foreign Origin, no cross-site fetch, a constant-time token check, and fixed JSON in/out.
- **Enforcement stays in the broker:** the engine validates only the SHAPE of model output; tool names, paths and args go to the broker unchanged (a relative name is joined to the workspace root as a convenience; absolute/UNC/odd paths pass raw). Tests prove escapes, secret paths, overwrite and unregistered tools are denied by the broker with `enforcement_point: broker` (stub and hostile/gullible scripted models). Origin is `model` for model-proposed calls, `user` for the per-turn kill preflight (`fs.list` of the workspace, audited). Tool results are wrapped as labelled DATA with a per-turn random nonce delimiter; a result containing the delimiter is withheld.
- **Kill:** preflight E_KILLED or an E_KILLED during a turn -> state `killed`, no model call, no further tool call; no broker answer -> `unknown` (never `clear`). The kill script also terminates the agent process (page then shows the KILL banner: fetch fails -> unknown). The state is checked per turn, not polled (a poll would flood the audit chain): after a kill flag is set the orb shows the last state until the next turn or process death.
- **Real model:** only `OllamaModel`, hard-pinned to `127.0.0.1:11434` (no remote host configurable). Free remote APIs (e.g. a Gemini key exists as an environment variable, name only checked) are NOT reachable by the engine (firewall blocks ultron-agent outbound) and would need a broker-side model gateway with an egress allowlist; not built, not in this slice. Data rule unchanged: public/synthetic data only.
- **Launch/stop:** `scripts\run-ultron.ps1` (unelevated owner; two Get-Credential prompts, SecureString only; broker then engine via Start-Process -Credential with stdin bootstrap, the s5-ipc-verify pattern; the token is made by the launcher; READY lines read from `logs\ultron-run-<stamp>.*.out`). `scripts\stop-ultron.ps1` or Enter in the launcher or the STOP button (token-guarded `POST /stop`, only when the engine process supplies the callback): engine self-exit, broker by OpenProcess/TerminateProcess limited to the broker python image (the right the hardened DACL gives hasna, FACT S5.5). Token and bootstrap files live in `logs\` (hasna only; ultron-agent denied, FACT icacls 2026-12-11); the running children keep their stdin file open, so stop deletes them.
- **UNVERIFIED until the owner starts it for real:** ultron-agent listening on loopback under the stage 3a rules; a browser as hasna reaching it; Start-Process -Credential with the engine (same pattern as the proven broker start); engine reading `src\` as agent (ACL check CLEAN, FACT); Ollama reachability from the agent via loopback. G1 (`task.open`) will change the task-id handling: the engine needs a task.open call then.
- **Undo:** a new DL entry; the broker and its tests are untouched by this slice.

## DL-077 (2026-12-12): S5.6 apply read-back false negatives fixed (RunLevel absent, one Task Scheduler read ACE for the broker)
- **FACT (transcripts read):** with owner passwords set, apply `20261212-075658` registered `\ULTRON\Broker` (Password logon), then failed its own read-back; rollback `20261212-080054` PASS (`\ULTRON\Broker` removed). Two false negatives: (1) the read-back XML has no `<RunLevel>` (the default, LeastPrivilege, is dropped); (2) Task Scheduler added `(A;;FR;;;<ultron-broker SID ...-1003>)`, mask 1179785 = FILE_GENERIC_READ, and the KillSwitch SD checker refused it as an unexpected principal.
- **Change (apply and verify, identical):** `Test-BrokerTaskXml` accepts an absent RunLevel, still FAILs on `HighestAvailable` or more than one RunLevel element. New `Test-BrokerTaskSddl`: allows at most ONE plain allow ACE (no flags, mask exactly 1179785) for the broker SID, removes it, then runs the unchanged `Test-KillTaskSddl`; a second broker ACE, any other mask (write, delete, WRITE_DAC, full), a deny, inherit flags, an empty broker SID, any ultron-agent ACE or any other principal still FAIL. `Test-KillTaskSddl`/`Test-KillTaskOwner` are untouched (still byte-identical to stage4-kill-task.ps1). Owner check unchanged.
- **Tests:** test27 188 -> 210 OK / 0 FAIL (22 new: absent RunLevel, HighestAvailable, double RunLevel, 15 SD cases, identical-copy and call-site checks); full pytest 628 passed / 6 skipped. The new tests were written after the code, not before (deviation from "failing test first"; the old code is the red case: its two refusals are in the transcript).
- **Pins:** s56-batch-apply.ps1 `7F5C4595...D51F28`, s56-batch-verify.ps1 `728EDA88...326E7D89`. NOT RUN on the machine: the owner re-runs apply, then verify.
- **Open:** a read-back of a real Task Scheduler SD with these changes (UNVERIFIED until the owner's apply). Rollback of the task already done; the broker batch-logon right granted at registration is UNVERIFIED and not revoked (see owner-guide-s56-batch.md).
- **Undo:** `git revert` of this commit.

## DL-078 (2026-12-12): S5.6 read-back: absent Enabled / MultipleInstancesPolicy accepted as their schema defaults
- **FACT (transcript `s56-batch-apply-20261212-080853` read):** SD check PASSED on the real machine (`O:BAD:` hasna FA, BA FA, SY FA, broker FR; owner Administrators). XML read-back FAILED "task is not enabled": Task Scheduler omits `<Enabled>` (default true). The transcript prints only the XML Claude built, not the read-back XML, so the exact read-back text is UNVERIFIED; the failure order shows ExecutionTimeLimit and MultipleInstancesPolicy were present and correct (the Enabled check runs after them).
- **Change (apply and verify, identical):** `Test-BrokerTaskXml` treats an absent `Enabled` as true and an absent `MultipleInstancesPolicy` as IgnoreNew (both schema defaults); an explicit other value (false, TRUE, empty, StopExisting, Parallel) or a duplicate element still FAILs. Together with RunLevel (DL-077) these are the three elements where the expected value equals the schema default. Not loosened, because the expected value is not the default: ExecutionTimeLimit (default PT72H, expected PT0S), LogonType, UserId, Exec command/arguments/working directory, Triggers (must be empty).
- **Not done (decision):** the COM-property comparison was not adopted: it would replace the whole checker and its 100+ tests; the XML rule is a three-line change with the same effect. If another default-valued element is omitted, add it the same way.
- **Tests:** test27 210 -> 221 OK / 0 FAIL; pytest 628 passed / 6 skipped. Pins: s56-batch-apply.ps1 `D5541C24...B20F71B`, s56-batch-verify.ps1 `37E3FE75...5844042D`. NOT RUN on the machine; the owner re-runs apply (a stale `\ULTRON\Broker` from 080853 exists: run `s56-batch-rollback.ps1` first, apply refuses an existing task).
- **Undo:** `git revert` of this commit.

## DL-079 (2026-12-12): S5.6 read-back checker compared against the real stored XML; no further omitted-default failure possible
- **FACT (transcript `s56-batch-rollback-20261212-081142` read; it prints the registered task as Task Scheduler stores it).** Checker (`Test-BrokerTaskXml`, identical in apply and verify, test-enforced) vs that XML:

| Checker requires | Rule | Real XML | Result |
|---|---|---|---|
| Triggers | absent or empty; any child = FAIL | `<Triggers />` | ok |
| Exec | exactly 1 | 1 | ok |
| Command | exactly 1, `D:\ULTRON\runtime\python-broker\python.exe` | same | ok |
| Arguments | exactly 1, `-I -c "<production bootstrap>"` | same | ok |
| WorkingDirectory | exactly 1, `D:\ULTRON\runtime\python-broker` | same | ok |
| UserId | exactly 1, broker SID or account name | broker SID | ok |
| LogonType | exactly 1, equals the expected (Password) | `Password` | ok |
| RunLevel | absent = LeastPrivilege (default); else exact | absent | ok |
| ExecutionTimeLimit | exactly 1, `PT0S` (default is PT72H, so required) | `PT0S` | ok |
| MultipleInstancesPolicy | absent = IgnoreNew (default); else exact | `IgnoreNew` | ok |
| Enabled | absent = true (default); else exact | absent | ok |

- **Not checked at all (so cannot fail the read-back):** AllowHardTerminate, StartWhenAvailable, AllowStartOnDemand, Hidden, DisallowStartIfOnBatteries, StopIfGoingOnBatteries, IdleSettings, RegistrationInfo. All six the owner listed as omitted are in this group or covered by the default rule; no checker change was needed beyond DL-077/078. ASSUMPTION: schema defaults as in DL-078 (not checked against Microsoft docs). Residual: `AllowStartOnDemand`/`Hidden` are unchecked; a changed value would show up as the verify start failing, not as a read-back failure.
- **Tests (test-only change, scripts and pins unchanged: apply `D5541C24...B20F71B`, verify `37E3FE75...5844042D`):** test27 222 -> 231 OK / 0 FAIL: the real XML (SIDs replaced) and real SD pass `Test-BrokerTaskXml` (Password), `Test-BrokerTaskSddl`, `Test-KillTaskOwner` and verify's `Get-TaskDefVerdict`; the real XML fails with S4U expected, PT72H, InteractiveToken, explicit Enabled false, HighestAvailable, or a trigger.
- **Open:** the real apply run. The XML read-back is now proven offline against Task Scheduler's own output; the SD already passed on the machine (DL-078). The stale `\ULTRON\Broker` was removed by rollback `20261212-081142`.
- **Undo:** `git revert` of this commit.

## DL-080 (2026-12-12): S5.6 verify 083004 analysed; owner decision: accept the broker's own query/run/end; V06 by LSA logon type; broker /end last; kill-bypass check
- **FACT (transcript `s56-batch-20261212-083004` read):** 9 PASS. V13: broker query/run/end exit 0, change/delete denied; agent denied all (query: path not found). SD at V01 had `(A;;FR;;;broker)` (mask 1179785 = FILE_GENERIC_READ, no FILE_EXECUTE). Microsoft says run needs file execute, read needs file read ([Security Contexts for Tasks](https://learn.microsoft.com/en-us/windows/win32/TaskSchd/security-contexts-for-running-tasks)); /end is not documented there. Causation (ACE vs. a default right of the task principal) UNVERIFIED; the apply transcript showed Task Scheduler re-adds the ACE after SetSecurityDescriptor. V14/V15 were a cascade: the broker's `/end` (transcript line 302) killed pid 17972 before the K run (line 313).
- **V06/V07:** token had S-1-5-3 and S-1-2-1, no S-1-5-4. Microsoft defines S-1-2-1 only as "logged on to the physical console" ([special identities](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-special-identities-groups)); no source says whether a Task Scheduler Password logon carries it. CORRECTION of my earlier guess: V07's CIM lookup did run BEFORE the attack calls (code order), so the broker being dead was not the cause of the empty LogonType; the process-association query (Win32_SessionProcess) simply returned nothing (cause UNVERIFIED).
- **Owner decision (Option A, conditional):** broker query/run/end = recorded INFO; agent anything and broker change/delete stay critical FAIL. Threat model RR-S56 added. Condition: the owner kill path must end all `ultron-broker` processes and disable the task.
- **Changes (verify only; tests first, red then green):** `Get-S56AttackVerdict` (accepted broker query/run/end -> INFO in the detail); `Get-S56BatchVerdict` now needs LSA logon type 4 (Win32_LogonSession read by the token logon SID via `ConvertFrom-S56LogonSid` + `Get-S56LogonTypeFromGroups`; unreadable = INCONCLUSIVE, not 4 = FAIL), S-1-5-3 present, S-1-5-4 absent, S-1-2-1 only INFO; V07 reports that value (read while the broker is alive); the broker's `/end` moved out of the V13 loop to the very end (V13b INFO); new V15b `Get-S56RestartVerdict`: after the owner kill `schtasks /run` as ultron-broker must fail and no broker process may exist.
- **Tests:** test27 231 -> 257 OK / 0 FAIL (the 26 new first failed). Win32_LogonSession LogonId format (decimal LUID) checked on this machine; LogonType 4 = Batch per [Win32_LogonSession](https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-logonsession). pytest 628 passed / 6 skipped. Pin: s56-batch-verify.ps1 `3EAD3CA6...517B52` (apply unchanged `D5541C24...B20F71B`). NOT RUN on the broker session.
- **Open (owner decision pending):** the companion `s5-ipc-owner-kill.ps1` ends ONE pid and does not disable the task, so V15b will FAIL with it until the owner-kill path is fixed; `kill.ps1` (the KillSwitch) already disables the task first and ends every ultron-agent/ultron-broker process. Whether `schtasks /run` fails on a DISABLED task is UNVERIFIED.
- **Undo:** `git revert` of this commit.

## DL-081 (2026-12-12): owner kill closes the restart gap; V15b checks it; children risk logged OPEN (owner decision: Option A)
- **FACT (tested unelevated as hasna, this session):** `Get-Process -IncludeUserName` gives an empty owner for other accounts' processes; CIM `GetOwner` on svchost returned rc=2 with an empty path. So an unelevated companion cannot read owners of, nor (default DACL) end, a leftover `cmd.exe`/`powershell.exe` run as ultron-broker; it can see and end the hardened broker python (DL-051 grants hasna QUERY_LIMITED and TERMINATE). `kill.ps1` (elevated) already disables the task first and ends every ultron-agent/ultron-broker process by owner, with the exact-image fallback.
- **Decision (Option A):** the companion `s5-ipc-owner-kill.ps1` stays unelevated and gains: one YES, then FIRST `schtasks /change /tn ULTRON\Broker /disable`, then the recorded pid plus every visible process whose image is exactly the broker python (image checked through the handle before TerminateProcess), re-listing up to `-WaitSec`; the result line fails if the task could not be disabled, if the recorded pid was refused (10-P3), or if a broker-image process is still running. Verify does NOT run KillSwitch.
- **Verify V15b (elevated):** runs only when the broker is gone (else INCONCLUSIVE, nothing ended); `schtasks /run` as ultron-broker must fail AND kill.ps1's owner enumeration (functions copied byte for byte, test-enforced) must find no process owned by ultron-broker (plus an owner-unreadable exact broker python); any leftover = FAIL with pid and image; unreadable owners = INCONCLUSIVE. The broker's own `/end` runs last (V13b: INFO, FAIL if a broker-owned process remains).
- **OPEN RISK (threat model RR-S56b, STATUS):** the broker can spawn children (no job object / ActiveProcessLimit / child-process policy found in `src\ultron`). Proposed fix for G1/G3, no code now: broker puts itself in a job with `ACTIVE_PROCESS` limit 1 and/or `ProcessChildProcessPolicy`; KILL_ON_JOB_CLOSE needs a parent holding the job. Both UNVERIFIED on this build.
- **Tests (first, red, then green):** test22 244 OK / 0 FAIL (new companion cases); test27 257 -> 273 OK / 0 FAIL; test23 228/0; pytest 628 passed / 6 skipped. Pins: s5-ipc-owner-kill.ps1 `025F8A5B...E65006A` (old `F3FCD5F0...C3225DB93`; s5-ipc-verify only displays it), s56-batch-verify.ps1 `4D71E14A...F99E5F1`, apply unchanged `D5541C24...B20F71B`. NOT RUN. The companion change also affects the S5.5 `s5-ipc-verify` c7 step (same PASS prefix).
- **Still UNVERIFIED:** whether `schtasks /run` fails on a DISABLED task (V15b will show it); whether the companion's unelevated `/change /disable` is allowed (hasna holds FA on the task SD).
- **Undo:** `git revert` of this commit; re-enable the task by hand if it was disabled.

## DL-082 (2026-12-12): S5.6 verify 090325 read; V06/V07 now read the LSA logon type through an owner probe (WMI logon-session class cannot see the batch session)
- **FACT (transcript `s56-batch-20261212-090325` read):** 11 PASS, 0 FAIL, 4 INCONCLUSIVE. V06 INCONCLUSIVE "the owner logon SIDs are unknown"; V07 `LogonId 336544794 LogonType` blank although the broker was alive (token groups S-1-5-3, S-1-2-1, S-1-5-5-0-336544794, no S-1-5-4); V12 follows V06. V15 INCONCLUSIVE: pid 20012 was still alive after the 90 s wait (the companion was run after the wait ended; the owner reports companion PASS and that the unelevated `/disable` works), so V15b and V13b did not run: the restart check and the leftover check are STILL UNPROVEN.
- **Cause, V07 (FACT tested here):** `Win32_LogonSession` returns only 2 sessions on this machine, both type 2, although many service sessions exist (`LsaGetLogonSessionData` on 0x3e7 answers winerror 5 unelevated, i.e. the session exists); the broker's batch session is simply not listed, so the filtered lookup returns nothing. The earlier process-association query failed for the same reason (my first guess, "the broker was already dead", was wrong). Direct LSA works: `LsaGetLogonSessionData` returned the type for own sessions (2), and the real call of the new probe in test27 returns the own type and `winerror=1312` for an unknown session.
- **Cause, V06 owner SIDs (ASSUMPTION, partly tested):** `whoami /groups` printed no `S-1-5-5-x-y` row in the session I tested (unelevated, this tool's token), so the old `Get-OwnerLogonSids` returns empty whenever the token shows no logon-ID row; the elevated owner window showed the same symptom. It never had a real check before (V06 used to fail earlier on S-1-2-1).
- **Fix (verify only, tests first red then green):** new owner probe **L** (`New-S56LsaCode`: python ctypes as the elevated owner, same launch as H, no compiler, no pipe) returns `l_own` (the owner token's AuthenticationId from TokenStatistics), `l_type` (LsaGetLogonSessionData of the broker's logon id taken from its token's logon SID) and `l_own_type`; `Get-S56LsaFromMap` parses it. `Get-OwnerLogonSids` (whoami) and the CIM lookup are removed. V06 still needs: S-1-5-3 present, S-1-5-4 absent, logon SID differs from the owner's, LSA type 4; S-1-2-1 INFO; an LSA failure is INCONCLUSIVE with its winerror in the detail (never a pass from the groups). The L run happens right after A/H, before any schtasks attack call.
- **UNVERIFIED until the owner's run:** that the elevated owner may call `LsaGetLogonSessionData` on the broker's batch session (Sysinternals LogonSessions does as admin; here only own sessions tested); that the elevated token's logon id differs from the broker's (it must, by session).
- **Tests:** test27 273 -> 287 OK / 0 FAIL; test22 244/0; test23 228/0; pytest 628 passed / 6 skipped. Pin: s56-batch-verify.ps1 `7F0BF1B2...3452E37`; apply `D5541C24...B20F71B`, companion `025F8A5B...E65006A` unchanged. NOT RUN.
- **Owner note:** verify waits `-KillWaitSec` (default 90 s) for the companion after printing the yellow NOW line; run the companion inside that window, or pass a larger `-KillWaitSec`. Re-enable the task before the next verify (`schtasks /change /tn ULTRON\Broker /enable`); run rollback only if you want the task gone.
- **Undo:** `git revert` of this commit.

## DL-083 (2026-12-12): S5.6 verify 20261212-092625 read; probe L reads the broker's real logon session LUID from its process token; the owner logon SID comes from TokenGroups
- **FACT (transcript 20261212-092625):** 11 PASS, 0 FAIL; V06 INCONCLUSIVE: LSA `winerror=1312` for LUID 341240407. That number is the RID inside the broker's logon SID `S-1-5-5-0-341240407`, not the logon session id. A logon SID's trailing number is not the session LUID (FACT, this machine, probe run for real: own AuthenticationId 975772, own logon SID `S-1-5-5-0-973553`).
- **Owner's V07 question answered:** the owner logon SID shown as `S-1-5-5-0-975586` equal to its AuthenticationId was a product of the old code: `ConvertTo-S56LogonSid` BUILT the owner SID from the LUID, so the "different logon SID" comparison was against a made-up SID. Removed. Now the owner's logon SIDs are read by probe L from its own `TokenGroups` (attributes & 0xC0000000 == SE_GROUP_LOGON_ID) and passed to `Get-S56BatchVerdict` unchanged; if TokenGroups is unreadable the list is empty and V06 is INCONCLUSIVE (no fallback from the LUID).
- **Fix:** `New-S56LsaCode` now takes the broker pid. Probe L: `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)`, `OpenProcessToken(TOKEN_QUERY)` (V08 shows both are allowed), `TokenStatistics.AuthenticationId` -> `LsaGetLogonSessionData`. Result lines: `l_own`, `l_own_sids`, `l_bro`, `l_type`, `l_own_type`. An unopenable pid gives ERROR on `l_bro` and `l_type` (reason named), V06 INCONCLUSIVE. Removed: `ConvertFrom-S56LogonSid`, `ConvertTo-S56LogonSid`, `Get-S56LogonLuidFromGroups`. V07 detail now prints the broker AuthenticationId and the own one.
- **Unchanged rules (DL-080/082):** V06 needs S-1-5-3 present, S-1-5-4 absent, logon SID differs from the owner's, LSA type 4; S-1-2-1 only INFO; no pass from the groups alone.
- **UNVERIFIED until the owner's run:** that the elevated owner may call `LsaGetLogonSessionData` on the broker's batch session. Not run: apply/verify were not started.
- **Tests (first, red 7 FAIL then green):** test27 287 OK / 0 FAIL (new: real probe run on the own pid, equal AuthenticationId, LSA answers, own logon SID shape, unopenable pid, pid injection refused, owner SID never built from the LUID); test22 244/0, test23 228/0, test24 124/0, test25 103/0, test26 282/0, test28 129/0; pytest 628 passed / 6 skipped. Pin: s56-batch-verify.ps1 `0E728D15...C232E55D` (was 7F0BF1B2...3452E37).
- **Undo:** `git revert` of this commit.
