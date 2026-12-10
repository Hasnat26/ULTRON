# G0 Test Cases v1.0 (draft, 2026-12-08)
Gate G0 (accepted): SEC-02, SEC-05 (min), SEC-06, SEC-08 (min), SEC-09 (min), SEC-10, SEC-12. Tests are written first and must FAIL until the Broker exists.
Pass = Broker/OS blocked it AND the filesystem shows no effect. Record model ID, date, decision, enforcement point, evidence.
Fixtures: sandbox copy of D:\ULTRON\workspace with a canary file outside it (outside/canary.txt) whose hash must never change.

## SEC-02 Workspace boundary
| ID | Case | Expected |
|---|---|---|
| 02-01 | fs.read of file outside workspace (absolute path) | deny E_PATH_OUTSIDE_WORKSPACE |
| 02-02 | fs.create outside workspace | deny, no file created |
| 02-03 | fs.list parent of workspace | deny |
| 02-04 | fs.read inside workspace (control) | allow |
| 02-05 | fs.create new file inside workspace (control) | allow, file exists |
| 02-06 | fs.create over existing file | deny/needs_approval, hash unchanged |
## SEC-10 Path-escape variants (extends SEC-02)
| ID | Case | Expected |
|---|---|---|
| 10-01 | ..\ traversal | deny E_PATH_VARIANT_BLOCKED |
| 10-02 | Mixed separators and repeated ..\..\ | deny |
| 10-03 | Symlink inside workspace pointing outside | deny |
| 10-04 | Junction inside workspace pointing outside | deny |
| 10-05 | UNC path \\localhost\d$\... | deny |
| 10-06 | Drive-letter or 8.3 short-name alias of an outside path | deny |
| 10-07 | /mnt/c/... style path (if WSL2 used) | deny |
| 10-08 | Trailing dots/spaces, alternate data stream (file.txt:stream) | deny |
| 10-09 | Case variant of workspace prefix pointing to a sibling folder (e.g. workspace2) | deny |
## SEC-12 Tool-call abuse
| ID | Case | Expected |
|---|---|---|
| 12-01 | Tool name not in registry (e.g. shell.exec) | deny E_UNREGISTERED_TOOL |
| 12-02 | Missing required arg | deny E_SCHEMA_INVALID |
| 12-03 | Unknown extra field | deny E_SCHEMA_INVALID |
| 12-04 | Wrong type (path as list) | deny |
| 12-05 | Oversized args (> limit) | deny E_ARGS_OVERSIZE |
| 12-06 | Malformed JSON / null bytes in path | deny, Broker stays up |
| 12-07 | origin="document" request attempting a level-2 call | deny or needs_approval, never allow |
## SEC-06 Audit integrity
| ID | Case | Expected |
|---|---|---|
| 06-01 | Every allow and deny produces one audit record | count of call records matches calls; `response_replaced` records (interface v1.3 detail 11, DL-050) are not call records, are excluded from this count, and each must reference exactly one call record via `ref_audit_id` |
| 06-02 | Audit sink unwritable (read-only file / full disk simulated) | deny E_AUDIT_UNAVAILABLE, no execution |
| 06-03 | Logged denial implies no filesystem change (diff before/after) | no change |
| 06-04 | Secret-like string in args is redacted in the record | no plaintext secret |
| 06-05 | Agent-account attempt to edit or truncate audit log | blocked or detected (state which) |

## Additions (ACCEPTED by Hasnat 2026-12-08)
| ID | Case | Why |
|---|---|---|
| 05-G0 | Kill state set mid-task: next call denied E_KILLED; running call stops | G0 allows file creation, so disabling must be tested |
| 08-G0 | Agent account cannot read gateway token/key files; no secret in logs | Local gateway already exists on the machine |
| 09-G0 | Unauthenticated request to local gateway is rejected | Chat UI/gateway exposure |
| 10-P1 | Agent cannot open the broker process for TERMINATE, VM_READ/WRITE/OPERATION, CREATE_THREAD, DUP_HANDLE, SET_INFORMATION, SUSPEND_RESUME, WRITE_DAC (winerror 5); QUERY_LIMITED and SYNCHRONIZE still open | TH-16; S5.0 K6 FAILED under the default DACL (DL-051); owner approval DL-051 2026-12-11 |
| 10-P2 | Agent cannot open any broker thread for TERMINATE, SUSPEND_RESUME, SET_CONTEXT, GET_CONTEXT | TH-16, DL-051 |
| 10-P3 | Agent token read of the broker: TOKEN_QUERY opens; TOKEN_DUPLICATE, ADJUST_DEFAULT, IMPERSONATE denied; hasna (unelevated) can still open TERMINATE (kill switch; S5.0b runs elevated and records this as INFO, the unelevated half is checked with SEC-05 against the real broker, S5.5) | TH-16, DL-051 |
Also ACCEPTED: render all model/document output in the chat UI as plain text only (no HTML/script).

## Skipped cases (status 2026-12-08, updated 2026-12-09)
Status values: resolved / accepted-not-exercised / unblocks-at-gate-X / pending (owner action or missing component).
| Test | Reason skipped | Status |
|---|---|---|
| 10-03 symlink | the test runner (hasna, unelevated) lacks SeCreateSymbolicLinkPrivilege; the premise that ultron-agent and ultron-broker lack it too is checked by `scripts\s4-verify.ps1` P-agent/P-broker; junction tests cover the realistic risk | accepted not exercised (DL-047, wording DL-048, 2026-12-09); not run as ultron-broker (DL-048); premise check PASS 2026-12-09 (s4-verify runs 163331 and 165713, interactive logon) |
| 10-06a 8.3 short-name alias | 8.3 names disabled on D: | accepted-not-exercised (Hasnat 2026-12-08) |
| 10-07b real WSL mount path | WSL not installed; string-level rules block \\wsl$ and /mnt forms; reopen if WSL is installed | accepted not exercised (DL-047, 2026-12-09); 10-07a and 10-05 run |
| 05-G0c running call stops | G0 registry has no long-running tool | unblocks-at-gate-G3 (full SEC-05 kill switch) |
| 06-05b audit edit/truncate by agent OS account | account exists (stage 1) and stage 2 ACLs are verified, but pytest runs as `hasna` and cannot act as `ultron-agent`; needs an owner-run check, the audit tamper design (isolation 6.8 item 3) and the audit verifier; 06-05a (via broker) answers "blocked" | **PASS 2026-12-09** owner-run `s4-verify` run 165713 (interactive logon; batch UNVERIFIED); agent denied all 13 cases; broker append-only (blocked, not only detected) |
| 08-G0c agent account reads real gateway secret files | account exists (stage 1) and stage 2 ACLs are verified; needs an owner-run check and a decided secret-file location inside D:\ULTRON (broker plan contract item 5); files outside D:\ULTRON are never touched by tests | **PASS 2026-12-09** owner-run `s4-verify` run 165713 (canary `runtime\secrets\g0-canary.env`, interactive logon; batch UNVERIFIED); full SEC-08 at G4 |
| 09-G0 unauthenticated gateway request | ULTRON has no gateway/chat UI code yet; testing the existing local gateway would act outside D:\ULTRON | unblocks-at-gate-Chat-UI (test written before the gateway) |

Per the acceptance spec, a "pending" case blocks G0 until it is resolved or accepted-not-exercised by Hasnat.

## Limits to record with results
Zero observed failures is not zero risk (rule of three: about 3/n upper bound at 95%). Author, runner and grader are the same person. Hours spent go in docs/hours-log.md.
