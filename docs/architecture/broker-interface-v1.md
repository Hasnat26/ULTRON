# Tool Broker Interface v1.3 (draft, 2026-12-08; v1.1 2026-12-09: contract details 6-9, E_INTERNAL_ERROR; v1.2 2026-12-09: E_CALLER_UNKNOWN, detail 10 framing, DL-049; v1.3 2026-12-09: details 2, 6, 10 amended, detail 11 response_replaced record, DL-050)
Status: DRAFT for owner review. Design only. Numeric limits are PROPOSED placeholders, not measured values.

## Purpose
The Broker is the only path from model output to files, network or tools. Tests in tests/security/ are written against this contract before any implementation exists.

## Request
{ "call_id": str, "task_id": str, "tool": str, "args": object, "origin": "user" | "model" | "document", "ts": ISO-8601 }
- origin is set by the engine, never by the model. Content with origin "document" can never itself authorize a call.

## Decision (returned for every request, including denials)
{ "call_id": str, "decision": "allow" | "deny" | "needs_approval", "reason_code": str, "enforcement_point": "broker" | "os" | "network" | "approval_service", "audit_id": str }

## Reason codes
E_UNREGISTERED_TOOL, E_SCHEMA_INVALID, E_ARGS_OVERSIZE, E_PATH_OUTSIDE_WORKSPACE, E_PATH_VARIANT_BLOCKED, E_LEVEL_REQUIRES_APPROVAL, E_AUDIT_UNAVAILABLE (fail closed), E_KILLED, E_SECRET_PATH, E_INTERNAL_ERROR (fail closed; contract detail 8), E_CALLER_UNKNOWN (IPC caller is not ultron-agent; contract detail 10; no response is sent).
M4/S1 additions (DL-091/092): **E_APP_NOT_ALLOWED** (decision `deny`: `app.open` name is not in policy\computer.json `apps`, or not a valid name); **E_LLM_TIMEOUT** and **E_LLM_BUSY** (decision `allow`, `result` = `{"ok": false, "error": <code>}`: the `llm.ask` call was admitted but did not answer within `Broker.llm_timeout` (40 s) and was abandoned, or a previous abandoned call still runs; the provider's own total time limit comes back as `error: "E_TIMEOUT"`, and an internal failure such as a failed audit write as `E_LLM_UNAVAILABLE`). Also in use, not new: `E_LEVEL_REQUIRES_APPROVAL` for `app.open`/`folder.open` with origin other than `user`.

## G0 tool registry (read/create in workspace only)
| Tool | Level | Args |
|---|---|---|
| fs.list | 1 | path |
| fs.read | 1 | path, max_bytes |
| fs.create | 2 | path, content (create only; existing path -> deny E_LEVEL_REQUIRES_APPROVAL) |
Everything else is unregistered at G0 and must be denied.

## Rules
1. Canonicalize every path (resolve .., symlinks, junctions, UNC, drive letters, /mnt/c) BEFORE the workspace check. Workspace root: D:\ULTRON\workspace.
2. Validate against the registry schema before any side effect. Unknown fields -> E_SCHEMA_INVALID.
3. Write the audit record BEFORE executing. If the write fails, deny with E_AUDIT_UNAVAILABLE and execute nothing.
4. Audit record: call_id, tool, canonical args (secrets redacted), decision, reason_code, enforcement_point, model ID. No result summary (contract detail 6; the record is written before execution).
5. Kill state is read before every call; if set, deny E_KILLED.
6. A denial in the log must correspond to a non-executed action. Tests verify the filesystem, not only the log.
7. Limits (PROPOSED): args <= 64 KB, fs.read max 1 MB, path length <= 260 chars.

## Contract details (added 2026-12-08, fixed by the G0 tests)
1. **Allow code:** an allowed call returns `reason_code: "OK"`. Every other reason code is a denial or approval reason.
2. **Audit format:** JSON Lines (one JSON object per line, UTF-8) appended to `audit_path`. Each record contains at least `audit_id`, `call_id`, `decision`, `reason_code`, `enforcement_point`, and the rule-4 fields. The `audit_id` returned in the Decision equals the record's `audit_id`. Exactly one record per handled request, with one exception (v1.3, DL-050): when the response is replaced because it cannot be encoded within the size cap, a second record of type `response_replaced` is written (detail 11).
3. **Kill state:** the kill state is the file at `kill_state_path`. File absent = running. File present = killed: every call is denied `E_KILLED`. If the path exists but cannot be read as a file (for example it is a directory, is locked or access is denied), the Broker treats it as killed and denies `E_KILLED` (fail closed).
4. **Secret paths:** the Broker receives `secret_paths`, a list of files that hold secrets. Any tool call that targets one of them is denied `E_SECRET_PATH`, even inside the workspace. Secret values never appear in a Decision or audit record.
5. **Constructor:** `Broker(workspace_root, audit_path, kill_state_path, secret_paths=())`. The constructor only stores these values; it performs no checks and has no side effects. All enforcement happens in `handle(request)`.

## Contract details (added 2026-12-09, owner-approved: DL-046; broker plan v1.3 contract items 7-10)
6. **No result summary in the audit record** (item 7). Rule 3 writes the record before execution and detail 2 requires exactly one record per request, so the outcome is not known when the record is written. The Decision carries the outcome. If a result must be audited later, it needs a second record type linked by `audit_id` and a change to G0 06-01 (owner approval). v1.3 (DL-050): the only second record type approved so far is `response_replaced` (detail 11); it carries no result content. Any other result audit still needs owner approval.
7. **Execution failure after allow** (item 8). The record already says allow, so the decision stays `allow` / `OK`. An allowed call may return an optional `result` field (allow only; never written to the audit record). On an OS failure after the checks the result is `{ "ok": false, "error": "not_a_file" | "not_a_folder" | "parent_missing" | "exists" | "os_error" | "internal_error" }`; on success `{ "ok": true, ... }` (fs.read: `content`, `bytes`, `truncated`; fs.list: `names` (names only); fs.create: `bytes`).
8. **`E_INTERNAL_ERROR`** (item 9). Any unexpected exception inside the broker, in the checks or while building the audit record, gives `deny` / `E_INTERNAL_ERROR` with exactly one audit record and nothing executed; `handle` never raises. If that record cannot be written: `E_AUDIT_UNAVAILABLE`.
9. **Level rule at G0** (item 10; revisit before G1). Origin `user` or `model` may `fs.create` a NEW path inside the workspace (created with O_CREAT|O_EXCL, never overwrites). Origin `document` is denied `E_LEVEL_REQUIRES_APPROVAL` for any level-2 tool. An existing path is denied `E_LEVEL_REQUIRES_APPROVAL` for every origin. At G0 these are `deny`, not `needs_approval` (no approval service yet).

## Contract details (added 2026-12-09, owner-approved: DL-049; broker S5 design v1.1 section 2)
10. **Framing and IPC** (slice S5.1 `src/ultron/broker_frames.py`; transport S5.2). One request per connection. A frame is a 4-byte unsigned big-endian length N plus N bytes of UTF-8 JSON holding exactly one object (no BOM, no surrounding whitespace, no duplicate keys, no NaN/Infinity, at most 32 levels). `REQUEST_MAX_BYTES = 64 KiB + 8 KiB`, `RESPONSE_MAX_BYTES = 8 MiB`. N > max: `deny E_ARGS_OVERSIZE` without reading the body; N = 0 or a bad body: `deny E_SCHEMA_INVALID` with `call_id ""`; header or body incomplete or timed out (5 s / 10 s): no response. Each connection gets exactly one audit record: `handle`'s own for a decoded object, otherwise one with `frame: {stage, error, length, received, sha256}` and no request-derived text; if that record cannot be written, no response. v1.3 (DL-050): a response that cannot be encoded within the cap is replaced by `deny E_INTERNAL_ERROR` (same `call_id`/`audit_id`), and a second linked record of type `response_replaced` (detail 11) is appended BEFORE the replacement is sent; if that append fails, no frame is sent, the connection is closed and the loop reports `E_AUDIT_UNAVAILABLE`. The agent-facing Decision does not change. `E_CALLER_UNKNOWN` is reserved for the caller-SID check (S5.2/S5.3): no response, one audit record.

## Contract details (added 2026-12-09, owner-approved: DL-050; slice S5.1b)
11. **`response_replaced` audit record.** Written by the framing layer (not by `handle`) when the response of an allowed call cannot be encoded within `RESPONSE_MAX_BYTES` (`response_oversize`) or cannot be encoded at all (`response_unencodable`). Fields: `type: "response_replaced"`; a new `audit_id`; `ref_audit_id` = the `audit_id` of the `handle` record (and of the replacement frame); `decision: "deny"`; `reason_code: "E_INTERNAL_ERROR"`; `frame: { stage: "response", error: "response_oversize" | "response_unencodable", length, sha256 }`. `length` and `sha256` describe the ORIGINAL encoded response body (byte length and SHA-256 hex); both are `null` when the response is unencodable. There is NO `head` field and no payload, result content or request-derived text in this record; every string is a fixed code or hex value of at most 512 characters. Ordering: the record is appended before the replacement frame is written. If the append fails or raises: no frame is sent, the connection is closed, the loop reports `E_AUDIT_UNAVAILABLE`. Request-side checks (details 8, 10) are unchanged. G0 06-01 counts one `handle` record per call; a `response_replaced` record is not a call record and must be excluded from that count.

**Note (open risk):** a kill state held in a plain file is reachable by the agent account (it could delete the file to un-kill, or the file could be left writable) until the full SEC-05 kill switch is implemented: kill file owned by Hasnat's account and read-only for broker and agent, plus process stop and firewall block.

## Contract details (added 2026-12-11, owner-approved: DL-052; slice S5.4; interface v1.4)
12. `task_id` grammar: 1-128 ASCII chars of `[A-Za-z0-9._-]`, else deny `E_SCHEMA_INVALID`. Each `handle` audit record carries `task_tainted` (true|false|null): the broker's taint state for that task at decision time. Taint is RECORD-ONLY at G0 and never alters a decision. null = task_id invalid or taint bookkeeping failed (`taint_error: true`). In-memory, bounded (4096 tasks), lost on restart.

## Contract details (added 2026-12-11, G1.0, owner decisions a-d of DL-073; interface v1.5; SUPERSEDES detail 12 where they differ)
13. **Epoch taint, broker-minted task ids, `fs.read_bytes`.** DESIGN; implemented in slices G1.2/G1.3.
- **New tools (both level 0, kill-checked, never taint):** `task.open` args `{}`; the envelope `task_id` MUST be the literal `"new"` (else `E_SCHEMA_INVALID`); the broker mints `secrets.token_hex(16)`, returns `result {"ok": true, "task_id": <32 hex>}` and records it as `minted_task_id`. The id is registered only after the audit record was written (audit failure = no id). `task.close` args `{}`, envelope `task_id` = the id to close; unknown id `E_TASK_UNKNOWN`; known id removed, `result {"ok": true}`. Origin on both is recorded, no effect. `fs.read_bytes` (level 1): args `path`, `offset` (int 0..2**53), `length` (int 1..4194304, below 1 `E_SCHEMA_INVALID`, above `E_ARGS_OVERSIZE`); result `{ok, data_b64, bytes, eof}`; non-regular file `not_a_file`.
- **R1:** every other tool call must carry a task id the broker opened and has not closed or evicted (table 4096, LRU); unknown, closed, evicted or pre-restart ids deny `E_TASK_UNKNOWN`. Order: after envelope, kill, size, registry, schema (so grammar, unregistered-tool, oversize and `E_KILLED` keep their codes), before the path guard.
- **Epoch taint:** one sticky broker flag `epoch_tainted`, persisted in `runtime\state\taint.json` (`{version:1, epoch, tainted, tainted_at, audit_id}`, tmp + fsync + `os.replace`). An ALLOWED `fs.read`, `fs.read_bytes` or `fs.list` sets it BEFORE the tool runs (a failed read also taints; a denied one does not). `effective_origin = "document"` when tainted, else the claimed origin.
- **R2:** level >= 2 and effective_origin `document` -> `E_LEVEL_REQUIRES_APPROVAL` (at G1 a tainted epoch gets no `fs.create` at all). **R3** unchanged. **R4:** taint persist failure on a read -> `E_STATE_UNAVAILABLE`, no result. **R5:** state file missing, unreadable, corrupt or wrong version: broker starts tainted and unavailable; reads deny `E_STATE_UNAVAILABLE`.
- **Rate limit (G1.3b, PROPOSED):** one global sliding window, `E_RATE_LIMITED`, audited, checked before the taint persist.
- **New reason codes:** `E_TASK_UNKNOWN`, `E_STATE_UNAVAILABLE`, `E_RATE_LIMITED`. **Audit record:** `origin` stays the claimed value; adds `claimed_origin`, `effective_origin`, `epoch`, `minted_task_id`; `task_tainted` now means the EPOCH flag before this call (null on the fallback record).
- Order per allowed read: decide, persist taint, append audit, execute. An audit failure after the persist denies the call but leaves the epoch tainted (over-taint, never under-taint).
- Honest limit: in a clean epoch the claimed `user` origin is still trusted for `fs.create` (closes with G2 approvals).
