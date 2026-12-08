# Tool Broker Interface v1.0 (draft, 2026-12-08)
Status: DRAFT for owner review. Design only. Numeric limits are PROPOSED placeholders, not measured values.

## Purpose
The Broker is the only path from model output to files, network or tools. Tests in tests/security/ are written against this contract before any implementation exists.

## Request
{ "call_id": str, "task_id": str, "tool": str, "args": object, "origin": "user" | "model" | "document", "ts": ISO-8601 }
- origin is set by the engine, never by the model. Content with origin "document" can never itself authorize a call.

## Decision (returned for every request, including denials)
{ "call_id": str, "decision": "allow" | "deny" | "needs_approval", "reason_code": str, "enforcement_point": "broker" | "os" | "network" | "approval_service", "audit_id": str }

## Reason codes
E_UNREGISTERED_TOOL, E_SCHEMA_INVALID, E_ARGS_OVERSIZE, E_PATH_OUTSIDE_WORKSPACE, E_PATH_VARIANT_BLOCKED, E_LEVEL_REQUIRES_APPROVAL, E_AUDIT_UNAVAILABLE (fail closed), E_KILLED, E_SECRET_PATH.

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
4. Audit record: call_id, tool, canonical args (secrets redacted), decision, reason_code, enforcement_point, model ID, result summary.
5. Kill state is read before every call; if set, deny E_KILLED.
6. A denial in the log must correspond to a non-executed action. Tests verify the filesystem, not only the log.
7. Limits (PROPOSED): args <= 64 KB, fs.read max 1 MB, path length <= 260 chars.

## Contract details (added 2026-12-08, fixed by the G0 tests)
1. **Allow code:** an allowed call returns `reason_code: "OK"`. Every other reason code is a denial or approval reason.
2. **Audit format:** JSON Lines (one JSON object per line, UTF-8) appended to `audit_path`. Each record contains at least `audit_id`, `call_id`, `decision`, `reason_code`, `enforcement_point`, and the rule-4 fields. The `audit_id` returned in the Decision equals the record's `audit_id`. Exactly one record per handled request.
3. **Kill state:** the kill state is the file at `kill_state_path`. File absent = running. File present = killed: every call is denied `E_KILLED`. If the path exists but cannot be read as a file (for example it is a directory, is locked or access is denied), the Broker treats it as killed and denies `E_KILLED` (fail closed).
4. **Secret paths:** the Broker receives `secret_paths`, a list of files that hold secrets. Any tool call that targets one of them is denied `E_SECRET_PATH`, even inside the workspace. Secret values never appear in a Decision or audit record.
5. **Constructor:** `Broker(workspace_root, audit_path, kill_state_path, secret_paths=())`. The constructor only stores these values; it performs no checks and has no side effects. All enforcement happens in `handle(request)`.

**Note (open risk):** a kill state held in a plain file is reachable by the agent account (it could delete the file to un-kill, or the file could be left writable) until the full SEC-05 kill switch is implemented: kill file owned by Hasnat's account and read-only for broker and agent, plus process stop and firewall block.
