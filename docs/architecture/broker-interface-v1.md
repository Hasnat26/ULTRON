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
