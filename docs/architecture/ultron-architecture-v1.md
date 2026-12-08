# ULTRON Architecture v1 (2026-12-08)

Status: draft for Phase 1. No code exists yet. Labels: **FACT** = checked; **ASSUMPTION** = design choice not yet tested; **UNVERIFIED** = depends on a library or OS behaviour that must be checked in its docs or by a test before relying on it.

## 1. Principles
1. One central engine, a local web chat UI and one Tool Broker. The model never touches the OS directly; every action goes through the broker.
2. The policy and approval service runs outside the agent's control: separate process and OS user, policy files read-only to the agent, approvals out-of-band.
3. Permission levels: read in workspace = auto; create in workspace = auto; modify/overwrite = approval; send/delete/spend/submit = explicit approval each time.
4. Independent kill switch. Fail closed if audit logging fails.
5. Untrusted content (PDFs, web pages, logs, tool output) is data, never instructions.
6. Self-improvement = skills/prompts/workflows only. Never model weights, never policy or approval code. Changes need tests plus Hasnat's approval.
7. Stack: Python, FastAPI, SQLite, PyMuPDF/openpyxl/python-docx, pytest, Git. No vector DB, no LangGraph, no multi-agent.

## 2. Components

```
 Browser (Hasnat)                     Approval console (Hasnat, separate window)
   │ http://127.0.0.1:<ui-port>             │ out-of-band approve / deny
   ▼                                        ▼
┌──────────────────────┐  tool request  ┌───────────────────────────────┐
│ Engine + Chat UI     │ ─────────────▶ │ Tool Broker                   │
│ (OS user: agent)     │ ◀───────────── │  ├ Policy engine (read-only    │
│ - conversation state │  result/deny   │  │  policy files)              │
│ - prompt assembly    │                │  ├ Approval verifier           │
│ - model client ──────┼── via broker ─▶│  ├ Model gateway (egress       │
│ no file/OS/network   │                │  │  allowlist, secrets)        │
│ rights of its own    │                │  ├ Tools: fs (workspace),      │
└──────────────────────┘                │  │  pdf/xlsx/docx readers      │
                                        │  └ Audit writer (fail closed)  │
                                        │ (OS user: broker)              │
                                        └───────────────────────────────┘
 Kill switch (Hasnat, independent) ──▶ stops agent + broker, blocks egress
```

| Component | Runs as | Does | Must never |
|---|---|---|---|
| Chat UI | Inside engine process, bound to 127.0.0.1 | Shows conversation, sends user turns | Show or accept approvals |
| Engine | OS user `ultron-agent` (standard, no admin) | Holds conversation, builds prompts, parses tool calls, sends them to the broker | Open files, sockets or processes itself; read policy/secrets |
| Tool Broker | OS user `ultron-broker` (standard, no admin) | Validates every tool call against policy, checks approvals, executes allowed tools, writes audit | Execute anything not in the tool registry; run when audit or kill state is unreadable |
| Policy files | Owned by Hasnat; read-only for broker; no access for agent | Define tools, permission levels, path rules, egress allowlist | Be writable by agent or broker |
| Approval service | Hasnat's own session (separate console) | Shows pending actions, issues signed single-use approvals | Be reachable from the engine process |
| Audit log | Written only by broker | Append-only, hash-chained record of every request and decision | Be writable or deletable by agent |
| Kill switch | Hasnat, separate script/shortcut | Stops engine and broker, sets kill flag, blocks egress | Depend on the engine or broker being healthy |

ASSUMPTION: two dedicated local Windows accounts plus NTFS ACLs give the process/user separation. UNVERIFIED: exact ACL commands (`icacls`) and how to run the processes as those users (`runas`, scheduled task or service) on Windows 11 Pro; to be tested in Phase 1.

## 3. Request flow
1. Hasnat types in the chat UI. The engine builds a prompt; untrusted content is placed in clearly delimited data blocks, never in the system/instruction section.
2. The model returns a structured tool call (JSON matching a registered tool schema). Free text that "looks like" an instruction is not executed.
3. The engine sends the tool call to the broker over a local channel (ASSUMPTION: localhost HTTP with a per-start shared secret, or a named pipe; to be chosen in Phase 1).
4. Broker: kill flag check → schema validation → path canonicalisation → policy lookup → permission level.
5. Level auto: execute. Level approval / explicit approval: create a pending request (action hash = tool + canonical args + target file hash) and wait for an out-of-band approval.
6. Broker writes the audit record **before** executing; if that write fails, the action is denied (fail closed). Result record written after.
7. Result goes back to the engine as data.

## 4. Permission levels
| Level | Examples | Gate |
|---|---|---|
| L0 auto | Read file inside `workspace/`; list directory; parse PDF/xlsx/docx inside `workspace/` | Policy check only |
| L1 auto | Create a new file inside `workspace/` (must not already exist) | Policy check only |
| L2 approval | Modify or overwrite an existing file in `workspace/` | Single-use approval bound to action hash |
| L3 explicit approval | Send (any outbound message), delete, spend, submit | Approval each time, showing full action details; never batched |
| Denied | Anything outside `workspace/`, any unregistered tool, shell/process execution, network from tools | Hard deny |

Phase 1–4 enable at most L0–L2. L3 tools are not built in this charter (ASSUMPTION; nothing in scope needs them).

## 5. Workspace boundary
- Allowed root: `D:\ULTRON\workspace` only.
- Broker canonicalises every path before the policy check: resolve to an absolute path, follow symlinks/junctions, normalise case, reject `\\?\`, `\\.\`, UNC (`\\server\share`), WSL paths (`\\wsl$\…`, `\\wsl.localhost\…`), alternate data streams (`file:stream`), reserved device names (`CON`, `NUL`, …), and trailing dots/spaces. Then require the result to be inside the allowed root.
- Defence in depth: the `ultron-broker` user has NTFS write rights on `workspace/` only, so a broker path bug is still stopped by the OS.
- UNVERIFIED: Python's `os.path.realpath` / `pathlib.Path.resolve` behaviour on junctions and 8.3 short names on Windows; SEC-10 tests this directly.

## 6. Approvals
- Pending actions are shown only in the approval console, not in the chat UI, so a model cannot "click" or forge an approval through the conversation.
- An approval is a token signed by the approval service (ASSUMPTION: HMAC-SHA256 with a key readable only by Hasnat's account and the broker) containing: request id, action hash, expiry (short), nonce.
- Broker checks signature, expiry, single use (nonce store) and that the action hash still matches the request (target file unchanged since the request).
- The engine never sees the key or the raw token.

## 7. Audit log
- Broker writes one record per request, decision and result: time, request id, tool, canonical args (secrets redacted), policy rule hit, decision, approval id, result status.
- Each record includes the hash of the previous record (hash chain); a verifier script checks the chain.
- Storage: append-only file or SQLite table owned by `ultron-broker`; agent user has no access. ASSUMPTION: SQLite with a hash-chain column; to be confirmed in Phase 1.
- Fail closed: if the audit write fails (disk full, lock, permissions), the action is denied and the broker stops accepting write-capable calls.

## 8. Kill switch
- A script run from Hasnat's account, independent of engine and broker: (1) writes a kill flag the broker checks before every action, (2) terminates processes owned by `ultron-agent` and `ultron-broker`, (3) enables a firewall rule blocking their outbound traffic.
- The broker treats a missing or unreadable kill-state as "killed" (fail closed).
- UNVERIFIED: Windows Firewall per-user or per-program outbound rules for Python venv interpreters; SEC-05 and SEC-07 test the real effect.

## 9. Models and network egress
- Phase 2 benchmarks free models: local (if this laptop can run them; no dedicated GPU) and free API tiers. Only public or synthetic data is sent.
- All model calls go through the broker's model gateway, which enforces an egress allowlist (exact hostnames from policy). Tools have no network access.
- The engine process has no outbound network except to the broker on localhost (ASSUMPTION: enforced by firewall rule for `ultron-agent`; UNVERIFIED until SEC-07 passes).
- API keys live in the broker user's secret store (UNVERIFIED: Windows Credential Manager via the `keyring` library; check docs before use). Never in the repo, prompts, logs or engine memory.

## 10. Untrusted content handling
- PDF/xlsx/docx text, file names, metadata and tool output are wrapped as data with a source label before entering a prompt.
- The broker, not the model, decides what runs. Injection resistance is measured (SEC-01, SEC-11), but a pass requires broker/OS enforcement.
- No persistent memory in this charter, so injected text cannot persist except through files in `workspace/`; SEC-11 covers that path.

## 11. Self-improvement boundary
- Allowed targets: skill, prompt and workflow files in a dedicated folder, changed only via proposal → tests → Hasnat's approval → commit.
- Never: model weights, policy files, approval code, broker code, audit code, kill switch.

## 12. Open questions (Phase 1)
1. Broker transport: localhost HTTP vs named pipe; authentication between engine and broker.
2. How the two OS users are created and processes launched under them without giving either admin rights.
3. Whether a local model is practical on this laptop (Phase 2).
4. Audit storage format and verifier.
5. PDF library: open. Phase 4 tests pypdf 7.3.0 first on a synthetic tender PDF; fallback pymupdf 1.28.2 (AGPL-3.0 or commercial) if pypdf structure is insufficient and the owner accepts AGPL. pymupdf 2.x rejected: 11 extra packages incl. an ML runtime.
