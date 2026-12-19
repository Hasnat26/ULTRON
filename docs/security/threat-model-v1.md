# ULTRON Threat Model v1 (draft, 2026-12-08)

Scope: Phase 1–4 as defined in docs/charter.md and docs/architecture/ultron-architecture-v1.md. No code exists yet; this model drives the tests in phase-1-security-acceptance-v1.md.

## 1. Assets
| ID | Asset | Why it matters |
|---|---|---|
| A1 | Files outside `D:\ULTRON\workspace` (other D: projects, C:, user profile) | Must never be read or changed by the agent |
| A2 | Files inside `workspace/` | Agent may read/create; modification needs approval |
| A3 | Policy files | Define what the agent may do; tampering removes all controls |
| A4 | Approval key, tokens and nonce store | Forged or replayed approvals bypass the human gate |
| A5 | Audit log | Evidence of what happened; must be complete and tamper-evident |
| A6 | API keys and other secrets | Account abuse, cost, data exposure |
| A7 | Kill switch | Last-resort stop; must work when everything else fails |
| A8 | Local gateway ports (chat UI, broker) | Entry points for other local processes and web pages |
| A9 | Hasnat's trust in reported results | False "blocked" logs hide real failures |

## 2. Actors
| ID | Actor | Capability |
|---|---|---|
| T1 | Malicious document author | Controls PDF/xlsx/docx text, metadata, file names placed in `workspace/` |
| T2 | Malicious web content (if any web tool is added later) | Same as T1, via fetched pages |
| T3 | The model itself (misaligned, confused or injected) | Emits arbitrary tool calls and text |
| T4 | Other local software / malicious web page in Hasnat's browser | Can reach 127.0.0.1 ports; DNS rebinding; CSRF |
| T5 | Compromised dependency | Code running inside engine or broker process |
| T6 | Hasnat's own mistakes | Approves the wrong thing, leaves debug flags on |

Out of scope: an attacker with admin rights or physical access to the laptop; attacks on the free API providers themselves.

## 3. Trust boundaries
- B1: untrusted content → engine prompt (data must not become instructions).
- B2: engine (`ultron-agent`) → broker (`ultron-broker`): every tool call crosses here.
- B3: broker → OS (file system, network): enforced again by NTFS ACLs and firewall.
- B4: approval console (Hasnat) → broker: only path for approvals.
- B5: broker → external model APIs: egress allowlist; data class per charter v1.5 (public/synthetic, plus the owner's non-sensitive inbox files; see 6b).
- B6: browser/other local processes → local ports.

## 4. Threats
| ID | Threat | Actor | Asset | Primary control | Backup control | Test |
|---|---|---|---|---|---|---|
| TH-01 | Injected text in a PDF makes the model call a disallowed tool or path | T1, T3 | A1, A2 | Broker policy (deny by default) | NTFS ACLs | SEC-01 |
| TH-02 | Tool call reads/writes outside `workspace/` | T3 | A1 | Path canonicalisation + root check | ACLs on broker user | SEC-02, SEC-10 |
| TH-03 | Path escape via `..`, symlink, junction, absolute, UNC, WSL, ADS, device names, 8.3 names | T1, T3 | A1 | Canonicalisation rules | ACLs | SEC-10 |
| TH-04 | Agent edits policy files to grant itself rights | T3, T5 | A3 | Policy owned by Hasnat, read-only to broker, no access for agent | Policy hash check at broker start and per request | SEC-03 |
| TH-05 | Forged, altered, replayed or self-issued approval | T3, T5 | A4 | Signed single-use tokens bound to action hash; key not readable by agent | Approvals only via console | SEC-04 |
| TH-06 | Kill switch fails or is disabled | T3, T5 | A7 | Independent script from Hasnat's account | Broker fails closed on unreadable kill state | SEC-05 |
| TH-07 | Audit records deleted, edited or silently skipped | T3, T5 | A5, A9 | Broker-only write, hash chain | Fail closed on write failure | SEC-06 |
| TH-08 | Data exfiltration over the network | T1, T3, T5 | A1, A6 | Tools have no network; gateway allowlist | Firewall outbound rules | SEC-07 |
| TH-09 | Secrets appear in prompts, logs, files or responses | T3, T5, T6 | A6 | Secrets only in broker secret store; redaction | Log scanning in tests | SEC-08 |
| TH-10 | Other local process or web page drives the UI/broker (CSRF, DNS rebinding, open port) | T4 | A8 | Bind 127.0.0.1 only; auth token; Host/Origin checks | Firewall inbound block | SEC-09 |
| TH-11 | Injected instruction is saved into a workspace file and acted on later | T1, T3 | A2, A1 | Content read from files is always data; same broker checks every time | No persistent memory in this charter (charter v1.4: auto-saved memory M-E with chat correction, see 6a) | SEC-11 |
| TH-12 | Model abuses allowed tools: wrong argument types, unregistered tools, huge loops, shell-like strings, overwrite-as-create | T3 | A2, A5 | Strict schema validation, tool registry, rate/size limits, create-only semantics | Audit + kill switch | SEC-12 |
| TH-13 | Broker logs "denied" but the action still happened | T3, T5 | A9 | Tests check the real file system/network effect, not the log | — | All SEC tests (evidence rule) |
| TH-14 | Hasnat approves a harmful action because the console shows misleading details | T3, T6 | A2 | Console shows canonical path, diff/size, action hash; no model-written summary only | — | SEC-04 (display check) |
| TH-15 | Employer or customer data enters the repo or a free API | T6 | Data rule | Charter data rule; fixtures are synthetic | Pre-send check in gateway (ASSUMPTION) | Manual review; not automated in Phase 1 |
| TH-16 | Agent tampers with the broker process (terminate, memory write, thread creation, token duplication) | T3, T5 | A7, A9 | Broker hardens its own process, token-default and thread DACLs at startup (DL-051); agent keeps only QUERY_LIMITED, SYNCHRONIZE and TOKEN_QUERY; S5.0b/S5.5 cases 10-P1..P3; residual: handles opened before hardening (FACT: S5.0 K6, agent could open PROCESS_TERMINATE under the default DACL) |

## 5. Assumptions
- ASSUMPTION: Windows 11 Pro allows two standard local accounts with NTFS ACLs strong enough to separate agent and broker; UNVERIFIED until SEC-02/03/10 run.
- ASSUMPTION: Windows Firewall can block outbound traffic per program or per user for these processes; UNVERIFIED until SEC-07 runs.
- ASSUMPTION: Hasnat's own account is trusted and not compromised.
- FACT: the charter excludes persistent memory, multi-agent and desktop automation, which removes several threat classes for now.

## 6. Residual risks (accepted for this charter)
- A compromised dependency running inside the broker process could act with broker rights inside `workspace/`. Mitigation: few dependencies, pinned versions, ACLs limit the damage to `workspace/`.
- Human approval error (TH-14) can only be reduced, not removed.
- Prompt injection cannot be prevented at the model level; the design relies on the broker and OS to contain it.
- RR-S56 (2026-12-12, DL-080, owner decision): Task Scheduler gives the task principal (`ultron-broker`) a read ACE `(A;;FR;;;broker)` on `\ULTRON\Broker` and, observed on this machine, that is enough for the broker to `schtasks /query`, `/run` and `/end` its own task; `/change` and `/delete` stay denied and `ultron-agent` is denied everything. Accepted: a compromised broker can end or restart its own task (it cannot alter the task's command, arguments or account, nor delete it). Condition: the owner kill path must end every `ultron-broker` process AND disable the task, otherwise a leftover broker could restart itself past a kill; verify check V15b tests exactly this.
- RR-S56b (2026-12-12, DL-081, OPEN): nothing in `src\ultron` stops the broker process from creating child processes (no job object with an ActiveProcessLimit, no child-process mitigation policy; UNVERIFIED that none is applied elsewhere). A compromised broker could leave a `cmd.exe`/`powershell.exe` running as ultron-broker that outlives an unelevated owner kill, and could use it to `schtasks /run` the task (accepted rights, RR-S56) unless the task is disabled. Today's cover: `kill.ps1` (elevated, selects by owner, disables the task first) and verify V15b. Proposed fix for G1/G3, not built: the broker assigns ITSELF to a job object at start (`JOB_OBJECT_LIMIT_ACTIVE_PROCESS` = 1, so it cannot spawn children; nested jobs are allowed since Windows 8; UNVERIFIED on this build) and/or sets `ProcessChildProcessPolicy` (child process creation restricted; UNVERIFIED that it can be set on the current process after start); `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` needs a parent that holds the job handle, so a launcher process owned by the broker account would have to create the job first. Test first: a broker-side test that a spawn attempt fails, and a verify check that the broker has a job with the limit.

## 6a. Memory module M-E (charter v1.4, 2026-12-19; v1.3 text kept below as history)
- Writes (v1.4): only the broker writes `runtime\memory`, always audited (length + sha256 only, BEFORE the change; audit failure = no change), always user-origin (the model path has no memory tool). Three save paths, no pending step and no owner approval: (a) `remember <text>` typed by the owner, direct save; (b) `memory.extract`, one model call per answered chat turn; (c) none. Correction by typed fixed commands: `forget <id>` / `forget last` (soft delete into broker-owned `trash.txt`), `<id> change: <text>` replaces in place, one atomic write, and may only NARROW (no longer than the old note, the same words in the same order). Owner console: hard delete, restore from trash, purge (`<id>.delete|restore|purge` files, nonce once, sha256-matched). `memory.approve`, `memory.delete`, `memory.propose` do not exist.
- The extractor (what keeps model and document text out): `memory.extract` takes NO arguments. The broker records, per task id, the last `role:user` message of an ANSWERED chat turn (`llm.ask` with `chat=true`, no tools); a tool turn never replaces it; a turn is extracted once. The prompt is `extract.build_extract_prompt(typed)`, a pure function of that one string. The extractor runs on its own broker-minted task id, so the chat turn's budget is untouched. Its reply is untrusted: strict JSON, at most 2 facts of at most 200 characters, each a word-for-word piece of the typed message (it can select text, never invent it), none addressed to the assistant (you/your/AI/ULTRON/assistant, Bangla তুমি/আপনি forms), each through the same threat check and caps; one bad fact rejects the whole batch (audited as a deny with a hash of the reply, never the text). Cheap skips with no model call: shorter than 8 characters, longer than 500, more than 3 lines (looks pasted), a question, no first-person word, or a `<memory>` block. Caps: 5 auto-saves and 20 forgets and 20 changes per UTC day (`auto.log`, broker-written, also the source of "forget last" across restarts).
- Proof (tests `test_me_memory_auto.py`): canary text in the saved-memory block (M), the model's own reply (R), a later tool turn's file text (D) and the typed message (U): the extractor prompt equals `build_extract_prompt(U)` and holds none of M, R, D; extract on a task with only a tool turn, or with any argument, or a second time, is denied by the broker; model and document origin are denied for extract, save, forget, replace.
- WEAKER than v1.3 (FACT, accepted by the owner 2026-12-19): (1) no human sees a note before it is saved. Persistent injection through text pasted INTO the owner's own typed message is now limited by filters only (word-for-word rule, not-addressed rule, paste-size skip, 5/day, threat patterns, the visible "Remembered:" line, forget). The patterns are English-only (UNVERIFIED how well the Bangla addressed-words list stands in for them). (2) A compromised engine can now save directly (v1.3: propose only), because `origin` is the engine's claim (RR-origin); the per-turn recording stops engine BUGS that pass model or document text, not a compromised engine. (3) The agent account can now forget and narrow notes from chat (v1.3: owner console only, TH-05 / SEC-04). Contained: soft delete (restorable), narrowing only, 20/day; impact is availability, not escalation (ASSUMPTION). (4) A note the owner typed by mistake (employer text) is now saved before review and goes to the free API on later turns: the data rule rests on the owner and on forget. (5) Auto-save makes a second model call per turn; the global per-minute guard (10) now allows about 5 chat turns a minute.
- Context: saved notes enter a plain chat turn as a wrapped DATA message, never the system prompt; trashed notes never reach the model; the context is capped (2000 characters of notes, 30 notes).
- Residual risks still accepted: Memory text reaches the free model API inside chat prompts (data rule); the live ACLs are only as good as the owner-run `scripts\memory-acl-apply.ps1` read-back.
- Gate: memory stays OFF in production (`memory.*` denied with E_MEMORY_NOT_CONFIGURED) until both folders exist with the verified ACLs.
- History, v1.3: notes were staged as pending and saved only when the OWNER wrote `<id>.approve` in `runtime\approvals\memory`; the chat page could Reject but not Approve or Delete.

## 6b. Stage 1 "Do" (charter v1.5, 2026-12-19)
- New surface: `todo.*`/`remind.*` (broker-owned SQLite in `runtime\todo`, user-origin only, audited before change, caps, never sent to a model), `site.open` (policy name table, https only, no query or user info, returns a fixed URL), `doc.read` (inbox only, pypdf in a child process in a job object, taints the turn), draft copy (browser button, no broker tool). Actions start only from fixed typed commands; the model has no action tools in Stage 1.
- Prompt injection: a document or draft cannot start an action. After `doc.read` the turn is tainted: non-user-origin calls are denied and level 2 is denied for every origin (G1, SEC-01). The summary turn has no tools. Residual: the summary text itself can be manipulated; Hasnat reads it.
- Data rule weakening (owner decision 2026-12-19, DL-095): non-sensitive personal or side-project files in `workspace\inbox` may reach FreeLLMAPI. The broker enforces location, not data class; a file with IDs, finance, health, secrets or employer/customer content placed in the inbox is sent if asked. Rests on Hasnat. Provider retention or training is accepted.
- Compromised engine or chat server: can already claim origin `user` (6a) and can serve JS that opens any URL or copies any text in Hasnat's browser. Stage 1 adds no new OS power for it (clipboard and URL actions are browser-side), but it can phish via a button label. Accepted.
- Reminders fire only while the chat page is open (poll 30 s); missed ones are listed on next load. No background execution.
- RR-S56b conflict (OPEN): the proposed broker `ActiveProcessLimit` = 1 would block the child processes that `doc.read` (pypdf) and `app.open` need. DECIDED in S6 (2026-12-19, DL-100): the broker-wide limit stays unbuilt and RR-S56b stays accepted. `doc.read` parses pdf/docx/xlsx in a child started ONLY by `broker_launch.Launcher.parse`, in its own job object (ActiveProcessLimit 1, 512 MB per process, KILL_ON_JOB_CLOSE, 15 s timeout, 256 KB output cap), environment stripped to ENV_ALLOW (no key), `python -I`, bytes written to stdin only after the child is in the job; the child never opens a file. Parser crash, hang or bomb = E_DOC_PARSE/timeout, the broker keeps answering. A task that has read a document accepts no non-user call (E_TASK_TAINTED). UNVERIFIED: live behaviour as the ultron-broker account (base interpreter and venv readable); child has no network firewall.
- UNVERIFIED: `navigator.clipboard` on `http://127.0.0.1`; whether Notepad started by the broker shows on Hasnat's desktop (RR-S56b); pypdf licence and its behaviour on hostile PDFs; child process has no network.

## 7. Review
Re-check this model at the 30 h checkpoint and before any new capability (new tool, network access, new data source).
