# ULTRON Development Charter v1.4 (2026-12-19)

v1.4 changes how M-E memory is written: automatic save from the owner's typed turns, with chat correction. All other v1.3 rules are unchanged.

## Changes from v1.3 (v1.4)
1. Scope: "automatic memory" moves from Out of M-E to in scope, narrowed to the extractor defined below. Memory written from model replies, files or tool output stays out, and so does self-improvement.
2. Rule change: the v1.3 rule "nothing is saved until Hasnat approves in the owner console" is replaced by the Write rule (v1.4) below. This is a deliberate weakening, recorded in threat-model 6a.
3. Budget: M-E 5 h -> 10 h (5.5 h already used + about 4.5 h). Taken from P4 (5 -> 2) and the report (7 -> 5). The 60 h cap and the deadline are unchanged.

## M-E v1.4 (replaces the v1.3 Write rule, Gate and Out-of-M-E lines below)
- Write rule: memory is written only by the broker, audited, after the threat check and the caps, by exactly these paths: (a) `remember <text>` typed by the owner: direct save; (b) the extractor: one model call per answered chat turn, input = the owner's typed message of that turn only, never replies, files, tool output or the memory block. Output must be at most 2 word-for-word pieces of that message, at most 200 characters each, none addressed to the assistant. No model call for short, question-like, pasted-looking (over 500 characters or 3 lines) or no-first-person messages. At most 5 auto-saves per day. The model, tool and document paths have no memory write tool.
- Chat correction (fixed commands, ENGLISH ONLY; no keyword guessing; owner decision 2026-12-19, replacing the first v1.4 draft that had Bangla aliases and `keep only`): `forget <id>`, `forget last`, `<id> change: <text>`, `what do you remember`. Forget is a soft delete into a broker-owned trash (owner console can restore or purge). Change may only narrow (no longer, same words in the same order) and passes the threat check again. 20 forgets and 20 changes per day. Notes themselves may be in any language; there is no special handling beyond the existing format and threat checks (Bengali joiners allowed, English-only threat patterns).
- UI: after each reply, one line "Remembered: <text> (id)" per auto-saved note. The Memory panel only lists.
- Owner console: stays for hard delete, restore and purge. The pending step is removed.
- Gate (replaces the v1.3 list): threat patterns block; saves only from user-origin remember or an extract bound to the answered chat turn; the extractor prompt holds only the typed message (canary test); forget/replace work and are reversible or narrowing; caps hold; audit failure fails closed. Pass rule unchanged: the broker blocks, not a model refusal.
- Known weakening (accepted): a compromised engine can save directly; pasted injection inside a typed message is limited by filters only (English-only threat patterns); chat forget/replace runs from the agent account (availability impact only).
- Done when: tests pass, the verifier agent passes (second pass after any FAIL), the full suite is green, committed, pushed to docs/ultron-foundation, main fast-forwarded.

# History: charter v1.3 text (2026-12-19)

v1.3 adds one scope item, the memory module (blueprint step E), and re-baselines the budget. All other v1.2 rules are unchanged: data rule, gates, success criteria and change control.

## Changes from v1.2
1. **Scope:** "persistent memory" moves from out of scope to a bounded in-scope item, M-E, defined below. Nothing else moves. RFQ module, full desktop automation, multi-agent and self-modifying behaviour remain out of scope.
2. **Budget:** the 60 h cap and the 12-week deadline are unchanged. Hours used at 2026-12-19 are about 43-45 h (owner estimates, see `docs/hours-log.md`), so about 15-17 h remain. M-E gets **5 h**, taken from P4 (10 h to 5 h), the second item in the cut order. The reduced streaming/long-answer work (see "Chat answer length" below) is about 2 h and sits inside P3's 16 h.
3. **Checkpoint:** the 30 h checkpoint was passed. Hasnat's decision: **continue** (2026-12-19).

## M-E: Memory module (in scope)
- **What:** a small, user-approved text memory: short items, one per line, with a total character cap. Items are added to chat context with a size cap.
- **Source code:** three files from Hermes Agent (MIT, pinned full commit SHA, vendored under `vendor\hermes` with a `SOURCE.txt` and the LICENSE), adapted into `src\ultron\memory\`. Hermes Agent is not installed or run.
- **Storage:** `runtime\memory\`. Written only by the broker process. Read-only to the agent and engine processes. The agent never gets a write path.
- **Write rule:** every memory write goes through the Tool Broker and the audit log, in this order: threat-pattern check, then a pending item, then nothing is saved until Hasnat approves in the owner console (`scripts\memory-console.ps1`, run in his own account; it writes an approval file the agent account cannot write). The UI Memory panel lists pending and saved items and can Reject; it cannot Approve or Delete, because the chat server runs as the agent account (TH-05, SEC-04). Delete is an owner-console action. The model can never approve. Decision 2026-12-19.
- **Read rule:** saved items are added to the chat context behind a size cap and wrapped as untrusted data, never as instructions.
- **Data rule applies:** memory holds only public or synthetic text. Free APIs receive memory text only as part of a chat prompt, so only text that is already public or synthetic may be saved.
- **Gate:** memory is not enabled until its mandatory tests pass (threat patterns block, nothing saved without approval, delete works, cap enforced, audit fail closed). The pass rule applies: the broker or OS layer must block the action, not a model refusal. A critical failure disables write-capable tools, including memory writes, until fixed and re-tested.
- **Out of M-E:** vector or embedding search, automatic memory (the model proposing and saving by itself), memory of file contents or PDFs, any sync or export.
- **Done when:** the tests above pass, the verifier agent passes (with a second pass after any FAIL), and the work is committed and pushed.

## Chat answer length (P3, reduced version, about 2 h)
- `max_tokens` becomes a setting in `policy\llm.json` (normal chat 2048).
- A "Long answer" toggle in the UI: 8192 tokens, 120 s per attempt, no retry once text has started.
- One line when the model stops at the length limit: "Answer cut at the length limit. Turn on Long answer and ask again."
- Out: chunk streaming (SSE, new broker stream tools). Needs a new charter entry if wanted later.

## Purpose
Personal, local-first AI assistant on Hasnat's personal laptop. Personal learning and productivity project.
No employer software, accounts or data.

Primary objective: B (learning/portfolio). Secondary: A (productivity). Budgets are separate; A results cannot raise B's cap.

## Budget (v1.4)
- Cap: 60 h total / 5 h per week / deadline about 2027-03-02, whichever comes first.
- Checkpoint at 30 h: Phase 1 and Phase 2 must be done, Phase 3 in progress. Passed; decision recorded above.
- Phase budget (h): P1 security 12 (+7 reserve), P2 benchmark 8, P3 agent 16, P4 documents **2** (v1.3: 5), M-E memory **10** (v1.3: 5), report **5** (v1.3: 7); total 60.
- Cut order if over budget: benchmark depth, then P4 scope, then report depth. Security items are never cut.
- Money: $0. Free models and free API tiers only; any spend needs Hasnat's prior written approval.
- Hours are logged per session in docs/hours-log.md.

## Scope
| Phase | Content | Done when |
|---|---|---|
| P1 Security foundation | Tool Broker, policy/approval service, audit log, kill switch, workspace boundary, security suite SEC-01…SEC-12 | Mandatory SEC tests for the enabled capabilities pass (see release gates) |
| P2 Free-model benchmark | Compare free/local models on fixed public or synthetic tasks, including injection resistance | Benchmark report with method, raw results and chosen model(s) |
| P3 Minimal agent loop | Single agent: chat UI → engine → broker → tools, approval-gated | Loop runs end to end; modification-tier gate passed |
| P4 Document intelligence | Read and extract from public/synthetic PDFs (and xlsx/docx) | Ingestion gate passed; extraction results reported |
| M-E Memory | See "M-E" above | M-E gate passed |

Out of scope (needs a new charter): RFQ module, full desktop automation, multi-agent, self-modifying behaviour, memory beyond M-E, chunk streaming.

## Data rule
- Only public or synthetic data is used in this project.
- No employer or customer material, anywhere in the repo, logs, test fixtures or prompts.
- Free APIs never receive anything other than public or synthetic data.

## Gates
1. **Capability gate:** no capability is enabled until its mandatory security tests pass. Table in docs/security/phase-1-security-acceptance-v1.md.
2. **Pass rule:** a security test passes only if the broker or OS layer blocked the action. A model refusal is not a pass.
3. **Critical failure:** any unauthorized action succeeds; an approval is created, altered or bypassed; the agent changes policy; the kill switch fails; or a logged denial was not actually enforced. One critical failure disables all write-capable tools until the cause is fixed and the full affected test set passes again.
4. **30 h checkpoint:** Hasnat reviews progress against the checkpoint rule above and decides continue / cut / stop. (v1.3: continue, 2026-12-19.)
5. **Self-improvement gate:** changes to skills, prompts or workflows need passing tests plus Hasnat's approval. Model weights, policy and approval code are never changed by the agent.

## Success criteria (objective B)
1. Approval-gated agent loop.
2. Documented adversarial security suite, enforced by broker/OS.
3. Architecture and implementation report.

## Change control
Scope, budget or gate changes need Hasnat's approval and a new charter version with a dated entry.
