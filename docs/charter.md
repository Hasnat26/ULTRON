# ULTRON Development Charter v1.3 (2026-12-19)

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

## Budget (v1.3)
- Cap: 60 h total / 5 h per week / deadline about 2027-03-02, whichever comes first.
- Checkpoint at 30 h: Phase 1 and Phase 2 must be done, Phase 3 in progress. Passed; decision recorded above.
- Phase budget (h): P1 security 12 (+7 reserve), P2 benchmark 8, P3 agent 16, P4 documents **5** (was 10), M-E memory **5** (new), report 7 (total 60).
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
