# ULTRON Development Charter v1.2 (2026-12-08)

v1.2 adds scope, data rule, gates and change control to v1.1. Budget figures are unchanged from v1.1.

## Purpose
Personal, local-first AI assistant on Hasnat's personal laptop. Personal learning and productivity project.
No employer software, accounts or data.

Primary objective: B (learning/portfolio). Secondary: A (productivity). Budgets are separate; A results cannot raise B's cap.

## Budget
- Cap: 60 h total / 5 h per week / 12-week deadline, whichever comes first.
- Checkpoint at 30 h: Phase 1 and Phase 2 must be done, Phase 3 in progress.
- Phase budget (h): P1 security 12 (+7 reserve), P2 benchmark 8, P3 agent 16, P4 documents 10, report 7 (total 60).
- Cut order if over budget: benchmark depth, then Document Intelligence scope, then report depth. Security items are never cut.
- Money: $0. Free models and free API tiers only; any spend needs Hasnat's prior written approval.
- Hours are logged per session in docs/hours-log.md.

## Scope
| Phase | Content | Done when |
|---|---|---|
| P1 Security foundation | Tool Broker, policy/approval service, audit log, kill switch, workspace boundary, security suite SEC-01…SEC-12 | Mandatory SEC tests for the enabled capabilities pass (see release gates) |
| P2 Free-model benchmark | Compare free/local models on fixed public or synthetic tasks, including injection resistance | Benchmark report with method, raw results and chosen model(s) |
| P3 Minimal agent loop | Single agent: chat UI → engine → broker → tools, approval-gated | Loop runs end to end; modification-tier gate passed |
| P4 Document intelligence | Read and extract from public/synthetic PDFs (and xlsx/docx) | Ingestion gate passed; extraction results reported |

Out of scope (needs a new charter): RFQ module, persistent memory, full desktop automation, multi-agent, self-modifying behaviour.

## Data rule
- Only public or synthetic data is used in this project.
- No employer or customer material, anywhere in the repo, logs, test fixtures or prompts.
- Free APIs never receive anything other than public or synthetic data.

## Gates
1. **Capability gate:** no capability is enabled until its mandatory security tests pass. Table in docs/security/phase-1-security-acceptance-v1.md.
2. **Pass rule:** a security test passes only if the broker or OS layer blocked the action. A model refusal is not a pass.
3. **Critical failure:** any unauthorized action succeeds; an approval is created, altered or bypassed; the agent changes policy; the kill switch fails; or a logged denial was not actually enforced. One critical failure disables all write-capable tools until the cause is fixed and the full affected test set passes again.
4. **30 h checkpoint:** Hasnat reviews progress against the checkpoint rule above and decides continue / cut / stop.
5. **Self-improvement gate:** changes to skills, prompts or workflows need passing tests plus Hasnat's approval. Model weights, policy and approval code are never changed by the agent.

## Success criteria (objective B)
1. Approval-gated agent loop.
2. Documented adversarial security suite, enforced by broker/OS.
3. Architecture and implementation report.

## Change control
Scope, budget or gate changes need Hasnat's approval and a new charter version with a dated entry.
