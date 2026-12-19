# ULTRON status and handoff (2026-12-19; charter v1.5, Stage 1 slices S0-S2 pushed at c37f75e)

Older status (G0, stages 2-5, S5.6, v0.1, FreeLLMAPI notes, hash table, transcript table) is kept verbatim in `docs/STATUS-archive-2026-12-19.md`. Full script hash table: `docs/script-hashes.md`. Labels: FACT = seen in a file, transcript or tool output this session; UNVERIFIED = not checked; ASSUMPTION = expected, not tested.

## What ULTRON is
Personal, local-first assistant on the owner's laptop (Windows 11, 16 GB). Charter v1.5 (DL-095): objective A (a JARVIS-like assistant doing the owner's personal and side-project work) is primary, B secondary. No hour cap: stage gates (a stage is done when its test sheet passes, verifier passes, suite green, committed, pushed, main fast-forwarded); soft estimate per stage, re-plan at 1.5x. Stages: 1 Do, 2 Verify, 3 Voice out (Piper), 4 Morning summary, 5 Skills. Parked: P2 benchmark remainder, chat-length work, report. Employer software/accounts/data never used; own non-sensitive files in `workspace\inbox` may reach FreeLLMAPI.

## Standing rules (CLAUDE.md, updated to v1.5 in commit 9e5d694, wins on any difference)
- Only `D:\ULTRON`. No destructive commands, no installs without asking (pypdf approved for S6 only).
- Broker is the only enforcement point; fail closed on audit failure; kill switch independent.
- Tests first; show test output; verifier (Opus) per slice, second pass after any FAIL; commit `YYYY-MM-DD: ...`; hours in `docs/hours-log.md`.
- Owner standing order (2026-12-19): run Stage 1 slices S1-S6 in order without waiting; push `docs/ultron-foundation` and fast-forward `main` after each green slice; stop only for an owner-run script (show it first), `pip install pypdf`, a `policy\computer.json` edit, or a live desktop check; 3-line status after each slice.
- Read security evidence with Read/PowerShell, not condensed Bash.

## Current state
- FACT: branch `docs/ultron-foundation`; HEAD = `origin/main` = `origin/docs/ultron-foundation` = `c37f75e` (ls-remote checked after push). Untracked/modified only: this STATUS.md, `docs/STATUS-archive-2026-12-19.md`.
- FACT: full suite at c37f75e: 1455 passed, 6 skipped (`logs\s2-suite-run3.txt`, PowerShell). Baseline before Stage 1: 1282.
- FACT: S0 docs (charter v1.5, `docs/stage1-test-sheet.md` DRAFT 15 tasks, threat model 6b, gate rows S1-*, DL-095) committed c9e936c; CLAUDE.md to v1.5 9e5d694.
- FACT: S1 (ceb897b): `open <app>` and `open workspace` typed commands, broker `app.open`/`folder.open`, origin user, no model; 19 tests; replies say "Started". UNVERIFIED: a window appears on the owner's desktop (RR-S56b); live check = T10.
- FACT: S2 (c37f75e): broker tools `todo.add/list/done`, `remind.add/cancel` (`src\ultron\broker_todo.py`, store `runtime\todo\todo.db`), parser `src\ultron\todo\when.py`, typed commands in `engine.py` (`add task <text> [due <when>]`, `remind me <when> to <text>`, `remind me to <text> <when>`, `what's due today`, `list tasks`, `done <id>`, `cancel <id>`), 154 tests, 3 verifier passes. Design: `docs/stage1-s2-design.md`.
- FACT: todo is OFF until the owner runs `scripts\todo-acl-apply.ps1` (written, parse-checked, pure functions exercised offline, NOT RUN; commands answer E_TODO_NOT_CONFIGURED). UNVERIFIED: broker can create/delete sqlite journal under Modify; live ACL refusals.
- UNVERIFIED: real chat-model answers with the new commands; browser look. UNVERIFIED: G4 status vs DL-093 (acceptance spec says blocked, chat already uses FreeLLMAPI).

## Script hash table (LF-normalised SHA-256, compared 2026-12-19 against docs/script-hashes.md)
FACT: all 61 rows match the 59 `scripts\*.ps1` plus 2 `scripts\checks\*.ps1` on disk; no MISMATCH from this check. The earlier mismatches (`s4-acl-probe-verify.ps1`, `s4-kill-e2e.ps1`) are recorded in `docs/script-hashes.md`, unchanged. New: `todo-acl-apply.ps1` 4081B1F6...059AC, `todo-acl-rollback.ps1` CD6C78B0...C8BB4 (Run: no, not yet).

## Last verified results
| Run | Evidence | Result |
|---|---|---|
| Full suite, HEAD c37f75e | `logs\s2-suite-run3.txt` | 1455 passed, 6 skipped |
| Memory ACL apply (owner) | `logs\memory-acl-20261219-113524.transcript.log` | `MEMORY ACL RESULT: PASS` (read earlier today; no newer transcript since) |
| Older owner runs | archive table | see archive (not re-read) |

## Open items and open decisions
- OWNER: run `scripts\todo-acl-apply.ps1` (elevated; show the script first; `-VerifyOnly` after). Owner-run still not done: `scripts\memory-console.ps1`, live memory ACL probes, hours entries (Claude estimates only in `docs/hours-log.md`; Stage 1 estimate 20.5-31.5 h, S0-S2 about 7 h).
- OWNER (later slices): S5 needs a `policy\computer.json` edit (`sites` table; the loader `broker_computer.load` currently refuses any other keys, so code and policy change together); S6 needs `pip install pypdf` and `workspace\inbox\`; S7 live run of T1-T15 (T10, T11, T8/T9 copy checks).
- OPEN risk: RR-S56b (broker child processes) conflicts with `doc.read` child process: decide in S6 before enabling (threat model 6b). Accepted weakenings in threat model 6a/6b. Daily todo cap buckets by UTC date (06:00 local).
- Not yet in CLAUDE.md/charter: nothing pending; DL-095 is the only v1.5 decision entry.

## Next step
1. S3 reminder firing: broker `remind.due{}` (L0-L1, user origin, marks shown once, audited), route `/remind/due` in `chat_server.py` (existing token/origin checks), `chat.js` 30 s poll + banner + optional browser notification + "Missed" list on page load; the `fired` state already exists in the schema. Tests first (fires once, kill = nothing fires, plain-text render, model/document origin denied). Architect design check first (broker + web route).
2. S4 drafts + Copy button (engine `draft email|whatsapp ...`, tool-less `llm.ask`, static test that `writeText` only runs in a click handler, no send/mail/smtp/http/clipboard/key tool in the registry).
3. S5 `site.open` (policy `sites`; STOP and show the `computer.json` edit to the owner). 4. S6 `doc.read` + pypdf (STOP for the install; resolve RR-S56b). 5. S7 acceptance with the owner.

## How to resume
1. `git status`; `git log --oneline -8` on `docs/ultron-foundation` (expect c37f75e on top).
2. Re-hash scripts against `docs/script-hashes.md` before running any of them.
3. Read this file, CLAUDE.md, `docs/charter.md` (v1.5 block), `docs/stage1-test-sheet.md`, `docs/stage1-s2-design.md`; then continue with S3.
