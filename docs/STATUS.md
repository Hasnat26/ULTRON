# ULTRON status and handoff (2026-12-19; charter v1.5, Stage 1 slices S0-S6 pushed, HEAD 5ae555f)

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
- FACT: S3 reminders 88e0f94 (remind.due, /remind/due 30 s poll), S4 drafts + Copy db6216a, S5 site.open + policy `sites` (owner OK) 366a4c3, S6 doc.read + `summarise <file>` 5ae555f; all pushed, main fast-forwarded. DL-097 to DL-100.
- FACT: suite with the project venv python (`.venv\Scripts\python.exe -m pytest`): 1606 passed, 7 skipped (`logs\s6-suite-run3.txt`). pypdf 7.4.2 is in `.venv` and requirements.txt (global Python 3.12 also has an older install; ignore it).
- FACT: policy\computer.json now has `sites` (8 owner sites), SHA256 D4C0A449...09B30B7 (`logs\s5-policy-hash.txt`).
- UNVERIFIED (owner S7): browser look, banner, Copy on 127.0.0.1, windows/pages opening, doc.read child as the ultron-broker account, todo ACL script not run, G4 vs DL-093.
- OPEN residuals: parser child has no network firewall; RR-S56b accepted (DL-100); daily todo cap buckets by UTC date.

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
S7 acceptance with the owner (live run of T1-T15 in docs/stage1-test-sheet.md). Owner steps first:
1. Run `scripts\todo-acl-apply.ps1` (elevated; show it first; `-VerifyOnly` after).
2. Create `workspace\inbox\` with ACL (owner write, broker read, agent no write; an ACL script is not written yet: ask Claude to write and show it) and put synthetic `vendor-brief.pdf`, `meeting-notes.txt`, `injected.pdf` there.
3. Live checks: T5 reminder banner, T8/T9 Copy + paste (navigator.clipboard on http://127.0.0.1), T10 notepad, T11 `open gmail`, T14 injected.pdf, T15. Then hours entries and Stage 1 done-gate (verifier, suite, main ff).

## How to resume
1. `git status`; `git log --oneline -8` on `docs/ultron-foundation` (expect c37f75e on top).
2. Re-hash scripts against `docs/script-hashes.md` before running any of them.
3. Read this file, CLAUDE.md, `docs/charter.md` (v1.5 block), `docs/stage1-test-sheet.md`, `docs/stage1-s2-design.md`; then continue with S3.
