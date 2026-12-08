---
description: Update docs/STATUS.md (and the decision log, if approved) for a clean handoff; show the diff, do not commit
---

# /handoff

Prepare a handoff so a fresh session can resume from files alone. Local only: no network, no installs, no hooks,
no scripts elevated or run as the ULTRON accounts. Work only inside `D:\ULTRON`.

Read security evidence (transcripts, icacls output, test output, hashes) with the Read tool or the PowerShell tool,
never from Bash output that RTK may condense (CLAUDE.md working rule).

## 1. Collect facts (read-only)
- `git status --short`, `git branch --show-current`, `git log --oneline -15` (PowerShell tool).
- SHA-256 of every `scripts\*.ps1` and `scripts\checks\*.ps1`: `Get-FileHash <file> -Algorithm SHA256` (PowerShell tool).
  Compare with the table in `docs/STATUS.md` and with `docs/architecture/isolation-options-v1.md` section 6.11.
  Any difference: report it in the summary as a MISMATCH; do not "fix" it by rewriting the hash without saying so.
- Newest transcripts in `logs\` (`Get-ChildItem logs -Filter *.transcript.log | Sort-Object LastWriteTime`) since
  the date in the STATUS.md heading; read each one's result lines with Read. Only results seen in a transcript or
  in tool output this session count as verified.
- The current `docs/STATUS.md`, `docs/decision-log.md`, `docs/hours-log.md`.

## 2. Update `docs/STATUS.md`
Keep the existing section order; rewrite only what changed. Under 120 lines in total (check the count).
- Heading date = today.
- **Current state**: each stage / item with FACT, UNVERIFIED or ASSUMPTION labels.
- **Script hash table**: the hashes just computed, with a "Run" column (yes / no / not this version).
- **Last verified results**: transcript file name, date, the result line (e.g. "57/58 PASS"), per run.
- **Open items** and **open decisions**, including anything pending on the owner (a window not yet run, an approval).
- **Next step**: the single next action, then the rest in order.
Rules: never include passwords, secrets, tokens or keys. Any claim not backed by a file, transcript or tool output
from this session gets an `UNVERIFIED` label. Do not invent results for runs whose transcript was not read.

## 3. Update `docs/decision-log.md` (only if needed)
Append a new `DL-NNN` entry (next number after the last one) ONLY for a decision the owner explicitly approved in
this session's chat. Format as the existing entries: decision, why, source/facts, effect and limits, undo.
Nothing approved: leave the file unchanged and say so.

## 4. Show, do not commit
- Show `git diff --stat` and `git diff -- docs/STATUS.md docs/decision-log.md` (PowerShell tool).
- Do NOT commit, push, stage or delete anything. Wait for the owner's go; on a go, commit each file separately
  with a dated message (`YYYY-MM-DD: ...`) and no push.

## 5. Print
Exactly 10 lines of summary: branch and tree state; stages done; last verified run (transcript, result); hash check
(match / mismatch); open items (max 3 lines); next step; decision-log change (DL id or "none"); STATUS.md line count.
Then the exact resume instruction, verbatim:

> Resume: open D:\ULTRON in Claude Code, read docs\STATUS.md first, then CLAUDE.md; run `git status` and re-hash
> the scripts against the STATUS.md table before running anything; ask the owner before the next step.
