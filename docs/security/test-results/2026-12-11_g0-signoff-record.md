# G0 sign-off record (DRAFT, 2026-12-11). Claude fills evidence; ONLY the owner fills the last column.
Branch docs/ultron-foundation (not pushed). Evidence labels: FACT = seen in a transcript, file or test output by Claude. Nothing here is signed.

| # | G0 item | State | Evidence (FACT unless marked) | Owner decision |
|---|---|---|---|---|
| 1 | Audit hash-chain verifier / SEC-06 | CLOSED by evidence | DL-061 (built), DL-064 (owner run 63/0/1/0, real chain-on start), DL-065 (accepted in chat) | accepted in chat 2026-12-11 (DL-065) |
| 2 | 05-ACL-1..5 and 05-G0c | PASSED as DL-054 defines (process termination, 1.9 s) | DL-060 | scope still to accept: SEC-05 b-d (stopping a running TOOL) is not tested until G3 |
| 3 | 09-G0 unauthenticated gateway request rejected | covered offline only | DL-055/056/057/058: `test_gw_sec09.py`, in-process, not wired to the engine | accept "offline coverage, real UI later"? |
| 4 | Plain-text UI rule | covered offline only | `test_gw_plaintext.py`; no chat UI exists | accept "tested on the display gateway; UI later"? |
| 5 | Residual risks 1-6 | open | (1) check/use race on fs.read/list (needs write access to workspace: only broker and hasna); (2) hard links not seen by realpath (UNVERIFIED whether the accounts can link to files they cannot write); (3) content hash in audit lets a low-entropy secret be guessed offline; (4) RR-origin: a compromised engine can claim origin "user" (G1 waits for broker-side taint, built S5.4 record-only); (5) level rule: fs.create on a new path allowed for user/model, denied for document (revisit before G1); (6) redaction is pattern based | accept for G0? |
| 6 | DL-051 handle-before-harden | open | handles opened before the broker hardens itself keep their rights | accept for G0? |
| 7 | Batch logon (S5.6) | UNVERIFIED | every owner run used interactive logons (`Start-Process -Credential`); design says S5.6 is before G3, G0 needs S5.5 only | accept "G0 on interactive logons, S5.6 before G3"? |
| 8 | Hours log | empty | `docs/hours-log.md` entries have no hours (30 h checkpoint) | owner fills in |
| 9 | Admin-only kill.ps1 copy | pre-G3 item (DL-053) | needs a location outside the repo | not needed for G0; approve the location before G3 |
| 10 | Hard fail for an unchained start | pre-G3 item (DL-062) | marked fallback kept | not needed for G0 |

Commit-pinned evidence: S5.5 and Stage 4 owner runs used the script hashes listed in STATUS.md; the audit chain run used s5-state-verify 71280EC9...E071A. Gate valid only for those hashes (ASSUMPTION: no later change to src/ or scripts/ without a re-run).
Owner decisions on items 2-7: accepted in chat 2026-12-11 (DL-066). Final sign-off: pending; the owner writes "G0 signed" in chat, Claude then records it as a DL entry.
