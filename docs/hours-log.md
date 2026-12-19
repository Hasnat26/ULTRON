# Hours log
- 2026-12-08: architecture, threat model and Phase 1 test spec drafted (design only). Hours: to be entered by owner.
- 2026-12-08: G0 tests written first (Broker stub only, 41 failing / 7 skipped). Hours: 
- 2026-12-08: PDF decision recorded, read-only machine checks, isolation options drafted. Hours: 

## Owner estimate, entered 2026-12-11 (owner's own rough numbers, by chat; ESTIMATE, not measured)
Counting rule used by the owner: one working session = about 5 h of the owner's time.
- 2026-12-08: 1 session = about 5 h
- 2026-12-09: 2 sessions = about 10 h
- 2026-12-10: about 10-12 h
- 2026-12-11 (until now): 3 sessions = about 15 h
- **Total so far: about 40-42 h** (charter cap 60 h, checkpoint 30 h, weekly cap 5 h/week).
- Caveat (Claude): a "session" may be a 5-hour usage window rather than 5 h of the owner's attention, so this may overstate the owner's time. The owner decides which reading applies at the 30 h checkpoint.

## 2026-12-18
- Chat-quality fixes (reasoning-leak strip, explicit commands skip the LLM): 0.5 h (owner-stated, not measured).
- Router stall diagnosis (probes) + per-attempt timeout and one retry for free chat: about 1 h (Claude estimate, owner to confirm).
- Speed work: per-turn timing, slow-model line from /state (chat turns only), mic timing, auto:fast, A/B probes: about 1.5 h (Claude estimate, owner to confirm).

## 2026-12-19
- Charter v1.3, Hermes vendor, memory design, memory slice 1 (threat check, pending and saved stores, tests, verifier fixes): about 1.5 h (Claude estimate, owner to confirm). Memory M-E budget 5 h.
- Memory slice 2 (broker tools, owner approval files, audit, tests, verifier PASS): about 1.5 h (Claude estimate). M-E total so far about 3 h of 5 h.
- Memory slices 3-5 (service wiring, ACL scripts, engine commands, Memory panel, owner console, docs, verifier fixes) plus Bengali joiner rule: about 2.5 h (Claude estimate, owner to confirm). M-E total about 5.5 h vs 5 h budget.
- Charter v1.4 memory auto-save and chat correction (extractor, forget/replace, trash, console restore/purge, tests first, docs): hours to be entered after the verifier pass (Claude estimate at plan time: about 4.5 h; M-E budget now 10 h).

- Charter v1.5 and Stage 1 plan (architect draft, owner Q&A, S0 docs: charter, test sheet, threat model 6b, gate rows): about 1.5 h (Claude estimate, owner to confirm). Stage 1 estimate 20.5-31.5 h.
