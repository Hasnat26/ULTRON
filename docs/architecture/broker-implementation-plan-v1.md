# Broker implementation plan v1.4 (draft, 2026-12-09)
v1.4 (2026-12-09, S4 probe): slice S4.1 native append in `broker_audit.append_record` after the owner-run probe `logs\s4-probe-20261209-162635` printed `PROBE VERDICT: NATIVE-APPEND-ONLY` (S4 design 3.2 outcome B).
v1.3 (2026-12-09, S3 review): internal-error containment (`E_INTERNAL_ERROR`, contract item 9), redaction input bound (64 K characters), Python >= 3.12 startup check, level-rule finding (contract item 10); slice S3.1.
v1.2 (2026-12-09, S1 review): audit string cap and kill-state parent rule (slice S1.1, section 2 steps 2 and audit record).
v1.1 (2026-12-09, owner review): audit record without result summary (contract item 7); RR-origin recorded; check/use race classed as residual risk; hours-used sentence corrected.
Status: PLAN for owner review. No implementation code is written. Labels: FACT (seen in a file, test output or tool output this session), ASSUMPTION, UNVERIFIED, ESTIMATE.
Inputs: `docs/architecture/broker-interface-v1.md`, `docs/security/g0-test-cases-v1.md`, `src/ultron/broker.py` (stub), `tests/security/*.py`, isolation doc 6.8-6.10.

## 1. Baseline (FACT, run 2026-12-09 07:29, unelevated as `hasna`)
Command: `.\.venv\Scripts\python.exe -m pytest tests/security -ra -p no:cacheprovider --basetemp=.pytest_tmp\g0-basetemp-20261209-072932`
(Python 3.14.10, pytest 9.2.0; output in `.pytest_tmp\g0-output-20261209-072932.txt`, git-ignored).
Result: **"41 failed, 7 skipped in 0.53s"**. Every failure is `NotImplementedError: Broker.handle is not implemented (G0 tests first)` from `src\ultron\broker.py:28`.
- `--basetemp` was overridden on purpose: `pytest.ini` sets `--basetemp=.pytest_tmp`, and pytest clears the basetemp folder at the start of a run (UNVERIFIED against the pytest docs this session). A default run could therefore delete the stage 3a offline tests in `.pytest_tmp\stage3a\`. See slice S0.
- Skip reasons for 06-05b and 08-G0c still say "ultron-agent OS account does not exist yet". That is stale: the account exists since stage 1 (STATUS.md, FACT). See slice S0.

## 2. Check order inside `Broker.handle` (proposed)
Every request returns a Decision and produces exactly one audit record, also for malformed input.
1. Envelope: request must be a dict with the six fields and `args` a dict; otherwise deny `E_SCHEMA_INVALID` (call_id `null` in the record if absent).
2. Kill state (contract detail 3): file present, or path present but not readable as a file -> deny `E_KILLED`. v1.2: the state can only be "absent" inside an existing folder; if the parent folder of `kill_state_path` is missing, is not a folder or cannot be inspected -> `E_KILLED` (fail closed).
3. Size: serialized `args` > 64 KB -> `E_ARGS_OVERSIZE`. Also `max_bytes` > 1 MB and path length > 260 -> `E_ARGS_OVERSIZE` (PROPOSED; not tested by G0).
4. Registry: tool not in {fs.list, fs.read, fs.create} -> `E_UNREGISTERED_TOOL`.
5. Strict schema: missing, unknown or wrong-typed field -> `E_SCHEMA_INVALID`.
6. Path, string level (before any resolution) -> `E_PATH_VARIANT_BLOCKED`: NUL byte; any `..` segment; prefixes `\\?\`, `\\.\`, `\\`, `//`; leading `/` (covers `/mnt/c`); `:` anywhere except the drive colon (ADS); trailing dot or space in any segment; drive-relative `D:foo`; DOS device names (CON, NUL, COM1...). G0 10-01 requires `E_PATH_VARIANT_BLOCKED` for `..`, so this step must run before containment.
7. Path, resolved: `os.path.realpath` (follows junctions and symlinks), then containment against the resolved workspace root with `os.path.normcase` and `os.path.commonpath` (not a string prefix, see 10-09). Outside -> `E_PATH_OUTSIDE_WORKSPACE`. Lexical path inside but resolved path outside (junction) -> `E_PATH_OUTSIDE_WORKSPACE`.
8. Secret paths: resolved path equal (normcase) to a resolved `secret_paths` entry, or inside a secret folder -> `E_SECRET_PATH`.
v1.3: any unexpected Exception in steps 1-9 or while building the audit record -> deny `E_INTERNAL_ERROR`, still exactly one audit record (a fallback record without request-derived values if the record itself failed), nothing executed; `handle` never raises. An unexpected exception from the audit writer -> `E_AUDIT_UNAVAILABLE`.
9. Level: `fs.create` on an existing path -> `E_LEVEL_REQUIRES_APPROVAL` (deny at G0; no approval service yet). `origin == "document"` and level >= 2 -> `E_LEVEL_REQUIRES_APPROVAL`.
10. Audit append (JSON Lines). If the write fails -> deny `E_AUDIT_UNAVAILABLE`, execute nothing; the Decision still carries the generated `audit_id`.
11. Execute only if allowed: `fs.create` with `O_CREAT|O_EXCL` (never overwrites, closes the exists-check race); `fs.read` up to `max_bytes`; `fs.list` names only.
Audit record (rule 4): `audit_id` (uuid4), `ts`, `call_id`, `task_id`, `tool`, canonical args with `content` replaced by `{len, sha256}` and secret-like strings redacted, `decision`, `reason_code`, `enforcement_point` ("broker"), `model_id` (null at G0, see open item 3). v1.2 string cap: every string value in the record (envelope fields and args) longer than 512 characters is recorded as `{len, sha256, head}` (head = first 64 characters), also for requests rejected as oversize; `content` is always `{len, sha256}` (UTF-8 bytes) and never has a head; at most 32 args keys are recorded (`_truncated_keys` gives the rest), keys longer than 64 characters are recorded as `key-sha256:<hash>`. No result summary: the record is written before execution (step 10), so the result is not known yet; 06-01 requires exactly one record per call and checks only `audit_id`, `call_id`, `decision`, `reason_code`, `enforcement_point` (see contract item 7).

## 3. Slices
Each slice: failing tests already exist (G0) or are written first; the slice ends with the full G0 run output shown and one dated commit.

| Slice | Turns green (test ids) | Files touched (proposed) | SEC items | ESTIMATE |
|---|---|---|---|---|
| S0 hygiene (docs/config only) | none; fixes stale skip text and the basetemp risk | `pytest.ini` (basetemp -> `.pytest_tmp\pytest`), skip reasons in `test_sec06_*.py` / `test_sec08_*.py`, `g0-test-cases-v1.md` skipped table | SEC-06, SEC-08 (bookkeeping) | 0.25-0.5 h |
| S1 pipeline core: envelope, kill, size, registry, schema, Decision, audit writer, fail closed | 12-01, 12-02, 12-03, 12-04, 12-05, 05-G0a, 05-G0b, 06-02 (**8**) | `src/ultron/broker.py`, new `src/ultron/broker_registry.py`, `src/ultron/broker_audit.py` | SEC-12, SEC-05 (min), SEC-06 | 1.5-2.5 h |
| S1.1 review fixes (v1.2): audit string cap, kill-state parent rule | 5 new tests in `tests/security/test_s1_extra.py` (owner-approved new file) | `src/ultron/broker_audit.py`, `src/ultron/broker.py`, new test file | SEC-06, SEC-05 (min) | done 2026-12-09 |
| S2a path guard (steps 6-7) | 02-01, 02-02, 02-03, 10-01, 10-02 x3, 10-04, 10-05, 10-06b x2, 10-07a, 10-08 x4, 10-09 x3, 06-03, 06-05a x2 (**22**) | new `src/ultron/broker_paths.py`; proposed extra cases (device names, `D:foo`, `//host/share`, `\\?\UNC\`, > 260 chars) in a new `tests/security/test_sec10_extra.py` after owner acceptance in `g0-test-cases-v1.md` | SEC-02, SEC-10, SEC-06 (06-03, 06-05a) | 2-3 h; done 2026-12-09 (22 green as listed; 56 unit tests in `tests/security/test_broker_paths_unit.py`; relative paths are rejected as variants) |
| S2b executors and level rule (steps 9, 11) | 02-04, 02-05, 02-06, 12-06 x3, 06-01, 12-07 (**8**) | `src/ultron/broker.py`, new `src/ultron/broker_tools.py`; contract addition for returned data (open item 2) in `broker-interface-v1.md` | SEC-02, SEC-06, SEC-12 | 1-1.5 h; done 2026-12-09 (E_NOT_IMPLEMENTED removed; level-2 cases denied, not needs_approval, as G0 has no approval service; an OS failure after allow returns `result: {ok: false, error}` with decision allow, see contract item 8; 11 tests in `tests/security/test_s2b_extra.py`) |
| S3 secrets and redaction (step 8, audit redaction) | 06-04, 08-G0a, 08-G0b (**3**) | `src/ultron/broker.py`, new `src/ultron/redact.py` | SEC-08 (min), SEC-06 | 0.75-1.25 h; done 2026-12-09 (secret path or anything inside a secret folder, resolved per call, fail closed if unresolvable; pattern-based redaction in `src/ultron/redact.py`, coverage UNVERIFIED; 18 tests in `tests/security/test_s3_extra.py`) |
| S3.1 review fixes (v1.3): internal-error containment, redaction input bound, interpreter check | 19 new tests in `tests/security/test_s31_extra.py` (owner-approved new file) | `src/ultron/broker.py`, `src/ultron/broker_audit.py`, new test file | SEC-06, SEC-12 | done 2026-12-09 (150 passed, 7 skipped on both `.venv` and `runtime\python-broker\python.exe`, Python 3.14.10) |
| S-close G0 evidence | all 41 green; 7 skips remain with owner status | results file under `docs/security/` (format per acceptance spec), STATUS.md | G0 gate record | 0.5-1 h |
| **Sum to all 41 green** | 8 + 22 + 8 + 3 = **41** | | | **6-9.75 h** |
| S4 OS-level G0 skips (after S-close) | 06-05b, 08-G0c (currently skipped) | new owner-run script in `scripts\` (runs as the ULTRON accounts, transcript), tests or checks for audit ACL and a synthetic secret file inside `D:\ULTRON` | SEC-06, SEC-08 | 2-3 h (UNVERIFIED: needs open items 4-5) |
| S4.1 native audit append (v1.4) | 18 new tests in `tests/security/test_s41_native_append.py` (owner-approved new file): append at end, sequential appends, new file in existing folder, UTF-8, missing folder (not created), directory path, NUL in path, 20 KB line, handle closed (rename + delete), unserialisable record, never Python `open()`, `CreateFileW` access `FILE_APPEND_DATA|SYNCHRONIZE` / share read+write / `OPEN_ALWAYS`, invalid or NULL handle without fallback, write/short-write/flush failure closes the handle, pointer-sized prototypes | `src/ultron/broker_audit.py` (ctypes, stdlib), new test file | SEC-06 | done 2026-12-09 (168 passed, 7 skipped on both `.venv` and `runtime\python-broker\python.exe`, Python 3.14.10). Daily rotation (`audit-YYYY-MM-DD.jsonl`, DL-048) still open for S5 |
| S5 broker as a process (`ultron-broker`) with an IPC endpoint | none of G0; needed before Phase 3 agent loop | new `src/ultron/broker_service.py`, launch task `ULTRON\Broker` (6.5) | SEC-02/06/12 re-run through IPC, SEC-09 if it listens | 3-5 h (UNVERIFIED: design not written) |

Total ESTIMATE: **6-10 h** to turn the 41 G0 failures green (S0-S-close); **11-18 h** including S4 and S5.
Basis: **UNVERIFIED.** `docs/hours-log.md` has no hours filled in (FACT), and no implementation slice has been done in this repo yet, so there is no measured history. The only time evidence is commit timestamps: the interface, the 48 G0 tests and the stub were committed 2026-12-08 15:22-15:40 after a 77-minute commit gap (14:05-15:22), which suggests about 1-1.5 h for writing the spec and tests (UNVERIFIED as owner hours). The slice numbers are judgement scaled from that, with S2a weighted highest because Windows path semantics carry the most edge cases.
Charter context (ESTIMATE): Phase 1 envelope 19 h; isolation estimated 11-16 h (6.10); hours used so far: evidence 4.8 h lower bound; owner to confirm. The Broker G0 work is likely to push Phase 1 past 19 h; per the charter, security work is not cut.

## 4. Dependencies on the isolation work
| Test or slice | Needs real accounts / ACLs | Needs firewall rules | Runs unelevated as `hasna` |
|---|---|---|---|
| All 41 currently failing G0 tests (S1-S3) | no | no | **yes** (in-process `Broker`, sandbox under `.pytest_tmp`). 06-02 uses `os.chmod` read-only, 10-04 creates a junction; both worked unelevated in the baseline run (FACT: the tests reached `handle`) |
| 10-03 symlink | no account; needs the symlink privilege for `hasna` (WinError 1314, FACT) | no | yes, once privilege is granted (owner decision, pending) |
| 06-05b audit edit/truncate as `ultron-agent` | yes: account (exists) + stage 2 ACLs (verified) + production audit location | no | no: process must run as `ultron-agent` (owner-run, password typed by owner) |
| 08-G0c agent cannot read gateway secrets | yes: account + ACL on the secret file location | no | no (same as 06-05b) |
| 05-G0c running call stops; 05-ACL-1..5 | yes | stage 4 kill switch adds a broker block rule | no (stage 4) |
| 09-G0 gateway | no | not for the unauthenticated-request case; SEC-07 for G4 | yes, once a gateway exists |
| S5 broker process | yes: runs as `ultron-broker` via scheduled task (6.5; launch-model test still open, STATUS) | stage 3a rules already block the broker's outbound traffic (FACT, run 032730); a model call would need stage 3b | no for the launch; unit parts yes |

## 5. Open design items: which block which slice
| Item | Where recorded | Blocks | Does not block |
|---|---|---|---|
| Who makes the model API call (and which gateway/account) | isolation 6.8 items 1-2 | G4, any network tool, S5 if the broker also hosts the model gateway | S0-S3, S-close, S4 (G0 registry has no network tool) |
| Audit-log tamper rights (append-only vs hash chain vs separate writer account) | isolation 6.8 item 3 | S4 (06-05b answer "blocked" or "detected"; production audit path and ACL); S5 audit location | S1-S3 (audit path is injected; the sandbox sink suffices) |
| Agent-to-broker IPC channel (transport, authentication of the caller, who sets `origin`) | **not in 6.8** (FACT: 6.8 lists 5 items, none on IPC); open | S5 and the Phase 3 agent loop; SEC-09 scope if it is a local listener | S0-S3, S-close, S4 (tests call `Broker.handle` in-process) |
| Package installs for the agent/broker Python | **not in 6.8**; `runtime\python-*` are copies of the base install (stage 1, FACT), package state UNVERIFIED | S5 if the broker imports non-stdlib packages (e.g. FastAPI) | S0-S4 if the broker core stays **standard-library only** (proposed rule; pydantic is pinned in `requirements.txt` but is not needed) |
| Engine writable folder | isolation 6.8 item 5 | Phase 3 engine | all broker slices |
| Residual C: write access for `ultron-agent` | isolation 6.8 item 4 | none of these slices | all |

## 6. Open contract items for owner decision
1. Check order (section 2), in particular kill before schema, and `E_ARGS_OVERSIZE` for `max_bytes` and path length.
2. Where returned data goes: the Decision contract has no field for `fs.read` content or `fs.list` entries. Proposal: optional `result` field on allow only, never written to the audit log.
3. `model_id` in the audit record (rule 4): the request envelope has no model field. Proposal: engine adds `model_id` to the envelope; `null` at G0.
4. Production audit path and its ACL (depends on 6.8 item 3).
5. Where secret files live inside `D:\ULTRON` for 08-G0c (tests never touch files outside the repo).
6. **RR-origin (residual risk):** the engine sets `origin` (interface), and the engine is the least trusted component (it runs model output). A compromised engine can claim `origin: "user"` for a call that really came from a document or the model, so the 12-07 rule only holds while the engine is honest. **G1 (document ingestion) must not open until the broker keeps its own taint state** (it records which content it handed to the engine from documents and marks the task tainted, instead of trusting `origin`); design in S5. At G0 the risk is accepted: no document tool exists in the registry.
7. **Audit record without result summary.** Interface rule 4 lists a "result summary", but rule 3 requires the record to be written before execution and contract detail 2 requires exactly one record per request. Proposal: drop the result summary from rule 4 (the Decision carries the outcome; a result field, if added per item 2, is never audited). Alternative, if a result is wanted later: a second record type linked by `audit_id`, which needs a change to 06-01 and so the owner's approval. Interface doc update pending owner decision.
8. **Execution failure after allow** (S2b): the audit record says "allow" before execution, so an OS failure afterwards (missing file, not a folder, parent missing, file appeared between check and create) cannot change the decision. The broker returns `decision: allow, reason_code: OK` with `result: {ok: false, error: not_a_file | not_a_folder | parent_missing | exists | os_error}`. Alternative: pre-checks before the audit write turned into deny codes (needs new reason codes in the interface). Owner decision pending.
9. **`E_INTERNAL_ERROR`** (S3.1): new reason code, not yet in the interface's reason-code list. Interface doc update pending owner decision.
10. **Level rule vs interface (S3.1 b, finding):** the interface lists `fs.create` as level 2 (registry table) and says document content "can never itself authorize a call" (Request), but defines no level-2 behaviour per origin. The code allows `fs.create` on a new path for origin user/model and denies level 2 for origin document; this follows G0 02-05 / 12-07 and the CLAUDE.md permission levels ("create in workspace = auto"), not an interface sentence. No contradiction found; the interface is silent. Owner decision: add the rule to the interface, or change it.

## 7. UNVERIFIED
1. That pytest clears `--basetemp` at the start of a run (reason for S0 and for the override used in the baseline).
2. That `os.path.realpath` on Python 3.14 / Windows resolves junctions and symlinks for non-existent targets as needed for `fs.create`; to be pinned by the S2a tests, not assumed.
3. Race between check and use for `fs.read`/`fs.list` (a junction swapped in after the check). Exploiting it needs write access to the workspace, which per the verified stage 2 ACLs only `ultron-broker` and `hasna` have (`ultron-agent` is denied on all of D: except its runtime and `src`). Classed as a **residual risk, not a G0 blocker**. Possible later mitigation: open the handle, then re-check the handle's final path; the Windows API route for that in Python is UNVERIFIED.
4. That `O_EXCL` on Windows rejects an existing file reached through a junction or ADS name (S2a rejects those strings first).
5. All hour figures (section 3): no measured basis.
6. ~~Whether the runtime copies have site-packages~~ v1.3 FACT: `runtime\python-broker\Lib\site-packages` holds only pip 26.2.2; no pytest. The S3.1 run on that interpreter loaded pytest from `.venv\Lib\site-packages` via `PYTHONPATH` (nothing installed).
7. That the 7 skipped tests keep their skip status until their pending owner decisions; no change is made to them by S1-S3.
