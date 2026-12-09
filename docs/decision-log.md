# ULTRON decision log

Numbering continues the owner's DL- series (earlier entries live outside this repo). Newest last.

## DL-045 (2026-12-09): Install RTK (Rust Token Killer) as a Claude Code hook to cut token use
- **Decision (owner):** install RTK v1.3.0, edition `rtk-oss` (Apache-2.0 only: hook core and command filters, no
  pipeline engine), from the official GitHub release, not crates.io (a different project shares the name).
- **Why oss:** the README says pipelines (full edition) can rewrite commands and send content to the models they
  declare; the oss edition has no engine, which fits the data rule. RTK Proxy (`rtk-proxy`, BUSL-1.1) not installed.
- **Source (FACT):** `https://github.com/rtk-ai/rtk/releases/download/v1.3.0/rtk-oss-x86_64-pc-windows-msvc.zip`,
  release by `rtk-release-bot`, 5,935,452 bytes, SHA-256
  `dafffdafcaf7213a5ce125e5d1ffe17207ce93bbb7b69214199b0bef11dc1341` (matches the GitHub asset digest and the
  release `checksums.txt`, whose own digest matched too). Zip contents: `LICENSE`, `rtk.exe`.
- **Installed (FACT):** `C:\Users\hasna\.local\bin\rtk.exe` (on PATH), SHA-256
  `32F472F466B792232E763E420D3F8D07E82256CE4CF5AEF7D832BC07BE3A06EC`, Authenticode: NotSigned.
  `rtk --version` = `rtk 1.3.0`; `rtk gain` shows the savings output ("No tracking data yet"), so it is the right rtk.
- **Configured (FACT, `rtk init -g --auto-patch`; `rtk init --show` all [ok] for Claude Code):**
  `~/.claude/settings.json` gained only a `PreToolUse` hook, matcher `Bash`, command `rtk hook claude`
  (RTK's own backup: `settings.json.bak`); `~/.claude/RTK.md` created (slim); `~/.claude/CLAUDE.md` created with
  `@RTK.md`; filter template `%APPDATA%\rtk\filters.toml`. These are outside `D:\ULTRON`, changed on the owner's
  explicit request (exception to the CLAUDE.md workspace rule for this install only).
- **Effect and limits:** only the Bash tool is rewritten; the PowerShell tool and Read/Grep/Glob are not (FACT from
  the hook matcher). Output of hooked commands is condensed. For security evidence that must be reported verbatim
  (transcripts, icacls, test output) use Read or the PowerShell tool, or `rtk bypass <cmd>`. Telemetry: off by
  default per the README (UNVERIFIED beyond the README); not enabled.
- **Undo:** `rtk init -g --uninstall`, then delete `C:\Users\hasna\.local\bin\rtk.exe`.
- **Verified after restart (FACT, 2026-12-09 02:26):** `git status` via the Bash tool returned rtk's condensed output
  (`* docs/ultron-foundation` / `clean — nothing to commit`); `rtk gain --history` lists `rtk git status`, 1 command,
  5 tokens saved (27.8%).

## DL-046 (2026-12-09): Broker contract items 7-10 accepted (interface v1.1)
- **Decision (owner, in chat 2026-12-09):** "contract items 7, 8, 9 accepted as written in plan v1.3; item 10 accepted
  for G0 as: origin user/model may fs.create a NEW path inside the workspace (O_EXCL), origin document is denied,
  existing paths are denied; revisit before G1."
- **Recorded in:** `docs/architecture/broker-interface-v1.md` v1.1, contract details 6-9 and the reason-code list
  (`E_INTERNAL_ERROR`); rule 4 no longer lists a result summary.
- **Facts:** the code at commit `2ddde5a` already behaves this way (FACT: 150 passed, 7 skipped; G0 41/7).
  Item 8 implies the optional `result` field on allow (plan item 2), never audited.
- **Effect and limits:** G0 only. Item 10 must be revisited before G1 (document ingestion); RR-origin (plan item 6)
  still applies: the rule is only as good as the `origin` the engine sets.
- **Undo:** a new DL entry and an interface version that changes details 6-9; the G0 tests constrain 06-01, 02-05,
  02-06 and 12-07.

## DL-047 (2026-12-09): G0 skips 10-03 and 10-07b stay skipped (accepted, not exercised)
- **Decision (owner, in chat 2026-12-09):** "Tests 10-03 and 10-07b stay skipped; reword their skip reasons".
- **10-03 reason:** "agent/broker accounts lack SeCreateSymbolicLinkPrivilege (verify with whoami /priv as each
  account); junction tests cover the realistic risk". The premise is checked by an owner-run read-only check
  (`scripts\s4-verify.ps1`, cases P1/P2); UNVERIFIED until run.
- **10-07b reason:** "WSL not installed; string-level rules block \\wsl$ and /mnt forms; reopen if WSL is installed".
- **Effect and limits:** these two cases are not exercised at G0. Reopen 10-03 if either account ever gets the
  symlink privilege (or Developer Mode is turned on); reopen 10-07b if WSL is installed.
- **Undo:** a new DL entry; restore the tests' skip conditions.

## DL-048 (2026-12-09): S4 open questions decided (nonce store, secrets, C/D fallback, 10-03 wording, rotation)
- **Decision (owner, in chat 2026-12-09), verbatim:** "(1) nonce store moves to runtime\state (broker Modify) before
  G2, record in the isolation doc, no ACL change now; (2) runtime\secrets = G0 canary and non-credential config only,
  real API keys go to Credential Manager at G4; (3) for probe verdicts C/D accept "detected, not blocked" at G0, with
  the chain head anchored in an owner-only file the broker cannot write; (4) 10-03 is not run as ultron-broker, only
  reword the skip reason to say the pytest skip fires because the runner (hasna, unelevated) lacks the privilege, and
  the premise for the ULTRON accounts is proven by s4-verify P-agent/P-broker; (5) audit rotation per UTC day, file
  name audit-YYYY-MM-DD.jsonl, owner archives and deletes monthly, broker code change goes into S4.1/S5, not now."
- **Recorded in:** isolation doc 6.3 (nonce store row); `docs/architecture/broker-s4-os-checks-v1.md` sections 3.2,
  3.4, 4, 10; 10-03 skip text in `tests/security/test_sec10_path_escape.py` and `docs/security/g0-test-cases-v1.md`.
- **Effect and limits:** no ACL change, no code change now. `runtime\state` does not exist yet. Rotation and the
  hash-chain head are broker/verifier work for S4.1/S5. The fsync question raised with these decisions (S4.0) adds
  probe verdict APPEND-OK-FSYNC-DENIED, which needs a further owner decision if it occurs.
- **Undo:** a new DL entry.
