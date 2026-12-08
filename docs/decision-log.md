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
