# Owner guide: admin-only copy of the kill switch (DL-053 i, mandatory before G3)

Status: scripts BUILT and offline-tested (test28), **NOTHING RUN on the machine**. Claude never runs these; you do.
Goal: a copy of `scripts\kill.ps1` outside the repo that `ultron-agent`, `ultron-broker` and an unelevated `hasna` process cannot change.

## What it does (default path `C:\Program Files\ULTRON`, veto it with `-Dest`)
- Folder owner Administrators, inheritance off: Administrators full, SYSTEM full, hasna read+execute only. Nobody else (agent/broker: access by absence).
- The file is the exact pinned `kill.ps1` (SHA-256 `B0289400...4E3E113`). A different repo `kill.ps1` makes apply STOP.
- Why not `C:\ProgramData`: any user can create folders there and would own (and could re-ACL) a pre-created folder. Non-admins cannot create under `C:\Program Files`.
- It does NOT repoint the scheduled task. Until `stage4-kill-task.ps1` is changed (later step, path has a space so it needs quotes) the task still runs the repo copy and DL-053 i stays OPEN.
- Needs your veto or OK: it writes outside `D:\ULTRON` (CLAUDE.md workspace rule). Record that decision in the decision log first.

## Steps (one launch at a time; on failure stop, no retry, no ACL edits by hand)
1. Apply (elevated, you type YES, no password):
   `Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-NoExit','-File','D:\ULTRON\scripts\kill-copy-apply.ps1'`
   Expect `KILLCOPY APPLY RESULT: PASS (stamp ...)`. Note the stamp. Transcript: `logs\kill-copy-apply-<stamp>.transcript.log`; record `backups\killcopy-<stamp>.txt`.
2. Verify (read-only, works unelevated; `-RequireTaskRepoint` only at G3):
   `powershell -NoProfile -ExecutionPolicy Bypass -File D:\ULTRON\scripts\kill-copy-verify.ps1`
   Expect `Summary: N passed, 0 failed, M info.` INFO lines: task still runs the repo copy; hard-link check needs elevation.
3. Tell Claude to read the transcripts (Read tool, not RTK-condensed Bash).

## Updating after kill.ps1 changes
Change the pin in `kill-copy-apply.ps1`, `kill-copy-verify.ps1` and `stage4-kill-verify.ps1` in one commit (test28/test23 enforce equality), then rerun apply: the old copy is kept as `kill.ps1.prev-<stamp>`, nothing is deleted.

## Rollback
`Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-NoExit','-File','D:\ULTRON\scripts\kill-copy-rollback.ps1','-Stamp','<stamp>'`
Deletes only our `kill.ps1` and staging file (if still byte-identical), restores a kept previous copy, removes the folder only if apply created it and it is empty (else restores the saved ACL). Uses `[IO.File]::Delete` and a non-recursive `[IO.Directory]::Delete`; no `Remove-Item`.

## Not covered (residual)
- An administrator or an elevated `hasna` can still change the copy (UAC is not a boundary against that).
- No live probe as `ultron-agent`/`ultron-broker`: SDDL read-back only. kill.ps1 still writes `D:\ULTRON\runtime\kill` and `logs\`.
- UNVERIFIED: that Windows reads back exactly `0x1200a9` for hasna after `icacls (RX)`; if verify FAILs on the SDDL, stop and tell Claude.
- Old `prev-*` copies accumulate; only you clean them.
