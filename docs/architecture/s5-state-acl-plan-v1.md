# S5 state folder, anchor and real-chain proof: plan v1 (architect spec, 2026-12-11; DL-061/DL-062)

Goal: make SEC-06 provable. Create `runtime\state` with the right ACL, prove the anchor `logs\audit-anchor.json` is not writable by the service accounts, and show a real production broker start records `"audit_chain":"on"` and the verifier PASSes. Status: DESIGN ONLY, nothing built.

## Scripts (new, none extends the pinned stage4-kill-*; copies guarded by a test like test23)
- `scripts\s5-state-apply.ps1` (elevated): create `runtime\state`, set the ACL, check owner.
- `scripts\s5-state-rollback.ps1`: remove the folder only while it is empty.
- `scripts\s5-state-verify.ps1` (elevated): A offline SDDL/owner checks of `runtime\state` and `logs\`; B one real production broker start; C `-Credential` probes as agent and broker; D verifier run again must PASS.
- Reuse as identical copies: Write-Action/Check, Stop-Script, Invoke-Native, Invoke-S4StartProcess, Write-PyStdinFile, ConvertFrom-ResultLines, Get-ProbeSummary, the shape of Test-KillAclSddl, Start-E2EBroker (production bootstrap, identical to s4-kill-e2e) and Stop-OwnProcess.

## ACL of runtime\state (ASSUMPTION until probed)
`D:PAI(D;OICI;FA;;;<agent>)(A;OICI;FA;;;<hasna>)(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1301bf;;;<broker>)(A;OIIO;0x1301bf;;;OW)`; inheritance off; folder owner hasna or BA. Modify (0x1301bf) has DELETE, no WRITE_DAC, WRITE_OWNER or DELETE_CHILD. `os.replace` of the tmp file needs DELETE on both files plus add-file on the folder (probe B3). The OWNER RIGHTS ACE stops the broker from getting implicit WRITE_DAC on files it creates (same pattern as s4-acls 4d).

## Anchor
Stays at `logs\audit-anchor.json` (DL-062). `logs\` must be read, not assumed: default-deny allowlist. Allowed allow-ACEs: hasna, BA, SY, CREATOR OWNER (IO) plus the agent deny. Any allow ACE for Everyone, Authenticated Users, Users, Interactive, Batch, Service, the broker or the agent SID is a FAIL (both accounts are in those groups). Owner hasna or BA.

## Phase B, real broker (the owner runs it)
Preflight: no ultron-broker process; `runtime\state` empty or holding chain files only. Start one production broker with the Start-E2EBroker bootstrap. PASS needs: READY line; stderr without `audit chain OFF`; last `broker_start` in today's `runtime\audit\audit-*.jsonl` has this pid, `"audit_chain":"on"`, `chain` and `hash`; `audit-chain.json` exists, owned by the broker SID, seq equals that record. Stop only this process (Stop-OwnProcess). Then `.venv` python as hasna: `verify-audit-chain.py --update-anchor` shows ANCHOR_UPDATED, exit 0; a second run without the flag exit 0. Cleanup deletes no audit, state or anchor file.

## Phase C probes (reuse the s4-acl-probe pattern; only winerror 5 is PASS, anything else INCONCLUSIVE)
- Agent: list, create, read, write in `runtime\state`, open `audit-chain.json`: all denied.
- Broker: B1 create `probe-<nonce>`, B2 write, B3 os.replace a tmp over it, B4 lock a probe lock file: allowed. B5 grant on its own file, B6 change the folder ACL: denied.
- Both accounts against the anchor: open r+b, ab, create a new file in `logs\`, delete, os.replace onto it, os.link to it: all denied. The anchor SHA-256 is the same before and after.

## Tests first (tests\scripts-offline\test26-s5-state-offline.ps1)
SDDL checker refuses: inheritance on, missing deny, missing OW ACE, extra ACE, broker FA, agent allow. The `logs\` checker refuses an allow ACE for Users, Authenticated Users or the broker. Error 2 maps to INCONCLUSIVE. Copies identical to the s4 originals; bootstrap identical to s4-kill-e2e. Rollback refuses a non-empty folder.

## Risks / UNVERIFIED
`logs\` ACL (assumed inherited from D:\ULTRON per stage2-acls.ps1:176-180, must be read); msvcrt.locking across accounts; whether a killed broker leaves RESTART_FORK; owner of a folder created elevated. Rolling back after a chained start makes later records unchained (verifier: UNCHAINED); deleting the state file gives CHAIN_RESET. Limit: hasna or an admin can still rewrite audit, state and anchor together.
