# Owner guide: S5.6 logon diagnostic (you run it; Claude never does)

Status: written 2026-12-11, NOT RUN. Nothing below is a result until you have run it and Claude has read the transcript.
Why: `s56-batch-apply.ps1` failed at RegisterTask twice (S4U `0x80070005`, Password `0x8007052E`; DL-074). This script finds out why **without** creating a task and **without** risking a lockout.

## What it does (and does not)
- Changes nothing: no password, right, policy, registry value, account or task.
- Reads facts first: ultron-broker flags, lockout threshold and bad-password count (ADSI, UNVERIFIED on build 26300), the user rights `SeBatchLogonRight`, `SeDenyBatchLogonRight`, `SeInteractiveLogonRight`, `SeDenyInteractiveLogonRight`, `SeDenyNetworkLogonRight` (exported with `secedit /export` to `logs\s56-diag-<stamp>-rights.inf`, no secrets in it), `LimitBlankPasswordUse`.
- After `YES` and one `Get-Credential` (type the ultron-broker password, the same one that works for `Start-Process -Credential`) it calls `LogonUser` at most once per logon type: INTERACTIVE first; BATCH and NETWORK only if INTERACTIVE worked. A wrong password therefore costs ONE bad attempt (threshold 10 per the DL-074 facts; 2 used is an ASSUMPTION until the script reads the count).
- Refuses to call `LogonUser` if the account is locked, the counts cannot be read, or fewer than 4 attempts are left. If ADSI cannot read the count, pass the number you know: `-BadCountOverride 2` (this also asserts that the account is not locked).
- Prints only Win32 error numbers, never the password. Whether `Get-Credential` input stays out of the transcript is UNVERIFIED: read `logs\s56-logon-diag-<stamp>.transcript.log` before you share it.

## Run (from an unelevated prompt)
```powershell
Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-NoExit','-File','D:\ULTRON\scripts\s56-logon-diag.ps1'
```
Read the CHECK lines, type `YES`, type the password. The last lines are `S56 DIAG VERDICT: <code> - <text>` and `OWNER ACTION: ...`.

## Verdicts
| Code | Meaning | What you do |
|---|---|---|
| CREDENTIALS_OK | password right, batch logon works | re-run apply with the same password; if it still fails, send Claude the transcript (next suspect: elevated token, UNVERIFIED) |
| PASSWORD_WRONG (1326) | typed password is not the account password | set a new strong password in lusrmgr.msc, re-test here |
| BLANK_PASSWORD / BATCH_BLANK_RESTRICTED (1327) | blank password limited to console logon | give the account a real password; do not relax the policy |
| BATCH_RIGHT_MISSING (1385) | no `SeBatchLogonRight` | grant it to ultron-broker only |
| DENY_BATCH (1385) | a deny entry covers the account | your security decision; tell Claude first |
| PASSWORD_EXPIRED, DISABLED, LOCKED, ACCOUNT_RESTRICTED, INTERACTIVE_RIGHT | as named | follow the printed action |
| NOT_TESTED | lockout guard stopped the run | wait for the counter, or use `-BadCountOverride` |
| UNKNOWN | error code not classified | send Claude the transcript; change nothing |

Note (ASSUMPTION): "Password required: No" in `net user` is the account flag, not proof the password is blank.
The exact error each condition produces through `LogonUser` is partly UNVERIFIED; this run is what verifies it. The S4U `0x80070005` cause is not decided by the logon tests alone: the rights facts and `TypeOfAdminApprovalMode` it prints are the evidence to hand to Claude.
