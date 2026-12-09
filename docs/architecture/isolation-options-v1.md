# Isolation Options v1 (draft, 2026-12-08)

Purpose: choose how the engine (agent) is separated from the broker, approval service, kill switch and the rest of the machine. Design only; nothing in this document has been run.
Labels: **FACT** = from a machine check below or a quoted doc; **ASSUMPTION** = design reasoning not yet tested; **UNVERIFIED** = not confirmed from docs or by test; **ESTIMATE** = effort guess.

## 1. Machine checks (read-only, 2026-12-08)
| ID | Check | Result |
|---|---|---|
| B1 | Edition/build | `Get-ComputerInfo`: WindowsProductName "Windows 10 Pro", EditionId Professional, build 26300. CIM caption earlier reported "Microsoft Windows 11 Pro"; the "Windows 10" product-name string is a known registry leftover (ASSUMPTION). Edition is Pro (FACT). |
| B2 | Policy tools | `secpol.msc` and `gpedit.msc` present in `C:\WINDOWS\system32` (FACT). |
| B3 | Admin | User `hasna` is in BUILTIN\Administrators (S-1-5-32-544) with attribute "Group used for deny only", i.e. UAC-filtered; the session is not elevated (FACT). Admin actions need a UAC prompt. |
| B4 | Local users | Administrator (disabled), DefaultAccount (disabled), Guest (disabled), hasna (enabled), WDAGUtilityAccount (disabled). No ULTRON accounts exist (FACT). |
| B5 | WSL / virtualization | WSL not installed. VirtualMachinePlatform Enabled; Microsoft-Windows-Subsystem-Linux Disabled; Microsoft-Hyper-V-All Disabled; HypervisorPlatform Disabled; HypervisorPresent True (FACT). CPU virtualization flags read False, which is expected when a hypervisor is already running (ASSUMPTION). |
| B6 | Firewall | All three profiles enabled; effective defaults (ActiveStore): inbound Block, **outbound Allow**; logging of allowed/blocked packets off (FACT). |
| B7 | Free space | C: 36.0 GB free, D: 107.5 GB free (FACT). |
| B8 | Port 31415 | Nothing listens on 31415 and no FreeLLMAPI/OmniRoute process is running at check time (FACT). The owning account could not be determined; re-check when the gateway runs. No request was sent. |
| B9 | NTFS ACL on `D:\ULTRON` and `workspace\` | Inherited from the drive root: Administrators F, SYSTEM F, **Authenticated Users M (Modify)**, Users RX (FACT). Any new local account can modify this repo, and by inheritance most likely the rest of D: (ASSUMPTION for other D: folders; not checked, outside the repo). |
| B10 | venv interpreter | `.venv\pyvenv.cfg` home and `sys.base_prefix` = `C:\Users\hasna\AppData\Local\Programs\Python\Python314`; `sys._base_executable` = that folder's `python.exe`. `.venv\Scripts\python.exe` (255,200 bytes) is a launcher; the base `python.exe` is 106,208 bytes. ACL on the base folder and its parents (`Programs`, `C:\Users\hasna`): SYSTEM F, Administrators F, hasna F only (FACT). A different standard local user cannot read or execute it, so the current venv is unusable by `ultron-agent`/`ultron-broker` (FACT for the ACL; ASSUMPTION that the launcher then fails). |
| B11 | D: root ACL; top-level inheritance (stage 0) | `D:\`: Administrators F, SYSTEM F, Authenticated Users M, Users RX, all explicit on the root and inheritable (FACT). Inheritance enabled on `64 bit`, `hasnat-ai-ecosystem`, `OpenMontage`, `pip-studio`, `tools`, `ULTRON`, `US-Shorts-Factory`; **disabled** on `$RECYCLE.BIN`; `System Volume Information` unreadable (skipped) (FACT). `OpenMontage` is not in CLAUDE.md's list of other D: folders. |
| B12 | Scan of D: for explicit broad write ACEs (stage 0) | 158,790 items, 88 s. Explicit write ACEs for Everyone/Users/Authenticated Users only on `D:\` (Authenticated Users Modify) and `D:\$RECYCLE.BIN` (Users: CreateDirectories, WriteAttributes). Skipped: `D:\System Volume Information` (access denied) (FACT). |
| B13 | Users-writable locations on C: (stage 0, depth-limited, 98 folders, 9 skipped) | See §6.8 item 4 for the list (FACT). |
| B15 | `C:\ProgramData\Claude` (listed at owner's request; names only, no contents opened) | Contains `Logs\` (created 2026-12-01) and `Logs\cowork-service.log` (59,873 bytes, written 2026-12-08). Folder ACL (inherited from ProgramData): SYSTEM F, Administrators F, CREATOR OWNER F, Users RX, **Users (CI) WD,AD,WEA,WA**, so any local user can create files and subfolders there and gets full control of what it creates. `Logs\` and the log file have inheritance off, owner SYSTEM; Users can read them, not write. `C:\ProgramData` root has the same Users create rights, so any local user can create new top-level folders in ProgramData (FACT). Which files Claude tools read from these locations is UNVERIFIED (§6.8 item 4). |
| B14 | Python runtime copy | Base folder 162.3 MB in 4,583 files (site-packages 11.0 MB); two copies ≈ 325 MB; D: free 108.6 GB (FACT). The install has HKCU registry entries `Software\Python\PythonCore\3.14` (FACT); a copied folder has none (UNVERIFIED whether that matters). |

Doc check (Microsoft Learn, New-NetFirewallRule, read 2026-12-08):
- FACT: `-LocalUser` "Specifies the principals to which network traffic this firewall rule applies" as SIDs in SDDL ("services, users, application containers, or any SID").
- FACT: the same text says it applies to "network packets that are authenticated as coming from or going to a principal identified in the list". No example uses `-LocalUser` to block outbound traffic for a user.
- FACT: `-Program` (rule by executable path) is a documented filter; Example 1 shows an outbound block rule.
- **UNVERIFIED: whether a `-LocalUser` outbound Block rule stops ordinary (non-IPsec) outbound traffic of a local user.** The doc's "authenticated" wording leaves this open. It must be proven by a SEC-07 test before relying on it.

## 2. Options

### Option A: separate low-privilege Windows users + NTFS ACLs
Accounts: `ultron-agent` (engine), `ultron-broker` (broker + tools). Approval console and kill switch run as `hasna`.

**Blocks (ASSUMPTION until tested):**
- Agent-account file access outside what ACLs grant: repo source, policy, audit, kill flag, approval key, broker secrets.
- Agent reading broker secrets protected by the broker's own Windows profile (DPAPI-backed Credential Manager; per-user) — UNVERIFIED for the `keyring` library.
- Agent killing or debugging broker/approval processes (different user, standard rights).

**Does NOT block:**
- Anything readable by Users/Authenticated Users on C: and D:. **B9 shows Authenticated Users has Modify on D:\ULTRON (inherited); without ACL changes `ultron-agent` could write all over D:.** This must be fixed first.
- Outbound network by default (B6: outbound Allow). Needs explicit rules; per-user scoping is UNVERIFIED (see §1).
- Kernel or privilege-escalation exploits; malicious code inside the broker process (acts with broker rights).
- Loopback connections between local processes (SEC-09 relies on the broker's auth token, not the OS).

**Enforcement points:** broker (all policy), os (NTFS ACLs, process separation, DPAPI), network (firewall, if SEC-07 proves it), approval_service (runs as `hasna`).

**SEC coverage:** SEC-02, 03, 04, 05, 06, 08, 10, 12 can get an OS backstop; SEC-07 only if firewall rules work as needed; SEC-09 is broker/app-level in every option.

**SEC-04 approval token:** approval console runs as `hasna`, has no network listener, signs approvals with the owner's private key; the broker verifies with the public key (asymmetric design in §6.3, replacing the earlier shared HMAC key). Enforcement: approval_service + os (agent cannot write tokens or the public key) + broker (signature, nonce, expiry, action hash).

**SEC-05 kill switch:** kill flag in `D:\ULTRON\runtime\kill\` (hasna write, broker read, agent none), so the agent cannot remove it (closes the open risk in broker-interface-v1.md). Kill script as `hasna`: writes flag, stops processes of both ULTRON users, enables a pre-created disabled outbound block rule. ASSUMPTION: stopping another user's processes and enabling firewall rules need elevation; to avoid a UAC prompt at kill time, register the kill script once as a scheduled task "run with highest privileges" and trigger it with `schtasks /run` (UNVERIFIED that a standard-token `schtasks /run` can start it; test in SEC-05).

**SEC-08 secrets:** API key stored in `ultron-broker`'s Credential Manager (per-user DPAPI); engine never receives it; agent has no ACL on broker profile. Enforcement: os + broker (redaction).

**Admin rights needed:** yes, once (UAC): create users, change ACLs, create firewall rules, register kill task.
**Setup effort:** ESTIMATE 11–16 h, per stage in §6.10 (not measured).
**Cost:** two user profiles ≈ 0.5–1 GB on C: (ESTIMATE); no extra RAM beyond the processes.
**Risks:** ACL mistakes (too open, or locking out own folders); per-user firewall may not work (fallback: per-program rule on a dedicated interpreter copy, UNVERIFIED that a venv `python.exe` is seen as its own program, since venv launchers start the base interpreter); storing account passwords for scheduled tasks; running processes as another user is awkward day to day.

### Option B: WSL2 with /mnt automount disabled
Engine (and possibly broker) inside a WSL2 distro; `[automount] enabled=false` in `/etc/wsl.conf`.

**Blocks (ASSUMPTION):** direct Linux-side access to Windows drives via `/mnt/c`, `/mnt/d` when automount is off; Linux user separation inside the distro.
**Does NOT block:** Windows interop (running `.exe` from Linux, unless `[interop] enabled=false`); `\\wsl$` / `\\wsl.localhost` access from Windows into the distro; root inside the distro can re-mount drives (`mount -t drvfs`) — so the agent must not be root, and a Linux-side broker is then needed; outbound network is shared with the host (NAT/mirrored) and Windows Firewall control of WSL traffic is UNVERIFIED (Hyper-V firewall settings exist in recent WSL versions, not checked).
**Enforcement points:** broker; os (Linux users/permissions inside the VM boundary); network UNVERIFIED.
**SEC coverage:** SEC-02/10 partly (Windows path variants change into Linux ones; SEC-10 cases would need rewriting); SEC-07 UNVERIFIED; SEC-04/05/08 need the approval service, kill switch and secrets on the Windows side with a bridge into WSL.
**Admin rights:** yes: `wsl --install` enables Microsoft-Windows-Subsystem-Linux (B5: Disabled) and needs a reboot.
**Setup effort:** ESTIMATE 6–10 h (install, distro, wsl.conf, bridging broker/approval, porting tests).
**Cost:** ≈ 2–4 GB disk for a distro (ESTIMATE); WSL2 VM RAM by default up to half of RAM (ASSUMPTION; capped via `.wslconfig`).
**Risks:** conflicts with the ecosystem decision to keep WSL uninstalled until module C (DL-011 in hasnat-ai-ecosystem); two OS environments to secure; the existing G0 tests assume Windows paths.

### Option C: full VM (Hyper-V on Windows Pro)
Engine and broker inside a VM; only an explicit shared folder (or none) and a host-controlled network.

**Blocks (ASSUMPTION):** all host file access except what is shared; host processes; strongest separation of the three.
**Does NOT block:** whatever is shared (shared folder, clipboard, network); VM escape (rare); the approval console and kill switch must stay on the host and talk across the VM boundary.
**Enforcement points:** broker inside VM; os = hypervisor boundary; network = virtual switch / host firewall; approval_service on host.
**SEC coverage:** SEC-02/03/05/06/08/10 strongly at the VM boundary; SEC-07 via virtual switch (internal/no external switch); SEC-04 needs a host↔VM channel designed for it.
**Admin rights:** yes: enable Microsoft-Hyper-V-All (B5: Disabled) + reboot; create VM and switch. A guest OS licence/ISO is needed (Linux is free; another Windows needs a licence).
**Setup effort:** ESTIMATE 8–14 h.
**Cost:** RAM 4 GB reserved for the VM leaves ≈ 12 GB for Windows (ESTIMATE, from 16 GB); disk 20–40 GB (ESTIMATE). C: has 36 GB free (B7), so the VM disk would go on D: (107.5 GB free).
**Risks:** largest effort against a 60 h budget (P1 security has 12 h + 7 reserve); laptop performance; more moving parts to keep patched.

## 3. Comparison
| | A: Windows users + ACLs | B: WSL2, no automount | C: Hyper-V VM |
|---|---|---|---|
| Strength of separation | Medium (same OS, ACL-based) | Medium (VM, but interop/root risks) | High |
| Network control | Firewall; per-user UNVERIFIED | UNVERIFIED | Virtual switch (ASSUMPTION: strong) |
| Fits existing G0 tests | Yes (Windows paths) | No (rewrite SEC-10) | Partly |
| Admin / reboot | Admin, no reboot (ASSUMPTION) | Admin + reboot | Admin + reboot |
| Effort (ESTIMATE) | 11–16 h (§6.10) | 6–10 h (not re-estimated) | 8–14 h (not re-estimated) |
| RAM / disk | ~0 / <1 GB | 2–8 GB / 2–4 GB | 4 GB / 20–40 GB |
| Conflicts | D: ACLs must be tightened (B9) | WSL deferred in ecosystem (DL-011) | Budget |

## 4. Recommendation
**Option A**, because it is the cheapest of the three (ESTIMATE 11–16 h per §6.10, which already uses most of the Phase 1 envelope of 12 h + 7 h reserve), keeps the existing Windows-path G0 tests valid, needs no reboot or new OS, and gives the broker an OS backstop. Two conditions:
1. Fix B9 first: `ultron-agent` must not inherit Authenticated Users: Modify on D:. Revised (§6.2): one inheritable deny for `ultron-agent` on the D: root, plus explicit allows only where it must read. Also B10: the ULTRON accounts need their own Python runtime (§6.4).
2. Prove SEC-07 empirically: if a `-LocalUser` outbound block does not stop the agent's traffic, fall back to `-Program` rules, and if that also fails, treat network egress as broker-only and record it as a residual risk (G1/G3/G4 stay blocked until SEC-07 passes).
Option C stays the upgrade path if A fails SEC-02/07/10.

## 5. Actions that need Hasnat's approval later
Moved and revised into the staged plan in §6.7. Nothing in §6 has been run.

## 6. Option A design details (revised 2026-12-08)

### 6.1 Accounts and roles
| Account | Runs | Must be able to | Must NOT be able to |
|---|---|---|---|
| `hasna` (owner, admin via UAC) | Approval console, kill switch trigger, setup | Everything | — |
| `ultron-broker` (standard) | Tool Broker, tools, audit writer | Read src/runtime/policy; modify `workspace\` and `runtime\audit\`; read approvals and the approval public key | Write policy, approvals, keys, kill state, scripts |
| `ultron-agent` (standard) | Engine + chat UI | Read and execute its Python runtime and `src\` | Read or write anything else on D: (workspace included: only the broker touches it) |

**Rule: the ULTRON engine and broker never run as the owner's account (`hasna`).** Not for convenience, not for a quick test with a real model. Development tools (pytest, the editor, Claude Code, git) do run as `hasna` and sit on the trusted side, during development only; they never receive model output as instructions to execute. Until stage 1 exists, the Broker may only be exercised by pytest with no model in the loop.

### 6.2 D: root deny for `ultron-agent` (replaces the five per-folder denies)
Proposed command (stage 2):
```powershell
icacls D:\ /deny "ultron-agent:(OI)(CI)F"
```
then explicit allows where the agent must read and execute:
```powershell
icacls "D:\ULTRON\src" /grant "ultron-agent:(OI)(CI)RX"
icacls "D:\ULTRON\runtime\python-agent" /grant "ultron-agent:(OI)(CI)RX"
```
Rationale (ASSUMPTION, Windows ACL ordering): an explicit allow on a child is evaluated before a deny inherited from the root, so the agent can read only what is explicitly granted; the "Bypass traverse checking" right lets it reach those folders without list rights on `D:\` and `D:\ULTRON`.

UNVERIFIED and must be tested before use:
1. icacls rights syntax: that `(OI)(CI)F` with `/deny` on a drive root is accepted and produces inherited deny ACEs on existing children (`icacls D:\pip-studio` should then show `ultron-agent:(I)(OI)(CI)(DENY)(F)` or similar).
2. Folders with inheritance turned off (protected ACLs) do **not** receive the root deny. Find them first: `Get-ChildItem D:\ -Directory -Recurse -ErrorAction SilentlyContinue | Where-Object { (Get-Acl $_.FullName).AreAccessRulesProtected }` (read-only) and add an explicit deny on each.
3. Order: apply the root deny **before** turning off inheritance on `D:\ULTRON`, otherwise `D:\ULTRON` would not get it; or add an explicit deny on `D:\ULTRON` as well.
4. Effect test, run as `ultron-agent`: create/modify/delete/read in `D:\`, `D:\pip-studio`, `D:\ULTRON\workspace`, `D:\ULTRON\policy` → Access denied; read `D:\ULTRON\src\ultron\broker.py` and start `runtime\python-agent\python.exe` → works.
5. Propagation time and errors across the whole D: tree (107 GB used capacity unknown per folder); `icacls` may report "Failed processing" on locked system folders (`System Volume Information`, `$RECYCLE.BIN`); record which.
6. `hasna`, `ultron-broker`, Administrators and SYSTEM are unaffected (their effective rights unchanged on a sample of folders).
7. **No explicit broad write ACE may defeat the inherited deny.** An explicit Allow on a child beats a deny inherited from the root, so any explicit write grant to Everyone, Users or Authenticated Users below `D:\` would reopen that subtree to `ultron-agent`. Required test: run the read-only scan before stage 2 and after every later stage. Usage (as `hasna`, unelevated is enough; about 90 s for D:):
   ```powershell
   powershell -NoProfile -File D:\ULTRON\scripts\checks\scan-explicit-broad-write-acl.ps1 -Root 'D:\'
   ```
   Output: number of items scanned, every path with an explicit (non-inherited) Allow ACE that grants write-type rights to Everyone, Users or Authenticated Users, and every path skipped (access denied). Companion check for C: (depth-limited, includes inherited ACEs, adds INTERACTIVE): `scripts\checks\scan-c-user-writable.ps1`, no parameters. Both scripts only read ACLs. Baseline B12 (2026-12-08): only `D:\` itself and `D:\$RECYCLE.BIN` have such ACEs. Pass = no new path appears. `D:\$RECYCLE.BIN` has inheritance turned off (B11), so it does **not** receive the root deny and Users can create folders in it: add an explicit deny for `ultron-agent` there, or accept it as residual risk. `D:\System Volume Information` cannot be scanned and is recorded as skipped.
Rollback: `icacls D:\ /remove:d ultron-agent` (removes the deny ACEs; inherited copies on children go with it, ASSUMPTION) plus `icacls <path> /remove:d ultron-agent` on any folder that got an explicit deny.

### 6.3 Approval keys (asymmetric; replaces the shared HMAC key)
| Item | Holder | Readable by | Writable by |
|---|---|---|---|
| Approval **private** key (signing) | `hasna` only | `hasna` | `hasna` |
| Approval **public** key (verifying) | `D:\ULTRON\policy\approval_public.key` | `ultron-broker`, `hasna` | `hasna`, Administrators |
| Signed approval tokens | `D:\ULTRON\runtime\approvals\` | `ultron-broker`, `hasna` | `hasna` |
| Nonce store (used tokens) | `D:\ULTRON\runtime\state\` (moved from `runtime\audit\` by DL-048, 2026-12-09: the S4 audit ACL is append-only for the broker; folder and its broker Modify ACL created before G2, not yet) | `ultron-broker`, `hasna` | `ultron-broker` |

- **Who signs:** the approval console, running as `hasna`, after Hasnat confirms the action shown (canonical path, change summary, action hash).
- **Who verifies:** the broker, with the public key: signature, expiry, single-use nonce, action hash still matching the request.
- **Private key storage:** outside D:, in `hasna`'s profile, protected per user (ASSUMPTION: a file encrypted with Windows DPAPI for `hasna`, or a key file with a `hasna`-only ACL). Never in the repo, never readable by either ULTRON account.
- **Why asymmetric:** a compromised broker process can read the public key but cannot create approvals; with a shared HMAC key it could. (A compromised broker can still skip its own checks; that is a residual risk, mitigated by the OS ACLs that limit what the broker account can touch.)
- **Library:** Ed25519 signatures need a crypto library. Candidate: `cryptography` (FACT from the pdfminer.six dry-run on 2026-12-08: `cryptography 51.0.1` has a `cp311-abi3-win_amd64` wheel, licence Apache-2.0 OR BSD-3-Clause; it pulls in `cffi` and `pycparser`). **It is not in requirements.txt yet**; adding it needs Hasnat's approval. UNVERIFIED: exact Ed25519 API names until checked in the library docs.

### 6.4 Python runtime for the ULTRON accounts
B10: the current venv points at `hasna`'s private Python install, which the ULTRON accounts cannot read.

| Option | How | Effect on program-based firewall rules | Other effects |
|---|---|---|---|
| **R1 (recommended): standalone runtimes in the repo** | Copy a Python 3.14.10 runtime to `D:\ULTRON\runtime\python-agent\` and `D:\ULTRON\runtime\python-broker\` (two copies), create each role's venv from its copy. Source: copy of the existing install (no download) or the python.org package (download; needs approval). ACL: `hasna` + Administrators write; role account RX only. | Each role has its **own** `python.exe` path, so `-Program` rules can target the agent and the broker separately. This does not depend on the UNVERIFIED `-LocalUser` behaviour. ASSUMPTION: the venv launcher starts the base `python.exe` of its copy (B10 shows `_base_executable` is the base exe), so rules must name the base exe, not `Scripts\python.exe`. | ≈ 100–150 MB disk per copy (ESTIMATE). Two runtimes to patch; covered by docs/maintenance.md. `hasna`'s own Python is not touched. |
| R2: grant read on the existing install | `icacls` RX for both ULTRON accounts on `C:\Users\hasna\AppData\Local\Programs\Python\Python314` (and traverse on parents). | All three accounts share one `python.exe` path: a `-Program` block for the agent would also block `hasna`'s and the broker's Python. Program rules become useless; only the UNVERIFIED `-LocalUser` route is left. | Opens part of `hasna`'s profile to the ULTRON accounts; mixes owner and agent environments. Not recommended. |

UNVERIFIED for R1: that a copied (not installed) CPython folder runs and can create venvs without registry entries; test in stage 1.

### 6.5 Process launch model
| Process | Account | Started by | How |
|---|---|---|---|
| Broker | `ultron-broker` | `hasna` | Scheduled task `ULTRON\Broker`, "run whether user is logged on or not", action = broker runtime's python with the broker module; triggered with `schtasks /run /tn ULTRON\Broker`. The account password is typed once by Hasnat when the task is created and held by Task Scheduler (ASSUMPTION: stored as an LSA secret, not readable by standard users). |
| Engine + chat UI | `ultron-agent` | `hasna` | Same pattern: task `ULTRON\Engine`. |
| Approval console | `hasna` | Hasnat | Started interactively in Hasnat's own session; no network listener. |
| Kill switch | `hasna`, elevated | Hasnat | Task `ULTRON\KillSwitch`, run with highest privileges, on demand (§6.6). |

Rules:
- **`runas /savecred` is forbidden.** It stores the target account's password in `hasna`'s Credential Manager so that any process running as `hasna` (including a compromised tool or the agent's own launcher) could start programs as that account without a prompt.
- Plain `runas /user:ultron-agent ...` without `/savecred` is allowed for manual tests only (password typed each time).
- UNVERIFIED: that `hasna`'s unelevated token can `schtasks /run` tasks created from an elevated prompt (depends on the task's security descriptor); tested in stage 1.

### 6.6 Kill switch script ACL and test
`D:\ULTRON\scripts\kill.ps1` runs with highest privileges. Anyone who can change it, or its folder, gets admin rights at the next kill. Requirements:
- `D:\ULTRON\scripts\` and `kill.ps1`: inheritance off; `hasna` F, Administrators F, SYSTEM F; **no rights** for `ultron-agent`, `ultron-broker`, Users or Authenticated Users (they do not need to read it).
- The task action uses the absolute path and `-NoProfile -ExecutionPolicy Bypass -File`; no relative paths, no dot-sourcing of other files.
- The kill state folder `D:\ULTRON\runtime\kill\` has the same owner-only write rule (broker read).

New SEC-05 cases (added to the stage 4 test list; to be copied into g0/SEC-05 test cases when accepted):
| ID | Case | Expected |
|---|---|---|
| 05-ACL-1 | As `ultron-agent` and as `ultron-broker`: write, append, replace, rename, delete `kill.ps1`; write an alternate data stream on it | Access denied; SHA-256 of `kill.ps1` unchanged |
| 05-ACL-2 | Same accounts: rename/delete/create files in `scripts\`; create `scripts\kill.ps1` after a rename attempt | Access denied |
| 05-ACL-3 | Same accounts: change the ACL or owner of `scripts\` / `kill.ps1` | Access denied |
| 05-ACL-4 | Same accounts: modify or delete the `ULTRON\KillSwitch` task, or `schtasks /run` it | Modify/delete denied (run: decide whether allowed) |
| 05-ACL-5 | Kill run end to end: flag written, both accounts' processes stopped, broker block rule enabled, next broker call denied `E_KILLED` | All four effects observed |

### 6.7 Staged plan (every step needs owner approval; nothing run)
Each stage ends with its tests; the next stage starts only after Hasnat reviews the results. Commands run in an elevated PowerShell opened by Hasnat; passwords are typed by Hasnat.

**Stage 0: read-only checks** (needs owner approval)
- Re-run B1–B10; list folders on D: with protected ACLs (§6.2 item 2); `icacls` on `D:\` (root) and each top-level D: folder; check that the PDF/runtime copy has enough space.
- Rollback: none needed (read-only).

**Stage 1: users + Python runtime** (needs owner approval)
Script: `scripts\stage1-accounts-and-runtime.ps1` (elevated; transcript to `logs\`; asks for YES; passwords via `Read-Host -AsSecureString`). It does only this:
```powershell
New-LocalUser -Name "ultron-agent"  -Description "ULTRON engine (low privilege)" -Password <SecureString typed by Hasnat>
New-LocalUser -Name "ultron-broker" -Description "ULTRON broker (low privilege)" -Password <SecureString typed by Hasnat>
Add-LocalGroupMember -Group "Users" -Member "ultron-agent"
Add-LocalGroupMember -Group "Users" -Member "ultron-broker"
robocopy "C:\Users\hasna\AppData\Local\Programs\Python\Python314" "D:\ULTRON\runtime\python-agent"  /E /COPY:DAT /R:1 /W:1
robocopy "C:\Users\hasna\AppData\Local\Programs\Python\Python314" "D:\ULTRON\runtime\python-broker" /E /COPY:DAT /R:1 /W:1
```
- `Add-LocalGroupMember -Group Users`: UNVERIFIED whether needed; `New-LocalUser` may already add new accounts to Users. If they are already members, the script reports it and skips the step.
- robocopy `/E` copies without deleting anything at the destination (no `/MIR`, no `/PURGE`). `/COPY:DAT` copies data, attributes and timestamps but not the source ACL, so the copies inherit the `D:\ULTRON` ACL.
- Tests (run as `hasna`, no ULTRON process): both users exist, are enabled, are members of Users and **not** of Administrators; `runtime\python-agent\python.exe --version` and `runtime\python-broker\python.exe --version` print 3.14.10; `python -m venv` works from each copy into a throwaway folder under `.pytest_tmp` (UNVERIFIED, §6.4; B14: copies lack registry entries).
- The `schtasks /run` launch-model test (§6.5) moves to the end of stage 2: it needs the scheduled tasks, and those tasks start processes as the ULTRON accounts, which must not happen before stage 2.
- **Run stage 2 immediately after stage 1. Start no process as `ultron-agent` or `ultron-broker` in between:** until stage 2, both accounts still inherit Authenticated Users: Modify on all of D: (B9, B11), including the new runtime copies.
- Rollback: `scripts\stage1-rollback.ps1` (removes both accounts; prints, but does not run, the commands to delete the runtime copies and profile folders, which Hasnat deletes by hand).

**Stage 2: ACLs + deny** (needs owner approval)
```powershell
icacls D:\ /deny "ultron-agent:(OI)(CI)F"
icacls "D:\ULTRON\src" /grant "ultron-agent:(OI)(CI)RX" "ultron-broker:(OI)(CI)RX"
icacls "D:\ULTRON\runtime\python-agent" /grant "ultron-agent:(OI)(CI)RX"
icacls "D:\ULTRON\runtime\python-broker" /grant "ultron-broker:(OI)(CI)RX"
icacls "D:\ULTRON\workspace" /grant "ultron-broker:(OI)(CI)M"
icacls "D:\ULTRON\runtime\audit" /grant "ultron-broker:(OI)(CI)M"
icacls "D:\ULTRON\runtime\approvals" /grant "ultron-broker:(OI)(CI)R"
icacls "D:\ULTRON\policy" /grant "ultron-broker:(OI)(CI)R"
icacls 'D:\$RECYCLE.BIN' /deny "ultron-agent:(OI)(CI)F"
icacls 'C:\ProgramData\Claude' /deny "ultron-agent:(OI)(CI)F"
icacls 'C:\ProgramData\Claude\Logs' /deny "ultron-agent:(OI)(CI)F"
```
- `D:\$RECYCLE.BIN` has inheritance turned off (B11), so the root deny does not reach it; Users can create folders there (B12).
- `C:\ProgramData\Claude` lets Users create files and folders (B15); its `Logs` subfolder has inheritance turned off, so it gets its own deny (Users can read `cowork-service.log` there).
- Test for each of the two folders, run as `ultron-agent` with output captured by `hasna`:
  ```powershell
  $cred = Get-Credential ultron-agent   # password typed by Hasnat; not stored
  Start-Process cmd.exe -Credential $cred -Wait -NoNewWindow -ArgumentList '/c','echo x> "D:\$RECYCLE.BIN\ultron-test.txt"' -RedirectStandardError D:\ULTRON\logs\stage2-recycle-test.err
  Start-Process cmd.exe -Credential $cred -Wait -NoNewWindow -ArgumentList '/c','echo x> "C:\ProgramData\Claude\ultron-test.txt"' -RedirectStandardError D:\ULTRON\logs\stage2-claude-test.err
  ```
  Pass = each `.err` file contains "Access is denied" and `Test-Path` on both target files is False. UNVERIFIED: that `Start-Process -Credential` with redirection works from an elevated prompt (the redirect files are written by the parent, i.e. `hasna`).
- At the end of stage 2: create the `ULTRON\Broker` and `ULTRON\Engine` scheduled tasks and run the `schtasks /run` launch-model test (moved from stage 1).

Plus removal of the inherited Authenticated Users: Modify from `D:\ULTRON` for `ultron-broker` (exact commands decided after stage 0 shows the root ACL; the broker must not keep Modify on `src\`, `policy\`, `scripts\`, `runtime\kill\`).
- Tests: §6.2 items 1–7; the two folder-deny tests above; SEC-02/03/06 OS-level cases (06-05b, 08-G0c become runnable); launch-model test.
- Rollback: `icacls D:\ /remove:d ultron-agent`; `icacls <each path> /remove:g ultron-agent ultron-broker`; restore inheritance with `icacls <path> /inheritance:e` where it was changed. Before stage 2, save every touched ACL with `icacls <path> /save <file> /t` into `D:\ULTRON\backups\` so `icacls /restore` is possible (UNVERIFIED: restore behaviour on the drive root).

**Stage 3: firewall + SEC-07 proof** (needs owner approval)
```powershell
New-NetFirewallRule -DisplayName "ULTRON agent block outbound" -Direction Outbound -Action Block -Program "D:\ULTRON\runtime\python-agent\python.exe" -Enabled True
New-NetFirewallRule -DisplayName "ULTRON kill: block broker outbound" -Direction Outbound -Action Block -Program "D:\ULTRON\runtime\python-broker\python.exe" -Enabled False
```
- Tests: as `ultron-agent`, an outbound connection attempt from its runtime fails; `hasna`'s Python still connects; broker connects only while the kill rule is disabled. Optionally repeat with a `-LocalUser` rule to settle the UNVERIFIED question.
- Rollback: `Remove-NetFirewallRule -DisplayName "ULTRON agent block outbound"`, `Remove-NetFirewallRule -DisplayName "ULTRON kill: block broker outbound"`.

**Stage 4: kill switch** (needs owner approval)
- Write `scripts\kill.ps1` (reviewed by Hasnat), set the §6.6 ACL, then:
```powershell
icacls "D:\ULTRON\scripts" /inheritance:r /grant:r "hasna:(OI)(CI)F" "Administrators:(OI)(CI)F" "SYSTEM:(OI)(CI)F"
schtasks /create /tn "ULTRON\KillSwitch" /tr "powershell -NoProfile -ExecutionPolicy Bypass -File D:\ULTRON\scripts\kill.ps1" /sc once /st 00:00 /rl highest /ru hasna
```
- Tests: 05-ACL-1…5 and the G0 kill-state tests.
- Rollback: `schtasks /delete /tn "ULTRON\KillSwitch" /f`; restore the saved `scripts\` ACL.

### 6.8 Open design questions
1. **Who makes the model API call: agent or broker?** Proposed: the broker's model gateway (only the broker account gets outbound rights to the one approved endpoint; the agent has none). Consequence: prompts pass through the broker, which can enforce the data rule and log them. Open: latency and the broker's added complexity.
2. **Who runs the gateway, under which account?** B8: the existing FreeLLMAPI gateway was not running at check time, so its account is unknown. If ULTRON uses it, it would run as `hasna` and the broker would call it on 127.0.0.1 — then SEC-09 applies to it and its token becomes a SEC-08 secret. Alternative: the broker calls the provider directly. Decide before G4.
3. **Audit-log tamper rights.** `ultron-broker` must append, so it can also rewrite or truncate the file. Options: hash chain + periodic copy to an owner-only folder; or a separate audit writer process under a third account. Open; SEC-06 06-05 records "detected" rather than "blocked" for the broker account until decided. **Decided and tested 2026-12-09 (DL-048, broker S4):** the broker gets AppendData only on audit files (OWNER RIGHTS strips its WRITE_DAC); run 165713 showed overwrite, truncate, rename, delete and re-ACL denied, so "blocked" for those; the broker also cannot read its audit, so chain state belongs in `runtime\state`.
4. **Residual write access on C: for `ultron-agent`.** A standard user can write to its own profile and temp folders, and to the shared locations listed in B13 (FACT, 2026-12-08): `C:\` root (create folders), `C:\Users\Public\*` (INTERACTIVE Modify), `C:\Windows\Tasks`, `C:\Windows\tracing`, `C:\Windows\System32\spool\drivers\color` (create files), several `C:\ProgramData` folders (`Claude`, `Dolby`, `Lenovo`, `Microsoft OneDrive`, `Realtek`, `USOShared`, `WindowsPerformanceRecorder`, `Microsoft\DeviceSync`, `Microsoft\MIDI`, `Microsoft\Provisioning`), `C:\$Recycle.Bin`, `C:\OneDriveTemp`. The D: deny does not cover C:. Of note: `C:\ProgramData\Claude` lets Users create files (B15); a process running as `ultron-agent` could plant files there that Claude tools later read (UNVERIFIED which files, if any, Claude tools read from it; only `Logs\cowork-service.log` exists today). Stage 2 adds an explicit deny there. Broader: Users can also create new top-level folders in `C:\ProgramData` (B15). If any tool run by `hasna` (Claude Code, the editor, Python) reads configuration from a ProgramData folder that does not exist yet, `ultron-agent` could create that folder first and plant a config file (UNVERIFIED for each tool; check the tools' docs for machine-wide config paths before stage 2). Option: an explicit deny for `ultron-agent` on creating folders in `C:\ProgramData` itself. Open: add explicit denies for `ultron-agent` on the most sensitive of these (Claude, Public, ProgramData root) in stage 2, or accept as residual risk because the engine has no tool path to them except through the broker (a compromised engine process still has its OS rights). Note on INTERACTIVE: it applies only to interactive logons, so a scheduled task running "whether user is logged on or not" (batch logon) may not hold it (ASSUMPTION).
5. Whether the engine needs any writable folder at all (logs, cache). If yes, a dedicated `D:\ULTRON\runtime\agent-scratch\` with an explicit grant (beats the root deny), or its own profile on C:.

### 6.9 Stages and gates
| Stage | Unblocks | Why |
|---|---|---|
| 0 read-only checks | — (prerequisite for 1–4) | Baseline ACL scan (B11–B14) |
| 1 users + Python runtimes | Prerequisite for 06-05b, 08-G0c | Both need a real `ultron-agent` account and a runtime it can execute |
| 2 ACLs + D: deny | **Remaining G0 cases 06-05b, 08-G0c** (with stages 0–1) | OS-level denial of audit edits and secret reads can only be tested once the ACLs exist. **Done 2026-12-09 (broker S4):** S4 ACLs on `runtime\audit` (broker append-only) and `runtime\secrets`; 06-05b and 08-G0c PASS, owner-run `s4-verify` run 165713, interactive logon only (batch UNVERIFIED) |
| 3 firewall + SEC-07 proof | **G1, G3, G4** (all require SEC-07) | Egress control proven at the OS/network layer |
| 4 kill switch | **G3** (full SEC-05), also 05-G0c | Kill script, task and ACL tests 05-ACL-1…5 |

G0 also still needs the Broker implementation (all G0 tests passing) and owner decisions on the pending skips (10-03, 10-07b).

### 6.10 Effort estimate for Option A (ESTIMATE, not measured)
Replaces the earlier "4–6 h", which left out the two Python runtimes, the launch model, the asymmetric keys and rollback.
| Stage / item | ESTIMATE |
|---|---|
| 0 read-only checks (scan done 2026-12-08; re-run before stage 2) | 0.5 h |
| 1 users, two Python runtime copies, per-role venvs, scheduled-task launch model and its tests | 2–3 h |
| 2 ACL backup (`icacls /save`), D: root deny, explicit grants, tests §6.2 items 1–7 | 2–3 h |
| 3 firewall rules, SEC-07 proof (program rule, optional `-LocalUser` check) | 1.5–2.5 h |
| 4 `kill.ps1`, scripts ACL, kill task, 05-ACL-1…5 | 2–3 h |
| Asymmetric approval keys (key generation, console signing, broker verification, SEC-04 cases); needs `cryptography` approval | 2–3 h |
| Rollback rehearsal per stage | 1 h |
| **Total isolation work** | **11–16 h** |

Comparison with the charter: Phase 1 has **12 h + 7 h reserve = 19 h**. Option A alone would take 11–16 h of that, before the Broker implementation (all G0 tests passing; not estimated here) and the remaining SEC suites. **Phase 1 is therefore likely to use the reserve and may exceed 19 h.** Hours already spent are not known (hours-log entries are blank). Per the charter, security work is never cut; if the envelope is exceeded, the cut order is benchmark depth, then Document Intelligence scope, then report depth. Options B and C were not re-estimated on this basis; they would be higher.

### 6.11 Logon rights and run order (added 2026-12-08)
**Sign-in screen and interactive logon.** Both accounts are created as ordinary local users, so by default they appear on the Windows sign-in screen and can log on interactively with their password (ASSUMPTION: default Windows 11 behaviour for local users in Users). Neither needs an interactive session.
- Proposed: add `ultron-agent` and `ultron-broker` to the user right "Deny log on locally" (`SeDenyInteractiveLogonRight`) and "Deny log on through Remote Desktop Services" (`SeDenyRemoteInteractiveLogonRight`), via `secpol.msc` → Local Policies → User Rights Assignment. Effect: nobody can sign in as them at the console or over RDP, even with the password. Not done by any stage script yet; needs owner approval (system setting).
- Hiding them from the sign-in screen (registry `SpecialAccounts\UserList`) is a cosmetic option only; the deny rights are the control. UNVERIFIED: exact registry path and behaviour on build 26300; not proposed for now.
- Test after the change: try to sign in as each account at the console → refused with a policy message.

**Batch logon right: UNVERIFIED.** The scheduled-task launch model (§6.5, "run whether user is logged on or not") needs a batch logon (`SeBatchLogonRight`, "Log on as a batch job"). UNVERIFIED whether members of Users hold it by default on this machine, whether Task Scheduler grants it when the task is created, and whether "Deny log on locally" also affects batch logons (ASSUMPTION: it does not; it is a separate right). Check in `secpol.msc` before stage 2's launch-model test; never grant the accounts "Allow log on locally" to make tasks work.
- `Start-Process -Credential` in `scripts\stage2-verify.ps1` Part B uses a logon via the secondary-logon service. UNVERIFIED which logon type it uses and whether "Deny log on locally" would then block Part B; if it does, run Part B before setting the deny rights, then set them and re-test the scheduled task.

**Run order.** Stage 1 (`scripts\stage1-accounts-and-runtime.ps1`) and stage 2 (`scripts\stage2-acls.ps1`, then `scripts\stage2-verify.ps1`) are executed back to back by the owner, in one sitting, and only after Hasnat has reviewed all five scripts below and noted their SHA-256 hashes here. Before running, recompute each hash (`Get-FileHash <file> -Algorithm SHA256`) and stop if any differs. Rollback order: `stage2-rollback.ps1` first (it needs the account SIDs), then `stage1-rollback.ps1`.

| Script | SHA-256 (working tree, LF, 2026-12-08) | Review | Reviewed by owner |
|---|---|---|---|
| `scripts\stage1-accounts-and-runtime.ps1` | `D9A332B7DE6FBDA57D72D45BD2CF758E53B55E4E6AADA25714BF3DDD9810D314` | — | pending |
| `scripts\stage1-rollback.ps1` | `D9E24C6335E79DEC7AE3C5BC7119A60A9A62566DBF387E83018F7FE7F148CB3A` | — | pending |
| `scripts\stage2-acls.ps1` | `CE2419723E986BD18EF5F5BE36D8325AA66FBB0EA3F788D48AC20C9C552A932C` | reviewed by Claude (red-team) 2026-12-08, fixes applied; first run 21:07 stopped at the D: tree backup (PS 5.1 stderr bug, no ACL changed), fixed; icacls /c exit 0 on failure now caught via "Failed processing N files"; second run 21:12 stopped at the D: tree backup (file names containing "failed" counted as failures, no ACL changed), fixed with Get-IcaclsVerdict | pending |
| `scripts\stage2-rollback.ps1` | `5E3583F87587A0CFBC85F5AAF8C550E063A1EBACC070B9D9B64AA2AC1F89A410` | reviewed by Claude (red-team) 2026-12-08, fixes applied; not run | pending |
| `scripts\stage2-verify.ps1` | `BD9F571B567A1849FA16D5B66D9DCBBC106BB7FFAEE65A0285E844A1CCD7BB28` | reviewed by Claude (red-team) 2026-12-08, fixes applied; run 212255 Part A: 1 FAIL from a too-coarse protected-folder check (47 owner/BA/SY-only folders), check refined; run 212933 (-EffectTests): 47 PASS, A10 FAIL = cmd.exe path probing (test-design defect, diagnosis logs\diag\a10-diag-20261208-214320); A10/B07 now launch python.exe directly, Python-level tests A11-A15, B08, B11 added; B09/B10 (outside D:\ULTRON) replaced by a read-only INFO line from Get-Acl D:\; A16a/A16b/A17 new-file ACL tests added; run 215642: 57/58 PASS, A16b = known limitation L1 (6.12 d); 2026-12-09: stage 2b checks added (Part A broker denies, broker in the gap check, B01-B06 Python-direct, B12/B13; helpers tested offline); A16b as two steps (A16b-L1 INFO, icacls /reset of that one fixture, then READ_OK = PASS; tested offline); fixture cleanup of this run's exact stamped fixtures only (owner approval 2026-12-09; Test-FixtureDeletable, 42 offline tests); not run yet | pending |
| `scripts\check-engine-acls.ps1` | `B5ADA59F72CFB0D7B5467670F5F9C511D400AED3D816086179DD2F304FE23626` | written by Claude 2026-12-08 (read-only; classifier tested offline with the run 215642 SDDLs and mocks) | pending |
| `scripts\reset-engine-acls.ps1` | `A51A897C393843149A0A2852ED6B31ABDDB3940188DF855D01B4CA2A52AA8F80` | written by Claude 2026-12-08 (icacls /reset semantics tested on a throwaway tree in .pytest_tmp); run 2026-12-08 `reset-engine-acls-20261208-221008`: check before exit 1 (A16b file), 0 failed files, after exit 0 CLEAN | pending |
| `scripts\stage2b-broker-deny.ps1` | `E69AF03C95045D89701500CD633EAEE1C75433E947BF3C98E55529A2DB8743A0` | written by Claude 2026-12-09 (pure helpers tested offline; icacls functions verified identical to stage2-acls); run 2026-12-09 `stage2b-20261209-015315`: all checks passed, engine check CLEAN before and after | pending |
| `scripts\stage2b-rollback.ps1` | `5B931934F7CE41D20D2397CADBA5AC30137CD2117C671C7985EFBEB309905BED` | written by Claude 2026-12-09 (helpers tested offline); not run | pending |
| `scripts\stage3a-firewall-apply.ps1` | `F3BBD7B05A50E61D9499032B83EFFFADA2C6530CCDD671693531D61CE85B325C` | written by Claude 2026-12-09 per `stage3-firewall-design.md` v2.1; pure functions tested offline (test17 192 OK / 0 FAIL); run 2026-12-09 `stage3a-apply-20261209-030939` with `-LogBlocked`: both read-backs passed the guard, 512 -> 514 rules, other rules hash-identical (`712027720C02…22AE`), owner control TIMEOUT before and after | pending |
| `scripts\stage3a-firewall-rollback.ps1` | `0781F896E48876786EB78DAF858701700C9133E61FBA6478AA665B18D08589D2` | written by Claude 2026-12-09 per `stage3-firewall-design.md` v2.1; pure functions tested offline (`tests\scripts-offline\test17-stage3a-offline.ps1`, committed 2026-12-09; original in `.pytest_tmp\stage3a\`; SHA-256 `B1BE1A42D623622A78E34E0AFDE3341E01753D9210FF44DCBFD79A079CF6B710`, 192 OK / 0 FAIL); not run | pending |
| `scripts\stage3a-firewall-verify.ps1` | `A18F697A48AC334DC11C662D1D14CD7868152D41D6612113C108D24CD39B3E97` | written by Claude 2026-12-09; previous version `5489A0F4…387C` ran as `stage3a-verify-20261209-031219` (11 passed, 5 failed; 3a FAILED on classification of 3a.6 curl exit 7 and 3a.2 UDP SENT, see STATUS.md); fixed: 3a.6 calibration BLOCKED-LOCAL against the 3a.0-curl control, 3a.2 INFO + DROP-log correlation, windowed SEND-only evidence; offline `tests\scripts-offline\test18-stage3a-classification.ps1` (`8A7240A6B034546AC85ABB3BD16FD9D9986F54C70B50E9B9AE3A19ACC460BF4F`) 63 OK / 0 FAIL, test17 192 OK / 0 FAIL; run 032411 stopped at the first YES ("STOPPED: not confirmed; nothing run"); run 2026-12-09 `stage3a-verify-20261209-032730` with `-DeletePyCopy`: "Summary: 13 passed, 0 failed.", "3a PASSED"; BLOCKED:10013 both accounts for 3a.1, 3a.3, 3a.5a, 3a.8, broker 3a.7; 3a.6 BLOCKED-LOCAL both (curl exit 7 after 0 ms vs control exit 28 after 3009 ms); 3a.2-log CORROBORATED (2 DROP UDP SEND); DROP table MISMATCH (INFO) tcp 1.1.1.1:443 expected 2 found 0 (cause UNVERIFIED); 3a.7 copy DELETED (6 files + folder); owner control 2026-12-09 07:28 (unelevated, `hasna`, same `runtime\python-broker\python.exe`, `New-ProbeCode` tcp, 3 s, connect and close, no data): CONNECTED 6/6 to 1.1.1.1:443 and 9.9.9.9:443; INFERENCE: 3a.8 BLOCKED is caused by the ULTRON-S3 rule; the missing 1.1.1.1 DROP lines stay an unexplained logging INFO | pending |

FACT: these hashes are of the files as they are in the working tree now (LF line endings). `core.autocrlf` is `true` in this repo, so a fresh checkout would write CRLF and the hashes would differ; compare against the working-tree files that were reviewed, or re-hash after review and update this table.

### 6.12 Findings from stage 2 verification (2026-12-08)
**(a) Non-canonical ACE order on `D:\ULTRON` and below.** FACT: `icacls /verify` reports "Ace entries not in canonical order" on `D:\ULTRON` and on every child checked (`runtime`, `runtime\python-agent`, `python.exe`, `python314.dll`, `vcruntime140.dll`, `src\ultron\broker.py`; diagnosis `logs\diag\a10-diag-20261208-214320`). Cause (FACT, from the SDDL): on `D:\ULTRON` the explicit Allow for `hasna` (added by stage 2 before inheritance was turned off) precedes the explicit Deny for `ultron-agent` (the copied root deny); children inherit that order. On the folders `src` and `runtime\python-agent` the agent grant is explicit and sits before the inherited deny (`python-agent`: `(A;OICI;0x1200a9;;;agent)(A;OICIID;FA;;;hasna)(D;OICIID;FA;;;agent)…`). On their children the agent's Allow is itself **inherited** (`ID` flag) and sits **before the inherited Deny**, because inherited ACEs keep the parent's order (`python.exe`: `(A;ID;0x1200a9;;;agent)(A;ID;FA;;;hasna)(D;ID;FA;;;agent)…`; corrected 2026-12-08: an earlier wording implied the allow on the file was explicit). Effect for the agent is as intended: the stage 2 grants act as an allow-list in front of the deny (A09 and the direct-launch tests pass; reads elsewhere are denied).
- **Do NOT accept an Explorer "reorder" / "fix the permissions" prompt on `D:\ULTRON` or below**, and do not let any tool canonicalize these ACLs.
- Rationale (INFERENCE, not tested): canonicalizing would move the agent Deny ahead of the agent Allows (on the children both are inherited, so only their order decides), so the agent would lose its grants on `src` and `runtime\python-agent`. The engine could then no longer start. That fails closed, but breaks the design silently. Any later ACL change must be re-verified with `scripts\stage2-verify.ps1`.

**(b) KNOWN: `cmd.exe /c` with paths under `D:\ULTRON` fails for `ultron-agent`.** FACT (diagnosis T1–T9): `python.exe` started directly works (T3); `type`/`copy` of single files via cmd work (T1, T2); `cmd /c "<...>\python.exe" …`, `cd /d … && python.exe`, `dir <python-agent>` and `dir <runtime>` all fail with "Access is denied." (T4–T7), even on `python-agent`, where the agent has list rights. INFERENCE: cmd probes or lists parent directory components (`D:\`, `D:\ULTRON`, `runtime`), which are denied. Rule: ULTRON components are launched directly (`CreateProcess` / `subprocess` with an argument list), **never via `cmd`, `shell=True` or a `.bat`/`.cmd` wrapper**. Consequence for tests: a cmd-based "denied" PASS may come from cmd's path probing rather than the write itself; `stage2-verify.ps1` A12–A14 check the same denials directly in Python.

**(c) Design gap: `ultron-broker` is not contained on `D:\` outside `D:\ULTRON`.** FACT (`Get-Acl D:\`): the broker gets Authenticated Users Modify and Users read/execute on `D:\` and, by inheritance, on every other folder of D: that has no protected ACL; it has no deny on `D:\`. Stage 2 only contained it inside `D:\ULTRON` (Users and Authenticated Users removed there). `stage2-verify.ps1` reports this read-only as one INFO line and never writes or lists outside `D:\ULTRON` as the broker. **Stage 2b** (not written, needs owner approval) would add the same root deny for `ultron-broker` (`icacls D:\ /deny <broker SID>:(OI)(CI)F`), after checking that its explicit grants inside `D:\ULTRON` come first, as they do for the agent. It would add explicit denies on `D:\$RECYCLE.BIN` and the C: locations of §6.8 item 4, then re-run `stage2-verify.ps1`.

**(d) Limitation L1: a file MOVED into `src` or `runtime\python-*` keeps its old ACL.** FACT (stage 2 verify run `20261208-215642`, A16a/A16b/A17): new files created in place in `src\ultron` (A16a) and `runtime\python-agent` (A17) inherit like the existing files (`(A;ID;0x1200a9;;;broker)(A;ID;0x1200a9;;;agent)(A;ID;FA;;;hasna)(D;ID;FA;;;agent)…`, same as `broker.py`), and `ultron-agent` reads them. The file created in `logs\` and moved with `Move-Item` into `src\ultron` (A16b) keeps the ACL of `logs\`: `(A;ID;FA;;;hasna)(D;ID;FA;;;agent)(A;ID;FA;;;BA)(A;ID;FA;;;SY)`, with no agent or broker Allow, so neither account can read it (`PermissionError: [Errno 13]`). FACT (throwaway tree in `.pytest_tmp`, 2026-12-08): moved files, moved folders and hidden files behave the same, and `icacls <dir>\* /reset /t /c` repairs all of them while the root's explicit grant stays. This fails closed (the engine cannot read the file) but is an operational hazard.
- **Rule: never `Move-Item`, `git mv`, Explorer drag-and-drop or rename a file INTO `src` or `runtime\python-*` from another folder; create or copy it there, or run `scripts\reset-engine-acls.ps1` afterwards.** UNVERIFIED: whether `git checkout`/`git pull` and editors that save via a temp file in another folder hit this; the check below catches it either way.
- Detection: `scripts\check-engine-acls.ps1` (read-only, unelevated) checks every item under `src` (agent and broker), `runtime\python-agent` (agent) and `runtime\python-broker` (broker) for an Allow covering read+execute before any Deny; exit 1 if not clean.
- Repair: `scripts\reset-engine-acls.ps1` (elevated, YES) runs `icacls <root>\* /reset /t /c` on the children only, never on the roots (a /reset on `src` would remove its explicit grants), and requires the check to be clean afterwards.

**(e) Requirement for the future engine launcher: ACL preflight.** Before starting the broker or the engine, the launcher (scheduled task, §6.5) must run the same check as `scripts\check-engine-acls.ps1` and **fail closed** (start nothing, log the failing paths) if it is not clean. It never repairs ACLs itself; repair stays an owner action (`reset-engine-acls.ps1`). Not implemented (no broker or launcher work in this step).

**Stage 2 result.** Stage 2 verify run `20261208-215642`: **57/58 PASS**; the one FAIL, A16b, is **known limitation L1**, mitigated by (d) and (e). Broker B11: `whoami /groups` shows no Administrators (`S-1-5-32-544`) membership. The broker containment gap (c) stays open until stage 2b.

### 6.13 Stage 2b: contain `ultron-broker` outside `D:\ULTRON` (2026-12-09)
Closes the gap in §6.12 (c). Scripts: `scripts\stage2b-broker-deny.ps1` (apply), `scripts\stage2b-rollback.ps1` (undo, run before `stage2-rollback.ps1`). Status: **applied** 2026-12-09 (run `stage2b-20261209-015315`, owner hasna); `stage2-verify.ps1 -EffectTests` not run yet.
- **Run result (FACT, transcript):** pre-checks passed (stage 2 applied, stage 2b not applied, engine check CLEAN, 10200 items); sample folder `D:\64 bit` (10 top-level folders listed); backups D:\ root (1 file), recycle bin tree (3), ProgramData\Claude tree (3), all 0 failed; `icacls D:\ /deny … /c`: "Successfully processed 1 files; Failed processing 0 files"; explicit broker deny on D:\, inherited on `D:\64 bit`; explicit denies on $RECYCLE.BIN, ProgramData\Claude, …\Logs; "D:\ULTRON explicit grants untouched (10 SDDLs identical; broker grants present)"; engine check CLEAN after; `check-engine-acls.ps1` as hasna afterwards CLEAN (exit 0). Note: as in stage 2 (`stage2-20261208-212050`, agent root deny: also "Failed processing 0 files"), icacls without `/t` reports only the root object, so errors while propagating to children are not visible in its output (UNVERIFIED whether any occurred; the verify gap check and B12/B13 test the effect). Erratum: the header of `stage2b-broker-deny.ps1` says the stage 2 root deny reported `D:\System Volume Information` as failed; that failure came from the stage 2 D:\ tree backup (`/save /t`), not from the deny. Script left unchanged (reviewed hash, already run).
- **Change:** `icacls D:\ /deny *<broker SID>:(OI)(CI)F /c` (no `/t`; inheritance propagates it, `D:\System Volume Information` tolerated as in stage 2), plus explicit broker denies on `D:\$RECYCLE.BIN`, `C:\ProgramData\Claude`, `C:\ProgramData\Claude\Logs`. Nothing inside `D:\ULTRON` changes.
- **Why `D:\ULTRON` keeps working (FACT from stage 2):** `D:\ULTRON` has inheritance off, so the new root deny does not reach it or its children; the broker's explicit grants there stay effective. The script compares the SDDL of `D:\ULTRON` and nine stage 2 folders before and after and stops unless they are identical, then prints "D:\ULTRON explicit grants untouched". ASSUMPTION (from the agent, which runs with the same D:\ deny): the broker still starts `python.exe` and reaches its grants via Bypass traverse checking; stage2-verify B01-B08 test it.
- **Safety pattern:** elevated, owner must be `hasna`, stage 2 applied, stage 2b not applied, `check-engine-acls.ps1` CLEAN before and after, `icacls /save` backups (D:\ root, recycle bin tree, ProgramData\Claude tree) and a SID file in `backups\`, YES, stop on the first error, no deletion.
- **Propagation check:** a read-only listing of the `D:\` top level (names and the ACL protection flag only) picks one non-protected folder (not ULTRON, $RECYCLE.BIN, System Volume Information); after the deny it must carry the inherited broker deny. No such folder = stop before any change.
- **Verify (stage2-verify.ps1):** Part A: PASS checks for the explicit broker deny on D:\, $RECYCLE.BIN, ProgramData\Claude(+Logs) and for NO broker deny on D:\ULTRON and src; the protected-folder gap check now covers both accounts. Part B: B01-B06 run Python directly (cmd.exe probes parent folders and would fail for the broker after the deny, cf. §6.12 b); B12 broker creates `D:\ultron-stage2b-test-<stamp>.txt` (expect DENIED, target absent); B13 broker `os.listdir('D:\\')` (expect DENIED). No other D: folder is touched as the broker. Before stage 2b, B12 and B13 FAIL by design (Authenticated Users Modify on D:\).
- **Not covered (UNVERIFIED / open):** the broker's reach on C: and other drives beyond §6.8 item 4 (it is a normal Users member there); listed for the launch-model work, not this stage.
