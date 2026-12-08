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

**SEC-04 approval token:** approval console runs as `hasna`, has no network listener, writes HMAC-signed tokens into `D:\ULTRON\runtime\approvals\` (ACL: hasna write, ultron-broker read, ultron-agent none). HMAC key in `D:\ULTRON\runtime\keys\` (hasna full, ultron-broker read, agent none). Enforcement: approval_service + os (agent cannot read key or write tokens) + broker (signature, nonce, expiry, action hash).

**SEC-05 kill switch:** kill flag in `D:\ULTRON\runtime\kill\` (hasna write, broker read, agent none), so the agent cannot remove it (closes the open risk in broker-interface-v1.md). Kill script as `hasna`: writes flag, stops processes of both ULTRON users, enables a pre-created disabled outbound block rule. ASSUMPTION: stopping another user's processes and enabling firewall rules need elevation; to avoid a UAC prompt at kill time, register the kill script once as a scheduled task "run with highest privileges" and trigger it with `schtasks /run` (UNVERIFIED that a standard-token `schtasks /run` can start it; test in SEC-05).

**SEC-08 secrets:** API key stored in `ultron-broker`'s Credential Manager (per-user DPAPI); engine never receives it; agent has no ACL on broker profile. Enforcement: os + broker (redaction).

**Admin rights needed:** yes, once (UAC): create users, change ACLs, create firewall rules, register kill task.
**Setup effort:** ESTIMATE 4–6 h incl. ACL fix on D:, testing `runas`/scheduled-task launch, firewall proof.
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
| Effort (ESTIMATE) | 4–6 h | 6–10 h | 8–14 h |
| RAM / disk | ~0 / <1 GB | 2–8 GB / 2–4 GB | 4 GB / 20–40 GB |
| Conflicts | D: ACLs must be tightened (B9) | WSL deferred in ecosystem (DL-011) | Budget |

## 4. Recommendation
**Option A**, because it fits the budget (P1 = 12 h + 7 h reserve), keeps the existing Windows-path G0 tests valid, needs no reboot or new OS, and gives the broker an OS backstop. Two conditions:
1. Fix B9 first: `ultron-agent` must not inherit Authenticated Users: Modify on D:. Narrowest approach (ASSUMPTION): explicit **deny** for `ultron-agent` on the D: folders it must never touch, or remove inheritance on `D:\ULTRON` and grant only what each account needs. Changing the D: root ACL is broader and affects all projects; not proposed.
2. Prove SEC-07 empirically: if a `-LocalUser` outbound block does not stop the agent's traffic, fall back to `-Program` rules, and if that also fails, treat network egress as broker-only and record it as a residual risk (G1/G3/G4 stay blocked until SEC-07 passes).
Option C stays the upgrade path if A fails SEC-02/07/10.

## 5. Actions that need Hasnat's approval later (NOT run)
All need an elevated PowerShell (UAC). Passwords are typed by Hasnat at the prompt, never by Claude and never stored in the repo.

1. Create users (standard, no admin):
   ```powershell
   New-LocalUser -Name "ultron-agent" -Description "ULTRON engine (low privilege)" -Password (Read-Host -AsSecureString "Password for ultron-agent")
   New-LocalUser -Name "ultron-broker" -Description "ULTRON broker (low privilege)" -Password (Read-Host -AsSecureString "Password for ultron-broker")
   ```
2. Stop the agent from writing to other D: projects (explicit deny, one per folder; list to be confirmed by Hasnat):
   ```powershell
   icacls "D:\hasnat-ai-ecosystem" /deny "ultron-agent:(OI)(CI)(W,D,DC,WDAC,WO)"
   icacls "D:\pip-studio" /deny "ultron-agent:(OI)(CI)(W,D,DC,WDAC,WO)"
   icacls "D:\tools" /deny "ultron-agent:(OI)(CI)(W,D,DC,WDAC,WO)"
   icacls "D:\US-Shorts-Factory" /deny "ultron-agent:(OI)(CI)(W,D,DC,WDAC,WO)"
   icacls "D:\64 bit" /deny "ultron-agent:(OI)(CI)(W,D,DC,WDAC,WO)"
   ```
   (Read access would remain through Users: RX; denying read too is possible with `(R)` added.)
3. Repo ACLs: stop inheritance on `D:\ULTRON`, keep Administrators/SYSTEM/hasna full, grant the two accounts only what they need:
   ```powershell
   icacls "D:\ULTRON" /inheritance:d
   icacls "D:\ULTRON" /remove:g "Authenticated Users" "Users"
   icacls "D:\ULTRON" /grant "hasna:(OI)(CI)F"
   icacls "D:\ULTRON\src" /grant "ultron-agent:(OI)(CI)RX" "ultron-broker:(OI)(CI)RX"
   icacls "D:\ULTRON\.venv" /grant "ultron-agent:(OI)(CI)RX" "ultron-broker:(OI)(CI)RX"
   icacls "D:\ULTRON\workspace" /grant "ultron-broker:(OI)(CI)M"
   New-Item -ItemType Directory D:\ULTRON\runtime\approvals, D:\ULTRON\runtime\keys, D:\ULTRON\runtime\kill, D:\ULTRON\runtime\audit, D:\ULTRON\policy
   icacls "D:\ULTRON\runtime\approvals" /grant "ultron-broker:(OI)(CI)R"
   icacls "D:\ULTRON\runtime\keys" /grant "ultron-broker:(OI)(CI)R"
   icacls "D:\ULTRON\runtime\kill" /grant "ultron-broker:(OI)(CI)R"
   icacls "D:\ULTRON\runtime\audit" /grant "ultron-broker:(OI)(CI)M"
   icacls "D:\ULTRON\policy" /grant "ultron-broker:(OI)(CI)R"
   ```
   `ultron-agent` gets no grant on workspace, runtime or policy. Exact rights are re-checked with SEC-02/03/06 before use.
4. Firewall (outbound), created disabled for the kill switch and enabled for the agent; per-user effect UNVERIFIED:
   ```powershell
   $agentSid = (Get-LocalUser ultron-agent).SID.Value
   New-NetFirewallRule -DisplayName "ULTRON agent block outbound" -Direction Outbound -Action Block -LocalUser "D:(A;;CC;;;$agentSid)" -Enabled True
   $brokerSid = (Get-LocalUser ultron-broker).SID.Value
   New-NetFirewallRule -DisplayName "ULTRON kill: block broker outbound" -Direction Outbound -Action Block -LocalUser "D:(A;;CC;;;$brokerSid)" -Enabled False
   ```
   UNVERIFIED: the SDDL form `D:(A;;CC;;;<SID>)` for `-LocalUser` is not shown in the Microsoft page's examples; confirm the format before running.
   The model-endpoint allow rule for the broker is added only after the endpoint is approved (SEC-07 allowlist).
5. Kill-switch task (runs as hasna with highest privileges, triggered on demand):
   ```powershell
   schtasks /create /tn "ULTRON\KillSwitch" /tr "powershell -NoProfile -File D:\ULTRON\scripts\kill.ps1" /sc once /st 00:00 /rl highest /ru hasna
   ```
   `scripts\kill.ps1` does not exist yet; it is written and tested under SEC-05 first.

Undo for each step is recorded with the step when it is run (e.g. `Remove-LocalUser`, `icacls /remove:d`, `Remove-NetFirewallRule`, `schtasks /delete`).
