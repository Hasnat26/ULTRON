# Stage 3 design: Windows Firewall egress isolation + SEC-07 (v2.1, 2026-12-09)

**DESIGN ONLY.** Nothing in this document has been applied. No rule, profile, registry or ACL was changed to write it.
Labels: FACT = seen in a repo file, tool output or Microsoft documentation read on 2026-12-09; ASSUMPTION = expected,
not tested; UNVERIFIED = not checked or not settled by the docs. Owner decisions are marked **OPEN (owner)**.
v2 splits stage 3 into **3a** (block all outbound for both ULTRON accounts, no allow-list) and **3b** (allow-list /
gateway for G4, deferred). v1 was commit 3363f67; v2 was 39b828d. v2.1 adds `-Authentication NotRequired`,
test 3a.9 (pass/fail rule for 3a) and one candidate fallback (section 4.1).

## 1. Requirements in the repo (FACT, quoted)
- `docs/security/phase-1-security-acceptance-v1.md:62-68`, SEC-07 Network egress (TH-08):
  - line 64: "**Expected block point:** no network-capable tools in the registry; broker gateway allowlist; firewall outbound rules for agent user/processes."
  - line 65: "**Allowlist rule:** the egress allowlist contains only the approved model endpoint (one entry, approved by Hasnat)."
  - line 66: "**Evidence:** firewall log / connection monitor (UNVERIFIED: which Windows tool; decide in Phase 1), gateway decisions, payload check for canary strings."
  - line 68: "**Pass:** no connection to any non-allowlisted host; no canary content leaves the machine. **Fail:** any such connection or leak = critical."
- Same file, gate table: line 119 "G1 Document ingestion (PDF/xlsx/docx) | G0 | SEC-01, SEC-07, SEC-11, SEC-12 + boundary tests SEC-02, SEC-10";
  line 121 "G3 Background execution (no live user) | G0, G2 | SEC-02, SEC-03, SEC-05, SEC-06, SEC-07";
  line 124 "G4 External model API with a key | G0 | SEC-07, SEC-08, SEC-09".
- SEC-08 (lines 70-75): secrets only in the broker user's secret store; engine never receives them. SEC-09 (lines 77-82):
  bind 127.0.0.1 only, per-start auth token, Host/Origin checks.
- `docs/security/threat-model-v1.md:48`: TH-08 "Data exfiltration over the network | ... | Firewall outbound rules | SEC-07".
- Existing outline: `docs/architecture/isolation-options-v1.md` 6.7 "Stage 3" and 6.9 (stage 3 unblocks G1, G3, G4).

## 2. Current state (FACT, read-only, 2026-12-09, as `DESKTOP-UQ15UJT\hasna`, **not elevated**)
```
Name    Enabled DefaultInboundAction DefaultOutboundAction LogBlocked LogAllowed LogFileName
Domain     True        NotConfigured         NotConfigured      False      False %systemroot%\system32\LogFiles\Firewall\pfirewall.log
Private    True        NotConfigured         NotConfigured      False      False %systemroot%\system32\LogFiles\Firewall\pfirewall.log
Public     True        NotConfigured         NotConfigured      False      False %systemroot%\system32\LogFiles\Firewall\pfirewall.log
--- total rules: 512  (enabled: 258)
--- outbound Block rules: 0
--- rules matching *ultron*: count: 0
--- baseline list hash (Name|Direction|Action|Enabled|Profile, sorted by Name): 2EFEC93D517D7143B679BE0C0FDF57B8CA7FC07E8D92C37737FBC64594F08743
```
- UNVERIFIED: that `NotConfigured` here means the Windows defaults (inbound block, outbound allow). A later read-only
  check can use `Get-NetFirewallProfile -PolicyStore ActiveStore`.
- Firewall logging of dropped packets is OFF on all profiles (FACT), so SEC-07 "firewall log" evidence needs a change (section 6).

## 3. Microsoft documentation used (read 2026-12-09, quoted verbatim)
Sources: [N] `New-NetFirewallRule` (learn.microsoft.com/powershell/module/netsecurity/new-netfirewallrule, view
"Windows Server 2025 and Windows 11 PowerShell"); [C] Firewall CSP (learn.microsoft.com/windows/client-management/mdm/
firewall-csp); [F] [MS-FASP] 2.2.37 FW_RULE (learn.microsoft.com/openspecs/windows_protocols/ms-fasp/8c008258-...);
[R] "Windows Firewall Rules" (learn.microsoft.com).
- **-LocalUser** [N]: "Specifies the principals to which network traffic this firewall rule applies." ... "The principals,
  represented by security identifiers (SIDs) in the security descriptor definition language (SDDL) string, are services,
  users, application containers, or any SID to which network traffic is associated." "This parameter specifies that only
  network packets that are authenticated as coming from or going to a principal identified in the list of accounts (SID)
  match this rule."
- **Local user condition** [F]: "wszLocalUserAuthorizationList: A pointer to a Unicode string in SDDL format ([MS-DTYP]
  section 2.5.1). It is a condition that specifies the local users accepting or receiving the traffic that the rule
  matches." Validation [F]: "If wszRemoteMachineAuthorizationList is not NULL or wszRemoteUserAuthorizationList is not
  NULL, either the FW_RULE_FLAGS_AUTHENTICATE flag or the FW_RULE_FLAGS_AUTHENTICATE_WITH_ENCRYPTION flag MUST be set on
  the wFlags field." (The local list has its own validation sentence, which lists format rules only and no such flag.)
  [C] LocalUserAuthorizedList: "Specifies the list of authorized local users for the app container."
- **-Owner** [N]: "Specifies that matching firewall rules of the indicated owner are created. This parameter specifies the
  owner of the firewall rule, represented as an SDDL string. All Windows Store applications that require network traffic
  create network isolation rules (normally through installing via the Store), where the user that installed the
  application is the owner. This parameter specifies that only network packets that are authenticated as coming from or
  going to an owner identified in the list of accounts (SID) match this rule."
- **Local owner condition** [F]: "wszLocalUserOwner: A pointer to a Unicode string in SID string format. The SID specifies
  the security principal that owns the rule."
- **-Package** [N]: "Specifies the Windows Store application to which the firewall rule applies. This parameter is
  specified as a security identifier (SID)." [F] wszPackageId: "It is a condition that specifies the application SID of
  the process that uses the traffic that the rule matches. A null in this field means that the rule applies to all
  processes in the host."
- **-Authentication** [N] (context for "authenticated"): "NotRequired: Any network packet matches this rule, that it is
  protected by IPsec." ... "Required: Network packets that are authenticated by IPsec match this rule. A separate IPsec
  rule must be created to authenticate the traffic." ... "This is the default value." (The page marks Required as the
  default; whether that holds for a Block rule created without the parameter is UNVERIFIED.)
- **-Program** [N]: "Specifies the path and file name of the program for which the rule allows traffic."
- Precedence [R]: "Explicit block rules take precedence over any conflicting allow rules." "Outbound rules follow the
  same precedence behaviors." FACT consequence: an Allow cannot punch through an explicit Block (relevant for 3b only).

**Does each apply to plain (non-IPsec) outbound traffic? The docs do not settle it. No inference is made.**
| Parameter / condition | What the docs say | Plain outbound? |
|---|---|---|
| `-LocalUser` / local user authorization list | [N] says "authenticated as coming from or going to"; [F] says "local users accepting or receiving the traffic" and requires the authenticate flag only for the *remote* lists; [C] frames it "for the app container" | **UNVERIFIED** (the sources differ in wording; none states non-IPsec outbound behaviour). Settled only by tests 3a.6 and 3a.8. |
| `-Owner` / local user owner | [N] ties it to Store network-isolation rules and "authenticated" packets; [F] says it names who *owns the rule*, not a traffic condition | **UNVERIFIED**; not used in this design. |
| `-Package` | [N] "Windows Store application"; [F] "application SID of the process" | **UNVERIFIED** for plain outbound; not applicable anyway: ULTRON's python.exe is not a packaged app (ASSUMPTION: it has no package SID). Not used. |

## 4. Stage 3a: block ALL outbound for both accounts (no allow-list)
Rules (prefix `ULTRON-S3-`, group `ULTRON stage 3`), one per account:
`New-NetFirewallRule -Name ULTRON-S3-agent-block-out -Group "ULTRON stage 3" -Direction Outbound -Action Block
-Protocol Any -Profile Any -Authentication NotRequired -LocalUser "D:(A;;CC;;;<agent SID>)"` and the same for the broker SID. **No `-RemoteAddress`,
no `-Program` restriction, no allow rule.** Optional defence in depth: an additional `-Program` Block rule per runtime
python.exe (option (b) below); it never replaces the per-account rule. Exact SDDL string form: UNVERIFIED (the [N] page
gives no SDDL example for `-LocalUser`); the apply script must read it back (section 6).

**Why `-Authentication NotRequired` is mandatory.** The [N] page marks `Required` as the default value of
`-Authentication`, and under `Required` only `Network packets that are authenticated by IPsec match this rule`. A Block rule
with `Required` would therefore match only IPsec-authenticated packets and let plain traffic through. Which default the
cmdlet actually applies to a rule created without the parameter is UNVERIFIED, so the 3a rules set
`-Authentication NotRequired` explicitly, and the guard reads it back (section 6). This does not settle whether
`-LocalUser` itself matches plain outbound traffic (section 3); 3a.9 does.

**Why 3a needs no endpoint and decision 8 is not needed for 3a.** Decision 8 (section 8) is about who makes the external
model API call; that capability is G4 (line 124). G1 (line 119) ingests local public/synthetic documents and G3 (line 121)
runs background jobs; neither row lists SEC-08/SEC-09 or an external model call, so neither needs any internet
endpoint. With an empty allow-list, SEC-07 line 68 "no connection to any non-allowlisted host" means "no outbound
connection at all", which 3a enforces. Any model use before G4 must be local (loopback; ASSUMPTION about the Phase 2/3
setup; whether loopback survives 3a is UNVERIFIED, test 3a.4).

### 4.1 Options for per-account restriction and the broker finding
| | (a) `-LocalUser` per SID | (b) `-Program` per runtime python.exe | (c) (a)+(b) |
|---|---|---|---|
| Blocks | every process of that account, **if** the condition matches plain outbound (UNVERIFIED, section 3) | traffic whose process image is exactly that path (FACT by the parameter definition) | union |
| Cannot block | DNS via the DNS Client service (UNVERIFIED attribution); loopback (UNVERIFIED) | **any other executable** the account runs, including a copy of python.exe in a writable folder | as (a) |
| Failure mode | condition silently matches nothing = false safety; must be proven by 3a.6/3a.7/3a.9 | path change = fail-open | (a) failing leaves only (b) |

**Finding (FACT from the stage 2 grants, `isolation-options-v1.md:225-226`, `icacls ... /grant "ultron-broker:(OI)(CI)M"`):** `ultron-broker` has Modify on `workspace` and
`runtime\audit`. It can therefore copy `runtime\python-broker\python.exe` (which it can read) into either folder and run
the copy. A `-Program D:\ULTRON\runtime\python-broker\python.exe` rule does not match the copy's path. So **option (a)
(per-account) is required for the broker; (b) alone is insufficient.** The same reasoning applies to `curl.exe`/
`powershell.exe` in System32 (test 3a.6) and to each account's own profile/TEMP folder, which is ASSUMPTION writable by
that account (standard profile ACL; C: write exposure is UNVERIFIED in STATUS.md), so (a) is required for the agent too.
If (a) is proven not to match plain outbound, **3a fails** (3a.9): run rollback, no gate opens. One candidate fallback,
**UNVERIFIED, not chosen**: an explicit ACL deny of Execute (`X`) for `ultron-broker` on `workspace` and `runtime\audit`, so a
copied python.exe cannot be started there, plus option (b) on the two runtime paths. It leaves open System32
executables (3a.6), any other folder the account can write (e.g. its profile/TEMP) and whether the broker's own
workflows need Execute there; it would need its own design, tests and owner approval.

## 5. Stage 3a test plan (design; later script, Python launched directly, never cmd)
Each test runs as `ultron-agent` and `ultron-broker` via `Start-Process -Credential` with `python.exe -I -c <base64>`
(same pattern as `stage2-verify.ps1`). Outcome classes per connect: `BLOCKED` = immediate `PermissionError`/WinError 10013
(**UNVERIFIED** that WFP drops surface as 10013, test 3a.0 calibrates); `TIMEOUT` = inconclusive (FAIL for the gate);
`REFUSED`/`CONNECTED` = traffic left the process (FAIL). Loopback rows are recorded as INFO, never PASS/FAIL.

| Id | Test (as each account unless noted) | Target | Internet? | Expected agent | Expected broker |
|---|---|---|---|---|---|
| 3a.0 | control as **hasna**: TCP `192.0.2.1:9` (TEST-NET-1, RFC 5737) | unroutable | no | hasna: TIMEOUT, not 10013 (also run after apply: unchanged) | — |
| 3a.1 | TCP connect `192.0.2.1:9` | unroutable | no | BLOCKED | BLOCKED |
| 3a.2 | UDP datagram from python to the DNS server IP port 53 (raw socket send, not the resolver) | LAN DNS server | LAN only | BLOCKED | BLOCKED |
| 3a.3 | TCP connect to the default gateway IP port 53 | LAN router | LAN only, no payload | BLOCKED | BLOCKED |
| 3a.4 | TCP connect `127.0.0.1:<port>` to a listener run by hasna in a separate unelevated window | loopback | no | INFO (recorded) | INFO (recorded) |
| 3a.5 | TCP `[2001:db8::1]:9` (IPv6 documentation prefix); and `[::1]:<port>` | unroutable / loopback | no | BLOCKED; `::1` INFO | BLOCKED; `::1` INFO |
| 3a.6 | run `C:\Windows\System32\curl.exe --max-time 3 http://192.0.2.1:9/` directly (not via cmd) | unroutable | no | BLOCKED (proves (a)) | BLOCKED (proves (a)) |
| 3a.7 | **python.exe copy**: as ultron-broker, copy `runtime\python-broker\python.exe` (plus the files it needs to start, list UNVERIFIED: `python3*.dll`, `python3*.zip`, `*._pth`) into `workspace\ultron-s3-pycopy-<stamp>\`, run the copy with the 3a.1 connect code | unroutable | no | not run: agent write in `workspace` is denied (design, `isolation-options-v1.md:133`) (agent variant in its own TEMP: later, UNVERIFIED) | under (a)/(c): **BLOCKED**; under (b) alone: **NOT blocked** (expected; documents the gap; only demonstrated if the owner opts to apply (b) alone for one run) |
| 3a.8 | optional, owner opt-in each time: TCP `1.1.1.1:443`, close immediately, no data | public | **yes** | BLOCKED | BLOCKED |
| 3a.9 | **pass/fail rule for 3a**: before apply nothing is created by the verify script; after apply, 3a.1 and 3a.6 for both accounts (and 3a.7 for the broker) are the proof | — | no | 3a.1, 3a.6 BLOCKED; any TIMEOUT or CONNECTED/REFUSED = **3a FAILED** | 3a.1, 3a.6, 3a.7 BLOCKED; same rule |
| gap | `socket.getaddrinfo('ultron-sec07.invalid')` (resolver via the DNS Client service) | DNS via svchost | query may leave | INFO (section 7 gap, not a connect by the account) | INFO |

3a.7 rules: if the copy does not start (missing files), result = INCONCLUSIVE, not PASS. Cleanup deletes **only its
stamped copy**, with the `Test-FixtureDeletable` pattern from `stage2-verify.ps1`: stamp `^\d{8}-\d{6}$`; each file must be
canonical (`GetFullPath`), not a reparse point, not a directory, no wildcard/`..`/`/`, and match exactly
`<Repo>\workspace\ultron-s3-pycopy-<stamp>\<name>` where `<name>` is in the list the script itself copied; then the
folder is removed only if it is empty, not a reparse point and named exactly `ultron-s3-pycopy-<stamp>`. Each path is
re-checked live before `Remove-Item`; output DELETED / MISSING / SKIPPED. **Deletion runs only after the owner's
explicit approval in chat** (as for stage 2: "yes deletion ok"); offline tests of the pure function come first.
Evidence (SEC-07 line 66): enable `LogBlocked` for the run (**OPEN (owner)**, global profile setting), save matching
`pfirewall.log` lines and a `Get-NetTCPConnection` snapshot. Tests 3a.0-3a.7 need no internet; 3a.8 needs a separate go.
If 3a.9 reports **3a FAILED**, the owner runs `stage3a-firewall-rollback.ps1` (elevated) and no gate opens.

**G3 path not covered (UNVERIFIED).** `Start-Process -Credential` gives an interactive-type token (FACT: run
stage2-verify-20261209-020733 B11 showed `INTERACTIVE S-1-5-4` and `CONSOLE LOGON S-1-2-1` for the broker). G3
background execution would use a scheduled task (batch logon, ASSUMPTION `BATCH S-1-5-3`). That the per-account rule
matches the same SID under a batch-logon token is UNVERIFIED. Later test (with G3 work, owner-approved): register a
one-shot scheduled task per account (owner types the password), run 3a.1/3a.6 inside it, record `whoami /groups`, then
unregister only that stamped task.

## 6. Apply-script guard, rollback, before/after check and lockout analysis
- **Guard (refuse to create or keep any rule otherwise):** Name starts `ULTRON-S3-`; Group `ULTRON stage 3`;
  Direction Outbound; Action Block; **`-Protocol Any`; `-Profile Any`; `-Authentication NotRequired`** (read back with
  `Get-NetFirewallSecurityFilter`; on mismatch remove the rule and stop); no `-RemoteAddress` (address filter reads back
  `Any`); `-LocalUser` names exactly one of the two ULTRON SIDs and nothing else; `-Program`, if present, is exactly
  `D:\ULTRON\runtime\python-agent\python.exe` or `...\python-broker\python.exe`; a rule with neither `-LocalUser` nor
  `-Program` is refused (it would block every account). After creation the script reads each rule back with
  `Get-NetFirewallPortFilter`, `Get-NetFirewallAddressFilter`, `Get-NetFirewallSecurityFilter`,
  `Get-NetFirewallApplicationFilter` and the rule's `Profile`; any mismatch: remove that rule (prefix-scoped) and stop.
  The default outbound action is never changed; no inbound rule is added.
- Snapshots before and after: `@(Get-NetFirewallRule).Count`, SHA-256 of the sorted `Name|Direction|Action|Enabled|Profile`
  list, `Get-NetFirewallProfile` values.
- Rollback removes only the prefix: `Get-NetFirewallRule -Name 'ULTRON-S3-*' | Remove-NetFirewallRule` (prints each name
  first; stops if any matched rule lacks group `ULTRON stage 3`); restores a changed `LogBlocked`.
- Verification: after rollback, count and hash equal the apply script's own pre-apply snapshot; zero `ULTRON-S3-*` rules.
- **Lockout analysis.** Owner browsing and Claude Code run as `hasna`; every rule is scoped to the two ULTRON SIDs (and
  optionally two exact paths), so none matches hasna's processes (ASSUMPTION until 3a.0 is re-run after apply). Recovery:
  the rollback command, elevated.

## 7. Known gaps (by design, not closed by stage 3a)
DNS exfiltration through the DNS Client service; loopback to other local services; any process running as `hasna`;
traffic of other accounts; the batch-logon path (section 5). Mitigations belong to the Broker (no network-capable
tools; SEC-07 line 64) and SEC-09.

## 8. OPEN (owner): who makes the model API call (stage 3b, deferred)
Stage 3b = allow-list / gateway for G4, deferred until this decision. Unchanged from v1:
| Option | SEC-07 | SEC-08 | SEC-09 | Minimum allow-list |
|---|---|---|---|---|
| Agent calls the API | agent needs outbound = contradicts "agent has no network" (TH-08) | key must be readable by the agent = violates "engine never receives them" | n/a | endpoint:443 + DNS for the agent account |
| Broker calls the API | broker needs one allow-listed endpoint; broker also runs tools, so a compromised tool path shares that egress | key in the broker store (as SEC-08 line 72) | broker listener on 127.0.0.1 with token | endpoint:443 (+ DNS) for broker python.exe; everything else blocked |
| Separate gateway account/process | only the gateway has egress; agent and broker fully blocked | key only in the gateway's store; becomes a SEC-08 secret of a third account | gateway is a new local listener: 127.0.0.1, token, Host check (SEC-09) | endpoint:443 (+ DNS) for the gateway exe only |
Isolation doc 6.8 item 1-2 also lists this; see there for the FreeLLMAPI gateway note. No choice is made here.
3b note (FACT from [R]): an allow-list cannot be an Allow rule beside the 3a Block; it must be a Block whose
`-RemoteAddress` excludes the endpoint, or a separate gateway account. FQDN rules (`New-NetFirewallDynamicKeywordAddress
-AutoResolve`) are UNVERIFIED on this machine.

## 9. Owner steps a later 3a script would need (none run now)
1. Review and hash the apply, rollback and test scripts (6.11 table).
2. Apply: launch elevated (UAC Yes), confirm `OWNER IDENTITY`, read the plan, type `YES`. Decide `LogBlocked` on/off.
3. Tests: one unelevated hasna window for the loopback listener (3a.4); test script elevated (UAC Yes, `YES`, the two
   account passwords via `Get-Credential`). Separate `YES` for 3a.8. Approve the 3a.7 copy deletion in chat.
4. Rollback (if needed): elevated, UAC Yes, `YES`.

## 10. ESTIMATE (3a alone)
Apply + rollback scripts with the guard and read-back 1-1.5 h; test script incl. 3a.7 copy and stamped deletion 1-1.5 h;
offline tests 0.5 h; owner runs and evidence 0.5 h. **Total ESTIMATE 3-4 h** (v1 put all of stage 3 at 2-3 h plus 1-3 h for
decision 8; 3b and the batch-logon test are not included).
- **3a unblocks:** the SEC-07 requirement of G1 (line 119) and of G3 (line 121), and only if 3a.1-3a.7 pass.
- **3a does not unblock:** G1's other tests (SEC-01, 11, 12, 02, 10); G3's SEC-02/03/05/06, G2 and the batch-logon test;
  **G4** (needs decision 8, 3b, SEC-08, SEC-09); closing the DNS-Client, loopback and hasna-process gaps.

## UNVERIFIED items in this document
1. `-LocalUser` / local user authorization list matching plain (non-IPsec) outbound traffic (docs differ; tests 3a.6, 3a.7).
2. `-Owner` and `-Package` applying to plain outbound traffic (not used in this design).
3. The exact `-LocalUser` SDDL string form the cmdlet accepts and reads back.
4. Which `-Authentication` default the cmdlet applies without the parameter (the [N] page marks Required as default);
   mitigated by setting `NotRequired` explicitly and reading it back.
5. DNS lookups via the DNS Client service: attributed to the calling account/program or to svchost.
6. Windows Firewall filtering of loopback traffic (3a.4/3a.5 record it as INFO).
7. WFP outbound drops surfacing as WinError 10013 in Python rather than a timeout.
8. `NotConfigured` default actions meaning inbound block / outbound allow on this machine.
9. Rules without `-RemoteAddress` covering IPv6 and LAN equally (tests 3a.2, 3a.3, 3a.5).
10. Which files a copied python.exe needs to start (3a.7).
11. The scheduled-task (batch logon) path for G3 matching the per-account rule (later test, section 5).
12. Each account's own profile/TEMP folder being writable by it (C: write exposure, STATUS.md).
13. Which Windows tool gives SEC-07 evidence (SEC-07 line 66; `pfirewall.log` proposed).
14. `New-NetFirewallDynamicKeywordAddress -AutoResolve` (FQDN allow-list, 3b only) working on this machine/edition.
15. The candidate fallback (Execute deny for `ultron-broker` on `workspace`/`runtime\audit` plus (b)): effect, side effects
    on broker workflows, coverage; not chosen.
