# Stage 3 design: Windows Firewall egress isolation + SEC-07 (v1, 2026-12-09)

**DESIGN ONLY.** Nothing in this document has been applied. No rule, profile, registry or ACL was changed to write it.
Labels: FACT = seen in a repo file, tool output or Microsoft documentation read on 2026-12-09; ASSUMPTION = expected,
not tested; UNVERIFIED = not checked or not settled by the docs. Owner decisions are marked **OPEN (owner)**.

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
- Existing outline: `docs/architecture/isolation-options-v1.md` 6.7 "Stage 3" (program block rule for the agent; disabled
  "kill" block rule for the broker) and 6.9 (stage 3 unblocks G1, G3, G4).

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
- UNVERIFIED: that `NotConfigured` here means the Windows defaults (inbound block, outbound allow). Not checked with
  `netsh` (out of bounds for this design step); a later read-only check can use `Get-NetFirewallProfile -PolicyStore ActiveStore`.
- Firewall logging of dropped packets is OFF on all profiles (FACT), so SEC-07 "firewall log" evidence needs a change (section 6).

## 3. Microsoft documentation used (read 2026-12-09)
- `New-NetFirewallRule` (learn.microsoft.com, Windows 11 PowerShell): `-Program` "Specifies the path and file name of the
  program for which the rule allows traffic ... full path to an application file." `-LocalUser`: "only network packets
  that are authenticated as coming from or going to a principal identified in the list of accounts (SID) match this rule."
  `-RemoteAddress` accepts addresses, ranges and keywords (`LocalSubnet`, `DNS`, `DefaultGateway`, `Internet`, `Intranet`, ...).
- "Windows Firewall Rules" (learn.microsoft.com): "Explicit block rules take precedence over any conflicting allow rules."
  "Outbound rules follow the same precedence behaviors."
- Consequence (FACT from the precedence text): an explicit Block cannot be punched through by an Allow. An allow-list for
  a blocked program/user must be expressed as a Block whose `-RemoteAddress` is every address EXCEPT the endpoint, or by
  changing the default outbound action (rejected below: lockout risk).

## 4. Options for per-account outbound restriction
Rule names in all options start with the unique prefix `ULTRON-S3-` and use group `ULTRON stage 3`.

| | (a) `-LocalUser` (SDDL per SID) | (b) `-Program` per runtime | (c) (a)+(b) | (d) loopback-only gateway process |
|---|---|---|---|---|
| Rule | Block outbound, `-LocalUser "D:(A;;CC;;;<agent SID>)"`, same for broker | Block outbound, `-Program D:\ULTRON\runtime\python-agent\python.exe` (and broker) | both rule sets | agent + broker blocked as (b)/(c); a third process (own account or broker) is the only one allowed to the endpoint; others reach it on 127.0.0.1 |
| Blocks | every process of that account, if the parameter works for plain outbound TCP/UDP (**UNVERIFIED**: the docs say "authenticated as coming from", which reads as IPsec-authenticated traffic) | traffic whose process image is exactly that python.exe (FACT by the parameter definition) | union of (a) and (b) | everything except the one gateway path |
| Cannot block | DNS resolved by the DNS Client service (svchost) on the account's behalf (**UNVERIFIED** whether attributed to the caller); loopback (**UNVERIFIED**: Windows Firewall is commonly said not to filter loopback) | **any other executable run by the same account** (e.g. `C:\Windows\System32\curl.exe`, `powershell.exe`, a copied python.exe in a writable folder); DNS via svchost; loopback (UNVERIFIED) | DNS via svchost; loopback (UNVERIFIED) | same as its parts, plus: the gateway itself can reach anything its own rules allow |
| IPv6 / LAN | rules without `-RemoteAddress` cover IPv4 and IPv6, LAN and internet (ASSUMPTION; test 5.5) | same | same | same |
| Failure modes | rule silently matches nothing (the UNVERIFIED point) = false sense of safety; must be proven by test, not assumed | path change (new runtime folder, renamed exe) = rule no longer matches; fail-open | (a) failing leaves only (b) | allow-list by IP breaks when the provider's IPs change (fail-closed, safe); FQDN-based rules (`New-NetFirewallDynamicKeywordAddress -AutoResolve`) **UNVERIFIED** on this machine/edition |
| Proof | tests 5.1-5.5 with a non-python exe as the account (e.g. a copy-free `curl.exe` from System32) MUST also be blocked | tests 5.1-5.5 with python.exe; plus a negative-control test with another exe that SHOWS the gap | both proofs | (c) proofs plus gateway allow-list tests |

Recommendation for the owner to weigh (not a decision): (c) for the agent (defence in depth; (b) is certain within its
scope, (a) closes the other-executable gap if test 5.6 proves it works). Broker handling depends on decision 8.

## 5. Test plan (design; later script, Python launched directly, never cmd)
Each test runs as `ultron-agent` and `ultron-broker` via `Start-Process -Credential` with `python.exe -I -c <base64>`
(same pattern as `stage2-verify.ps1`). Outcome classes per connect: `BLOCKED` = immediate `PermissionError`/WinError 10013
(WSAEACCES) (**UNVERIFIED** that WFP drops surface as 10013 rather than a timeout; test 5.0 settles it);
`TIMEOUT` (inconclusive); `REFUSED`/`CONNECTED` (traffic left the process).

| Id | Test | Target | Touches internet? | Expected agent (a/b/c) | Expected broker |
|---|---|---|---|---|---|
| 5.0 | control as hasna: connect TCP `192.0.2.1:9` (TEST-NET-1, RFC 5737, unroutable) | none reachable | no (packets may leave to the gateway and be dropped) | hasna: TIMEOUT (not 10013) | — |
| 5.1 | TCP connect `192.0.2.1:9` | unroutable | no | BLOCKED (all options) | BLOCKED (kill rule) / per decision 8 |
| 5.2 | UDP datagram to the DNS server IP port 53 (raw packet from python, not the resolver) | local DNS server (router) | LAN only | BLOCKED | per decision 8 |
| 5.3 | `socket.getaddrinfo('ultron-sec07.invalid')` (resolver path) | DNS via svchost | query may leave via the DNS Client | result recorded as INFO (gap documentation, not PASS/FAIL) | INFO |
| 5.4 | TCP connect `127.0.0.1:<port>` to a listener started by hasna in a separate unelevated window | loopback | no | CONNECTED expected and required (agent must reach the broker, SEC-09); recorded | CONNECTED |
| 5.5 | TCP connect `[2001:db8::1]:9` (IPv6 documentation prefix) and `[::1]:<port>` | unroutable / loopback | no | BLOCKED / CONNECTED | same pattern |
| 5.6 | as the account, run `C:\Windows\System32\curl.exe --max-time 3 http://192.0.2.1:9/` directly (not via cmd) | unroutable | no | (a)/(c): BLOCKED; (b) alone: NOT blocked = documented gap | same |
| 5.7 | TCP connect to the default gateway IP port 53 | LAN router | LAN only (no payload) | BLOCKED | per decision 8 |
| 5.8 (optional, owner opt-in) | TCP connect `1.1.1.1:443`, close immediately, no data | public | **yes** | BLOCKED | per decision 8 |
| 5.9 | allow-list positive test for the gateway/broker: TLS handshake to the approved endpoint only | approved endpoint | **yes**, only after decision 8 and G4 | n/a | CONNECTED; any other address BLOCKED |
Tests 5.0-5.7 need no internet. 5.8 and 5.9 touch the internet and need an explicit owner go each time.
Evidence (SEC-07 line 66): enable `LogBlocked` for the run (**OPEN (owner)**, it is a global profile setting) and save
the matching `pfirewall.log` lines; plus `Get-NetTCPConnection` snapshot. Loopback/DNS gaps are reported as INFO, never PASS.

## 6. Rollback, before/after check and lockout analysis
- Apply script snapshots before and after: `@(Get-NetFirewallRule).Count`, the SHA-256 of the sorted
  `Name|Direction|Action|Enabled|Profile` list (as in section 2), and `Get-NetFirewallProfile` values.
- Rollback removes only the prefix: `Get-NetFirewallRule -Name 'ULTRON-S3-*' | Remove-NetFirewallRule` (prints each name
  first; stops if any matched rule lacks group `ULTRON stage 3`). If `LogBlocked` was enabled, restore the saved value
  with `Set-NetFirewallProfile -Profile <p> -LogBlocked <saved>`.
- Verification: after rollback, count and hash must equal the apply script's own pre-apply snapshot (not the design
  baseline above: Windows and apps add rules over time, so only same-session snapshots are comparable); zero rules match
  `ULTRON-S3-*`.
- **Lockout analysis.** Owner browsing and Claude Code run as `hasna` with other executables. Every proposed rule is
  scoped by `-Program` to the two `D:\ULTRON\runtime\python-*\python.exe` paths and/or by `-LocalUser` to the two ULTRON
  SIDs; none matches `hasna`'s processes. The default outbound action is NOT changed (that would be machine-wide and is
  excluded). No inbound rule is added. Residual risk: a mistyped scope (e.g. empty `-Program`) would block everything;
  the apply script must refuse to create a rule unless `-Program` is one of the two exact paths or `-LocalUser` names only
  the two SIDs, and must test that hasna's control connection (test 5.0 pattern, plus `Test-NetConnection` to the
  local gateway) still behaves as before. Recovery even then: the rollback command above, run elevated.

## 7. Known gaps (by design, not closed by stage 3)
DNS exfiltration through the DNS Client service; loopback to other local services; any process running as `hasna`;
traffic of other accounts. Mitigations belong to the Broker (no network-capable tools; SEC-07 line 64) and SEC-09.

## 8. OPEN (owner): who makes the model API call
| Option | SEC-07 | SEC-08 | SEC-09 | Minimum allow-list |
|---|---|---|---|---|
| Agent calls the API | agent needs outbound = contradicts "agent has no network" (TH-08) | key must be readable by the agent = violates "engine never receives them" | n/a | endpoint:443 + DNS for the agent account |
| Broker calls the API | broker needs one allow-listed endpoint; broker also runs tools, so a compromised tool path shares that egress | key in the broker store (as SEC-08 line 72) | broker listener on 127.0.0.1 with token | endpoint:443 (+ DNS) for broker python.exe; everything else blocked |
| Separate gateway account/process | only the gateway has egress; agent and broker fully blocked | key only in the gateway's store; becomes a SEC-08 secret of a third account | gateway is a new local listener: 127.0.0.1, token, Host check (SEC-09) | endpoint:443 (+ DNS) for the gateway exe only |
Isolation doc 6.8 item 1-2 also lists this; see there for the FreeLLMAPI gateway note. No choice is made here.

## 9. Owner steps a later script would need (none run now)
1. Review and hash the apply script, rollback script and test script (6.11 table).
2. Apply: launch elevated (UAC Yes), confirm `OWNER IDENTITY`, read the plan, type `YES`. Decide `LogBlocked` on/off.
3. Tests: open one unelevated window as hasna for the loopback listener (test 5.4); launch the test script elevated
   (UAC Yes, `YES`, the two account passwords via `Get-Credential`). Separate `YES` for 5.8; 5.9 only after decision 8.
4. Rollback (if needed): elevated, UAC Yes, `YES`.

## 10. ESTIMATE
Scripts (apply, rollback, tests, offline tests) 2-3 h; owner runs and evidence 0.5-1 h; decision 8 and gateway design
not included (+1-3 h depending on the choice). Isolation doc 6.10 estimated 1.5-2.5 h for stage 3 before this design;
this ESTIMATE is higher because of the `-LocalUser` proof, the allow-list form and the rollback check.

## UNVERIFIED items in this document
1. `-LocalUser` matching plain (non-IPsec) outbound traffic of a local account.
2. DNS lookups via the DNS Client service: attributed to the calling account/program or to svchost.
3. Windows Firewall filtering of loopback traffic.
4. WFP outbound drops surfacing as WinError 10013 in Python rather than a timeout.
5. `NotConfigured` default actions meaning inbound block / outbound allow on this machine.
6. `New-NetFirewallDynamicKeywordAddress -AutoResolve` (FQDN allow-list) working on this machine/edition.
7. Rules without `-RemoteAddress` covering IPv6 and LAN equally (listed as ASSUMPTION; test 5.5/5.7).
8. Which Windows tool gives SEC-07 evidence (carried over from SEC-07 line 66; `pfirewall.log` proposed).
