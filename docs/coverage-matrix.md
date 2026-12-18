# ARTEX detection coverage matrix

What the detection pack covers across the ARTEX kill-chain, and the telemetry each rule needs. ARTEX
(an LLM-driven, multi-agent offensive framework, now used in real intrusions) chains **known**
techniques at machine speed and adds no novel ones — so TTP-based detection works. Every rule here
is **generic** (detects ARTEX on any host; the lab host-scope is an optional `__PREFIX__` knob,
empty by default) and **alert-only**. Rules marked ✅ were validated firing against the telemetry of
a real ARTEX run; ⚪ run clean and fire wherever that activity + auditing exist.

## ATT&CK coverage

| Tactic | ARTEX behaviour | Rule(s) | Layer | Validated |
|---|---|---|---|---|
| Reconnaissance | code-default UA (`norma/0.4`, `artex-update-check`) | ARTEX code-default user agent | Sentinel | ⚪ |
| Recon / Discovery | username enumeration (on-prem + Entra + Graph) | Account enumeration; Entra account enumeration | Sentinel | ✅ (Graph) |
| Initial Access | NemesIIS (CVE-2026-142748) / IIS auth-bypass (CVE-2026-105519); web exploitation | NemesIIS/IIS path-exploit request pattern; Web exploitation; CVE/request-shape rules | Sentinel | ✅ |
| Initial Access / Def-Evasion | sign-in from VPN / anonymizer egress | Authentication from a VPN/anonymizer/hosting IP | Sentinel | ⚪ |
| Execution | web worker → shell / LOLBin / **csc·vbc compile-then-spawn** | Web-server worker spawned shell/LOLBin/compiler; NemesIIS compile-spawn; machine-pace bursts | XDR | ✅ |
| Execution (agentic) | attack tool under an AI-agent CLI (+ `--yolo` auto-approve) | Attack tool under an AI-agent CLI | XDR | ⚪ |
| Persistence | web shell written to a web root | Web shell written to a web-content directory; IIS web-shell write | XDR | ✅ |
| Persistence | new service / task / account, privileged-group add | New service, scheduled task or privileged account | Sentinel | ✅ |
| Persistence | autostart key / WMI event subscription | Autostart or WMI-subscription persistence | XDR | ⚪ |
| Persistence / PrivEsc (cloud) | OAuth consent, app secret/cert, SP owner | Illicit OAuth consent / app credential added | Sentinel | ✅ |
| Privilege Escalation | BYOVD vulnerable-driver load | Vulnerable driver load or cryptominer | XDR | ⚪ |
| Defense Evasion | disable Defender / AV exclusions / clear logs | Security tooling tampering or log clearing; Security event log cleared | XDR + Sentinel | ⚪ |
| Credential Access | Kerberoasting (RC4) / AS-REP | Kerberoasting; AS-REP roasting | Sentinel | ⚪ |
| Credential Access | **DCSync** | DCSync by a non-DC principal | Sentinel | ⚪ |
| Credential Access | brute force / password spray (on-prem + Entra) | Brute force against a single account; Password spray; Entra password spray | Sentinel | ⚪ |
| Credential Access | **IMDS / managed-identity token theft** | IMDS token request from a server; Managed identity sign-in from a new IP | XDR + Sentinel | ✅ (IMDS) |
| Credential Access | creds-in-files / Key Vault honeytoken | Honeytoken KV; Planted credential file; Secrets/machine-key harvest | both | — |
| Discovery (cloud) | **AzureHound / GraphRunner sweep** | AzureHound / Graph enumeration sweep | Sentinel | ✅ |
| Discovery (host) | w3wp-spawned whoami/net/nltest/… | Discovery from the IIS worker (and the generic web-worker rule) | XDR | ✅ |
| Discovery (AD) | SharpHound / PowerView / net group /domain, off-web | AD reconnaissance from any process | XDR | ✅ |
| Credential Access | pass-the-hash / overpass-the-hash | Pass-the-hash / overpass-the-hash logon | Sentinel | ⚪ |
| Lateral Movement | web-shell-operated remote exec | Remote lateral movement from the IIS worker | XDR | ✅ |
| Lateral Movement | PsExec / WMI / WinRM remote exec | Remote-execution tooling for lateral movement | XDR | ✅ |
| Lateral Movement | admin-share / PsExec / WMI spread | Lateral movement via administrative shares | Sentinel | ⚪ |
| Command & Control | raw-IP payload pull (curl/bitsadmin/certutil) | Ingress tool transfer from a raw-IP host; Payload retrieval/decode | XDR | ✅ |
| Command & Control | LLM API egress from a server | LLM API traffic from a range host | XDR | ⚪ |
| Command & Control | C2 framework markers / signed-binary proxy | C2 framework markers | XDR | ⚪ |
| Collection | data staged into an archive | Data staged into an archive | XDR | ⚪ |
| Exfiltration | to an anonymous file-share / webhook | Exfiltration to an anonymous host | XDR | ⚪ |
| Impact | cryptominer / ransomware follow-on | Vulnerable driver load or cryptominer; Ransomware follow-on | XDR | ⚪ |
| Correlation (agentic) | 3+ tactics on one entity in 15 min | Three ATT&CK tactics on one entity in 15 min | Sentinel | — |

MDI (Layer 3) adds built-in identity detections (recon, Kerberoasting, AS-REP, DCSync,
overpass-the-hash, lateral movement). Its `Identity*` tables usually stay in the Defender portal and
are **not** in Sentinel — use the SecurityEvent rules above for Sentinel-native AD coverage.

## Logging prerequisites

These must be on or the matching rules are blind:

- **Command-line process auditing** — Audit Process Creation (Success) + "Include command line in
  process creation events" → `SecurityEvent 4688 CommandLine`. (Defender XDR `DeviceProcessEvents`
  carries the command line natively.)
- **Logon-failure auditing** on DCs / auth servers — Audit Logon (Failure) → 4625; Audit Kerberos
  Authentication Service (Failure) → 4771; Audit Credential Validation (Failure) → 4776. Needed for
  the brute-force / spray / enumeration rules.
- **Directory Service Access (Success)** + a SACL on the domain NC → 4662 for DCSync.
- **File Share auditing (Success)** → 5140 for admin-share lateral movement.
- **IIS advanced logging** (csUriQuery, csUserAgent, scSubStatus) via AMA → `W3CIISLog`.
- **Entra diagnostic settings** exporting `SigninLogs`, `AADNonInteractiveUserSignInLogs`,
  `AADManagedIdentitySignInLogs`, `AuditLogs`, and `MicrosoftGraphActivityLogs` (separately toggled,
  high value for AzureHound / GraphRunner).
- For the VPN rule's anonymizer path, **Entra ID Protection (P2)** risk must be flowing into
  `SigninLogs`; the ASN path works without it.

## Indicators: generic vs lab-local

Confirmed public ARTEX indicators (safe to generalise): UAs `norma/0.4`, `artex-update-check`,
`scopeweaver`; host markers `artex-exec-`, `__artex-exec-drop`, `artex-pace`, `artex-probe-`; the
NemesIIS oversized/dot-padded URL primitive. Treat `pojun` / `fork` as **lab-local** IOCs — seen in
our own telemetry but not publicly corroborated as ARTEX components, so they are kept out of the
generic rules.

## Credits & sources

- **ThreatDefence — agentic-attack-detections** (MIT): the agentic / UA / AzureHound detection ideas
  are adapted from it. See [detections.md](detections.md#credits-third-party-detections).
- CVE-2026-142748 "NemesIIS" (Searchlight Cyber; Datadog Security Labs) and CVE-2026-105519 (Orca)
  for the IIS-exploit primitives.
- Microsoft Security Experts, "Hunting with Microsoft Graph Activity Logs", for the AzureHound /
  Graph-sweep volume logic.
