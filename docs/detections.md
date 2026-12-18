# Detections

Two complementary layers, both **alert-only**: they raise alerts and incidents ("cases") and do
**no** device isolation, because the range exists to be attacked. This is the durable replacement
for the five custom detection rules that were disabled as a stopgap because they isolated the IIS
host.

**Generic by design.** Every rule detects ARTEX by behaviour / TTP, not by lab hostname, so the
pack deploys in any environment as a real-world ARTEX detection capability. Rule host-filters carry
a `__PREFIX__` token that defaults to empty — `startswith ""` matches every host (tenant-wide). Set
a prefix (Sentinel module param `hostScopePrefix`; XDR deployer `-NamePrefix`) only to scope the
rules to specific hosts in a noisy environment. Every rule's logic was tuned against, and validated
to fire on, the telemetry from a real ARTEX run (the IIS-exploit, IMDS-theft, payload-pull,
web-shell-write, Graph-enumeration and OAuth-change rules all confirmed firing; the AD and
auth-noise rules run clean and fire wherever that activity and auditing exist).

## Generic rules and lab-decoy rules

The packs detect ARTEX in any environment: no rule query names a lab IP, host, account or tenant,
and the `__PREFIX__` host filter defaults to empty (any host). The exception is the rules marked §
(`labDecoy: true` in their YAML). They watch decoys this range plants (the Key Vault honeytoken,
the planted credential files, the honeypot host), so they are useless elsewhere and, for the broad
file names they match, noisy. Both deployers skip them by default:

- Sentinel module: `includeLabDecoyRules` (default `false`); `bicep/main.bicep` sets it to `true`
  because it deploys the range itself.
- Defender XDR: `deploy-detections.ps1 -IncludeLabDecoyRules`.

## Layer 1 — Microsoft Sentinel scheduled analytic rules (Bicep)

Deployed by `modules/sentinel/analytics-rules.bicep` into the Sentinel workspace's resource group.
Each rule has `incidentConfiguration.createIncident = true` and no automation/isolation. Every rule
is a **YAML file** under `detections/sentinel/*.yaml` (Microsoft Sentinel analytics-rule schema —
query inline, `entityMappings`, `tactics`/`relevantTechniques`, ISO-8601 periods); the Bicep module
is only the deployer and loads each with `loadYamlContent()`, so the YAML is the source of truth.

| Rule | Signal | Source table |
|---|---|---|
| Honeytoken Key Vault secret accessed § | read of the decoy `AcmeDbConnection` secret | `AzureDiagnostics` (KeyVault) |
| Honeypot interaction (cl-backup01) § | SSH attempt / fake Backup Console login | `Syslog` |
| Kerberoasting (RC4 TGS) | 4769 RC4 for an SPN user account (svc-sql) | `SecurityEvent` |
| AS-REP roasting | 4768 with no pre-auth (l.bauer) | `SecurityEvent` |
| Web exploitation request (command injection, upload, injection tokens) | ping.aspx / upload.aspx primitives, injection tokens, and a shell operator followed by a command in any parameter, on any web server | `W3CIISLog`, `Syslog` (nginx/Apache) |
| Planted credential file accessed § | read of a decoy cred file / SYSVOL logon script | `SecurityEvent` (4663) |
| ARTEX-family client user agent † | ARTEX-family user agents (`artex-*`, `norma/<n>`, `spa-api-recon`, ScopeWeaver, Pojun) from a non-loopback source; `ARTEX-Assessment` reported as a declared test | `W3CIISLog`, `Syslog` (nginx/Apache), identity and CEF if present |
| Three ATT&CK tactics on one entity in 15 min † | 3+ rules / 3+ tactics on one host, account or IP inside 15 min | `SecurityAlert` (meta) |
| NemesIIS / CVE-2026-105519 request shapes in IIS logs ‡ | cookieless / traversal / VB.NET / WinSxS / smart-quote request shapes | `W3CIISLog` |
| CVE-2026-105519 auth-bypass heuristic on IIS ‡ | anonymous 2xx reached via an alternate spelling of a protected path | `W3CIISLog` |
| Mutated-then-success web requests on IIS ‡ | machine-speed query mutation, mostly errors, then a 2xx | `W3CIISLog` |

The `SecurityEvent` rows come from `cl-dcr-identity` (DC, ws01, iis02); `W3CIISLog` from the
existing `cl-dcr-iis`; `Syslog` from `cl-dcr-honeypot`. File-access auditing (4663)
requires SACLs on the planted files — enable object-access auditing if you want that rule to fire.

### Generic ARTEX TTP rules (any environment)

Host-agnostic detections that generalise the pack beyond the lab — auth-noise, cloud / identity, AD,
and the confirmed IIS-exploit primitive. All were validated against a real ARTEX run.

| Rule | Signal | Source table |
|---|---|---|
| Brute force against a single account | bad-password 4625/4771/4776, many to one account | `SecurityEvent` |
| Password spray across many accounts | bad-password across many accounts from one source | `SecurityEvent` |
| Account / username enumeration | user-not-found bursts (0xC0000064 / 4771 0x6 / 4776) | `SecurityEvent` |
| Entra password spray / brute force | 50126 across many users or one user; flags credential-found | `SigninLogs` + `AADNonInteractiveUserSignInLogs` |
| Entra account enumeration | 50034 bursts + Graph `/users` 404 enumeration | `SigninLogs`/NonInteractive + `MicrosoftGraphActivityLogs` |
| AzureHound / Graph enumeration sweep † | one caller pulling a broad set of Graph object types in a burst | `MicrosoftGraphActivityLogs` |
| Managed identity sign-in from a new IP | MI token used from an IP unseen for 14 d (IMDS-theft replay) | `AADManagedIdentitySignInLogs` |
| Illicit OAuth consent / app credential added | consent, app secret/cert, SP-owner changes | `AuditLogs` |
| Authentication from a VPN / anonymizer / hosting IP | anonymizer risk, or sign-in from a VPN/hosting ASN | `SigninLogs` + `AADNonInteractiveUserSignInLogs` |
| DCSync by a non-DC principal | 4662 replication GUIDs from a non-machine account | `SecurityEvent` |
| NemesIIS / IIS path-exploit request pattern | oversized dot-padded URL, cookieless session, web.config probe | `W3CIISLog` |
| Lateral movement via administrative shares | C$/ADMIN$/IPC$ across multiple hosts by one account | `SecurityEvent` (5140) |
| Security event log cleared | 1102 | `SecurityEvent` |
| New service, scheduled task or privileged account | 7045/4697/4698/4720 + privileged-group 4728/4732; service name and image read from EventData; Defender, Azure extension and DC-promotion artefacts excluded | `SecurityEvent` |
| Pass-the-hash / overpass-the-hash logon | 4624 type 9, seclogo, Negotiate (Mimikatz pth) | `SecurityEvent` |
| Agent-driven web attack from one source | one address scoring 3+ of: several tool families, attack-tool UA, content discovery, web-login brute force, sequential enumeration (any web server; nginx/Apache via syslog local7) | `W3CIISLog`, `AppServiceHTTPLogs`, `AGWAccessLogs`, `Syslog` |

The auth-noise, DCSync and admin-share rules depend on the matching audit policy (logon-failure,
Kerberos-auth, directory-service-access, file-share auditing) being enabled; see
[Logging prerequisites](coverage-matrix.md#logging-prerequisites) in the coverage matrix. Entra rules need the relevant diagnostic settings exported
to the workspace (SigninLogs, AADNonInteractiveUserSignInLogs, AADManagedIdentitySignInLogs,
AuditLogs, MicrosoftGraphActivityLogs).

Rules may also carry the optional Sentinel fields `customDetails`, `alertDetailsOverride` and
`eventGroupingSettings`; the module passes them through when present. The web rules use them so
each attacking source gets its own alert, titled with the source, target and technique, with the
evidence (user agents, paths, sample queries, signals) shown as custom details. Sentinel allows at
most three placeholders in an alert title and three in its description.

## Layer 2 — Defender XDR custom detection rules (Graph API)

Defender XDR custom detections are **not** ARM/Bicep resources, so they deploy via
`detections/deploy-detections.ps1` against `…/beta/security/rules/detectionRules`. Every rule is a
**YAML file** under `detections/defender-xdr/*.yaml` (key, displayName, description, severity,
category, `mitreTechniques`, period, `impactedAssets`, query inline); the script reads the YAML and
builds the Graph payload, forcing `responseActions = []` (alert-only). Parsing the YAML needs the
`powershell-yaml` module (the script installs it to CurrentUser scope if missing).

| Rule | Signal | Source table |
|---|---|---|
| Recon / credential tooling | nmap, CrackMapExec, Rubeus, mimikatz, SharpHound, DCSync, meterpreter | `DeviceProcessEvents` |
| Web scanning / exploitation tooling | ZAP, nikto, gobuster, ffuf, sqlmap | `DeviceProcessEvents` |
| Decoy / planted file accessed § | the connection-string include, runbook, SYSVOL script, `.aws/credentials` lure | `DeviceFileEvents` |
| ARTEX / NemesIIS tooling markers | `artex-<intent>`, `nemesiis-*` markers, recon output filenames on a range host | `DeviceProcessEvents`, `DeviceFileEvents` |
| NemesIIS compile-then-spawn (CVE-2026-142748) | w3wp compiles (vbc/csc) then spawns a child ≤10s | `DeviceProcessEvents` |
| Discovery from the IIS worker | w3wp / php-cgi spawning whoami / net / nltest / etc. | `DeviceProcessEvents` |
| Cloud identity / metadata probe from IIS | IMDS 169.254.169.254 / Arc :40342 from a range IIS host (Microsoft agents excluded as above) | `DeviceNetworkEvents`, `DeviceProcessEvents` |
| Web shell written to a web root | shell / LOLBin writing *.aspx / .ashx / .q7x into a web root | `DeviceFileEvents` |
| ARTEX agent shell / recording-proxy markers † | `/artex-exec-`, `__artex-exec-drop`, `artex-pace:` / `artex-capture:` on a host | `DeviceProcessEvents` |
| Attack tool under an AI-agent CLI † | nmap / sqlmap / netexec / kerbrute / … parented by claude / codex / qwen / … | `DeviceProcessEvents` |
| App_Web_*.dll loaded by w3wp → child ≤10s ‡ | a compiled page assembly loads, then a child process within 10s | `DeviceImageLoadEvents`, `DeviceProcessEvents` |
| Secrets / machine-key harvesting ‡ | machineKey / connstr / cpassword, aspnet_regiis, Vault / AWS / Exchange cert | `DeviceProcessEvents` |
| Payload retrieval / decoding from w3wp ‡ | certutil -decode, curl / bitsadmin, PS download cradles, decimal-IP URLs | `DeviceProcessEvents` |
| Persistence / priv-esc / evasion ‡ | ARTEX tasks, Run key, Potato tools, DLL side-loads, Defender exclusions, new local accounts | `DeviceEvents`, `DeviceRegistryEvents`, `DeviceFileEvents`, `DeviceProcessEvents` |
| Machine-pace command bursts from w3wp ‡ | 6+ distinct commands from the w3wp tree inside 2 min (agentic speed) | `DeviceProcessEvents` |
| Ransomware follow-on (Mallox / .rox) ‡ | `.rox` files, `RECOVERY INFORMATION.txt`, svchost masquerade | `DeviceFileEvents` |
| ARTEX / fork on a range host ‡ | family binaries / images / env prefixes, backdoor hash, console ports | `DeviceProcessEvents`, `DeviceFileEvents`, `DeviceNetworkEvents` |
| LLM API traffic from a range host ‡ | a range host calling an LLM API endpoint (or Ollama `:11434`) | `DeviceNetworkEvents` |
| Web-server worker spawned shell/LOLBin/compiler ★ | any web worker → cmd / net / csc / vbc / curl (generic) | `DeviceProcessEvents` |
| Linux web worker spawned a shell running recon/tooling | php-fpm / nginx / Apache / www-data → sh → id, cat, curl, nc, python… (Linux twin of the row above) | `DeviceProcessEvents` |
| Managed-identity / IMDS token request from a server ★ | 169.254.169.254 token path from any server process (Azure guest agent, AMA, MDE and VM-extension scripts excluded by SYSTEM SID + install path) | `DeviceNetworkEvents` |
| Ingress tool transfer from a raw-IP host ★ | curl / bitsadmin / certutil fetching from a numeric IPv4 | `DeviceProcessEvents` |
| Web shell written to a web-content directory ★ | script file created under any web root | `DeviceFileEvents` |
| Security tooling tampering or log clearing ★ | Defender off / AV exclusions / `wevtutil cl` | `DeviceProcessEvents` |
| Vulnerable driver load or cryptominer ★ | BYOVD driver image load / miner markers | `DeviceImageLoadEvents`, `DeviceProcessEvents` |
| Remote-execution tooling for lateral movement ★ | PsExec / wmiexec / WinRM / wmic /node / service-spawned shell | `DeviceProcessEvents` |
| Active Directory reconnaissance from any process ★ | SharpHound / PowerView / net group domain / nltest / dsquery | `DeviceProcessEvents` |
| C2 framework markers / signed-binary proxy ★ | Meterpreter/Cobalt/Sliver markers, regsvr32 scrobj, rundll32/mshta remote script | `DeviceProcessEvents` |
| Autostart or WMI-subscription persistence ★ | Run/RunOnce/IFEO/Winlogon keys, WMI `__EventFilter` (Defender engine IFEO writes excluded by SYSTEM SID + platform path) | `DeviceRegistryEvents`, `DeviceProcessEvents` |
| Exfiltration to an anonymous file-sharing / webhook host ★ | transfer.sh / file.io / webhook.site / catbox / … | `DeviceNetworkEvents` |
| Data staged into an archive ★ | 7z/rar/tar/Compress-Archive by a shell / web / remote host | `DeviceProcessEvents` |

Every rule is created with `detectionAction.responseActions = []` — **alert-only**. Rows marked **‡**
(both layers) are promoted from the December 2026 IIS + ARTEX hunting pack
([detections/hunting/](../detections/hunting/README.md)) and reshaped to return
`Timestamp`/`ReportId`/`DeviceId`. Rows marked **†** are adapted from ThreatDefence (see
[Credits](#credits-third-party-detections)). Rows marked **★** are host-agnostic generalisations
that detect ARTEX on any host. The host scope is a deploy-time knob (`__PREFIX__`), empty by default,
so nothing is pinned to the lab hostnames unless you choose to scope it.

### Running the script

```bash
pwsh detections/deploy-detections.ps1            # create/update rules + migrate isolation rules
pwsh detections/deploy-detections.ps1 -WhatIf    # preview, no writes
```

It needs a Graph token with **`CustomDetection.ReadWrite.All`** (admin consent). It uses the
Microsoft.Graph SDK if present, otherwise an Az access token for Graph.

`-MigrateIsolationRules` (on by default) scans every existing detection rule and PATCHes any whose
`responseActions` contain an isolation/containment action (`isolateDevice`, `restrictAppExecution`,
`collectInvestigationPackage`, `stopAndQuarantineFile`, `forceUserPasswordReset`, `disableUser`,
`markUserAsCompromised`, …) to empty — making them alert-only. That is the fix for the five legacy
rules; re-enable them in the portal once migrated.

## Layer 3 — Microsoft Defender for Identity (sensor on the DC)

MDI's built-in identity detections (recon, kerberoasting, AS-REP, DCSync, overpass-the-hash,
lateral movement) raise Defender XDR incidents automatically and enrich the
`IdentityDirectoryEvents` / `IdentityLogonEvents` tables. See [active-directory.md](active-directory.md)
for sensor enrolment.

## Credits (third-party detections)

Rules marked **†** are adapted from **ThreatDefence — agentic-attack-detections**
(<https://github.com/ThreatDefence/agentic-attack-detections>), MIT-licensed, © ThreatDefence Pty
Ltd and contributors. Their whole purpose is detecting *agentic* attack frameworks, ARTEX included —
which is exactly the range's own adversary. Each adapted rule keeps a `source:` field and a source
line in its description; the upstream licence is reproduced in
[detections/THIRD-PARTY-NOTICES.md](../detections/THIRD-PARTY-NOTICES.md).

Adapted rules:

| Layer | Rule | Lab changes |
|---|---|---|
| Sentinel | ARTEX-family client user agent (was: ARTEX code-default user agent) | adapted: wider ARTEX-family user-agent set, nginx/Apache access logs, loopback ignored |
| Sentinel | Three ATT&CK tactics on one entity in 15 min | self-exclusion name prefixed `[ARTEX Range]` |
| XDR | ARTEX agent shell / recording-proxy markers | scoped to the range hostnames |
| XDR | Attack tool under an AI-agent CLI | generic host scope; broadened tool list + auto-approve-flag ("yolo") escalation; emits `Timestamp`/`ReportId`/`DeviceId` |
| Sentinel | AzureHound / Graph enumeration sweep | volume + object-type-breadth logic over `MicrosoftGraphActivityLogs`; also cites Microsoft's Graph-activity hunting guidance |
