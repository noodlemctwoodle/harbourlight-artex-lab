# Dec-2026 IIS + ARTEX hunting pack

A hunting library for the December 2026 IIS vulnerability wave and for ARTEX activity, one
query per file. These are **interactive hunt queries** — run them in Defender XDR advanced
hunting or in a Sentinel / Log Analytics query window. They are *not* auto-deployed rules; a
chosen subset is wired as alert-only detections (see "Wired as lab detections" below).

Built from public reporting as of 14 Dec 2026 (Microsoft Security blog + MSRC guidance, Sophos
X-Ops, eSentire, Field Effect, Binary Defense, Huntress, Bitdefender, Google GTIG, CrowdStrike,
FBI PSA I-120526-PSA, ReversingLabs, Strobes, Astra) and the ARTEX source + public fork metadata.
Not executed against a live tenant; syntax checked with Kusto.Language 12.2.4. Tune the
exclusions (app pools, deploy tools, scanners) and the `Approved*` lists before relying on any one.

## CVEs

| CVE | Name | Fix | Status |
| --- | --- | --- | --- |
| CVE-2026-142748 | NemesIIS | 8 Dec .NET Framework update | ASP.NET runtime-compilation pre-auth RCE, CVSS 9.8, exploited |
| CVE-2026-105519 | IIS path equivalence (CWE-41) | 10 Dec OOB Windows update | Forms-auth / URL-authorisation bypass, CVSS 8.1, exploited |
| CVE-2026-145705 | IIS2Bleed | 8 Dec Windows cumulative | HTTP.sys memory leak, not seen in the wild |

## Key patching facts (they change how you read results)

- All three fixes need a full server **reboot**; restarting IIS or recycling app pools is not
  enough. The updates can share one reboot.
- The 10 Dec OOB update includes the 8 Dec Windows update but **not** the .NET Framework fix —
  servers need both, plus the IIS2Bleed cumulative update.
- .NET 5+/.NET Core and App Service Linux are not affected by CVE-2026-142748.
- Exchange 2016 and 2019 get no December SU and are "permanently vulnerable"; Exchange SE
  (build ≥ 15.2.2562) gets it. The .NET + IIS fixes still apply to every Exchange server.
- App Service Windows is platform-patched, but each app/slot must be **restarted** and custom
  Windows container images rebuilt.
- Stolen ASP.NET machine keys survive patching — rotation alone does not remove a backdoor.

## Where each query runs

| Tag | Runs in | Tables |
| --- | --- | --- |
| `XDR` | Defender XDR advanced hunting (also Sentinel if the XDR connector streams Device*/Alert*) | `Device*`, `Alert*` |
| `XDR-only` | Defender XDR advanced hunting only | `DeviceTvm*` |
| `Sentinel` | Log Analytics / Sentinel | `W3CIISLog`, `AppServiceHTTPLogs`, `AGW*`, `AzureDiagnostics`, `SigninLogs`, `AAD*`, `AuditLogs`, `SecurityEvent` |

IP/domain IOCs (section 11) age quickly — treat as a retro hunt. Behavioural sections
(4, 5, 6, 8, 15, 18-23, 26) age best; do not rely on the string-marker sections (3, 17) alone.
"Artex" is also a legitimate company name, so expect the odd benign hit in 3 and 17.

## ARTEX family reference (for sections 3, 17, 24)

- Opt-in assessment UA `ARTEX-Assessment/1.0 (engagement=<ref>)`; opt-in update check UA
  `artex-update-check`. Microsoft-reported UAs `artex-enrich/*`, `norma/*`; ReversingLabs probe
  UA `spa-api-recon`.
- Ports: console 8787, recording proxy 8788, runner 8789 (0x fork uses 9887/9888). Binaries
  `artex`, `artex-exec-wrap`, `artex-nmap`, `artex-runner`. Go module `github.com/Autumn-27/artex`.
- Each task's tools (curl, Python, nuclei, ffuf, sqlmap, headless Chromium) egress through one
  sidecar IP; headless Chromium shows `HeadlessChrome`.
- Rebrands keep the core + env prefixes: ScopeWeaver (`SCOPEWEAVER_*`), Pojun (`POJUN_*`), 0x
  (`ZEROX_*`), ARTEX-Pro. One continuation rotates 20 browser UAs — rely on volume/rate, not UA.
- A third-party forensics repo reports a backdoored build (captcha bypass in `/api/auth/login`);
  its SHA-256 is used in section 24. Unverified.

## Index

| File | Runs | What it finds |
| --- | --- | --- |
| `01-exposure-missing-fixes.kql` | XDR-only | Devices missing the fixes, and whether they run IIS |
| `01b-exchange-no-december-su.kql` | XDR-only | Exchange servers that cannot get the December SU |
| `01c-hardening-drift.kql` | XDR | Hardening drift Microsoft calls out (Defender exclusion, legacy path handling) |
| `02a-av-detections.kql` | XDR | Defender AV detections for the IIS families and ARTEX |
| `02b-mde-alerts.kql` | XDR | Defender for Endpoint alerts Microsoft lists for this activity |
| `03-artex-nemesiis-markers.kql` | XDR | ARTEX and NemesIIS tooling markers |
| `04a-nemesiis-compile-spawn.kql` | XDR | NemesIIS footprint: w3wp compiles, then spawns a child within 10s |
| `04b-odd-modules-w3wp.kql` | XDR | Odd modules loaded into w3wp |
| `04c-appweb-dll-spawn.kql` | XDR | App_Web_*.dll loaded by w3wp, then a child within 10s |
| `05-iis-worker-discovery.kql` | XDR | Discovery from the IIS worker (LOLBin recon) |
| `06-secrets-machinekey-harvest.kql` | XDR | Secrets and machine-key harvesting |
| `06b-config-file-reads.kql` | Sentinel | Reads of web.config and machine.config (4663) |
| `07-cloud-identity-probe.kql` | XDR | Cloud identity / IMDS probing from IIS hosts |
| `08-webshell-writes.kql` | XDR | Web shells and script files written to web roots |
| `09-payload-retrieval-decode.kql` | XDR | Payload retrieval and decoding from the w3wp tree |
| `10-persistence-privesc-evasion.kql` | XDR | Persistence, priv-esc and defence evasion after exploitation |
| `11-network-iocs.kql` | XDR | Network IOCs (retro hunt, will age) |
| `12-request-shapes-weblogs.kql` | Sentinel | NemesIIS / CVE-2026-105519 request shapes in web logs |
| `12b-azure-waf-hits.kql` | Sentinel | Azure WAF hits on Microsoft's mitigation rules |
| `13a-cve105519-waf-signature.kql` | Sentinel | CVE-2026-105519: Microsoft's WAF signature over web logs |
| `13b-cve105519-authbypass-heuristic.kql` | Sentinel | CVE-2026-105519: anonymous 2xx via an alternate path spelling |
| `14-iis2bleed-shortname-206.kql` | Sentinel | IIS2Bleed: 8.3 short-name 404s followed by 206 partial content |
| `15a-machine-pace-w3wp-bursts.kql` | XDR | Machine-pace command bursts from the w3wp tree |
| `15b-replayed-chains.kql` | XDR | Replayed command chains across several IIS hosts |
| `16-ransomware-followon.kql` | XDR | Ransomware follow-on (Mallox / .rox) on NemesIIS victims |
| `17-artex-family-user-agents.kql` | Sentinel | ARTEX-family clients anywhere they leave a User-Agent |
| `18-one-source-many-tools.kql` | Sentinel | One source, many tool families, short window |
| `19-mutated-then-success.kql` | Sentinel | Failed requests mutated at machine speed, then a success |
| `20-password-spray.kql` | Sentinel | Password spray at machine speed |
| `21-sp-secret-validation-burst.kql` | Sentinel | Client-secret validation burst against service principals |
| `22a-accounts-created-burst.kql` | Sentinel | Accounts created seconds apart, numbered / placeholder names |
| `22b-signup-bursts.kql` | Sentinel | Self-service sign-up bursts against your web apps |
| `23-sequential-numbered-files.kql` | XDR | Sequentially numbered files written by web servers / shells |
| `24-artex-in-estate.kql` | XDR | ARTEX or a fork running inside your own estate |
| `25-llm-api-from-servers.kql` | XDR | LLM API traffic from servers with no reason to make it |
| `26-machine-pace-non-iis.kql` | XDR | Machine-pace commands from non-IIS web servers |
| `27-app-cred-perm-grants.kql` | Sentinel | Credentials / permissions added to several apps in one sitting |
| `28-same-source-many-surfaces.kql` | Sentinel | One source hitting several surfaces in a day |

## Wired as lab detections

The strongest, lab-relevant sections are also deployed as **alert-only** detections, rewritten to be
lab-scoped (range hostnames only) and detection-shaped. `XDR` sections become Defender XDR custom
detections in `../defender-xdr/` (returning `Timestamp`/`ReportId`/`DeviceId`) and deploy via
`../deploy-detections.ps1`; `Sentinel` sections become scheduled analytic rules in `../sentinel/`
(with `entityMappings`) and deploy via `modules/sentinel/analytics-rules.bicep`:

| Hunt section | Layer | Lab detection |
| --- | --- | --- |
| 3 | XDR | `../defender-xdr/artex-nemesiis-markers.yaml` |
| 4a | XDR | `../defender-xdr/nemesiis-compile-spawn.yaml` |
| 4c | XDR | `../defender-xdr/appweb-dll-child-spawn.yaml` |
| 5 | XDR | `../defender-xdr/iis-worker-discovery.yaml` |
| 6 | XDR | `../defender-xdr/secrets-machinekey-harvest.yaml` |
| 7 | XDR | `../defender-xdr/iis-cloud-identity-probe.yaml` |
| 8 | XDR | `../defender-xdr/iis-webshell-write.yaml` |
| 9 | XDR | `../defender-xdr/payload-retrieval-decode.yaml` |
| 10 | XDR | `../defender-xdr/post-exploit-persistence.yaml` |
| 12 | Sentinel | `../sentinel/nemesiis-request-shapes-iis.yaml` |
| 13b | Sentinel | `../sentinel/cve105519-authbypass-iis.yaml` |
| 15a | XDR | `../defender-xdr/machine-pace-w3wp-bursts.yaml` |
| 16 | XDR | `../defender-xdr/ransomware-followon.yaml` |
| 19 | Sentinel | `../sentinel/mutated-then-success-iis.yaml` |
| 24 | XDR | `../defender-xdr/artex-family-on-host.yaml` |
| 25 | XDR | `../defender-xdr/llm-api-from-range-host.yaml` |

The files here keep the original tenant-wide, aggregation-friendly form for hunting across the
whole estate; the `defender-xdr/` and `sentinel/` copies are the narrowed, deployable versions.
