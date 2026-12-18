# Dec-2026 IIS + ARTEX hunting pack

`detections/hunting/` holds a 38-query hunting library for the December 2026 IIS vulnerability
wave and for ARTEX activity — one query per file, with
[`detections/hunting/README.md`](../detections/hunting/README.md) giving the sources, patching
facts, caveats, the ARTEX-family reference and a full index. These are **reference /
interactive-hunting** queries, run by hand during a hunt; a chosen subset is wired as alert-only
detections (see below).

## CVEs covered

| CVE | Name | Fix | Notes |
| --- | --- | --- | --- |
| CVE-2026-142748 | NemesIIS | 8 Dec .NET Framework update | ASP.NET runtime-compilation pre-auth RCE, CVSS 9.8, exploited |
| CVE-2026-105519 | IIS path equivalence | 10 Dec OOB Windows update | Forms-auth / URL-authorisation bypass, CVSS 8.1, exploited |
| CVE-2026-145705 | IIS2Bleed | 8 Dec Windows cumulative | HTTP.sys memory leak, not seen in the wild |

All three fixes need a full server reboot; restarting IIS or recycling app pools is not
enough.

## How it maps to the lab's telemetry

The lab streams three families of data into the Sentinel workspace: Windows `SecurityEvent`
(DC + domain-joined hosts via the identity DCR), Defender for Endpoint `Device*` tables (all
six lab VMs are MDE-onboarded), and `Syslog` (the honeypot). It does **not** collect IIS W3C
logs, WAF logs, App Service logs, or any Entra sign-in / audit data — the range is
self-contained and its planted credentials never touch the real tenant.

| Group | Sections | Runs against the lab today? |
| --- | --- | --- |
| Defender XDR `Device*` behaviour | 1c, 2a, 2b, 3, 4a, 4b, 4c, 5, 6, 7, 8, 9, 10, 11, 15a, 15b, 16, 23, 24, 25, 26 | **Yes** — these light up on ARTEX activity against `iis01` / `ws01` / the other MDE hosts |
| Defender TVM exposure | 1, 1b | Only if MDE Vulnerability Management is enabled on the tenant |
| `SecurityEvent` | 6b (needs a Read SACL on `web.config`), 22a (the 4720 branch) | **Yes**, partial |
| IIS web logs (`W3CIISLog`) | 12, 13a, 13b, 14, 18, 19, 22b, web half of 17 | **Yes on iis01** — `cl-dcr-iis` streams W3C logs from iis01; add iis02 to that DCR to cover it |
| App Service / WAF web logs | 12b, and the App Gateway / Front Door branches | **No** — the lab has no WAF and App Service HTTP logging is off |
| Entra sign-ins / audit | 20, 21, the Entra halves of 17 / 22a, 27, 28 | **No**, and by design: lab creds don't reach Entra. Keep for the real estate |

### Web-log coverage

`iis01` already streams `W3CIISLog` through `cl-dcr-iis`, so sections 12, 13a, 13b, 14,
18, 19, 22b and the web half of 17 run against `iis01` today — these catch an ARTEX agent
hitting the Harbourlight landing page. `iis02` is not yet associated with that DCR; add a
`dataCollectionRuleAssociation` for it to extend coverage. The WAF sections (12b and the App
Gateway / Front Door branches) stay dark until a WAF is added — out of scope for the range.

## Promoted to alert-only lab rules

Five of the strongest, lab-relevant `Device*` sections are now wired as alert-only Defender XDR
custom detections in `detections/defender-xdr/`, deployed via `detections/deploy-detections.ps1`
(**alert + incident only, never device isolation**):

| Hunt section | Lab detection |
| --- | --- |
| 3 — ARTEX / NemesIIS markers | `defender-xdr/artex-nemesiis-markers.yaml` |
| 4a — NemesIIS compile-then-spawn | `defender-xdr/nemesiis-compile-spawn.yaml` |
| 5 — IIS worker discovery | `defender-xdr/iis-worker-discovery.yaml` |
| 7 — cloud identity probe | `defender-xdr/iis-cloud-identity-probe.yaml` |
| 8 — web shell write | `defender-xdr/iis-webshell-write.yaml` |

The deployed copies are narrowed to the range hostnames and shaped as detection rules
(returning `Timestamp`/`ReportId`/`DeviceId`), so they never raise incidents on real servers;
the `hunting/` originals keep the tenant-wide form. Sections 15a (machine-pace bursts) and 24
(ARTEX-in-estate) stay hunting-only — 15a is an aggregation that doesn't fit the custom-detection
shape, and 24 targets the ARTEX host, not the range. Tune the `Approved*` lists before promoting
more.
