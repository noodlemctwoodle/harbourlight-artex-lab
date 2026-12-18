# Architecture

## Overview

`artex-az-lab` codifies the ARTEX attack range in `HBL-UKS-LAB-RG` (region **uksouth**).
`bicep/main.bicep` is **subscription-scoped** because it pins Defender for Cloud plans
(subscription scope), assigns the logging policy at resource-group scope, and deploys all the
range resources into the existing resource group.

```
Sub: 00000000-0000-0000-0000-000000000000
└─ HBL-UKS-LAB-RG (uksouth)
   ├─ Web tier      iis01 (vulnerable) · iis02 (patched/hardened)
   ├─ Identity      dc01 (AD DS + DNS + MDI sensor) · ws01 (workstation)
   ├─ Linux         lnx01
   ├─ Data          2× Key Vault · 2× Storage (Entra-only, PE) · App Service
   ├─ Honeypots     hpot01 (isolated subnet, decoy SSH/web) · KV secret + cred-file honeytokens
   └─ Monitoring    DCRs · diagnostic settings · DINE policy
            │
            └── all telemetry ──► HBL-UKS-SIEM-LAW (uksouth)
                                   ├─ Defender for Cloud (Standard plans)
                                   ├─ Sentinel analytic rules  → incidents (alert-only)
                                   └─ Defender XDR + MDI detections → incidents (alert-only)
```

## Networking

| VNet | Space | Subnets |
|------|-------|---------|
| `cl-vnet` | 10.60.0.0/16 | snet-web 10.60.1.0/24 · snet-appgw 10.60.2.0/24 · **snet-identity 10.60.3.0/24** · **snet-clients 10.60.4.0/24** · **snet-honeypot 10.60.9.0/24** |
| `cl-vnet-lnx` | 10.61.0.0/16 | snet-lnx 10.61.1.0/24 |

`cl-vnet` ⇄ `cl-vnet-lnx` are peered so the Linux host is reachable from the domain
network. The honeypot subnet is isolated (no internal peering; its NSG blocks lateral movement).
Bold subnets are added by this repo.

## Deploy order (`scripts/deploy.ps1`)

1. Networking — new subnets + peering.
2. Monitoring — diagnostic settings module + DINE policy assignment (+ role assignments).
3. Defender — pin pricing plans, security contact, continuous export to the workspace.
4. Identity — DC VM, promote domain, gMSA DSA, **MDI sensor**, workstation, domain-join iis01.
5. Web — patched `iis02`, landing pages on both IIS boxes.
6. Loot + honeytokens — planted credentials (contained): iis01 web.config leak, SYSVOL logon
   script, ws01 history; decoy KV secret + the honeypot's non-functional `.aws/credentials` lure.
7. Honeypots — isolated subnet VM + decoy services.
8. Detections — Sentinel analytic rules (Bicep), then Defender XDR rules via `deploy-detections.ps1`.

Existing stateful resources are represented in Bicep but **never force-recreated**; `what-if`
must show no change for them.

## Manual steps (not expressible in Bicep)

- **MDI**: create the Defender for Identity workspace in the Defender portal
  (security.microsoft.com) one-time and supply the access key and package URL
  (`mdiAccessKey`, `mdiPackageUri`). Bicep installs the v2.x sensor on `dc01` and configures its
  auditing; adding the `svc-mdi$` gMSA as the Directory Service Account and regenerating the key
  afterwards are portal steps. The DC needs egress to `*.atp.azure.com` and the PowerShell
  Gallery. The keyless v3.x sensor needs a tenant-level Defender for Endpoint licence.
- **Defender XDR custom detections**: `detections/deploy-detections.ps1` creates them through the
  Microsoft Graph security API (needs a token with `CustomDetection.ReadWrite.All`). This script
  also migrates the 5 legacy auto-isolation rules to **alert-only**.
- **CI deploy via OIDC**: creating the federated service principal is an identity action left to
  an operator; CI ships lint/build only.
