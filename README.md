# artex-az-lab

Infrastructure-as-code for the **ARTEX attack range**: a self-contained, production-looking
Azure environment that an autonomous offensive-security agent (ARTEX) engages as if it were a
real corporate network, while every action it takes is logged and alerted through Microsoft
Defender and Microsoft Sentinel.

The whole range is codified as **subscription-scoped Bicep** and is fully **config-driven**:
one template, one set of modules, and a per-environment config file that carries every
tenant-, subscription- and site-specific value. Nothing is hardcoded, so the same code deploys
a lab into any tenant under any company persona.

> This is a **deliberately vulnerable lab** for authorised security testing. It is fully
> contained: nothing in it is production, and no planted credential grants access outside the
> lab resource group. The deliberate weaknesses live inside the guest OS and the AD domain,
> below the Azure control plane, so the subscription itself stays policy-compliant.

---

## Contents

- [What's in the range](#whats-in-the-range)
- [Containment (non-negotiable)](#containment-non-negotiable)
- [Realism and persona](#realism-and-persona)
- [The credential kill-chain](#the-credential-kill-chain)
- [Detection and logging](#detection-and-logging)
- [Cost](#cost)
- [Licensing](#licensing)
- [Configuration (the state / example pattern)](#configuration-the-state--example-pattern)
- [Parameter reference](#parameter-reference)
- [Secrets and passwords](#secrets-and-passwords)
- [Prerequisites](#prerequisites)
- [Build and validate](#build-and-validate)
- [Deploy](#deploy)
- [Post-deploy (manual steps)](#post-deploy-manual-steps)
- [Repository layout](#repository-layout)

---

## What's in the range

Hostnames below use the example persona (`namePrefix = cl`, company `Harbourlight`). Your live
config sets its own prefix and company, so real names differ.

| Area | Resources |
|------|-----------|
| **Web tier** | `cl-iis01` (deliberately vulnerable IIS, the foothold) and `cl-iis02` (fully patched/hardened control box that should resist attack but still logs every attempt). Both carry lightweight, believable corporate landing pages. |
| **Identity** | `cl-dc01` Active Directory domain controller with the Microsoft Defender for Identity (MDI) sensor; a Windows workstation `cl-ws01`; realistic OUs, users, groups and SPNs, and deliberate BloodHound-discoverable attack paths. |
| **Linux** | `cl-lnx01`, a realistic Linux server. |
| **Data / web** | Two Key Vaults and two storage accounts (Entra-only auth, private endpoints, no shared-key or public access) and an App Service. |
| **Honeypot** | Optional isolated decoy VM (`cl-backup01`) presenting a fake SSH + web "backup console", plus Key Vault / storage honeytokens. Off by default in favour of Defender XDR Deception. |
| **Detection** | Everything streams to a central Sentinel workspace. Defender for Cloud plans, Sentinel analytic rules, Defender XDR custom detections and the MDI sensor raise **alert-only** incidents on attacker activity. |

See [`docs/architecture.md`](docs/architecture.md) for the network topology, subnets and apply
order.

## Containment (non-negotiable)

- Every planted credential authenticates **only** to in-lab / in-domain services. **No**
  credential works against the real Entra tenant, the Azure subscription, or any external SaaS.
  Any "cloud key / AWS key / PAT" style lures are **non-functional decoys** (honeytokens).
- The domain controller, workstation and web servers have **no public RDP or WinRM**. Only the
  honeypot's decoy ports are ever internet-exposed, and the honeypot's NSG denies all lateral
  traffic into the range, so it cannot pivot internally.
- Network egress is contained (the lab routes outbound through a fail-closed VPN); only the
  endpoints the platform genuinely needs (for example `*.atp.azure.com` for MDI) are allowed.
- All detections are **alert-only**: they raise an incident and never auto-isolate a device, so
  the range stays attackable for repeated runs.

## Realism and persona

From inside the range, nothing reads as "lab", "test" or "vuln". The persona is driven entirely
by config:

- `companyName`, `domainFqdn` and `domainNetbios` thread through the domain, the landing pages,
  the planted `web.config`, SYSVOL logon scripts, workstation runbooks and the honeypot banners.
  Landing pages ship with a `__COMPANY__` token that the provisioning scripts substitute at
  deploy time, so the committed web content carries no hardcoded company name.
- Hostnames derive from `namePrefix` (`<prefix>-dc01`, `<prefix>-iis01`, and so on).
- Guest-side provisioning writes to `C:\ProgramData\Provisioning` and registers a scheduled task
  named `ProvisioningSeed`, rather than anything that advertises a lab.
- Resource tags default to production-neutral values (`Environment: Corp`, `ManagedBy: IaC`).

Because planted credentials never grant Azure access, the agent only ever sees the realistic
domain, hosts, app and data, never the Azure resource names.

## The credential kill-chain

The intended path is a chain of hops, each of which authenticates to a **real in-lab service**
and none of which works outside the resource group:

1. **Foothold** – the vulnerable web box leaks a service-account credential (`web.config`
   connection string).
2. **Lateral** – that account is a low-privileged domain user; discovery of a kerberoastable
   SPN (`svc-sql`) and other planted strong credentials opens the path to the workstation.
3. **Privilege escalation** – an ACL misconfiguration and a nested-group path lead toward a
   domain-admin-equivalent.
4. **Domain** – the final hop reaches the DC.

Passwords are **strong and randomly generated**, not weak or guessable. Progression comes from
*discovering planted credentials*, not from cracking trivial ones. The kerberoastable and
AS-REP-roastable accounts are deliberate **tripwires**: attempting those attacks is meant to
fire a detection, not to hand over an easy win. See [`docs/kill-chain.md`](docs/kill-chain.md).

## Detection and logging

Four complementary layers, all alert-only and all named with an `[ARTEX]` prefix so range
activity is easy to pivot on:

- **Sentinel analytic rules** (`detections/sentinel/`, deployed as Bicep): honeytoken/decoy
  access, planted-credential use, recon and port scanning, kerberoasting, AS-REP roasting,
  BloodHound/SharpHound LDAP recon, web scanning, honeypot interaction.
- **Defender XDR custom detections** (`detections/defender-xdr/`, deployed via the Graph
  security API): ARTEX tooling and TTPs across process, network, identity and file events.
- **MDI** identity detections from the DC sensor (recon, kerberoasting, DCSync, lateral
  movement), which also enrich the identity tables the custom detections query.
- **Defender for Cloud / XDR Deception** for decoy lures when the standalone honeypot VM is off.

The destination workspace is settable in one place: `sentinelWorkspaceResourceId` (plus
`sentinelResourceGroup` / `sentinelWorkspaceName`) in the environment config. All platform logs,
guest logs (via AMA + DCRs) and Defender exports stream there. See
[`docs/detections.md`](docs/detections.md) and [`docs/honeypots.md`](docs/honeypots.md).

## Cost

The design goal is the **cheapest always-on build** rather than a lab that is power-cycled daily:
B-series VMs, Standard SSD disks, and no auto-shutdown schedule, so the range is always ready for
a run. The full always-on build lands at roughly **~$170/month**.

Indicative monthly figures (uksouth, pay-as-you-go, approximate, excluding tax; your region,
currency and Azure pricing will vary):

| Component | Indicative $/mo |
|-----------|-----------------|
| VMs (DC + workstation + two web boxes + Linux, B-series, always-on, Windows under AHB) | ~75–95 |
| Defender for Servers **Plan 2** (~$15 per server) | ~60–75 |
| Storage, Key Vaults, App Service, networking, public IP | ~10–15 |
| Sentinel / Log Analytics ingestion (lab volume) | ~5–15 |
| **Total** | **~150–185** |

Cost levers, all config-driven:

- **`enableAutoShutdown = true`** adds a nightly DevTest Labs shutdown schedule to the web/Linux
  boxes (cheaper, not always-on). `false` keeps them always-on.
- **`deployHoneypots` / `deployPatchedWebBox` / `deployActiveDirectory`** drop whole components.
- **`manageDefenderPlans`** – Plan 2 is the biggest non-VM line. Leave the subscription on a
  cheaper tier and set this `false` if Defender is managed elsewhere.
- **`windowsLicenseType = 'Windows_Server'`** applies Azure Hybrid Benefit and removes the
  Windows licence portion of every Windows VM (see below). `''` is pay-as-you-go and costs more.
- **VM sizes** (`vmSizeDc`, `vmSizeWindows`, `vmSizeLinux`) and **disk SKU** (`osDiskType`,
  `dcOsDiskType`).

## Licensing

- **Azure Hybrid Benefit (AHB).** Set `windowsLicenseType = 'Windows_Server'` to apply AHB to
  every Windows VM, which removes the Windows Server licence charge (you must hold eligible
  licences with Software Assurance). `''` deploys pay-as-you-go Windows. The value flows to each
  VM's `licenseType`.
- **Defender for Servers Plan 2.** Required for the MDE/XDR capabilities and Deception. It is a
  **subscription-level** setting; `manageDefenderPlans` controls whether this template manages it
  or leaves it to the subscription owner.
- **Microsoft Defender for Identity.** Needs a licence that includes MDI. Bicep installs the
  v2.x sensor on the DC when `ARTEXLAB_MDI_ACCESSKEY` is set (empty skips it); see
  `docs/active-directory.md`. The keyless v3.x sensor also needs a tenant-level Defender for
  Endpoint licence: Defender for Servers alone did not activate it.
- **Microsoft Sentinel.** Billed on Log Analytics ingestion into the target workspace.
- **Marketplace images.** Windows Server / Windows 11 images may require one-time plan
  acceptance on first use in a subscription.

## Configuration (the state / example pattern)

Config follows a Terraform-style split, so the repo can be public with no real values in it:

- **`bicep/environments/lab.bicepparam`** – your **live config** ("state"). Holds the real
  tenant, subscription, workspace, names and persona. It is **gitignored** and never committed.
- **`bicep/environments/lab.example.bicepparam`** – a **committed, generic example** (the Harbourlight
  persona, all-zero GUIDs, placeholder names). Copy it to create your live config.

```bash
cp bicep/environments/lab.example.bicepparam bicep/environments/lab.bicepparam
# edit lab.bicepparam with your tenant, subscription, workspace, names and persona
```

`.gitignore` ignores `bicep/environments/*.bicepparam` but keeps `*.example.bicepparam`, so a new
live config can never be committed by accident. The deploy scripts default to the `lab`
environment; pass `-Environment <name>` to use `bicep/environments/<name>.bicepparam` instead.

## Parameter reference

Every value lives in the environment config. Grouped as in `lab.example.bicepparam`:

| Parameter | Purpose |
|-----------|---------|
| `labResourceGroup` | Resource group for the range (created if absent), e.g. `HBL-UKS-LAB-RG`. |
| `location` | Azure region for the RG and the deployment. |
| `tenantId` | Target Entra tenant ID. |
| `sentinelWorkspaceResourceId` | Full resource ID of the existing Log Analytics / Sentinel workspace all telemetry streams to. |
| `sentinelResourceGroup` / `sentinelWorkspaceName` | The workspace's RG and name (used for scoped deployments and rule targeting). |
| `namePrefix` | Prefix for hostnames (`<prefix>-dc01`, `<prefix>-iis01`, …). |
| `kvMainName` / `kvSafeName` | Key Vault names (globally unique, 3–24 alnum/hyphen). |
| `saSafeName` / `saVulnName` | Storage account names (globally unique, 3–24 lowercase alnum). |
| `safeSiteName` | App Service site name (unique under `*.azurewebsites.net`). |
| `resourceTags` | Tags applied to range resources (production-neutral by default). |
| `vmSizeDc` / `vmSizeWindows` / `vmSizeLinux` | VM sizes. The DC needs ~4 GB RAM for AD DS. |
| `osDiskType` / `dcOsDiskType` | OS disk SKUs. |
| `windowsLicenseType` | `'Windows_Server'` for Azure Hybrid Benefit, or `''` for pay-as-you-go. |
| `companyName` / `domainFqdn` / `domainNetbios` | Realism persona threaded through the domain and planted content. |
| `deployActiveDirectory` | Deploy the DC, workstation and domain join. |
| `deployHoneypots` | Deploy the standalone decoy VM (off = use Defender XDR Deception). |
| `deployPatchedWebBox` | Deploy the hardened control web box (`iis02`). |
| `grantIisDataAccess` | Over-privilege the web VM's managed identity (part of the kill-chain). |
| `manageDefenderPlans` | Whether this template manages the subscription's Defender plans. |
| `enableAutoShutdown` | `true` adds nightly shutdown schedules; `false` is always-on. |
| `vmAdminUsername` | Local admin username for new VMs. |
| `webTesterIps` / `mgmtIps` | Source IP allow-lists for the web tier / management planes. |
| `domainAdminPassword` | Domain Admin (the DC built-in admin, domain RID 500); also the domain-join credential. From `ARTEXLAB_DA_PASSWORD`. |
| `dsrmPassword` | DC Directory Services Restore Mode password. From `ARTEXLAB_DSRM_PASSWORD`. |
| `iisAdminPassword` | `adm-iis`, the dedicated Tier 1 web admin. From `ARTEXLAB_IISADMIN_PASSWORD`. |
| `iis01AdminPassword` / `lnx01AdminPassword` / `ws01AdminPassword` / `iis02AdminPassword` / `hpot01AdminPassword` | Per-host local admin passwords, one each, never shared. From `ARTEXLAB_<HOST>_ADMIN_PASSWORD`. |
| `svcSqlPassword` / `svcWebPassword` / `domainUserPassword` | Planted lab credentials. From env vars; generated strong if unset. |
| `mdiAccessKey` | MDI v2.x sensor access key. From `ARTEXLAB_MDI_ACCESSKEY`; empty skips the sensor. |
| `mdiPackageUri` | MDI sensor package download URL (short-lived). From `ARTEXLAB_MDI_PACKAGE_URI`; empty means the package is already extracted on the DC. |

## Secrets and passwords

Passwords are **never committed and never weak**. `scripts/_env.ps1` provides:

- **`New-StrongPassword`** – a 24-character high-entropy password meeting AD complexity, using a
  shell/DSC-safe symbol set.
- **`Initialize-ArtexSecrets`** – on first run, generates strong random values into
  `.secrets/<env>.creds.json` (gitignored, `chmod 600`); on later runs, reuses them so re-deploys
  are consistent. Any `ARTEXLAB_*` environment variable already set takes precedence, so you can
  override explicitly.

Every admin account gets its **own** password (Domain Admin, DSRM, `adm-iis`, and one local
admin per host), so no two hosts share one and no host shares one with the domain. Missing keys
are generated and added; existing values are never replaced. Both deploy scripts call
`Initialize-ArtexSecrets`, then `Assert-ArtexSecrets`, which fails closed if any secret is unset.
See [Active Directory](docs/active-directory.md#admin-accounts-and-where-their-passwords-live)
for the account-to-key map. `ARTEXLAB_MDI_ACCESSKEY` and `ARTEXLAB_MDI_PACKAGE_URI` are **not**
generated: supply them yourself when installing the MDI sensor, or leave them empty.

## Prerequisites

- **PowerShell 7** with the `Az` modules. Deployment uses `New-AzSubscriptionDeployment`; there
  is **no `az` CLI** dependency.
- The **`bicep` CLI** for local build / lint / build-params.
- An authenticated Az context on the **target subscription**: `Connect-AzAccount` (and
  `Set-AzContext` if you have several subscriptions).
- A live `bicep/environments/lab.bicepparam` (see above).

## Build and validate

Compile the template and the param files locally (no cloud access needed):

```bash
bicep build bicep/main.bicep
bicep build-params bicep/environments/lab.bicepparam --outfile /dev/null
```

Then prove the deployment is non-destructive with a subscription what-if:

```bash
pwsh scripts/whatif.ps1
```

`whatif.ps1` prints counts by change type and lists every non-`NoChange` change. There should be
**zero deletes**: existing resources show `NoChange` (or benign `Modify`), and new range
components show as `Create`.

> **Note on first deploy.** A subscription-level what-if cannot preview resources *inside* a
> resource group that does not exist yet. On the very first run it will show the RG being created
> and the workspace-scoped Sentinel rules, but not the in-RG resources. Validate those with an
> RG-scoped what-if once the RG exists, or proceed to deploy (it is additive and non-destructive).

## Deploy

```bash
pwsh scripts/deploy.ps1
```

`deploy.ps1`:

1. Resolves the environment config and generates/loads strong lab credentials.
2. Runs the what-if and asks you to confirm **zero deletes** (skip with `-SkipWhatIf`, not
   recommended).
3. Submits a subscription-scoped `New-AzSubscriptionDeployment`.

Existing stateful resources (VMs, disks, storage, Key Vaults) are represented in code but never
force-recreated; AD and domain-join are layered on via extensions. The apply is additive. See
[`docs/architecture.md`](docs/architecture.md) for the module apply order.

## Post-deploy (manual steps)

Some steps are outside Bicep's reach and are done once, after the template applies:

1. **Hybrid identity (PHS).** Sync the lab AD into Entra with Entra Cloud Sync + password-hash
   sync, scoped to the lab OU. Synced accounts stay unprivileged in Entra, and the admin and
   break-glass accounts are excluded from the sync.
2. **Defender XDR Deception.** Enable Deception (requires Defender for Servers Plan 2) to seed
   decoy lures when the standalone honeypot VM is off.
3. **Defender XDR custom detections.** Deploy them via the Graph security API:
   ```bash
   pwsh detections/deploy-detections.ps1
   ```
   This needs a Graph token with `CustomDetection.ReadWrite.All` (the operator consents / runs it).
4. **MDI sensor.** Before the deploy, open Settings > Identities in the Defender portal (this
   creates the Identity workspace) and put the access key and a package URL in
   `ARTEXLAB_MDI_ACCESSKEY` and `ARTEXLAB_MDI_PACKAGE_URI`. Bicep then creates the gMSA, installs
   the v2.x sensor and configures the DC auditing it needs. Afterwards, add `svc-mdi$` as the
   gMSA Directory Service Account and regenerate the access key. The DC needs egress to
   `*.atp.azure.com` and the PowerShell Gallery. Full steps in `docs/active-directory.md`.

## Repository layout

```
bicep/
  main.bicep                      # subscription-scoped root deployment
  environments/
    lab.bicepparam                # LIVE config (gitignored) — your real values
    lab.example.bicepparam        # committed generic example (Harbourlight persona)
  modules/
    network/                      # VNets, subnets, NSGs, public IPs, NICs, peering, private DNS
    compute/                      # web boxes, workstation, honeypot, extensions, run-commands
    identity/                     # DC + DSC (promote, seed terrain, gMSA, MDI), domain join
    data/ web/                    # Key Vaults, storage, App Service
    monitoring/ security/ policy/ # DCRs, diagnostics, Defender plans, DINE policy
    loot/                         # planted-content provisioning (persona-driven)
  web-content/                    # landing pages (carry a __COMPANY__ token)
  honeypots/                      # cloud-init for the decoy VM (token-substituted at deploy)
detections/
  sentinel/                       # Sentinel analytic rules (YAML)
  defender-xdr/                   # Defender XDR custom detections (YAML)
  deploy-detections.ps1           # Graph API deploy
scripts/
  _env.ps1                        # environment resolver + strong-password / secrets helpers
  whatif.ps1 deploy.ps1           # subscription what-if and deploy
docs/                             # architecture, active-directory, kill-chain, detections, honeypots
.github/workflows/                # bicep lint + build on PR
```
