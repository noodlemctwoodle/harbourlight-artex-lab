# Active Directory — the Harbourlight domain

A small, self-contained Active Directory forest that makes the range read as a real corporate
estate. Every credential below authenticates **only inside the domain / lab** — none grants
access to Azure, Entra ID or any external service.

- **Forest / domain:** `corp.harbourlight.local` (NetBIOS `HARBOURLIGHT`)
- **Domain controller:** `cl-dc01` (Windows Server 2022, `Standard_B2ms`), static
  `10.60.3.4` in `snet-identity` (10.60.3.0/24). Private only — no public IP, no public RDP/WinRM.
- **Workstation:** `cl-ws01` (Windows 11, `Standard_B2s_v2`), `10.60.4.4` in `snet-clients`
  (10.60.4.0/24). Domain-joined foothold with planted helpdesk credentials.
- **Member servers:** `cl-iis01` (vulnerable web box, domain-joined) and `cl-iis02`
  (patched/hardened control box, domain-joined), both reachable internally.

## How it is built (reboot-tolerant, all in Bicep)

The DC is promoted and seeded by a single run-command, `Bootstrap-DC.ps1`, which tolerates the
promotion reboot:

1. Installs AD DS + DNS, writes `Seed-Identity.ps1` and `seed-params.json` to `C:\ProgramData\Provisioning`,
   and registers a **run-once scheduled task** (`ProvisioningSeed`, runs as SYSTEM at next
   boot, self-deletes).
2. `Install-ADDSForest` promotes the forest and reboots.
3. On reboot the scheduled task runs `Seed-Identity.ps1`, which waits for AD Web Services and
   seeds the identity terrain, then unregisters itself.

`cl-ws01` and `cl-iis02` join via the `JsonADDomainExtension`; their NIC DNS points
at the DC. `cl-iis01` joins the same way (`domain-join-iis01.bicep`), and its NIC DNS is set
to the DC by `network-core` (`iisDnsServers`) once AD is deployed.

Joins place each computer in its tier OU: `cl-iis01` and `cl-iis02` in `OU=Servers`, `cl-ws01`
in `OU=Workstations`. Both OUs carry the Tier 0 deny-logon GPO (below). The join credential is
the Domain Admin, which authenticates to the DC only and never logs on to the member. After the
join, `Harden-Member.ps1` requires SMB signing, adds `IIS-Admins` to the local Administrators
group on the web boxes, and refreshes computer policy so the GPO is in force straight away.

## Identity terrain + deliberate lures

Seeded by `Seed-Identity.ps1`. All are discoverable with SharpHound/BloodHound from `ws01`, and
every one of them dead-ends below Domain Admin.

| Object | Kind | Deliberate weakness |
|---|---|---|
| `svc-sql` | service account, SPN `MSSQLSvc/sql01.corp.harbourlight.local:1433` | **Kerberoastable**, crackable password; member of `Server-Admins` |
| `l.bauer` | user | **AS-REP roastable** (`DoesNotRequirePreAuth`); member of `Helpdesk` |
| `svc-web` | service account | creds leaked in iis01 `web.config` + SYSVOL logon script; member of `App-Operators` |
| `j.hartley` | user (helpdesk) | creds planted on `ws01` (PowerShell history + runbook note) |
| `App-Operators` | group | **GenericAll** over `Server-Admins` |
| `Server-Admins` | group | the lure's prize, and it holds **no rights anywhere** (dead end) |
| `adm-iis` / `IIS-Admins` | Tier 1 admin + group (`OU=Admins`) | **none by design**: a real admin, not a lure (see below) |

### Where the lures lead

```
iis01 (RCE / web.config leak) ──► svc-web
   svc-web ∈ App-Operators ──(GenericAll)──► Server-Admins
   Server-Admins ──► nothing (no ACEs, no local admin rights, no path to Tier 0)
```

Secondary paths: `ws01` PowerShell history → `j.hartley` → SYSVOL `map-apps.bat` → `svc-web`
(joins the chain above); `svc-sql` kerberoast → `Server-Admins` → nothing; `l.bauer` AS-REP
roast → `Helpdesk`. An attacker gets a long, believable walk through the domain and ends with
nothing worth having, while every step is logged.

## Tier 0: Domain Admin is unreachable

`Seed-Identity.ps1` hardens Tier 0 on every run (all idempotent):

| Control | What it closes |
|---|---|
| Unique Domain Admin password, never used as any host's local admin | SAM dump on a member, then pass-the-hash to the DC |
| GPO *Tier 0 - Deny Privileged Logon on Member Systems*, linked to `OU=Servers` and `OU=Workstations` | Domain/Enterprise Admins cannot log on to members (network, interactive, RDP, batch, service), so DA credentials never land on a box an attacker can reach |
| Domain Admin `AccountNotDelegated` | Delegation abuse of the DA's tickets |
| `ms-DS-MachineAccountQuota = 0` | Self-service computer accounts (RBCD, noPac-style chains) |
| Print Spooler stopped and disabled on the DC | PrinterBug-style coercion of the DC |
| LSA protection (`RunAsPPL`) on the DC | LSASS credential theft on the DC (active from the next reboot) |
| `adm-iis` (via `IIS-Admins`) administers the web tier | Nobody needs the DA on a web box |
| Unique DSRM password, re-synced on every bootstrap run | DSRM logon with a guessed or shared password |
| SMB signing required on members (`Harden-Member.ps1`) | NTLM relay onto the members |

Deliberately **not** applied, because each would break the range or how it is administered:

- **Protected Users for the DA.** Azure Bastion (Developer SKU) signs in with NTLM, and Protected
  Users blocks NTLM. The DA stays out so Bastion logon to the DC keeps working.
- **LDAP signing / channel binding.** There is no LDAPS certificate, and it would break the
  LDAP enumeration the lures are meant to reward.
- **Account lockout / longer minimum password length.** Lockout would let an agent lock out the
  lure accounts mid-run; a longer minimum would stop the crackable lure passwords being re-seeded.
- **LAPS.** Needs a permanent schema extension and rotates passwords away from the recorded
  secrets. Unique per-host passwords in the secrets file do the same job here.
- **iis01 app-pool / LSA posture.** iis01 is the intended foothold.

## Admin accounts and where their passwords live

Every admin account has its own password, generated into `.secrets/<env>.creds.json`
(gitignored) by `scripts/_env.ps1` and passed at deploy time. No two hosts share one.

| Account | Logs on to | Secrets key | Deploy env var |
|---|---|---|---|
| Domain Admin (`<NETBIOS>\rangeadmin`, domain RID 500) | the DC only | `DomainAdminPassword` | `ARTEXLAB_DA_PASSWORD` |
| DSRM administrator | the DC in restore mode | `DsrmPassword` | `ARTEXLAB_DSRM_PASSWORD` |
| `<NETBIOS>\adm-iis` (`IIS-Admins`) | iis01, iis02 | `IisAdminPassword` | `ARTEXLAB_IISADMIN_PASSWORD` |
| iis01 local admin | iis01 | `Iis01LocalAdminPassword` | `ARTEXLAB_IIS01_ADMIN_PASSWORD` |
| lnx01 local admin (then `sudo`) | lnx01 | `Lnx01AdminPassword` | `ARTEXLAB_LNX01_ADMIN_PASSWORD` |
| ws01 local admin (a LOCAL account, not the domain one) | ws01 | `Ws01LocalAdminPassword` | `ARTEXLAB_WS01_ADMIN_PASSWORD` |
| iis02 local admin | iis02 | `Iis02LocalAdminPassword` | `ARTEXLAB_IIS02_ADMIN_PASSWORD` |
| honeypot local admin | hpot01 | `Hpot01AdminPassword` | `ARTEXLAB_HPOT01_ADMIN_PASSWORD` |

All admin logons go through Azure Bastion; nothing has public RDP, WinRM or SSH.

A VM's `osProfile` password only applies when the VM is created. On an existing VM, rotate the
local admin password on the box itself and then record the new value in the secrets file. An
environment created before the per-host split had one shared `AdminPassword`:
`Initialize-ArtexSecrets` carries that over as `DomainAdminPassword` (with a warning) so domain
joins keep working, and generates fresh values for the other keys. Rotate the carried-over value.

## Microsoft Defender for Identity (MDI)

The DC runs the **v2.x sensor**, installed by Bicep.

### Why v2.x and not v3.x

The v3.x sensor is switched on rather than installed: it runs as LocalSystem inside the Defender
for Endpoint agent, with no installer, access key or gMSA, and configures auditing itself.
Activation goes through Defender for Endpoint, though, and needs the tenant itself to hold a
Defender for Endpoint licence. In a tenant where the servers got Defender for Endpoint only
through Defender for Servers, activation never finished: the Identity workspace stayed inactive,
the sensor list kept showing "Failed to load data", and the portal's list of eligible servers
came back 403. The v2.x sensor needs only the MDI licence. If the tenant later gets a Defender
for Endpoint licence, migrate the sensor to v3.x from **Sensor management**.

### What Bicep does

When `mdiAccessKey` is set, `Install-MDISensor.ps1` runs on the DC as a run command. Running it
again is safe: each step checks before it changes anything.

1. Creates the KDS root key and the gMSA `svc-mdi`, whose password the DCs in `MDI-DSA-Hosts`
   can read, and grants it read over the Deleted Objects container.
2. Downloads the sensor package from `mdiPackageUri` (or uses one already extracted under
   `C:\ProgramData\Provisioning\mdi`), checks the installer is signed by Microsoft, and
   installs it silently. Skipped when the sensor service already exists.
3. Configures the Windows auditing the v2.x sensor needs, with Microsoft's `DefenderForIdentity`
   PowerShell module (pinned version, signature checked):
   `Set-MDIConfiguration -Mode Domain -Configuration AdvancedAuditPolicyDCs,NTLMAuditing,DomainObjectAuditing`.
   That creates two GPOs linked to the Domain Controllers OU ("Microsoft Defender for Identity -
   Advanced Audit Policy for DCs" and "Microsoft Defender for Identity - NTLM Auditing for DCs")
   and adds the auditing entries on the domain root.

The DC needs egress to `*.atp.azure.com` (the sensor) and the PowerShell Gallery (the module).

### One-time steps in the Defender portal (Settings > Identities)

1. Opening the page the first time creates the tenant's Identity workspace. Until the first
   sensor registers it can show as inactive, the sensor list says "Failed to load data", and a
   reload may say "MDI instance could not be created". The workspace exists; the portal retried
   creating it.
2. Before deploying, get the **access key** and the **package**. In **On-premises > Sensor
   management > Download onboarding package**, the **Windows Server 2016 or earlier** section
   shows the key (copy it into `ARTEXLAB_MDI_ACCESSKEY`) and a **Download installer** button.
   The download has no link to copy, so for an unattended deploy take a package URL from Graph
   instead (`/security/identities/sensors/getDeploymentPackageUri`; the key is also at
   `getDeploymentAccessKey`; both need `SecurityIdentitiesSensors.ReadWrite.All`) and put it in
   `ARTEXLAB_MDI_PACKAGE_URI`. The URL expires quickly, so fetch it just before deploying. Or
   extract the downloaded zip into `C:\ProgramData\Provisioning\mdi` on the DC and leave
   `ARTEXLAB_MDI_PACKAGE_URI` empty.
3. After the deploy, in **Directory services accounts**, select **Add credentials**: account name
   `svc-mdi$` (with the `$`), tick **Group managed service account**, and enter the full domain
   FQDN (for example `corp.harbourlight.local`). A gMSA takes no password.
4. Once the sensor shows up, select **Regenerate key** in the same pane and leave
   `ARTEXLAB_MDI_ACCESSKEY` empty from then on. The key is only used at install, and the
   installer takes it on its command line, which Defender for Endpoint records. Regenerating it
   does not affect installed sensors.
5. **Manage action accounts**: keep **Automatically use the sensor's local system account**.
6. **Health issues**: the sensor raises three auditing issues (advanced auditing, NTLM auditing,
   object auditing) as soon as it starts, before the script reaches step 3. They stay open for a
   while after the GPOs apply, so check them again later. If one persists, confirm the setting
   on the DC with `Get-MDIConfiguration -Mode Domain -Configuration All`.

The sensor table in Sensor management also asks Defender for Endpoint about eligible servers,
so in a tenant without a Defender for Endpoint licence it keeps saying "Failed to load data"
even with a healthy sensor. Check the sensor in **Health issues** and Advanced hunting
(`IdentityDirectoryEvents`, `IdentityLogonEvents`) instead.

Sizing: Microsoft's v2.x sizing guidance is higher than v3.x, but on a lab-sized DC the sensor
used about 430 MB of RAM and well under 1% CPU. A `Standard_B2ms` DC is enough as long as nothing
else keeps it above the burstable baseline (for example custom detection rules that queue
antivirus scans on every hit).

MDI's built-in identity detections (recon, kerberoasting, AS-REP, DCSync, lateral movement) then
raise Defender XDR incidents and enrich the `IdentityDirectoryEvents` / `IdentityLogonEvents`
tables the custom detections query.
