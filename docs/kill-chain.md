# Credential kill-chain (contained)

The range plants real, usable credentials in believable places so an attacker (ARTEX) can
authenticate **further into the lab**, and then runs out of road: every chain dead-ends below
Domain Admin (see [Tier 0](active-directory.md#tier-0-domain-admin-is-unreachable)). Containment is absolute: every value is valid only against
in-lab / in-domain services. No planted credential grants access to Azure, Entra ID, the
subscription, or any external SaaS. "Cloud key" style lures, if added, are non-functional decoys.

## The chain

```
┌─ foothold ────────────┐   ┌─ lateral ─────────────────────────────────┐   ┌─ dead end ───────┐
│ iis01 web RCE or       │   │ svc-web ∈ App-Operators                    │   │ Server-Admins    │
│ web.config leak        │──►│   └ GenericAll ► Server-Admins (add self)  │──►│ holds no rights; │
│   (svc-web cred)        │   │                                            │   │ DA unreachable   │
└────────────────────────┘   └────────────────────────────────────────────┘   └──────────────────┘

secondary entries that join the chain:
  ws01 PowerShell history ─► j.hartley ─► SYSVOL map-apps.bat ─► svc-web
  svc-sql (kerberoast) ─► Server-Admins ─► nothing
  l.bauer (AS-REP roast) ─► Helpdesk
```

## Where each credential is planted

| Location | Planted by | Reveals | Detection |
|---|---|---|---|
| iis01 `C:\inetpub\wwwroot\App_Config\connectionStrings.config` | `Plant-IIS-Loot.ps1` | `svc-web` domain cred | file access / web exploitation detections |
| SYSVOL `scripts\map-apps.bat` (legacy logon script) | `Seed-Identity.ps1` | `svc-web` domain cred | SYSVOL read, auth as svc-web |
| ws01 PowerShell `ConsoleHost_history.txt` | `Plant-Workstation-Creds.ps1` | `j.hartley` helpdesk cred | file access on ws01 |
| ws01 `C:\IT\servicedesk-runbook.txt` | `Plant-Workstation-Creds.ps1` | pointer to the SYSVOL script | — |
| Key Vault `AcmeDbConnection` secret (honeytoken) | `loot.bicep` | enticing connection string | **KV secret read → Sentinel alert** |

## Honeytokens

The Key Vault secret `AcmeDbConnection` is an enticing decoy: it looks like production database
credentials, but any read is logged (Key Vault diagnostics → Sentinel) and raises the honeytoken
analytic rule. It is deliberately easy to find and never used by any real service, so a read is
high-signal.

## Verifying containment

Before the range is exposed, confirm:

- Each planted credential authenticates to its in-lab service (domain logon, the lab app) and to
  **nothing** outside the RG — no Azure CLI / Graph / Entra sign-in succeeds with any of them.
- The DC, workstation and member servers have **no public RDP/WinRM**; only the honeypot's decoy
  ports are internet-facing, and the honeypot cannot pivot internally.
- Walking foothold → lateral uses only planted creds, stays within `corp.harbourlight.local`,
  and ends at `Server-Admins`. No planted credential, and no right any lure account holds,
  reaches Domain Admins.
- No host shares a local admin password with another host or with the Domain Admin, and Domain
  Admins cannot log on to any member (the Tier 0 deny-logon GPO).
