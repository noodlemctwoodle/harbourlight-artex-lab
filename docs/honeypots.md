# Honeypots & honeytokens

## Decoy host — `cl-hpot01` (cl-backup01)

An Ubuntu VM that presents as **HBL-BACKUP01**, a Harbourlight backup server. It is the one
intentionally internet-exposed host, living in the isolated `snet-honeypot` (10.60.9.0/24) behind
`cl-pip-hpot01`.

### Containment

`nsg-honeypot` (in `network-core`):

- **Inbound:** allow the decoy ports `22, 23, 80, 443, 2222, 3389, 8080` from `Internet`.
- **Outbound:** **deny** everything to `10.60.0.0/16` and `10.61.0.0/16` — the honeypot cannot
  reach any other range host, so it cannot pivot internally.
- **Outbound:** allow `AzureCloud` only, so the Azure Monitor Agent can ship telemetry.

Not domain-joined. Excluded from isolation automation — detections stay alert-only.

### Decoy payload (`honeypots/cloud-init-honeypot.yaml`, dependency-free)

- **SSH:** verbose logging; every auth attempt lands in `/var/log/auth.log`.
- **Fake Backup Console:** a tiny stdlib Python web app on port 80 serving a believable
  Harbourlight login; every POSTed credential is logged to syslog `local0`.
- **Lures:** a non-functional `~/.aws/credentials` (honeytoken — valid nowhere) and a backup
  manifest (`README.txt`) that hints at the contained `svc-web` cred and the vault honeytoken.
- **MOTD:** a realistic "authorised access only / nightly backup window" banner.

### Telemetry

`cl-dcr-honeypot` streams `auth`, `authpriv`, `local0` and `daemon` syslog to the Sentinel
workspace. The **Honeypot interaction** analytic rule raises an incident on any SSH attempt or
Backup Console login. Because the host has no legitimate users and cannot pivot, every event is
high-signal.

## Honeytokens

| Token | Where | Fires |
|---|---|---|
| `AcmeDbConnection` Key Vault secret | main Key Vault (`loot.bicep`) | **Honeytoken Key Vault secret accessed** (Sentinel) |
| `~/.aws/credentials` lure | honeypot `/opt/backups/.aws/` | **Decoy / planted file accessed** (Defender XDR) |

Both are non-functional decoys: the AWS key is invalid, and the Key Vault secret is used by no
real service. They exist only to be found, so access is an unambiguous attacker signal.

## Verifying

- SSH to `cl-backup01` with junk credentials, and POST to its web login → events arrive in the
  workspace and the honeypot analytic rule raises an incident.
- Read the decoy Key Vault secret → the honeytoken rule fires.
- Confirm the honeypot VM is **not** auto-isolated, and that it cannot open a connection to any
  10.60/10.61 host.
