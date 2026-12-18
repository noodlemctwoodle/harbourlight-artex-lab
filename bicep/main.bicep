// =====================================================================================
// ARTEX attack range — root deployment (subscription-scoped)
//
// Subscription scope is required to pin Defender for Cloud pricing plans and to assign the
// logging policy (with its role assignments) at resource-group scope. All range resources are
// deployed into the existing rg-artex-lab via resource-group-scoped modules.
//
// Existing stateful resources are represented non-destructively: `what-if` must show no change
// for them. Modules are added incrementally; see docs/architecture.md for the deploy order.
// =====================================================================================

targetScope = 'subscription'

// ---- Core ----------------------------------------------------------------------------
@description('Resource group that holds the attack range.')
param labResourceGroup string = 'rg-artex-lab'

@description('Azure region for new range resources. Supplied by the environment config file.')
param location string

@description('Resource ID of the central Sentinel / Log Analytics workspace all telemetry streams to. Supplied by the environment config file.')
param sentinelWorkspaceResourceId string

// ---- Naming (all from the environment config — nothing environment-specific is hardcoded) --
@description('Resource-name prefix for hyphenated names (e.g. artexlab). From config.')
param namePrefix string

@description('Globally-unique name of the main (honeytoken) Key Vault. From config.')
param kvMainName string
@description('Globally-unique name of the app Key Vault. From config.')
param kvSafeName string
@description('Globally-unique name of the app storage account (3-24 lowercase alnum). From config.')
param saSafeName string
@description('Globally-unique name of the data storage account (3-24 lowercase alnum). From config.')
param saVulnName string
@description('Globally-unique name of the App Service site (*.azurewebsites.net). From config.')
param safeSiteName string

@description('Resource tags. From config — kept production-neutral so nothing reads as a lab.')
param resourceTags object

// ---- Sizing (the environment's cost profile — from config) --------------------------------
@description('VM size for the domain controller.')
param vmSizeDc string
@description('VM size for Windows member servers (iis01, iis02, workstation).')
param vmSizeWindows string
@description('VM size for Linux hosts (lnx01, honeypot).')
param vmSizeLinux string
@description('OS disk SKU for member/Linux VMs (Standard_LRS | StandardSSD_LRS | Premium_LRS).')
param osDiskType string
@description('OS disk SKU for the domain controller.')
param dcOsDiskType string
@description('Azure Hybrid Benefit for Windows Server VMs. From config.')
param windowsLicenseType string = ''

@description('App Service plan SKU name for the safe web app (F1 | B1 | ...). F1 (Free) has 0 quota in some subscriptions.')
param appServiceSkuName string = 'F1'
@description('App Service plan SKU tier (Free | Basic | Standard). Must match appServiceSkuName.')
param appServiceSkuTier string = 'Free'

// ---- Realism persona -----------------------------------------------------------------
@description('Fictional company persona the range presents as, to look like a real environment.')
param companyName string = 'Harbourlight'

@description('Active Directory domain FQDN (self-contained, lab-only).')
param domainFqdn string = 'corp.harbourlight.local'

@description('Active Directory NetBIOS name.')
param domainNetbios string = 'HARBOURLIGHT'

// ---- Feature toggles -----------------------------------------------------------------
@description('Deploy the Active Directory domain (DC, workstation, domain-join, MDI).')
param deployActiveDirectory bool = true

@description('Deploy the isolated honeypot subnet + decoy services.')
param deployHoneypots bool = true

@description('Deploy the patched/hardened control IIS box (iis02).')
param deployPatchedWebBox bool = true

@description('Deploy the safe App Service web app. Turn OFF where the subscription has no App Service quota.')
param deployWebApp bool = true

@description('Grant the vulnerable IIS VM identity read access to the honeytoken KV secret and the vuln storage (policy-compliant over-privilege).')
param grantIisDataAccess bool = true

@description('Pin the subscription Defender for Cloud plans. Turn OFF on shared subscriptions where the lab must not alter sub-wide Defender config (it just relies on the plans already enabled).')
param manageDefenderPlans bool = true

@description('Deploy daily auto-shutdown schedules on the codified VMs. False = always-on (no shutdown resources).')
param enableAutoShutdown bool = true

// ---- Admin accounts (every account has its own unique secret) -------------------------
// Supplied at deploy time from .secrets/<env>.creds.json via scripts/_env.ps1; never committed.
// No two hosts share a password, so SYSTEM on one box never yields an admin hash for another.
@description('Built-in admin username for new Windows VMs. On the DC it becomes the domain RID-500 Domain Admin.')
param vmAdminUsername string = 'rangeadmin'

@description('Domain Admin password: the DC built-in admin, which becomes the domain RID-500 account on promotion. Also the domain-join credential. Unique.')
@secure()
param domainAdminPassword string

@description('Directory Services Restore Mode (DSRM) password for the DC. Unique.')
@secure()
param dsrmPassword string

@description('Password for adm-iis, the dedicated Tier 1 IIS administrator (member of IIS-Admins). Unique.')
@secure()
param iisAdminPassword string

@description('Local admin password for iis01. Applied when the VM is created; the existing VM keeps its rotated value (osProfile is immutable).')
@secure()
param iis01AdminPassword string

@description('Local admin password for lnx01. Applied when the VM is created; the existing VM keeps its rotated value.')
@secure()
param lnx01AdminPassword string

@description('Local admin password for the workstation (ws01). Unique; never the Domain Admin password.')
@secure()
param ws01AdminPassword string

@description('Local admin password for the patched web box (iis02). Unique.')
@secure()
param iis02AdminPassword string

@description('Local admin password for the honeypot (hpot01). Unique.')
@secure()
param hpot01AdminPassword string

// ---- Access / identity ---------------------------------------------------------------
@description('Entra tenant ID of the lab subscription. Supplied by the environment config file.')
param tenantId string

@description('Tester/admin source IPs (CIDR) allowed to reach the web tier. Supplied by the environment config file; empty = none.')
param webTesterIps array = []

@description('Management IPs (bare) allowed through the KV/storage firewalls. Supplied by the environment config file; empty = none.')
param mgmtIps array = []

@description('Optional Defender for Cloud security contact email. Leave empty to skip.')
param securityContactEmail string = ''

// ---- Domain / loot credentials (intentional lab values, discoverable by design — NOT secrets).
// These exist to be found and used *inside the lab domain only*; none grants access to
// Azure, Entra or anything external. svc-sql is deliberately crackable (kerberoasting target).
@description('svc-sql password — a crackable kerberoasting target, planted into AD. Lab value supplied by the param file.')
@secure()
param svcSqlPassword string

@description('svc-web password — leaked by the iis01 web.config and the SYSVOL logon script. Lab value supplied by the param file.')
@secure()
param svcWebPassword string

@description('Standard domain user password (j.hartley, l.bauer, etc.). Lab value supplied by the param file.')
@secure()
param domainUserPassword string

@description('Static private IP for the DC (becomes the domain DNS server for the range).')
param dcPrivateIp string = '10.60.3.4'

@description('MDI v2.x sensor access key. Empty = skip the sensor install (create the Identity workspace first).')
@secure()
param mdiAccessKey string = ''

@description('MDI sensor package download URL (short-lived). Empty = the package is already extracted on the DC.')
@secure()
param mdiPackageUri string = ''

// ---- Standard tags -------------------------------------------------------------------
var tags = resourceTags

@description('Resource group that holds the Sentinel workspace (for analytic-rule deployment). Supplied by the environment config file.')
param sentinelResourceGroup string

@description('Name of the Sentinel / Log Analytics workspace. Supplied by the environment config file.')
param sentinelWorkspaceName string

// --------------------------------------------------------------------------------------
resource labRg 'Microsoft.Resources/resourceGroups@2024-11-01' existing = {
  name: labResourceGroup
}

resource sentinelRg 'Microsoft.Resources/resourceGroups@2024-11-01' existing = {
  name: sentinelResourceGroup
}

// ---- Networking (existing + new range subnets/peering) -------------------------------
module networkCore 'modules/network/network-core.bicep' = {
  scope: labRg
  name: 'network-core'
  params: {
    namePrefix: namePrefix
    location: location
    tags: tags
    webTesterIps: webTesterIps
    deployRangeExtensions: true
    // Point iis01's NIC at the DC so it can domain-join (only once AD is deployed).
    iisDnsServers: deployActiveDirectory ? [dcPrivateIp] : []
  }
}

// ---- Data tier (Key Vaults + storage) ------------------------------------------------
module data 'modules/data/data.bicep' = {
  scope: labRg
  name: 'data'
  params: {
    kvMainName: kvMainName
    kvSafeName: kvSafeName
    saSafeName: saSafeName
    saVulnName: saVulnName
    location: location
    tags: tags
    tenantId: tenantId
    mgmtIps: mgmtIps
  }
}

// ---- Private link (DNS zones + KV/blob private endpoints) -----------------------------
module privateLink 'modules/network/network-privatelink.bicep' = {
  scope: labRg
  name: 'network-privatelink'
  params: {
    namePrefix: namePrefix
    location: location
    tags: tags
    vnetMainId: networkCore.outputs.vnetMainId
    snetWebId: networkCore.outputs.snetWebId
    kvMainId: data.outputs.kvMainId
    saVulnId: data.outputs.saVulnId
  }
}

// ---- Existing compute (IIS + Linux VMs, AMA, run-commands, schedules) ----------------
module compute 'modules/compute/compute-existing.bicep' = {
  scope: labRg
  name: 'compute-existing'
  params: {
    windowsLicenseType: windowsLicenseType
    enableAutoShutdown: enableAutoShutdown
    vmSizeWindows: vmSizeWindows
    vmSizeLinux: vmSizeLinux
    osDiskType: osDiskType
    namePrefix: namePrefix
    location: location
    tags: tags
    nicIis01Id: networkCore.outputs.nicIis01Id
    nicLnx01Id: networkCore.outputs.nicLnx01Id
    iis01AdminPassword: iis01AdminPassword
    lnx01AdminPassword: lnx01AdminPassword
  }
}

// ---- Existing web tier (App Service plan + safe app) ---------------------------------
module web 'modules/web/web-existing.bicep' = if (deployWebApp) {
  scope: labRg
  name: 'web-existing'
  params: {
    location: location
    namePrefix: namePrefix
    safeSiteName: safeSiteName
    tags: tags
    webTesterIps: webTesterIps
    appServiceSkuName: appServiceSkuName
    appServiceSkuTier: appServiceSkuTier
  }
}

// ---- Monitoring (DCRs + VM associations → Sentinel) ----------------------------------
module monitoring 'modules/monitoring/dcr-existing.bicep' = {
  scope: labRg
  name: 'monitoring-dcr'
  params: {
    namePrefix: namePrefix
    tags: tags
    workspaceResourceId: sentinelWorkspaceResourceId
    dcrLocation: location
  }
  dependsOn: [compute]
}

// ---- Defender for Cloud (subscription-scoped: plans + security contact) --------------
// Named with the environment prefix so this nested deployment never collides with the
// 'DEFENDER' subscription deployment Azure auto-creates (pinned to the sub's home region)
// once Defender for Cloud's MDE integration is enabled — that clash is location-immutable.
module defender 'modules/security/defender.bicep' = {
  name: '${namePrefix}-defender'
  params: {
    managePlans: manageDefenderPlans
    securityContactEmail: securityContactEmail
  }
}

// ---- Defender continuous export to the workspace (RG-scoped) --------------------------
module defenderExport 'modules/security/defender-export.bicep' = {
  scope: labRg
  name: 'defender-export'
  params: {
    namePrefix: namePrefix
    workspaceResourceId: sentinelWorkspaceResourceId
    location: location
  }
  // Serialize the two Microsoft.Security operations to avoid a concurrent-update conflict.
  dependsOn: [defender]
}

// ---- Logging mechanism 1: catch-all DINE policy on the RG ----------------------------
module diagnosticsPolicy 'modules/policy/diagnostics-initiative.bicep' = {
  scope: labRg
  name: 'diagnostics-policy'
  params: {
    namePrefix: namePrefix
    location: location
    workspaceResourceId: sentinelWorkspaceResourceId
  }
}

// ---- Logging mechanism 2: explicit diagnostics on key resources ----------------------
module diagnosticsExplicit 'modules/monitoring/diagnostics-explicit.bicep' = {
  scope: labRg
  name: 'diagnostics-explicit'
  params: {
    kvMainName: kvMainName
    kvSafeName: kvSafeName
    saSafeName: saSafeName
    saVulnName: saVulnName
    safeSiteName: safeSiteName
    workspaceResourceId: sentinelWorkspaceResourceId
    deployWebApp: deployWebApp
  }
  dependsOn: [data, web]
}

// ---- Active Directory: domain controller (promote + seed + optional MDI) -------------
module domainController 'modules/identity/domain-controller.bicep' = if (deployActiveDirectory) {
  scope: labRg
  name: 'domain-controller'
  params: {
    windowsLicenseType: windowsLicenseType
    vmSize: vmSizeDc
    osDiskType: dcOsDiskType
    namePrefix: namePrefix
    location: location
    tags: tags
    snetIdentityId: networkCore.outputs.snetIdentityId
    adminUsername: vmAdminUsername
    adminPassword: domainAdminPassword
    dsrmPassword: dsrmPassword
    iisAdminPassword: iisAdminPassword
    domainFqdn: domainFqdn
    domainNetbios: domainNetbios
    companyName: companyName
    svcSqlPassword: svcSqlPassword
    svcWebPassword: svcWebPassword
    domainUserPassword: domainUserPassword
    dcPrivateIp: dcPrivateIp
    mdiAccessKey: mdiAccessKey
    mdiPackageUri: mdiPackageUri
  }
}

// ---- Active Directory: foothold workstation (domain-joined, planted creds) ------------
module workstation 'modules/compute/workstation.bicep' = if (deployActiveDirectory) {
  scope: labRg
  name: 'workstation'
  params: {
    vmSize: vmSizeWindows
    osDiskType: osDiskType
    namePrefix: namePrefix
    location: location
    tags: tags
    snetClientsId: networkCore.outputs.snetClientsId
    dcPrivateIp: dcPrivateIp
    adminUsername: vmAdminUsername
    adminPassword: ws01AdminPassword
    joinUsername: vmAdminUsername
    joinPassword: domainAdminPassword
    domainFqdn: domainFqdn
    domainNetbios: domainNetbios
    companyName: companyName
    domainUserPassword: domainUserPassword
  }
  dependsOn: [domainController]
}

// ---- Patched / hardened control web box (iis02) --------------------------------------
module iisPatched 'modules/compute/iis-patched.bicep' = if (deployPatchedWebBox) {
  scope: labRg
  name: 'iis-patched'
  params: {
    windowsLicenseType: windowsLicenseType
    vmSize: vmSizeWindows
    osDiskType: osDiskType
    namePrefix: namePrefix
    location: location
    tags: tags
    snetClientsId: networkCore.outputs.snetClientsId
    dcPrivateIp: dcPrivateIp
    adminUsername: vmAdminUsername
    adminPassword: iis02AdminPassword
    joinUsername: vmAdminUsername
    joinPassword: domainAdminPassword
    domainFqdn: domainFqdn
    domainNetbios: domainNetbios
    joinDomain: deployActiveDirectory
    companyName: companyName
  }
  dependsOn: [domainController]
}

// ---- Domain-join the existing vulnerable IIS box -------------------------------------
module domainJoinIis01 'modules/identity/domain-join-iis01.bicep' = if (deployActiveDirectory) {
  scope: labRg
  name: 'domain-join-iis01'
  params: {
    namePrefix: namePrefix
    location: location
    domainFqdn: domainFqdn
    domainNetbios: domainNetbios
    joinUsername: vmAdminUsername
    joinPassword: domainAdminPassword
  }
  dependsOn: [compute, domainController]
}

// ---- Planted loot: KV honeytoken + iis01 foothold credential + realistic landing -----
module loot 'modules/loot/loot.bicep' = {
  scope: labRg
  name: 'loot'
  params: {
    namePrefix: namePrefix
    tags: tags
    location: location
    kvMainName: data.outputs.kvMainName
    domainFqdn: domainFqdn
    domainNetbios: domainNetbios
    companyName: companyName
    svcWebPassword: svcWebPassword
  }
  dependsOn: [compute]
}

// ---- Over-privileged IIS identity (policy-compliant weakness) -------------------------
// Grants the command-injectable IIS VM's system-assigned identity read access to the
// honeytoken KV secret and the vuln storage, scoped to those resources. See
// modules/security/iis-identity-rbac.bicep and docs.
module iisIdentityRbac 'modules/security/iis-identity-rbac.bicep' = if (grantIisDataAccess) {
  scope: labRg
  name: 'iis-identity-rbac'
  params: {
    iisPrincipalId: compute.outputs.iisPrincipalId
    kvMainName: data.outputs.kvMainName
    saVulnName: data.outputs.saVulnName
  }
  dependsOn: [loot]
}

// ---- Identity/endpoint security-events DCR (kerberoast/AS-REP data → Sentinel) --------
module dcrIdentity 'modules/monitoring/dcr-identity.bicep' = if (deployActiveDirectory) {
  scope: labRg
  name: 'monitoring-dcr-identity'
  params: {
    namePrefix: namePrefix
    tags: tags
    workspaceResourceId: sentinelWorkspaceResourceId
    location: location
    vmNames: deployPatchedWebBox
      ? ['${namePrefix}-dc01', '${namePrefix}-ws01', '${namePrefix}-iis02']
      : ['${namePrefix}-dc01', '${namePrefix}-ws01']
  }
  dependsOn: [domainController, workstation, iisPatched]
}

// ---- Honeypot: isolated decoy backup server (internet-exposed, cannot pivot) ---------
module honeypot 'modules/compute/honeypot.bicep' = if (deployHoneypots) {
  scope: labRg
  name: 'honeypot'
  params: {
    vmSize: vmSizeLinux
    osDiskType: osDiskType
    namePrefix: namePrefix
    location: location
    tags: tags
    snetHoneypotId: networkCore.outputs.snetHoneypotId
    pipHoneypotId: networkCore.outputs.pipHoneypotId
    adminUsername: vmAdminUsername
    adminPassword: hpot01AdminPassword
    companyName: companyName
    domainFqdn: domainFqdn
    domainNetbios: domainNetbios
  }
}

// ---- Honeypot telemetry DCR (syslog → Sentinel) --------------------------------------
module dcrHoneypot 'modules/monitoring/dcr-honeypot.bicep' = if (deployHoneypots) {
  scope: labRg
  name: 'monitoring-dcr-honeypot'
  params: {
    namePrefix: namePrefix
    tags: tags
    workspaceResourceId: sentinelWorkspaceResourceId
    location: location
    hpotVmName: '${namePrefix}-hpot01'
  }
  dependsOn: [honeypot]
}

// ---- Sentinel analytic rules (alert-only, createIncident) — in the Sentinel workspace RG --
module sentinelRules 'modules/sentinel/analytics-rules.bicep' = {
  scope: sentinelRg
  name: 'sentinel-analytics-rules'
  params: {
    workspaceName: sentinelWorkspaceName
    // hostScopePrefix defaults to '' -> rules are GENERIC (detect ARTEX on any host).
    // This IS the range, so also deploy the rules that watch its own planted decoys.
    includeLabDecoyRules: true
  }
}

// Defender XDR custom detection rules are not ARM/Bicep resources — they deploy via the
// Microsoft Graph security API. See detections/deploy-detections.ps1 and docs/detections.md.

output labResourceGroupId string = labRg.id
output sentinelWorkspaceId string = sentinelWorkspaceResourceId
