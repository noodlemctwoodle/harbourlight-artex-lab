using '../main.bicep'

// =====================================================================================
// EXAMPLE config (committed). Copy this to lab.bicepparam (gitignored) and fill in your
// own tenant, subscription, workspace and names, then:  pwsh scripts/deploy.ps1
//
// Everything here is a generic placeholder — no real tenant values. The template itself
// (main.bicep + modules) is fully config-driven; all site-specific values live here.
// Persona "Harbourlight" is fictional; rename it to whatever you like.
// =====================================================================================

// ---- Placement -----------------------------------------------------------------------
param labResourceGroup = 'HBL-UKS-LAB-RG'        // resource group for the lab (created if absent)
param location = 'uksouth'                       // any Azure region
param tenantId = '00000000-0000-0000-0000-000000000000'

// ---- Logging target ------------------------------------------------------------------
// An existing Log Analytics / Microsoft Sentinel workspace that all telemetry streams to.
param sentinelWorkspaceResourceId = '/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/HBL-UKS-SIEM-RG/providers/Microsoft.OperationalInsights/workspaces/HBL-UKS-SIEM-LAW'
param sentinelResourceGroup = 'HBL-UKS-SIEM-RG'
param sentinelWorkspaceName = 'HBL-UKS-SIEM-LAW'

// ---- Naming --------------------------------------------------------------------------
// namePrefix drives hostnames (e.g. cl-dc01, cl-iis01). The KV/SA/site names must be
// GLOBALLY unique: KV 3-24 alnum+hyphen, storage 3-24 lowercase alnum, site *.azurewebsites.net.
param namePrefix = 'cl'
param kvMainName = 'cl-kv-0000-01'
param kvSafeName = 'cl-kv-0000-02'
param saSafeName = 'clweb0000'
param saVulnName = 'cldata0000'
param safeSiteName = 'cl-portal-0000'

// ---- Tags — production-neutral (no lab markers) --------------------------------------
param resourceTags = {
  Environment: 'Corp'
  ManagedBy: 'IaC'
}

// ---- Sizing — low-spec so the range can run 24/7 cheaply. DC needs ~4 GB for AD DS. ---
param vmSizeDc = 'Standard_B2s'
param vmSizeWindows = 'Standard_B1ms'
param vmSizeLinux = 'Standard_B1s'
param osDiskType = 'StandardSSD_LRS'
param dcOsDiskType = 'StandardSSD_LRS'
// '' = pay-as-you-go Windows. Set 'Windows_Server' only if you have Azure Hybrid Benefit licensing.
param windowsLicenseType = ''

// ---- Realism persona (fictional) -----------------------------------------------------
param companyName = 'Harbourlight'
param domainFqdn = 'corp.harbourlight.local'
param domainNetbios = 'HARBOURLIGHT'

// ---- Scope toggles -------------------------------------------------------------------
param deployActiveDirectory = true    // DC + workstation + domain join
param deployHoneypots = false         // decoy honeypot VM (off = use Defender XDR Deception instead)
param deployPatchedWebBox = true      // hardened control web box (attacks should fail but still log)
param grantIisDataAccess = true       // over-privilege the web VM identity (part of the kill-chain)
param manageDefenderPlans = true      // false if the subscription's Defender plans are managed elsewhere
param enableAutoShutdown = true       // false = always-on (no daily shutdown schedules)

// ---- Access --------------------------------------------------------------------------
param vmAdminUsername = 'rangeadmin'
param webTesterIps = []               // e.g. ['203.0.113.10/32'] — source IPs allowed to the web tier
param mgmtIps = []                    // e.g. ['203.0.113.10']    — source IPs allowed to mgmt planes

// ---- Secrets -------------------------------------------------------------------------
// Leave as readEnvironmentVariable('...', ''); scripts/deploy.ps1 generates strong random
// values into .secrets/<env>.creds.json (gitignored). No weak defaults, nothing guessable.
param domainAdminPassword = readEnvironmentVariable('ARTEXLAB_DA_PASSWORD', '')
param dsrmPassword = readEnvironmentVariable('ARTEXLAB_DSRM_PASSWORD', '')
param iisAdminPassword = readEnvironmentVariable('ARTEXLAB_IISADMIN_PASSWORD', '')
param iis01AdminPassword = readEnvironmentVariable('ARTEXLAB_IIS01_ADMIN_PASSWORD', '')
param lnx01AdminPassword = readEnvironmentVariable('ARTEXLAB_LNX01_ADMIN_PASSWORD', '')
param ws01AdminPassword = readEnvironmentVariable('ARTEXLAB_WS01_ADMIN_PASSWORD', '')
param iis02AdminPassword = readEnvironmentVariable('ARTEXLAB_IIS02_ADMIN_PASSWORD', '')
param hpot01AdminPassword = readEnvironmentVariable('ARTEXLAB_HPOT01_ADMIN_PASSWORD', '')
param svcSqlPassword = readEnvironmentVariable('ARTEXLAB_SVCSQL_PASSWORD', '')
param svcWebPassword = readEnvironmentVariable('ARTEXLAB_SVCWEB_PASSWORD', '')
param domainUserPassword = readEnvironmentVariable('ARTEXLAB_USER_PASSWORD', '')
param mdiAccessKey = readEnvironmentVariable('ARTEXLAB_MDI_ACCESSKEY', '')
param mdiPackageUri = readEnvironmentVariable('ARTEXLAB_MDI_PACKAGE_URI', '')
