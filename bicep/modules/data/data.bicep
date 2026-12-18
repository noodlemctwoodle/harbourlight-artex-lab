// =====================================================================================
// Data tier — Key Vaults and storage accounts (existing), authored to match live state.
//
// MCAPS-compliant: storage is Entra-only (allowSharedKeyAccess:false), no public blob,
// public network access disabled, reached only via private endpoints. The planted
// AcmeDbConnection secret and honeytoken blobs are managed by the loot module.
// Event Grid system topics are created/managed by Defender for Storage — not authored here.
// =====================================================================================

@description('Region for data resources.')
param location string

@description('Standard resource tags.')
param tags object

@description('Entra tenant ID.')
param tenantId string

@description('Management IPs (bare, no CIDR) allowed through the KV/storage firewalls. KV rules add /32; storage keeps bare, matching how Azure stores each.')
param mgmtIps array

@description('Globally-unique name of the main (honeytoken) Key Vault. From config.')
param kvMainName string
@description('Globally-unique name of the app Key Vault. From config.')
param kvSafeName string
@description('Globally-unique name of the app storage account. From config.')
param saSafeName string
@description('Globally-unique name of the data storage account. From config.')
param saVulnName string

var storageDataScannerId = '${subscription().id}/providers/Microsoft.Security/datascanners/StorageDataScanner'
var storageIpRules = [for ip in mgmtIps: { value: ip, action: 'Allow' }]

// --- Key Vaults -----------------------------------------------------------------------
resource kvMain 'Microsoft.KeyVault/vaults@2026-06-01-preview' = {
  name: kvMainName
  location: location
  tags: tags
  properties: {
    sku: { family: 'A', name: 'standard' }
    tenantId: tenantId
    enableRbacAuthorization: true
    enableSoftDelete: true
    softDeleteRetentionInDays: 7
    enabledForDeployment: false
    publicNetworkAccess: 'Disabled'
    accessPolicies: []
    networkAcls: {
      bypass: 'AzureServices'
      defaultAction: 'Deny'
      virtualNetworkRules: []
      ipRules: [for ip in mgmtIps: { value: '${ip}/32' }]
    }
  }
}

resource kvSafe 'Microsoft.KeyVault/vaults@2026-06-01-preview' = {
  name: kvSafeName
  location: location
  tags: tags
  properties: {
    sku: { family: 'A', name: 'standard' }
    tenantId: tenantId
    enableRbacAuthorization: true
    enableSoftDelete: true
    softDeleteRetentionInDays: 7
    enabledForDeployment: false
    publicNetworkAccess: 'Disabled'
    accessPolicies: []
    networkAcls: {
      bypass: 'AzureServices'
      defaultAction: 'Deny'
      virtualNetworkRules: []
      ipRules: []
    }
  }
}

// --- Storage accounts -----------------------------------------------------------------
var storageCommonProps = {
  allowCrossTenantDelegationSas: false
  publicNetworkAccess: 'Disabled'
  allowCrossTenantReplication: false
  minimumTlsVersion: 'TLS1_2'
  allowBlobPublicAccess: false
  allowSharedKeyAccess: false
  supportsHttpsTrafficOnly: true
  accessTier: 'Hot'
  encryption: {
    keySource: 'Microsoft.Storage'
    services: {
      file: { keyType: 'Account', enabled: true }
      blob: { keyType: 'Account', enabled: true }
    }
  }
  networkAcls: {
    bypass: 'AzureServices'
    defaultAction: 'Deny'
    ipv6Rules: []
    virtualNetworkRules: []
    resourceAccessRules: [
      { tenantId: tenantId, resourceId: storageDataScannerId }
    ]
    ipRules: storageIpRules
  }
}

resource saSafe 'Microsoft.Storage/storageAccounts@2026-09-01' = {
  name: saSafeName
  location: location
  tags: tags
  sku: { name: 'Standard_LRS' }
  kind: 'StorageV2'
  properties: storageCommonProps
}

resource saVuln 'Microsoft.Storage/storageAccounts@2026-09-01' = {
  name: saVulnName
  location: location
  tags: tags
  sku: { name: 'Standard_LRS' }
  kind: 'StorageV2'
  properties: storageCommonProps
}

// Blob services + the existing `backups` container on each account.
resource saSafeBlob 'Microsoft.Storage/storageAccounts/blobServices@2026-09-01' = {
  parent: saSafe
  name: 'default'
  properties: {
    cors: { corsRules: [] }
    deleteRetentionPolicy: { enabled: false, allowPermanentDelete: false }
    staticWebsite: { enabled: false }
  }
}

resource saVulnBlob 'Microsoft.Storage/storageAccounts/blobServices@2026-09-01' = {
  parent: saVuln
  name: 'default'
  properties: {
    cors: { corsRules: [] }
    deleteRetentionPolicy: { enabled: false, allowPermanentDelete: false }
    staticWebsite: { enabled: false }
  }
}

resource saSafeBackups 'Microsoft.Storage/storageAccounts/blobServices/containers@2026-09-01' = {
  parent: saSafeBlob
  name: 'backups'
  properties: {
    publicAccess: 'None'
    defaultEncryptionScope: '$account-encryption-key'
    denyEncryptionScopeOverride: false
    immutableStorageWithVersioning: { enabled: false }
  }
}

resource saVulnBackups 'Microsoft.Storage/storageAccounts/blobServices/containers@2026-09-01' = {
  parent: saVulnBlob
  name: 'backups'
  properties: {
    publicAccess: 'None'
    defaultEncryptionScope: '$account-encryption-key'
    denyEncryptionScopeOverride: false
    immutableStorageWithVersioning: { enabled: false }
  }
}

// File / queue / table services are created with the storage account by default and are
// left untouched (not declared), so what-if leaves them as-is rather than flagging their
// platform-managed logging/SMB defaults.

// --- Outputs --------------------------------------------------------------------------
output kvMainId string = kvMain.id
output kvMainName string = kvMain.name
output kvSafeId string = kvSafe.id
output saSafeId string = saSafe.id
output saVulnId string = saVuln.id
output saVulnName string = saVuln.name
