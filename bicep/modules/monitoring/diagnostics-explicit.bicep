// =====================================================================================
// Explicit diagnostic settings for the key existing resources (the second logging
// mechanism alongside the DINE policy). Key Vault audit logs and storage blob logs are
// required for the honeytoken detections (secret reads, blob reads), so they are wired
// explicitly here rather than relying only on the policy.
//
// Setting name 'to-sentinel' differs from the policy's name, so the two do not collide.
// =====================================================================================

@description('Resource ID of the Sentinel / Log Analytics workspace.')
param workspaceResourceId string

@description('Main (honeytoken) Key Vault name. From config.')
param kvMainName string
@description('App Key Vault name. From config.')
param kvSafeName string
@description('App storage account name. From config.')
param saSafeName string
@description('Data storage account name. From config.')
param saVulnName string
@description('App Service site name. From config.')
param safeSiteName string

@description('Whether the safe App Service was deployed (gates its diagnostic setting).')
param deployWebApp bool = true

var allLogs = [
  { categoryGroup: 'allLogs', enabled: true }
]
var allMetrics = [
  { category: 'AllMetrics', enabled: true }
]

// --- Key Vaults (audit logs → secret-read detection) ----------------------------------
resource kvMain 'Microsoft.KeyVault/vaults@2026-06-01-preview' existing = {
  name: kvMainName
}
resource kvSafe 'Microsoft.KeyVault/vaults@2026-06-01-preview' existing = {
  name: kvSafeName
}

resource kvMainDiag 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  name: 'to-sentinel'
  scope: kvMain
  properties: {
    workspaceId: workspaceResourceId
    logs: allLogs
    metrics: allMetrics
  }
}

resource kvSafeDiag 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  name: 'to-sentinel'
  scope: kvSafe
  properties: {
    workspaceId: workspaceResourceId
    logs: allLogs
    metrics: allMetrics
  }
}

// --- Storage blob services (StorageRead → blob honeytoken detection) ------------------
resource saSafe 'Microsoft.Storage/storageAccounts@2026-09-01' existing = {
  name: saSafeName
  resource blob 'blobServices' existing = { name: 'default' }
}
resource saVuln 'Microsoft.Storage/storageAccounts@2026-09-01' existing = {
  name: saVulnName
  resource blob 'blobServices' existing = { name: 'default' }
}

resource saSafeBlobDiag 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  name: 'to-sentinel'
  scope: saSafe::blob
  properties: {
    workspaceId: workspaceResourceId
    logs: allLogs
    metrics: [
      { category: 'Transaction', enabled: true }
    ]
  }
}

resource saVulnBlobDiag 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  name: 'to-sentinel'
  scope: saVuln::blob
  properties: {
    workspaceId: workspaceResourceId
    logs: allLogs
    metrics: [
      { category: 'Transaction', enabled: true }
    ]
  }
}

// --- App Service ----------------------------------------------------------------------
resource site 'Microsoft.Web/sites@2025-03-01' existing = {
  name: safeSiteName
}

resource siteDiag 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = if (deployWebApp) {
  name: 'to-sentinel'
  scope: site
  properties: {
    workspaceId: workspaceResourceId
    logs: allLogs
    metrics: allMetrics
  }
}
