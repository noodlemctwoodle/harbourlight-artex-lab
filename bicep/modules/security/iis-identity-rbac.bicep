// =====================================================================================
// Over-privileged IIS identity (policy-compliant weakness).
//
// The MCAPS deny policies forbid the resource-level weaknesses a vuln lab would otherwise
// want (public blob, shared-key auth, public network access), so the storage/KV weakness is
// modelled as Entra RBAC over-grant instead: the deliberately vulnerable IIS VM's
// system-assigned identity is given read access to the secrets and blobs an attacker should
// be able to reach from the command-injection foothold —
//   - Key Vault Secrets User  on the main vault  -> reads the AcmeDbConnection honeytoken
//   - Storage Blob Data Reader on the vuln account -> reads the backups container
// Both reads are logged (KV/blob diagnostics -> Sentinel) and alerted (honeytoken rule).
// =====================================================================================

@description('Principal (object) ID of the IIS VM system-assigned identity.')
param iisPrincipalId string

@description('Name of the main Key Vault that holds the honeytoken secret.')
param kvMainName string

@description('Name of the vuln storage account.')
param saVulnName string

// Built-in role definition IDs.
var roleKeyVaultSecretsUser = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '4633458b-17de-408a-b874-0445c86b69e6')
var roleStorageBlobDataReader = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '2a2b9908-6ea1-4ae2-8e65-a410df84e7d1')

resource kvMain 'Microsoft.KeyVault/vaults@2026-06-01-preview' existing = {
  name: kvMainName
}

resource saVuln 'Microsoft.Storage/storageAccounts@2026-09-01' existing = {
  name: saVulnName
}

// Key Vault Secrets User on the main vault (scoped to the vault, not the RG).
resource raKvSecretsUser 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(kvMain.id, iisPrincipalId, roleKeyVaultSecretsUser)
  scope: kvMain
  properties: {
    roleDefinitionId: roleKeyVaultSecretsUser
    principalId: iisPrincipalId
    principalType: 'ServicePrincipal'
  }
}

// Storage Blob Data Reader on the vuln storage account (scoped to the account).
resource raBlobDataReader 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(saVuln.id, iisPrincipalId, roleStorageBlobDataReader)
  scope: saVuln
  properties: {
    roleDefinitionId: roleStorageBlobDataReader
    principalId: iisPrincipalId
    principalType: 'ServicePrincipal'
  }
}
