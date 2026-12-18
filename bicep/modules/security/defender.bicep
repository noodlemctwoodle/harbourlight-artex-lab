// =====================================================================================
// Microsoft Defender for Cloud — subscription-scoped.
//
// Pins the Defender plans as code (authored to match the live Standard state so what-if
// is a no-op), and continuously exports Defender alerts + assessments to the Sentinel
// workspace so every finding is logged there. Security contact is optional (no PII in repo).
// =====================================================================================

targetScope = 'subscription'

@description('Pin the Defender for Cloud plans (match current Standard state).')
param managePlans bool = true

@description('Optional security contact email for Defender alerts. Leave empty to skip.')
param securityContactEmail string = ''

// Current Standard plans (name → sub-plan). Free plans are left untouched.
var defenderPlans = [
  { name: 'VirtualMachines', subPlan: 'P2' }
  { name: 'StorageAccounts', subPlan: 'DefenderForStorageV2' }
  { name: 'KeyVaults', subPlan: 'PerKeyVault' }
  { name: 'Arm', subPlan: 'PerSubscription' }
  { name: 'Api', subPlan: 'P1' }
  { name: 'AppServices', subPlan: '' }
  { name: 'SqlServers', subPlan: '' }
  { name: 'SqlServerVirtualMachines', subPlan: '' }
  { name: 'OpenSourceRelationalDatabases', subPlan: '' }
  { name: 'CosmosDbs', subPlan: '' }
  { name: 'Containers', subPlan: '' }
  { name: 'CloudPosture', subPlan: '' }
  { name: 'AI', subPlan: '' }
]

// Pricing plans are a subscription-wide singleton surface: Azure rejects concurrent PUTs
// with "Another update operation is in progress". @batchSize(1) serialises the loop so the
// plans are set one at a time instead of in parallel.
@batchSize(1)
resource pricings 'Microsoft.Security/pricings@2024-01-01' = [for plan in defenderPlans: if (managePlans) {
  name: plan.name
  properties: union(
    { pricingTier: 'Standard' },
    empty(plan.subPlan) ? {} : { subPlan: plan.subPlan }
  )
}]

// Note: continuous export of alerts/assessments to the workspace is a resource-group-scoped
// resource (Microsoft.Security/automations) and lives in defender-export.bicep.

resource securityContact 'Microsoft.Security/securityContacts@2023-12-01-preview' = if (!empty(securityContactEmail)) {
  name: 'default'
  properties: {
    emails: securityContactEmail
    notificationsByRole: {
      state: 'On'
      roles: ['Owner']
    }
    notificationsSources: [
      {
        sourceType: 'Alert'
        minimalSeverity: 'Medium'
      }
    ]
  }
}
