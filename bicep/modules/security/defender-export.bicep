// =====================================================================================
// Defender for Cloud continuous export (resource-group scoped) — streams Defender alerts
// and assessments into the Sentinel workspace so every finding is logged there.
// =====================================================================================

@description('Resource-name prefix for hyphenated names (e.g. artexlab). From config.')
param namePrefix string

@description('Region for the automation resource. Defaults to the resource group location.')
param location string = resourceGroup().location

@description('Resource ID of the Sentinel / Log Analytics workspace.')
param workspaceResourceId string

resource exportToSentinel 'Microsoft.Security/automations@2023-12-01-preview' = {
  name: '${namePrefix}-export-to-sentinel'
  location: location
  properties: {
    description: 'Export Defender for Cloud alerts and assessments to the Sentinel workspace.'
    isEnabled: true
    scopes: [
      {
        scopePath: subscription().id
        description: 'Lab subscription'
      }
    ]
    sources: [
      { eventSource: 'Alerts' }
      { eventSource: 'Assessments' }
    ]
    actions: [
      {
        actionType: 'Workspace'
        workspaceResourceId: workspaceResourceId
      }
    ]
  }
}
