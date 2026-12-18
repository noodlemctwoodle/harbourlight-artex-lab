// =====================================================================================
// Catch-all logging policy — assigns the built-in initiative "Enable allLogs category
// group resource logging for supported resources to Log Analytics" to the resource group
// so every current and future supported resource automatically gets a diagnostic setting
// pointed at the Sentinel workspace (DeployIfNotExists).
//
// The assignment's managed identity is granted Monitoring Contributor + Log Analytics
// Contributor so the DINE remediation can create the diagnostic settings.
// =====================================================================================

@description('Resource-name prefix for hyphenated names (e.g. artexlab). From config.')
param namePrefix string

@description('Region for the policy assignment managed identity.')
param location string

@description('Resource ID of the Sentinel / Log Analytics workspace.')
param workspaceResourceId string

var initiativeId = tenantResourceId('Microsoft.Authorization/policySetDefinitions', '0884adba-2312-4468-abeb-5422caed1038')

// Built-in role definition IDs.
var roleMonitoringContributor = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '749f88d5-cbae-40b8-bcfc-e573ddc772fa')
var roleLogAnalyticsContributor = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '92aaf0da-9dab-42b6-94a3-d43ce8d16293')

resource assignment 'Microsoft.Authorization/policyAssignments@2024-04-01' = {
  name: '${namePrefix}-diag-alllogs'
  location: location
  identity: {
    type: 'SystemAssigned'
  }
  properties: {
    displayName: 'ARTEX lab: resource logging to Sentinel (allLogs)'
    description: 'Deploys diagnostic settings (allLogs) to the Sentinel workspace for supported resources in rg-artex-lab.'
    policyDefinitionId: initiativeId
    parameters: {
      logAnalytics: {
        value: workspaceResourceId
      }
    }
  }
}

resource raMonitoring 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(resourceGroup().id, '${namePrefix}-diag-alllogs', roleMonitoringContributor)
  properties: {
    roleDefinitionId: roleMonitoringContributor
    principalId: assignment.identity.principalId
    principalType: 'ServicePrincipal'
  }
}

resource raLogAnalytics 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(resourceGroup().id, '${namePrefix}-diag-alllogs', roleLogAnalyticsContributor)
  properties: {
    roleDefinitionId: roleLogAnalyticsContributor
    principalId: assignment.identity.principalId
    principalType: 'ServicePrincipal'
  }
}
