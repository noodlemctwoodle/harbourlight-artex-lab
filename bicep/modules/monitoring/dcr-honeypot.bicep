// =====================================================================================
// Data collection rule for the honeypot. Collects the syslog facilities the decoys write
// to — authpriv (SSH auth attempts) and local0 (the fake web Backup Console) — plus auth
// and daemon, and streams them to the Sentinel workspace. Any event here is high-signal.
// =====================================================================================

@description('Resource-name prefix for hyphenated names (e.g. artexlab). From config.')
param namePrefix string

@description('Region of the DCR. Defaults to the resource group location; the caller passes the deployment region.')
param location string = resourceGroup().location

@description('Standard resource tags.')
param tags object

@description('Sentinel / Log Analytics workspace resource ID.')
param workspaceResourceId string

@description('Honeypot VM name to associate.')
param hpotVmName string

var dcrName = '${namePrefix}-dcr-honeypot'

resource dcr 'Microsoft.Insights/dataCollectionRules@2023-03-11' = {
  name: dcrName
  location: location
  tags: tags
  kind: 'Linux'
  properties: {
    dataSources: {
      syslog: [
        {
          name: 'honeypotSyslog'
          streams: ['Microsoft-Syslog']
          facilityNames: ['auth', 'authpriv', 'local0', 'daemon']
          logLevels: ['Info', 'Notice', 'Warning', 'Error', 'Critical', 'Alert', 'Emergency']
        }
      ]
    }
    destinations: {
      logAnalytics: [
        {
          name: 'sentinel'
          workspaceResourceId: workspaceResourceId
        }
      ]
    }
    dataFlows: [
      {
        streams: ['Microsoft-Syslog']
        destinations: ['sentinel']
      }
    ]
  }
}

resource targetVm 'Microsoft.Compute/virtualMachines@2026-04-01' existing = {
  name: hpotVmName
}

resource assoc 'Microsoft.Insights/dataCollectionRuleAssociations@2023-03-11' = {
  name: '${namePrefix}-dcra-honeypot'
  scope: targetVm
  properties: {
    dataCollectionRuleId: dcr.id
    description: 'Honeypot syslog → Sentinel'
  }
}

output dcrId string = dcr.id
