// =====================================================================================
// Data collection rule for the Windows identity/endpoint hosts (DC, workstation, patched
// IIS). Collects the Security events that expose AD attacks — Kerberos TGT/TGS (4768/4769),
// pre-auth failures (4771), NTLM (4776), logons (4624/4625), privilege use (4672), account
// and group changes (4720/4728/4732/4756), DS access (4662, DCSync), new services (7045) —
// and streams them to the Sentinel workspace. Associations attach it to each host.
// =====================================================================================

@description('Resource-name prefix for hyphenated names (e.g. artexlab). From config.')
param namePrefix string

@description('Region of the DCR. Defaults to the resource group location; the caller passes the deployment region.')
param location string = resourceGroup().location

@description('Standard resource tags.')
param tags object

@description('Sentinel / Log Analytics workspace resource ID.')
param workspaceResourceId string

@description('Names of the Windows VMs to associate with this DCR.')
param vmNames array

var dcrName = '${namePrefix}-dcr-identity'

resource dcr 'Microsoft.Insights/dataCollectionRules@2023-03-11' = {
  name: dcrName
  location: location
  tags: tags
  kind: 'Windows'
  properties: {
    dataSources: {
      windowsEventLogs: [
        {
          name: 'securityEvents'
          streams: ['Microsoft-SecurityEvent']
          xPathQueries: [
            'Security!*[System[(EventID=4624 or EventID=4625 or EventID=4634 or EventID=4648)]]'
            'Security!*[System[(EventID=4662 or EventID=4672 or EventID=4720 or EventID=4726)]]'
            'Security!*[System[(EventID=4728 or EventID=4732 or EventID=4735 or EventID=4756)]]'
            'Security!*[System[(EventID=4768 or EventID=4769 or EventID=4771 or EventID=4776)]]'
            'Security!*[System[(EventID=4738 or EventID=5136 or EventID=5137 or EventID=5141)]]'
            'System!*[System[(EventID=7045)]]'
          ]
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
        streams: ['Microsoft-SecurityEvent']
        destinations: ['sentinel']
      }
    ]
  }
}

resource targetVms 'Microsoft.Compute/virtualMachines@2026-04-01' existing = [
  for name in vmNames: {
    name: name
  }
]

@batchSize(1)
resource assoc 'Microsoft.Insights/dataCollectionRuleAssociations@2023-03-11' = [
  for (name, i) in vmNames: {
    name: '${namePrefix}-dcra-identity-${name}'
    scope: targetVms[i]
    properties: {
      dataCollectionRuleId: dcr.id
      description: 'Identity/endpoint security events → Sentinel'
    }
  }
]

output dcrId string = dcr.id
