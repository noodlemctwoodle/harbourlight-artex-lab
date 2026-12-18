// =====================================================================================
// Existing Data Collection Rules + their VM associations. Authored to match live state.
// Both DCRs forward guest telemetry to the central Sentinel workspace.
// =====================================================================================

@description('Resource-name prefix for hyphenated names (e.g. artexlab). From config.')
param namePrefix string

@description('DCR region. Defaults to the resource group location; the caller passes the deployment region.')
param dcrLocation string = resourceGroup().location

@description('Standard resource tags.')
param tags object

@description('Resource ID of the Sentinel / Log Analytics workspace.')
param workspaceResourceId string

resource dcrIis 'Microsoft.Insights/dataCollectionRules@2024-03-11' = {
  name: '${namePrefix}-dcr-iis'
  location: dcrLocation
  tags: tags
  kind: 'Windows'
  properties: {
    description: 'ARTEX lab: IIS W3C logs, Security events 4663, 4688 and 4720, and Application events from the site\'s own event source.'
    dataSources: {
      windowsEventLogs: [
        {
          name: 'securityLab'
          streams: ['Microsoft-SecurityEvent']
          xPathQueries: [
            'Security!*[System[(EventID=4663 or EventID=4688 or EventID=4720)]]'
          ]
        }
        {
          // Application events from the site's own event source.
          name: 'webAppEvents'
          streams: ['Microsoft-Event']
          xPathQueries: [
            'Application!*[System[Provider[@Name=\'Harbourlight-Web\'] and (EventID=4100)]]'
          ]
        }
      ]
      iisLogs: [
        {
          name: 'iisW3C'
          streams: ['Microsoft-W3CIISLog']
          logDirectories: ['C:\\inetpub\\logs\\LogFiles\\W3SVC1']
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
        streams: ['Microsoft-W3CIISLog']
        destinations: ['sentinel']
      }
      {
        streams: ['Microsoft-SecurityEvent']
        destinations: ['sentinel']
      }
      {
        streams: ['Microsoft-Event']
        destinations: ['sentinel']
      }
    ]
  }
}

resource dcrLnx 'Microsoft.Insights/dataCollectionRules@2024-03-11' = {
  name: '${namePrefix}-dcr-lnx'
  location: dcrLocation
  tags: tags
  kind: 'Linux'
  properties: {
    description: 'ARTEX lab: Linux auth/authpriv syslog for SSH brute force, plus web access logs (nginx/Apache to local7) for the agent-driven web attack rule.'
    dataSources: {
      syslog: [
        {
          name: 'authLog'
          streams: ['Microsoft-Syslog']
          facilityNames: ['auth', 'authpriv']
          logLevels: ['Debug', 'Info', 'Notice', 'Warning', 'Error', 'Critical', 'Alert', 'Emergency']
        }
        {
          // Web servers log access lines to syslog facility local7 with tag nginx_access /
          // apache_access (see docs/detections.md), so web traffic reaches Sentinel.
          name: 'webAccessLog'
          streams: ['Microsoft-Syslog']
          facilityNames: ['local7']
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

// --- DCR associations (VM -> DCR) -----------------------------------------------------
resource iisVm 'Microsoft.Compute/virtualMachines@2026-04-01' existing = {
  name: '${namePrefix}-iis01'
}

resource lnxVm 'Microsoft.Compute/virtualMachines@2026-04-01' existing = {
  name: '${namePrefix}-lnx01'
}

resource dcraIis 'Microsoft.Insights/dataCollectionRuleAssociations@2023-03-11' = {
  name: '${namePrefix}-dcra-iis'
  scope: iisVm
  properties: {
    dataCollectionRuleId: dcrIis.id
  }
}

resource dcraLnx 'Microsoft.Insights/dataCollectionRuleAssociations@2023-03-11' = {
  name: '${namePrefix}-dcra-lnx'
  scope: lnxVm
  properties: {
    dataCollectionRuleId: dcrLnx.id
  }
}

output dcrIisId string = dcrIis.id
output dcrLnxId string = dcrLnx.id
