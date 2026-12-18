// =====================================================================================
// Honeypot — the decoy host. Ubuntu, in the isolated snet-honeypot, behind the only
// intentionally internet-exposed public IP. Presents as a corporate backup server and
// logs every interaction to Sentinel. Its NSG (nsg-honeypot) denies all lateral traffic to
// the range, so it cannot pivot internally. Not domain-joined, excluded from isolation.
// =====================================================================================

@description('Resource-name prefix for hyphenated names (from config).')
param namePrefix string

@description('VM size.')
param vmSize string
@description('OS disk SKU.')
param osDiskType string

@description('Region.')
param location string

@description('Standard resource tags.')
param tags object

@description('snet-honeypot subnet resource ID.')
param snetHoneypotId string

@description('Public IP resource ID for the honeypot.')
param pipHoneypotId string

@description('Local admin username.')
param adminUsername string

@description('Local admin password (strong/random — not a credential any attacker is given).')
@secure()
param adminPassword string

@description('Company display name (persona, for the honeypot banners/content).')
param companyName string

@description('Domain FQDN the honeypot pretends to belong to.')
param domainFqdn string

@description('Domain NetBIOS name (persona, for the honeypot decoy content).')
param domainNetbios string

var hpotName = '${namePrefix}-hpot01'
var hpotHost = '${namePrefix}-backup01'

resource nic 'Microsoft.Network/networkInterfaces@2026-03-01' = {
  name: '${namePrefix}-nic-hpot01'
  location: location
  tags: tags
  properties: {
    ipConfigurations: [
      {
        name: 'ipconfig1'
        properties: {
          privateIPAddress: '10.60.9.4'
          privateIPAllocationMethod: 'Static'
          subnet: { id: snetHoneypotId }
          publicIPAddress: { id: pipHoneypotId }
          primary: true
          privateIPAddressVersion: 'IPv4'
        }
      }
    ]
  }
}

resource hpot 'Microsoft.Compute/virtualMachines@2026-04-01' = {
  name: hpotName
  location: location
  tags: tags
  identity: { type: 'SystemAssigned' }
  properties: {
    hardwareProfile: { vmSize: vmSize }
    storageProfile: {
      imageReference: {
        publisher: 'Canonical'
        offer: 'ubuntu-24_04-lts'
        sku: 'server'
        version: 'latest'
      }
      osDisk: {
        name: '${hpotName}-osdisk'
        osType: 'Linux'
        createOption: 'FromImage'
        caching: 'ReadWrite'
        managedDisk: { storageAccountType: osDiskType }
        deleteOption: 'Delete'
      }
    }
    osProfile: {
      computerName: hpotHost
      adminUsername: adminUsername
      adminPassword: adminPassword
      // Password auth stays ON so attacker attempts are processed and logged to auth.log.
      linuxConfiguration: {
        disablePasswordAuthentication: false
        provisionVMAgent: true
      }
      customData: base64(replace(replace(replace(replace(loadTextContent('../../honeypots/cloud-init-honeypot.yaml'), '__HOST__', hpotHost), '__FQDN__', domainFqdn), '__COMPANY__', companyName), '__NETBIOS__', domainNetbios))
    }
    networkProfile: {
      networkInterfaces: [
        { id: nic.id, properties: { deleteOption: 'Delete' } }
      ]
    }
    diagnosticsProfile: { bootDiagnostics: { enabled: true } }
  }
}

resource ama 'Microsoft.Compute/virtualMachines/extensions@2026-04-01' = {
  parent: hpot
  name: 'AzureMonitorLinuxAgent'
  location: location
  properties: {
    publisher: 'Microsoft.Azure.Monitor'
    type: 'AzureMonitorLinuxAgent'
    typeHandlerVersion: '1.0'
    autoUpgradeMinorVersion: true
    enableAutomaticUpgrade: true
  }
}

output hpotVmId string = hpot.id
output hpotName string = hpotName
