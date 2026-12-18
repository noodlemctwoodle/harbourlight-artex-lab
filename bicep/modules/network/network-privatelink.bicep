// =====================================================================================
// Private link — private DNS zones, VNet links, and the KV/blob private endpoints.
//
// Authored to match live state. The A and SOA records inside each zone are created and
// maintained by the private-endpoint DNS zone group, so they are not authored here.
// =====================================================================================

@description('Resource-name prefix for hyphenated names (e.g. artexlab). From config.')
param namePrefix string

@description('Region for the private endpoints.')
param location string

@description('Standard resource tags.')
param tags object

@description('Resource ID of artexlab-vnet (for the zone VNet links).')
param vnetMainId string

@description('snet-web subnet resource ID (hosts the private endpoints).')
param snetWebId string

@description('Resource ID of the main Key Vault fronted by pe-kv.')
param kvMainId string

@description('Resource ID of the vuln storage account fronted by pe-blob.')
param saVulnId string

// --- Private DNS zones ----------------------------------------------------------------
resource dnsBlob 'Microsoft.Network/privateDnsZones@2024-06-01' = {
  #disable-next-line no-hardcoded-env-urls
  name: 'privatelink.blob.core.windows.net'
  location: 'global'
  tags: tags
}

resource dnsVault 'Microsoft.Network/privateDnsZones@2024-06-01' = {
  name: 'privatelink.vaultcore.azure.net'
  location: 'global'
  tags: tags
}

resource dnsBlobLink 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2024-06-01' = {
  parent: dnsBlob
  name: 'link-iisvnet'
  location: 'global'
  properties: {
    registrationEnabled: false
    resolutionPolicy: 'Default'
    virtualNetwork: { id: vnetMainId }
  }
}

resource dnsVaultLink 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2024-06-01' = {
  parent: dnsVault
  name: 'link-iisvnet'
  location: 'global'
  properties: {
    registrationEnabled: false
    resolutionPolicy: 'Default'
    virtualNetwork: { id: vnetMainId }
  }
}

// --- Private endpoints ----------------------------------------------------------------
resource peBlob 'Microsoft.Network/privateEndpoints@2026-03-01' = {
  name: '${namePrefix}-pe-blob'
  location: location
  tags: tags
  properties: {
    subnet: { id: snetWebId }
    customDnsConfigs: []
    ipVersionType: 'IPv4'
    billingSku: 'PayAsYouGo'
    manualPrivateLinkServiceConnections: []
    privateLinkServiceConnections: [
      {
        name: 'blob'
        properties: {
          privateLinkServiceId: saVulnId
          groupIds: ['blob']
          privateLinkServiceConnectionState: {
            status: 'Approved'
            description: 'Auto-Approved'
            actionsRequired: 'None'
          }
        }
      }
    ]
  }
}

resource peKv 'Microsoft.Network/privateEndpoints@2026-03-01' = {
  name: '${namePrefix}-pe-kv'
  location: location
  tags: tags
  properties: {
    subnet: { id: snetWebId }
    customDnsConfigs: []
    ipVersionType: 'IPv4'
    billingSku: 'PayAsYouGo'
    manualPrivateLinkServiceConnections: []
    privateLinkServiceConnections: [
      {
        name: 'kv'
        properties: {
          privateLinkServiceId: kvMainId
          groupIds: ['vault']
          privateLinkServiceConnectionState: {
            status: 'Approved'
            actionsRequired: 'None'
          }
        }
      }
    ]
  }
}

resource peBlobZoneGroup 'Microsoft.Network/privateEndpoints/privateDnsZoneGroups@2026-03-01' = {
  parent: peBlob
  name: 'default'
  properties: {
    privateDnsZoneConfigs: [
      {
        name: 'blob'
        properties: { privateDnsZoneId: dnsBlob.id }
      }
    ]
  }
}

resource peKvZoneGroup 'Microsoft.Network/privateEndpoints/privateDnsZoneGroups@2026-03-01' = {
  parent: peKv
  name: 'default'
  properties: {
    privateDnsZoneConfigs: [
      {
        name: 'vault'
        properties: { privateDnsZoneId: dnsVault.id }
      }
    ]
  }
}
