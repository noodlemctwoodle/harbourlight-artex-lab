// =====================================================================================
// Networking — VNets, subnets, NSGs, public IPs, NICs, VNet peering.
//
// Existing resources are authored to match live state (what-if = no change). The three
// bold subnets (identity/clients/honeypot) and their NSGs + the VNet peering are new.
// Private DNS + private endpoints live in network-privatelink.bicep.
// =====================================================================================

@description('Resource-name prefix for hyphenated names (e.g. artexlab, hbl). From config.')
param namePrefix string

@description('Region for networking resources.')
param location string

@description('Standard resource tags.')
param tags object

@description('Source IPs allowed to reach the web tier (NSG + web app) — tester/admin workstations.')
param webTesterIps array

@description('Add the new AD/client/honeypot subnets + peering.')
param deployRangeExtensions bool = true

@description('DNS servers for the IIS NIC. Set to the DC IP once AD is deployed so iis01 can domain-join; empty keeps Azure DNS.')
param iisDnsServers array = []

// --- NSG names (existing) -------------------------------------------------------------
var nsgWebName = '${namePrefix}-nsg-web'
var nsgAppgwName = '${namePrefix}-nsg-appgw'
var nsgLnxName = '${namePrefix}-nsg-lnx'

// --- Existing NSGs --------------------------------------------------------------------
resource nsgWeb 'Microsoft.Network/networkSecurityGroups@2026-03-01' = {
  name: nsgWebName
  location: location
  tags: tags
  properties: {
    securityRules: [
      {
        name: 'Allow-Web-From-Tester'
        properties: {
          priority: 100
          direction: 'Inbound'
          access: 'Allow'
          protocol: 'Tcp'
          sourcePortRange: '*'
          destinationAddressPrefix: '*'
          destinationPortRanges: ['80', '443']
          sourceAddressPrefixes: empty(webTesterIps) ? ['10.60.0.0/16'] : webTesterIps
        }
      }
      {
        name: 'Deny-Internet-Inbound'
        properties: {
          priority: 4000
          direction: 'Inbound'
          access: 'Deny'
          protocol: '*'
          sourcePortRange: '*'
          destinationPortRange: '*'
          sourceAddressPrefix: 'Internet'
          destinationAddressPrefix: '*'
        }
      }
    ]
  }
}

resource nsgAppgw 'Microsoft.Network/networkSecurityGroups@2026-03-01' = {
  name: nsgAppgwName
  location: location
  tags: tags
  properties: {
    securityRules: [
      {
        name: 'Allow-GatewayManager'
        properties: {
          priority: 100
          direction: 'Inbound'
          access: 'Allow'
          protocol: 'Tcp'
          sourcePortRange: '*'
          destinationPortRange: '65200-65535'
          sourceAddressPrefix: 'GatewayManager'
          destinationAddressPrefix: '*'
        }
      }
      {
        name: 'Allow-AzureLoadBalancer'
        properties: {
          priority: 110
          direction: 'Inbound'
          access: 'Allow'
          protocol: '*'
          sourcePortRange: '*'
          destinationPortRange: '*'
          sourceAddressPrefix: 'AzureLoadBalancer'
          destinationAddressPrefix: '*'
        }
      }
      {
        name: 'Allow-Web-From-Tester'
        properties: {
          priority: 120
          direction: 'Inbound'
          access: 'Allow'
          protocol: 'Tcp'
          sourcePortRange: '*'
          destinationAddressPrefix: '*'
          destinationPortRanges: ['80', '443']
          sourceAddressPrefixes: empty(webTesterIps) ? ['10.60.0.0/16'] : webTesterIps
        }
      }
      {
        name: 'Deny-Internet-Inbound'
        properties: {
          priority: 4000
          direction: 'Inbound'
          access: 'Deny'
          protocol: '*'
          sourcePortRange: '*'
          destinationPortRange: '*'
          sourceAddressPrefix: 'Internet'
          destinationAddressPrefix: '*'
        }
      }
    ]
  }
}

resource nsgLnx 'Microsoft.Network/networkSecurityGroups@2026-03-01' = {
  name: nsgLnxName
  location: location
  tags: tags
  properties: {
    securityRules: [
      {
        name: 'Deny-Internet-Inbound'
        properties: {
          priority: 4000
          direction: 'Inbound'
          access: 'Deny'
          protocol: '*'
          sourcePortRange: '*'
          destinationPortRange: '*'
          sourceAddressPrefix: 'Internet'
          destinationAddressPrefix: '*'
        }
      }
    ]
  }
}

// --- New NSGs (identity / clients / honeypot) -----------------------------------------
// Identity + client subnets are internal-only: reachable within the range, never from the
// internet. No public RDP/WinRM (containment rule).
resource nsgIdentity 'Microsoft.Network/networkSecurityGroups@2026-03-01' = if (deployRangeExtensions) {
  name: '${namePrefix}-nsg-identity'
  location: location
  tags: tags
  properties: {
    securityRules: [
      {
        name: 'Allow-Range-Inbound'
        properties: {
          priority: 200
          direction: 'Inbound'
          access: 'Allow'
          protocol: '*'
          sourcePortRange: '*'
          destinationPortRange: '*'
          sourceAddressPrefixes: ['10.60.0.0/16', '10.61.0.0/16']
          destinationAddressPrefix: '*'
        }
      }
      {
        name: 'Deny-Internet-Inbound'
        properties: {
          priority: 4000
          direction: 'Inbound'
          access: 'Deny'
          protocol: '*'
          sourcePortRange: '*'
          destinationPortRange: '*'
          sourceAddressPrefix: 'Internet'
          destinationAddressPrefix: '*'
        }
      }
    ]
  }
}

resource nsgClients 'Microsoft.Network/networkSecurityGroups@2026-03-01' = if (deployRangeExtensions) {
  name: '${namePrefix}-nsg-clients'
  location: location
  tags: tags
  properties: {
    securityRules: [
      {
        name: 'Allow-Range-Inbound'
        properties: {
          priority: 200
          direction: 'Inbound'
          access: 'Allow'
          protocol: '*'
          sourcePortRange: '*'
          destinationPortRange: '*'
          sourceAddressPrefixes: ['10.60.0.0/16', '10.61.0.0/16']
          destinationAddressPrefix: '*'
        }
      }
      {
        name: 'Allow-Web-From-Tester'
        properties: {
          priority: 210
          direction: 'Inbound'
          access: 'Allow'
          protocol: 'Tcp'
          sourcePortRange: '*'
          destinationAddressPrefix: '*'
          destinationPortRanges: ['80', '443']
          sourceAddressPrefixes: empty(webTesterIps) ? ['10.60.0.0/16'] : webTesterIps
        }
      }
      {
        name: 'Deny-Internet-Inbound'
        properties: {
          priority: 4000
          direction: 'Inbound'
          access: 'Deny'
          protocol: '*'
          sourcePortRange: '*'
          destinationPortRange: '*'
          sourceAddressPrefix: 'Internet'
          destinationAddressPrefix: '*'
        }
      }
    ]
  }
}

// Honeypot subnet: decoy ports open to the internet; the VM must NOT be able to pivot into
// the internal range (containment). Inbound decoy ports allowed; outbound to RFC1918 denied.
resource nsgHoneypot 'Microsoft.Network/networkSecurityGroups@2026-03-01' = if (deployRangeExtensions) {
  name: '${namePrefix}-nsg-honeypot'
  location: location
  tags: tags
  properties: {
    securityRules: [
      {
        name: 'Allow-Decoy-Ports-Inbound'
        properties: {
          priority: 200
          direction: 'Inbound'
          access: 'Allow'
          protocol: 'Tcp'
          sourcePortRange: '*'
          sourceAddressPrefix: 'Internet'
          destinationAddressPrefix: '*'
          destinationPortRanges: ['22', '23', '80', '443', '2222', '3389', '8080']
        }
      }
      {
        name: 'Deny-Lateral-To-Range-Outbound'
        properties: {
          priority: 200
          direction: 'Outbound'
          access: 'Deny'
          protocol: '*'
          sourcePortRange: '*'
          destinationPortRange: '*'
          sourceAddressPrefix: '*'
          destinationAddressPrefixes: ['10.60.0.0/16', '10.61.0.0/16']
        }
      }
      {
        name: 'Allow-AzureMonitor-Outbound'
        properties: {
          priority: 300
          direction: 'Outbound'
          access: 'Allow'
          protocol: '*'
          sourcePortRange: '*'
          destinationPortRange: '*'
          sourceAddressPrefix: '*'
          destinationAddressPrefix: 'AzureCloud'
        }
      }
    ]
  }
}

// --- Public IPs (existing) ------------------------------------------------------------
resource pipIis01 'Microsoft.Network/publicIPAddresses@2026-03-01' = {
  name: '${namePrefix}-pip-iis01'
  location: location
  tags: tags
  sku: {
    name: 'Standard'
    tier: 'Regional'
  }
  properties: {
    publicIPAddressVersion: 'IPv4'
    publicIPAllocationMethod: 'Static'
    idleTimeoutInMinutes: 4
    dnsSettings: {
      domainNameLabel: '${namePrefix}-e6befyrecb7a2'
    }
    ddosSettings: {
      protectionMode: 'VirtualNetworkInherited'
    }
  }
}

resource pipLnx01 'Microsoft.Network/publicIPAddresses@2026-03-01' = {
  name: '${namePrefix}-pip-lnx01'
  location: location
  tags: tags
  sku: {
    name: 'Standard'
    tier: 'Regional'
  }
  properties: {
    publicIPAddressVersion: 'IPv4'
    publicIPAllocationMethod: 'Static'
    idleTimeoutInMinutes: 4
    dnsSettings: {
      domainNameLabel: '${namePrefix}-lnx-e6befyrecb7a2'
    }
    ddosSettings: {
      protectionMode: 'VirtualNetworkInherited'
    }
  }
}

// Public IP for the honeypot (the only intentionally internet-exposed host).
resource pipHoneypot 'Microsoft.Network/publicIPAddresses@2026-03-01' = if (deployRangeExtensions) {
  name: '${namePrefix}-pip-hpot01'
  location: location
  tags: tags
  sku: {
    name: 'Standard'
    tier: 'Regional'
  }
  properties: {
    publicIPAddressVersion: 'IPv4'
    publicIPAllocationMethod: 'Static'
    idleTimeoutInMinutes: 4
    dnsSettings: {
      domainNameLabel: '${namePrefix}-edge-01'
    }
  }
}

// --- VNets with all subnets inline (existing + new) -----------------------------------
// NAT Gateway — outbound egress for the internal subnets (DC, clients, patched IIS) that have
// no public IP. This subscription disables default outbound access, so AMA -> Azure Monitor,
// MDE onboarding and domain egress need an explicit outbound path.
resource pipNat 'Microsoft.Network/publicIPAddresses@2026-03-01' = if (deployRangeExtensions) {
  name: '${namePrefix}-pip-nat'
  location: location
  tags: tags
  sku: { name: 'Standard', tier: 'Regional' }
  properties: {
    publicIPAddressVersion: 'IPv4'
    publicIPAllocationMethod: 'Static'
  }
}

resource natGw 'Microsoft.Network/natGateways@2026-03-01' = if (deployRangeExtensions) {
  name: '${namePrefix}-natgw'
  location: location
  tags: tags
  sku: { name: 'Standard' }
  properties: {
    idleTimeoutInMinutes: 10
    publicIpAddresses: [ { id: pipNat.id } ]
  }
}

// Subnets are declared inline so the set is fully declarative; new subnets are appended
// only when deployRangeExtensions is true.
var vnetMainSubnets = concat(
  [
    {
      name: 'snet-web'
      properties: {
        addressPrefix: '10.60.1.0/24'
        networkSecurityGroup: { id: nsgWeb.id }
        privateEndpointNetworkPolicies: 'Disabled'
        privateLinkServiceNetworkPolicies: 'Enabled'
      }
    }
    {
      name: 'snet-appgw'
      properties: {
        addressPrefix: '10.60.2.0/24'
        networkSecurityGroup: { id: nsgAppgw.id }
        privateEndpointNetworkPolicies: 'Disabled'
        privateLinkServiceNetworkPolicies: 'Enabled'
      }
    }
  ],
  deployRangeExtensions ? [
    {
      name: 'snet-identity'
      properties: {
        addressPrefix: '10.60.3.0/24'
        networkSecurityGroup: { id: nsgIdentity.id }
        natGateway: { id: natGw.id }
        privateEndpointNetworkPolicies: 'Disabled'
        privateLinkServiceNetworkPolicies: 'Enabled'
      }
    }
    {
      name: 'snet-clients'
      properties: {
        addressPrefix: '10.60.4.0/24'
        networkSecurityGroup: { id: nsgClients.id }
        natGateway: { id: natGw.id }
        privateEndpointNetworkPolicies: 'Disabled'
        privateLinkServiceNetworkPolicies: 'Enabled'
      }
    }
    {
      name: 'snet-honeypot'
      properties: {
        addressPrefix: '10.60.9.0/24'
        networkSecurityGroup: { id: nsgHoneypot.id }
        privateEndpointNetworkPolicies: 'Disabled'
        privateLinkServiceNetworkPolicies: 'Enabled'
      }
    }
  ] : []
)

resource vnetMain 'Microsoft.Network/virtualNetworks@2026-03-01' = {
  name: '${namePrefix}-vnet'
  location: location
  tags: tags
  properties: {
    addressSpace: {
      addressPrefixes: ['10.60.0.0/16']
    }
    privateEndpointVNetPolicies: 'Disabled'
    enableDdosProtection: false
    subnets: vnetMainSubnets
  }
}

resource vnetLnx 'Microsoft.Network/virtualNetworks@2026-03-01' = {
  name: '${namePrefix}-vnet-lnx'
  location: location
  tags: tags
  properties: {
    addressSpace: {
      addressPrefixes: ['10.61.0.0/16']
    }
    privateEndpointVNetPolicies: 'Disabled'
    enableDdosProtection: false
    subnets: [
      {
        name: 'snet-lnx'
        properties: {
          addressPrefix: '10.61.1.0/24'
          networkSecurityGroup: { id: nsgLnx.id }
          privateEndpointNetworkPolicies: 'Disabled'
          privateLinkServiceNetworkPolicies: 'Enabled'
        }
      }
    ]
  }
}

// --- VNet peering (new) — lets the domain network reach the Linux host ----------------
resource peerMainToLnx 'Microsoft.Network/virtualNetworks/virtualNetworkPeerings@2026-03-01' = if (deployRangeExtensions) {
  parent: vnetMain
  name: 'peer-to-lnx'
  properties: {
    remoteVirtualNetwork: { id: vnetLnx.id }
    allowVirtualNetworkAccess: true
    allowForwardedTraffic: true
    allowGatewayTransit: false
    useRemoteGateways: false
  }
}

resource peerLnxToMain 'Microsoft.Network/virtualNetworks/virtualNetworkPeerings@2026-03-01' = if (deployRangeExtensions) {
  parent: vnetLnx
  name: 'peer-to-main'
  properties: {
    remoteVirtualNetwork: { id: vnetMain.id }
    allowVirtualNetworkAccess: true
    allowForwardedTraffic: true
    allowGatewayTransit: false
    useRemoteGateways: false
  }
}

// --- NICs (existing) ------------------------------------------------------------------
resource nicIis01 'Microsoft.Network/networkInterfaces@2026-03-01' = {
  name: '${namePrefix}-nic-iis01'
  location: location
  tags: tags
  properties: {
    ipConfigurations: [
      {
        name: 'ipconfig1'
        properties: {
          privateIPAddress: '10.60.1.10'
          privateIPAllocationMethod: 'Static'
          publicIPAddress: { id: pipIis01.id }
          subnet: { id: '${vnetMain.id}/subnets/snet-web' }
          primary: true
          privateIPAddressVersion: 'IPv4'
        }
      }
    ]
    dnsSettings: { dnsServers: iisDnsServers }
    enableAcceleratedNetworking: false
    enableIPForwarding: false
    disableTcpStateTracking: false
    nicType: 'Standard'
    auxiliaryMode: 'None'
    auxiliarySku: 'None'
  }
}

resource nicLnx01 'Microsoft.Network/networkInterfaces@2026-03-01' = {
  name: '${namePrefix}-nic-lnx01'
  location: location
  tags: tags
  properties: {
    ipConfigurations: [
      {
        name: 'ipconfig1'
        properties: {
          privateIPAllocationMethod: 'Dynamic'
          publicIPAddress: { id: pipLnx01.id }
          subnet: { id: '${vnetLnx.id}/subnets/snet-lnx' }
          primary: true
          privateIPAddressVersion: 'IPv4'
        }
      }
    ]
    dnsSettings: { dnsServers: [] }
    enableAcceleratedNetworking: false
    enableIPForwarding: false
    disableTcpStateTracking: false
    nicType: 'Standard'
    auxiliaryMode: 'None'
    auxiliarySku: 'None'
  }
}

// --- Outputs used by other modules ----------------------------------------------------
output vnetMainId string = vnetMain.id
output vnetLnxId string = vnetLnx.id
output snetWebId string = '${vnetMain.id}/subnets/snet-web'
output snetIdentityId string = deployRangeExtensions ? '${vnetMain.id}/subnets/snet-identity' : ''
output snetClientsId string = deployRangeExtensions ? '${vnetMain.id}/subnets/snet-clients' : ''
output snetHoneypotId string = deployRangeExtensions ? '${vnetMain.id}/subnets/snet-honeypot' : ''
output nicIis01Id string = nicIis01.id
output nicLnx01Id string = nicLnx01.id
output pipHoneypotId string = deployRangeExtensions ? pipHoneypot.id : ''
output nsgIds array = union(
  [nsgWeb.id, nsgAppgw.id, nsgLnx.id],
  deployRangeExtensions ? [nsgIdentity.id, nsgClients.id, nsgHoneypot.id] : []
)
