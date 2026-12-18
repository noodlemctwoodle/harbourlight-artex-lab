// =====================================================================================
// Workstation — the domain-joined Windows 11 endpoint in
// snet-clients used as a foothold target: it carries planted helpdesk credentials
// (PowerShell history + an IT runbook note). Private only, no public IP.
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

@description('snet-clients subnet resource ID.')
param snetClientsId string

@description('DC private IP (used as the client DNS server so it can join the domain).')
param dcPrivateIp string

@description('Local admin username.')
param adminUsername string

@description('Local admin password (unique to this box; never the Domain Admin password).')
@secure()
param adminPassword string

@description('Account used to join the domain (the domain RID-500 admin). The join authenticates to the DC; the account never logs on to this box.')
param joinUsername string

@description('Password of the join account.')
@secure()
param joinPassword string

@description('Domain FQDN to join.')
param domainFqdn string

@description('Domain NetBIOS name.')
param domainNetbios string

@description('Company display name (persona, for planted content).')
param companyName string

@description('Planted helpdesk user + password (intentional lab credential, discoverable by design).')
param helpdeskUser string = 'j.hartley'
@secure()
param domainUserPassword string

var wsName = '${namePrefix}-ws01'
var joinUser = '${domainNetbios}\\${joinUsername}'
var domainDn = 'DC=${join(split(domainFqdn, '.'), ',DC=')}'

resource wsNic 'Microsoft.Network/networkInterfaces@2026-03-01' = {
  name: '${namePrefix}-nic-ws01'
  location: location
  tags: tags
  properties: {
    ipConfigurations: [
      {
        name: 'ipconfig1'
        properties: {
          privateIPAddress: '10.60.4.4'
          privateIPAllocationMethod: 'Static'
          subnet: { id: snetClientsId }
          primary: true
          privateIPAddressVersion: 'IPv4'
        }
      }
    ]
    dnsSettings: {
      dnsServers: [dcPrivateIp]
    }
  }
}

resource ws 'Microsoft.Compute/virtualMachines@2026-04-01' = {
  name: wsName
  location: location
  tags: tags
  identity: { type: 'SystemAssigned' }
  properties: {
    hardwareProfile: { vmSize: vmSize }
    storageProfile: {
      imageReference: {
        publisher: 'microsoftwindowsdesktop'
        offer: 'windows-11'
        sku: 'win11-23h2-ent'
        version: 'latest'
      }
      osDisk: {
        name: '${wsName}-osdisk'
        osType: 'Windows'
        createOption: 'FromImage'
        caching: 'ReadWrite'
        managedDisk: { storageAccountType: osDiskType }
        deleteOption: 'Delete'
      }
    }
    osProfile: {
      computerName: '${namePrefix}-ws01'
      adminUsername: adminUsername
      adminPassword: adminPassword
      windowsConfiguration: {
        provisionVMAgent: true
        enableAutomaticUpdates: true
        timeZone: 'GMT Standard Time'
      }
    }
    securityProfile: {
      securityType: 'TrustedLaunch'
      uefiSettings: { secureBootEnabled: true, vTpmEnabled: true }
    }
    networkProfile: {
      networkInterfaces: [
        { id: wsNic.id, properties: { deleteOption: 'Delete' } }
      ]
    }
    diagnosticsProfile: { bootDiagnostics: { enabled: true } }
  }
}

resource ama 'Microsoft.Compute/virtualMachines/extensions@2026-04-01' = {
  parent: ws
  name: 'AzureMonitorWindowsAgent'
  location: location
  properties: {
    publisher: 'Microsoft.Azure.Monitor'
    type: 'AzureMonitorWindowsAgent'
    typeHandlerVersion: '1.0'
    autoUpgradeMinorVersion: true
    enableAutomaticUpgrade: true
  }
}

resource domainJoin 'Microsoft.Compute/virtualMachines/extensions@2026-04-01' = {
  parent: ws
  name: 'joindomain'
  location: location
  properties: {
    publisher: 'Microsoft.Compute'
    type: 'JsonADDomainExtension'
    typeHandlerVersion: '1.3'
    autoUpgradeMinorVersion: true
    settings: {
      name: domainFqdn
      ouPath: 'OU=Workstations,OU=Meridian,${domainDn}'
      user: joinUser
      restart: true
      options: 3
    }
    protectedSettings: {
      password: joinPassword
    }
  }
  dependsOn: [ama]
}

resource plantCreds 'Microsoft.Compute/virtualMachines/runCommands@2026-04-01' = {
  parent: ws
  name: 'Plant-Workstation-Creds'
  location: location
  properties: {
    source: { script: loadTextContent('../identity/ad-dsc/Plant-Workstation-Creds.ps1') }
    parameters: [
      { name: 'HelpdeskUser', value: helpdeskUser }
      { name: 'DomainNetbios', value: domainNetbios }
      { name: 'DomainFqdn', value: domainFqdn }
      { name: 'CompanyName', value: companyName }
    ]
    protectedParameters: [
      { name: 'HelpdeskPassword', value: domainUserPassword }
    ]
    timeoutInSeconds: 600
    asyncExecution: false
    treatFailureAsDeploymentFailure: false
  }
  dependsOn: [domainJoin]
}

// SMB signing + immediate policy refresh so the Tier 0 deny-logon GPO is in force.
resource hardenMember 'Microsoft.Compute/virtualMachines/runCommands@2026-04-01' = {
  parent: ws
  name: 'Harden-Member'
  location: location
  properties: {
    source: { script: loadTextContent('../identity/ad-dsc/Harden-Member.ps1') }
    parameters: [
      { name: 'DomainNetbios', value: domainNetbios }
    ]
    timeoutInSeconds: 900
    asyncExecution: false
    treatFailureAsDeploymentFailure: false
  }
  dependsOn: [plantCreds]
}

output wsVmId string = ws.id
