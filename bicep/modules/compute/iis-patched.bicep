// =====================================================================================
// Patched / hardened control web box (iis02). Windows Server 2022, domain-joined,
// in snet-clients, private only. Fully patched and hardened with a realistic landing page;
// it should resist the attacks iis01 falls to, while still logging every attempt.
// =====================================================================================

@description('Resource-name prefix for hyphenated names (e.g. artexlab). From config.')
param namePrefix string

@description('Company persona shown on the landing page (e.g. Harbourlight).')
param companyName string = 'Harbourlight'

@description('VM size.')
param vmSize string
@description('OS disk SKU.')
param osDiskType string
@description('Azure Hybrid Benefit for Windows Server: "" = pay-as-you-go, or "Windows_Server".')
param windowsLicenseType string = ''

@description('Region.')
param location string

@description('Standard resource tags.')
param tags object

@description('snet-clients subnet resource ID.')
param snetClientsId string

@description('DC private IP (client DNS server for domain join).')
param dcPrivateIp string

@description('Local admin username.')
param adminUsername string

@description('Local admin password (unique to this box).')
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

@description('Join the box to the domain (needs the DC up).')
param joinDomain bool = true

var iis2Name = '${namePrefix}-iis02'
var joinUser = '${domainNetbios}\\${joinUsername}'
var domainDn = 'DC=${join(split(domainFqdn, '.'), ',DC=')}'

resource nic 'Microsoft.Network/networkInterfaces@2026-03-01' = {
  name: '${namePrefix}-nic-iis02'
  location: location
  tags: tags
  properties: {
    ipConfigurations: [
      {
        name: 'ipconfig1'
        properties: {
          privateIPAddress: '10.60.4.5'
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

resource iis2 'Microsoft.Compute/virtualMachines@2026-04-01' = {
  name: iis2Name
  location: location
  tags: tags
  identity: { type: 'SystemAssigned' }
  properties: {
    licenseType: empty(windowsLicenseType) ? null : windowsLicenseType
    hardwareProfile: { vmSize: vmSize }
    storageProfile: {
      imageReference: {
        publisher: 'MicrosoftWindowsServer'
        offer: 'WindowsServer'
        sku: '2022-datacenter-azure-edition'
        version: 'latest'
      }
      osDisk: {
        name: '${iis2Name}-osdisk'
        osType: 'Windows'
        createOption: 'FromImage'
        caching: 'ReadWrite'
        managedDisk: { storageAccountType: osDiskType }
        deleteOption: 'Delete'
      }
    }
    osProfile: {
      computerName: '${namePrefix}-iis02'
      adminUsername: adminUsername
      adminPassword: adminPassword
      windowsConfiguration: {
        provisionVMAgent: true
        enableAutomaticUpdates: true
        patchSettings: {
          patchMode: 'AutomaticByPlatform'
          assessmentMode: 'AutomaticByPlatform'
        }
        timeZone: 'GMT Standard Time'
      }
    }
    securityProfile: {
      securityType: 'TrustedLaunch'
      uefiSettings: { secureBootEnabled: true, vTpmEnabled: true }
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
  parent: iis2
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

resource domainJoin 'Microsoft.Compute/virtualMachines/extensions@2026-04-01' = if (joinDomain) {
  parent: iis2
  name: 'joindomain'
  location: location
  properties: {
    publisher: 'Microsoft.Compute'
    type: 'JsonADDomainExtension'
    typeHandlerVersion: '1.3'
    autoUpgradeMinorVersion: true
    settings: {
      name: domainFqdn
      ouPath: 'OU=Servers,OU=Meridian,${domainDn}'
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

resource harden 'Microsoft.Compute/virtualMachines/runCommands@2026-04-01' = {
  parent: iis2
  name: 'Harden-IIS'
  location: location
  properties: {
    source: { script: loadTextContent('scripts/Harden-IIS.ps1') }
    protectedParameters: [
      { name: 'LandingB64', value: base64(replace(replace(loadTextContent('../../web-content/iis02-landing.html'), '__COMPANY__', companyName), '__HOST__', iis2Name)) }
    ]
    timeoutInSeconds: 1800
    asyncExecution: false
    treatFailureAsDeploymentFailure: false
  }
  dependsOn: [domainJoin]
}

// SMB signing, IIS-Admins as local admins, and a policy refresh for the Tier 0 deny-logon GPO.
resource hardenMember 'Microsoft.Compute/virtualMachines/runCommands@2026-04-01' = if (joinDomain) {
  parent: iis2
  name: 'Harden-Member'
  location: location
  properties: {
    source: { script: loadTextContent('../identity/ad-dsc/Harden-Member.ps1') }
    parameters: [
      { name: 'DomainNetbios', value: domainNetbios }
      { name: 'AdminGroup', value: 'IIS-Admins' }
    ]
    timeoutInSeconds: 900
    asyncExecution: false
    treatFailureAsDeploymentFailure: false
  }
  dependsOn: [harden]
}

output iis2VmId string = iis2.id
