// =====================================================================================
// Domain controller — Windows Server 2022, private only (no public IP),
// in snet-identity. Promotes the self-contained forest, seeds the identity terrain, and
// optionally installs the Microsoft Defender for Identity (MDI) v2.x sensor with the auditing
// it needs.
// =====================================================================================

@description('Resource-name prefix for hyphenated names (e.g. artexlab). From config.')
param namePrefix string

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

@description('snet-identity subnet resource ID.')
param snetIdentityId string

@description('Local admin username.')
param adminUsername string

@description('Built-in admin password. On promotion this account becomes the domain RID-500 Domain Admin. Unique.')
@secure()
param adminPassword string

@description('Directory Services Restore Mode (DSRM) password. Unique; re-synced on every bootstrap run.')
@secure()
param dsrmPassword string

@description('Password for adm-iis, the dedicated Tier 1 IIS administrator seeded into AD.')
@secure()
param iisAdminPassword string

@description('AD domain FQDN, e.g. corp.harbourlight.local.')
param domainFqdn string

@description('AD NetBIOS name, e.g. HARBOURLIGHT.')
param domainNetbios string

@description('Company display name (persona, seeded into planted content).')
param companyName string

@description('Intentional lab credentials seeded into AD (discoverable by design). Marked secure so they are not echoed in deployment history.')
@secure()
param svcSqlPassword string
@secure()
param svcWebPassword string
@secure()
param domainUserPassword string

@description('Static private IP for the DC (becomes the domain DNS server).')
param dcPrivateIp string = '10.60.3.4'

@description('MDI sensor access key. Empty = skip MDI install (do it later once the instance exists).')
@secure()
param mdiAccessKey string = ''

@description('MDI sensor package download URL (short-lived, from the portal or Graph). Empty = the package is already extracted on the DC under C:\\ProgramData\\Provisioning\\mdi.')
@secure()
param mdiPackageUri string = ''

var dcName = '${namePrefix}-dc01'

resource dcNic 'Microsoft.Network/networkInterfaces@2026-03-01' = {
  name: '${namePrefix}-nic-dc01'
  location: location
  tags: tags
  properties: {
    ipConfigurations: [
      {
        name: 'ipconfig1'
        properties: {
          privateIPAddress: dcPrivateIp
          privateIPAllocationMethod: 'Static'
          subnet: { id: snetIdentityId }
          primary: true
          privateIPAddressVersion: 'IPv4'
        }
      }
    ]
  }
}

resource dc 'Microsoft.Compute/virtualMachines@2026-04-01' = {
  name: dcName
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
        name: '${dcName}-osdisk'
        osType: 'Windows'
        createOption: 'FromImage'
        caching: 'ReadWrite'
        managedDisk: { storageAccountType: osDiskType }
        deleteOption: 'Delete'
      }
    }
    osProfile: {
      computerName: '${namePrefix}-dc01'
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
        { id: dcNic.id, properties: { deleteOption: 'Delete' } }
      ]
    }
    diagnosticsProfile: { bootDiagnostics: { enabled: true } }
  }
}

// Azure Monitor Agent (telemetry → Sentinel via a DCR association wired in monitoring).
resource ama 'Microsoft.Compute/virtualMachines/extensions@2026-04-01' = {
  parent: dc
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

// Promote the forest + seed identity (reboot-tolerant via a run-once scheduled task).
resource bootstrap 'Microsoft.Compute/virtualMachines/runCommands@2026-04-01' = {
  parent: dc
  name: 'Bootstrap-DC'
  location: location
  properties: {
    source: { script: loadTextContent('ad-dsc/Bootstrap-DC.ps1') }
    parameters: [
      { name: 'DomainFqdn', value: domainFqdn }
      { name: 'DomainNetbios', value: domainNetbios }
      { name: 'CompanyName', value: companyName }
    ]
    protectedParameters: [
      { name: 'SafeModePassword', value: dsrmPassword }
      { name: 'SeedScriptB64', value: base64(loadTextContent('ad-dsc/Seed-Identity.ps1')) }
      { name: 'SvcSqlPassword', value: svcSqlPassword }
      { name: 'SvcWebPassword', value: svcWebPassword }
      { name: 'DomainUserPassword', value: domainUserPassword }
      { name: 'IisAdminPassword', value: iisAdminPassword }
    ]
    timeoutInSeconds: 3600
    asyncExecution: false
    treatFailureAsDeploymentFailure: false
  }
  dependsOn: [ama]
}

// Optional MDI v2.x sensor: gMSA DSA, sensor install and DC auditing (only when an access key is supplied).
resource mdi 'Microsoft.Compute/virtualMachines/runCommands@2026-04-01' = if (!empty(mdiAccessKey)) {
  parent: dc
  name: 'Install-MDISensor'
  location: location
  properties: {
    source: { script: loadTextContent('ad-dsc/Install-MDISensor.ps1') }
    protectedParameters: [
      { name: 'AccessKey', value: mdiAccessKey }
      { name: 'PackageUri', value: mdiPackageUri }
    ]
    timeoutInSeconds: 1800
    asyncExecution: false
    treatFailureAsDeploymentFailure: false
  }
  dependsOn: [bootstrap]
}

output dcVmId string = dc.id
output dcPrivateIp string = dcPrivateIp
output dcNicId string = dcNic.id
