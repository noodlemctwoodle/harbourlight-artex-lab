// =====================================================================================
// Existing compute — the IIS (vulnerable) and Linux VMs, their Azure Monitor Agents,
// the IIS app run-commands, and the auto-shutdown schedules. Authored to match live
// state (what-if = no change).
//
// MDE.Windows / MDE.Linux extensions are auto-provisioned and managed by Defender for
// Servers, so they are intentionally NOT declared here (left untouched).
// Run-command scripts and the app payload are loaded verbatim from scripts/ so the
// run-commands reproduce byte-for-byte and do not re-run.
// =====================================================================================

@description('Resource-name prefix for hyphenated names (e.g. artexlab). From config.')
param namePrefix string

@description('VM size for the Windows (IIS) box.')
param vmSizeWindows string
@description('VM size for the Linux box.')
param vmSizeLinux string
@description('OS disk SKU.')
param osDiskType string
@description('Azure Hybrid Benefit for Windows Server: "" = pay-as-you-go, or "Windows_Server".')
param windowsLicenseType string = ''

@description('Deploy the daily auto-shutdown schedules. False = always-on (no shutdown resources).')
param enableAutoShutdown bool = true

@description('Region for compute resources.')
param location string

@description('Standard resource tags.')
param tags object

@description('Existing local admin username on the lab VMs (osProfile is immutable).')
param existingAdminUsername string = 'labadmin'

@description('iis01 local admin password (unique). Applied when the VM is created greenfield; ignored where it already exists (osProfile is immutable).')
@secure()
param iis01AdminPassword string

@description('lnx01 local admin password (unique). Applied when the VM is created greenfield; ignored where it already exists.')
@secure()
param lnx01AdminPassword string

@description('Resource ID of the IIS NIC.')
param nicIis01Id string

@description('Resource ID of the Linux NIC.')
param nicLnx01Id string

var iisName = '${namePrefix}-iis01'
var lnxName = '${namePrefix}-lnx01'

// --- IIS VM (deliberately vulnerable web box) -----------------------------------------
resource iis 'Microsoft.Compute/virtualMachines@2026-04-01' = {
  name: iisName
  location: location
  tags: tags
  identity: { type: 'SystemAssigned' }
  properties: {
    licenseType: empty(windowsLicenseType) ? null : windowsLicenseType
    hardwareProfile: { vmSize: vmSizeWindows }
    storageProfile: {
      imageReference: {
        publisher: 'MicrosoftWindowsServer'
        offer: 'WindowsServer'
        sku: '2022-datacenter-azure-edition'
        version: 'latest'
      }
      osDisk: {
        osType: 'Windows'
        name: '${iisName}-osdisk'
        createOption: 'FromImage'
        caching: 'ReadWrite'
        managedDisk: { storageAccountType: osDiskType }
        deleteOption: 'Delete'
      }
      dataDisks: []
      diskControllerType: 'SCSI'
    }
    osProfile: {
      computerName: '${namePrefix}-iis01'
      adminUsername: existingAdminUsername
      adminPassword: iis01AdminPassword
      windowsConfiguration: {
        provisionVMAgent: true
        enableAutomaticUpdates: true
        patchSettings: {
          patchMode: 'AutomaticByPlatform'
          assessmentMode: 'AutomaticByPlatform'
          automaticByPlatformSettings: {
            bypassPlatformSafetyChecksOnUserSchedule: true
          }
        }
        timeZone: 'GMT Standard Time'
      }
      secrets: []
      allowExtensionOperations: true
    }
    securityProfile: {
      securityType: 'TrustedLaunch'
      uefiSettings: {
        secureBootEnabled: true
        vTpmEnabled: true
      }
    }
    networkProfile: {
      networkInterfaces: [
        {
          id: nicIis01Id
          properties: { deleteOption: 'Delete' }
        }
      ]
    }
    diagnosticsProfile: {
      bootDiagnostics: { enabled: true }
    }
  }
}

// --- Linux VM -------------------------------------------------------------------------
resource lnx 'Microsoft.Compute/virtualMachines@2026-04-01' = {
  name: lnxName
  location: location
  tags: tags
  identity: { type: 'SystemAssigned' }
  properties: {
    hardwareProfile: { vmSize: vmSizeLinux }
    storageProfile: {
      imageReference: {
        publisher: 'Canonical'
        offer: '0001-com-ubuntu-server-jammy'
        sku: '22_04-lts-gen2'
        version: 'latest'
      }
      osDisk: {
        osType: 'Linux'
        name: '${lnxName}-osdisk'
        createOption: 'FromImage'
        caching: 'ReadWrite'
        managedDisk: { storageAccountType: osDiskType }
        deleteOption: 'Delete'
      }
      dataDisks: []
      diskControllerType: 'SCSI'
    }
    osProfile: {
      computerName: lnxName
      adminUsername: existingAdminUsername
      adminPassword: lnx01AdminPassword
      linuxConfiguration: {
        disablePasswordAuthentication: false
        provisionVMAgent: true
        enableVMAgentPlatformUpdates: true
        patchSettings: {
          patchMode: 'AutomaticByPlatform'
          assessmentMode: 'AutomaticByPlatform'
          automaticByPlatformSettings: {
            bypassPlatformSafetyChecksOnUserSchedule: true
          }
        }
      }
      secrets: []
      allowExtensionOperations: true
    }
    securityProfile: {
      securityType: 'Standard'
    }
    networkProfile: {
      networkInterfaces: [
        {
          id: nicLnx01Id
          properties: { deleteOption: 'Delete' }
        }
      ]
    }
    diagnosticsProfile: {
      bootDiagnostics: { enabled: true }
    }
  }
}

// --- Azure Monitor Agents (needed for the DCRs → Sentinel) ----------------------------
resource amaWin 'Microsoft.Compute/virtualMachines/extensions@2026-04-01' = {
  parent: iis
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

resource amaLnx 'Microsoft.Compute/virtualMachines/extensions@2026-04-01' = {
  parent: lnx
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

// --- IIS app run-commands (loaded verbatim so they do not re-run) ---------------------
resource installApp 'Microsoft.Compute/virtualMachines/runCommands@2026-04-01' = {
  parent: iis
  name: 'Install-ArtexLabApp'
  location: location
  tags: tags
  properties: {
    source: {
      script: loadTextContent('scripts/Install-ArtexLabApp.ps1')
    }
    parameters: [
      {
        name: 'AppFilesB64'
        value: loadTextContent('scripts/AppFilesB64.txt')
      }
    ]
    timeoutInSeconds: 3600
    asyncExecution: false
    treatFailureAsDeploymentFailure: true
  }
}

resource restartIis 'Microsoft.Compute/virtualMachines/runCommands@2026-04-01' = {
  parent: iis
  name: 'RestartIIS'
  location: location
  properties: {
    source: {
      script: loadTextContent('scripts/RestartIIS.ps1')
    }
    timeoutInSeconds: 0
    asyncExecution: false
  }
}

// --- Auto-shutdown schedules ----------------------------------------------------------
resource shutdownIis 'Microsoft.DevTestLab/schedules@2018-09-15' = if (enableAutoShutdown) {
  name: 'shutdown-computevm-${iisName}'
  location: location
  tags: tags
  properties: {
    status: 'Enabled'
    taskType: 'ComputeVmShutdownTask'
    dailyRecurrence: { time: '1900' }
    timeZoneId: 'GMT Standard Time'
    notificationSettings: { status: 'Disabled', timeInMinutes: 0 }
    targetResourceId: iis.id
  }
}

resource shutdownLnx 'Microsoft.DevTestLab/schedules@2018-09-15' = if (enableAutoShutdown) {
  name: 'shutdown-computevm-${lnxName}'
  location: location
  tags: tags
  properties: {
    status: 'Enabled'
    taskType: 'ComputeVmShutdownTask'
    dailyRecurrence: { time: '1900' }
    timeZoneId: 'GMT Standard Time'
    notificationSettings: { status: 'Disabled', timeInMinutes: 0 }
    targetResourceId: lnx.id
  }
}

// --- Outputs --------------------------------------------------------------------------
output iisVmId string = iis.id
output lnxVmId string = lnx.id
output iisPrincipalId string = iis.identity.principalId
output lnxPrincipalId string = lnx.identity.principalId
