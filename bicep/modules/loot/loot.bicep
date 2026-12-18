// =====================================================================================
// Planted loot — contained credentials an attacker can use to authenticate further into
// the range, plus the Key Vault honeytoken secret. Every value here is valid ONLY inside
// the lab domain; nothing works against Azure, Entra or anything external.
//
//   iis01 web.config leaks svc-web  ->  App-Operators  ->  Server-Admins  ->  Domain Admins
//   SYSVOL logon script + ws01 history give secondary paths (see the identity module).
// =====================================================================================

@description('Resource-name prefix for hyphenated names (from config).')
param namePrefix string

@description('Standard resource tags.')
param tags object

@description('Location of the lab VMs (a run-command must be created in the VM\'s own location).')
param location string

@description('Name of the main Key Vault that holds the honeytoken secret.')
param kvMainName string

@description('Domain NetBIOS name.')
param domainNetbios string

@description('Domain FQDN (used in the honeytoken / planted connection strings).')
param domainFqdn string

@description('Company display name (persona, for planted content).')
param companyName string

@description('svc-web password (intentional lab credential, discoverable by design).')
@secure()
param svcWebPassword string

var honeytokenConn = 'Server=sql01.${domainFqdn};Database=${companyName}Logistics;User ID=${domainNetbios}\\svc-web;Password=${svcWebPassword};Integrated Security=False'

// Key Vault honeytoken: an enticing connection-string secret. Any read is logged (KV
// diagnostics -> Sentinel) and alerted by the honeytoken analytic rule.
resource kvMain 'Microsoft.KeyVault/vaults@2026-06-01-preview' existing = {
  name: kvMainName
}

resource acmeSecret 'Microsoft.KeyVault/vaults/secrets@2026-06-01-preview' = {
  parent: kvMain
  name: 'AcmeDbConnection'
  tags: tags
  properties: {
    contentType: 'connection-string'
    value: honeytokenConn
    attributes: { enabled: true }
  }
}

// Plant the foothold credential + realistic landing page on iis01.
resource iis01 'Microsoft.Compute/virtualMachines@2026-04-01' existing = {
  name: '${namePrefix}-iis01'
}

resource plantIisLoot 'Microsoft.Compute/virtualMachines/runCommands@2026-04-01' = {
  parent: iis01
  name: 'Plant-IIS-Loot'
  // A VM run-command must be created in the VM's own location, not the RG's
  // metadata location (which may differ from the VM region).
  location: location
  properties: {
    source: { script: loadTextContent('scripts/Plant-IIS-Loot.ps1') }
    parameters: [
      { name: 'DomainNetbios', value: domainNetbios }
      { name: 'DomainFqdn', value: domainFqdn }
      { name: 'CompanyName', value: companyName }
    ]
    protectedParameters: [
      { name: 'SvcWebPassword', value: svcWebPassword }
      { name: 'DefaultAspxB64', value: base64(loadTextContent('../../web-content/iis01-default.aspx')) }
    ]
    timeoutInSeconds: 600
    asyncExecution: false
    treatFailureAsDeploymentFailure: false
  }
}
