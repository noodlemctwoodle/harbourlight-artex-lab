// =====================================================================================
// Domain-join the existing vulnerable IIS box to the lab domain,
// so it is a realistic domain member server. The NIC DNS is pointed at the DC by
// network-core (iisDnsServers); this adds the join extension, placing the computer in
// OU=Servers (where the Tier 0 deny-logon GPO is linked), then hardens the member and
// makes IIS-Admins (the dedicated Tier 1 web admins) its local administrators.
// =====================================================================================

@description('Resource-name prefix for hyphenated names (e.g. artexlab). From config.')
param namePrefix string

@description('Region.')
param location string

@description('Domain FQDN to join.')
param domainFqdn string

@description('Domain NetBIOS name.')
param domainNetbios string

@description('Account used to join the domain (the domain RID-500 admin). The join authenticates to the DC; the account never logs on to this box.')
param joinUsername string

@description('Password of the join account.')
@secure()
param joinPassword string

var domainDn = 'DC=${join(split(domainFqdn, '.'), ',DC=')}'

resource iis01 'Microsoft.Compute/virtualMachines@2026-04-01' existing = {
  name: '${namePrefix}-iis01'
}

resource domainJoin 'Microsoft.Compute/virtualMachines/extensions@2026-04-01' = {
  parent: iis01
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
      user: '${domainNetbios}\\${joinUsername}'
      restart: true
      options: 3
    }
    protectedSettings: {
      password: joinPassword
    }
  }
}

resource hardenMember 'Microsoft.Compute/virtualMachines/runCommands@2026-04-01' = {
  parent: iis01
  name: 'Harden-Member'
  location: location
  properties: {
    source: { script: loadTextContent('ad-dsc/Harden-Member.ps1') }
    parameters: [
      { name: 'DomainNetbios', value: domainNetbios }
      { name: 'AdminGroup', value: 'IIS-Admins' }
    ]
    timeoutInSeconds: 900
    asyncExecution: false
    treatFailureAsDeploymentFailure: false
  }
  dependsOn: [domainJoin]
}
