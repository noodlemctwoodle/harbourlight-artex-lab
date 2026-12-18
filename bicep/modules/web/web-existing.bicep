// =====================================================================================
// Existing web tier — the F1 App Service plan and the "safe" app (site + config +
// host binding + publishing policies). Authored to match live state.
// Web resources use the "Sweden Central" display-name form of the region, as live.
// =====================================================================================

@description('Resource-name prefix for hyphenated names (e.g. artexlab). From config.')
param namePrefix string

@description('Standard resource tags.')
param tags object

@description('Tester/admin source IPs (CIDR) allowed to reach the app.')
param webTesterIps array

@description('Globally-unique App Service site name (*.azurewebsites.net). From config.')
param safeSiteName string

@description('Region for the web tier. From config.')
param location string

@description('App Service plan SKU name (F1 | B1 | B2 | S1 ...). F1 (Free) has 0 quota in some subscriptions.')
param appServiceSkuName string = 'F1'

@description('App Service plan SKU tier (Free | Basic | Standard). Must match the SKU name.')
param appServiceSkuTier string = 'Free'

var aspName = '${namePrefix}-asp-safe'
var siteName = safeSiteName
var webRegion = location

var testerRestrictions = [for (ip, i) in webTesterIps: {
  ipAddress: ip
  action: 'Allow'
  tag: 'Default'
  priority: 102 + i
  name: 'Allow-tester-${replace(ip, '/32', '')}'
}]

resource asp 'Microsoft.Web/serverfarms@2025-03-01' = {
  name: aspName
  location: webRegion
  tags: tags
  kind: 'app'
  sku: {
    name: appServiceSkuName
    tier: appServiceSkuTier
    size: appServiceSkuName
    family: substring(appServiceSkuName, 0, 1)
    capacity: appServiceSkuName == 'F1' ? 0 : 1
  }
  properties: {
    perSiteScaling: false
    elasticScaleEnabled: false
    maximumElasticWorkerCount: 1
    isSpot: false
    reserved: false
    isXenon: false
    hyperV: false
    targetWorkerCount: 0
    targetWorkerSizeId: 0
    zoneRedundant: false
  }
}

resource site 'Microsoft.Web/sites@2025-03-01' = {
  name: siteName
  location: webRegion
  tags: tags
  kind: 'app'
  properties: {
    serverFarmId: asp.id
    enabled: true
    httpsOnly: true
    clientAffinityEnabled: true
    clientCertEnabled: false
    clientCertMode: 'Required'
    hostNamesDisabled: false
    publicNetworkAccess: 'Enabled'
    keyVaultReferenceIdentity: 'SystemAssigned'
    siteConfig: {
      numberOfWorkers: 1
      alwaysOn: false
      http20Enabled: true
      minimumElasticInstanceCount: 1
    }
  }
}

resource siteFtp 'Microsoft.Web/sites/basicPublishingCredentialsPolicies@2025-03-01' = {
  parent: site
  name: 'ftp'
  properties: { allow: false }
}

resource siteScm 'Microsoft.Web/sites/basicPublishingCredentialsPolicies@2025-03-01' = {
  parent: site
  name: 'scm'
  properties: { allow: false }
}

resource siteWebConfig 'Microsoft.Web/sites/config@2025-03-01' = {
  parent: site
  name: 'web'
  properties: {
    numberOfWorkers: 1
    netFrameworkVersion: 'v4.0'
    phpVersion: '5.6'
    requestTracingEnabled: false
    remoteDebuggingEnabled: false
    httpLoggingEnabled: true
    logsDirectorySizeLimit: 35
    detailedErrorLoggingEnabled: false
    scmType: 'None'
    use32BitWorkerProcess: true
    webSocketsEnabled: false
    alwaysOn: false
    managedPipelineMode: 'Integrated'
    loadBalancing: 'LeastRequests'
    autoHealEnabled: false
    vnetRouteAllEnabled: false
    localMySqlEnabled: false
    http20Enabled: true
    minTlsVersion: '1.2'
    scmMinTlsVersion: '1.2'
    ftpsState: 'Disabled'
    ipSecurityRestrictions: concat(testerRestrictions, [
      {
        ipAddress: 'Any'
        action: 'Deny'
        priority: 2147483647
        name: 'Deny all'
        description: 'Deny all access'
      }
    ])
    ipSecurityRestrictionsDefaultAction: 'Deny'
    scmIpSecurityRestrictions: [
      {
        ipAddress: 'Any'
        action: 'Deny'
        priority: 2147483647
        name: 'Deny all'
        description: 'Deny all access'
      }
    ]
    scmIpSecurityRestrictionsDefaultAction: 'Deny'
    scmIpSecurityRestrictionsUseMain: true
  }
}

resource siteHostBinding 'Microsoft.Web/sites/hostNameBindings@2025-03-01' = {
  parent: site
  #disable-next-line no-hardcoded-env-urls
  name: '${siteName}.azurewebsites.net'
  properties: {
    siteName: siteName
    hostNameType: 'Verified'
  }
}

output siteId string = site.id
output aspId string = asp.id
