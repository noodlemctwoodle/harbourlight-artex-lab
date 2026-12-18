// =====================================================================================
// Microsoft Sentinel scheduled analytic rules (alert-only). Every rule raises an incident
// (createIncident = true) and performs NO device isolation — the range is meant to be
// attacked. Deployed at the Sentinel workspace scope (its own resource group).
//
// Detection-as-code: each rule is a YAML file under detections/sentinel/*.yaml in the
// Microsoft Sentinel analytics-rule schema (query inline, entityMappings, tactics /
// relevantTechniques, ISO-8601 periods). This module is only the deployer — it loads each
// YAML with loadYamlContent() and maps it onto the alertRules resource, so the YAML stays
// the single, pipeline-portable source of truth.
//
// Rules carrying a `source:` field are adapted from an external project and credited there and
// in docs/detections.md; see that file for the attribution and licence.
// =====================================================================================

@description('Name of the Sentinel / Log Analytics workspace (in this module\'s target RG).')
param workspaceName string

@description('Optional host-name scope for the __PREFIX__ token in rule host-filters. \'\' (default) = GENERIC / tenant-wide: detect ARTEX on any host, deployable in any environment. Set a prefix only to scope the rules to specific hosts (e.g. a very noisy SOC).')
param hostScopePrefix string = ''

@description('Also deploy the rules marked labDecoy: true, which watch decoys planted by this range (decoy files, the Key Vault honeytoken). Off by default so the pack is generic; the lab deployment turns it on.')
param includeLabDecoyRules bool = false

resource ws 'Microsoft.OperationalInsights/workspaces@2022-10-01' existing = {
  name: workspaceName
}

// One loadYamlContent() per rule (the argument must be a compile-time literal path).
var rules = [
  loadYamlContent('../../../detections/sentinel/honeytoken-keyvault-access.yaml')
  loadYamlContent('../../../detections/sentinel/honeypot-interaction.yaml')
  loadYamlContent('../../../detections/sentinel/kerberoasting-4769.yaml')
  loadYamlContent('../../../detections/sentinel/asrep-roasting-4768.yaml')
  loadYamlContent('../../../detections/sentinel/web-exploitation-request.yaml')
  loadYamlContent('../../../detections/sentinel/planted-cred-file-access.yaml')
  loadYamlContent('../../../detections/sentinel/agentic-artex-code-useragent.yaml')
  loadYamlContent('../../../detections/sentinel/agentic-three-tactics-15min.yaml')
  loadYamlContent('../../../detections/sentinel/nemesiis-request-shapes-iis.yaml')
  loadYamlContent('../../../detections/sentinel/cve105519-authbypass-iis.yaml')
  loadYamlContent('../../../detections/sentinel/mutated-then-success-iis.yaml')
  // --- Wave 1: generic auth-noise + cloud / identity (deployable in any environment) ---
  loadYamlContent('../../../detections/sentinel/bruteforce-single-account.yaml')
  loadYamlContent('../../../detections/sentinel/password-spray-many-accounts.yaml')
  loadYamlContent('../../../detections/sentinel/account-enumeration.yaml')
  loadYamlContent('../../../detections/sentinel/entra-password-spray.yaml')
  loadYamlContent('../../../detections/sentinel/entra-account-enumeration.yaml')
  loadYamlContent('../../../detections/sentinel/azurehound-graph-sweep.yaml')
  loadYamlContent('../../../detections/sentinel/managed-identity-new-ip.yaml')
  loadYamlContent('../../../detections/sentinel/oauth-consent-app-credential.yaml')
  loadYamlContent('../../../detections/sentinel/auth-from-anonymizer-vpn.yaml')
  // --- Wave 2: AD / identity off-IIS + generic IIS exploit pattern + lateral ---
  loadYamlContent('../../../detections/sentinel/dcsync-nondc.yaml')
  loadYamlContent('../../../detections/sentinel/nemesiis-iis-request-pattern.yaml')
  loadYamlContent('../../../detections/sentinel/admin-share-lateral.yaml')
  loadYamlContent('../../../detections/sentinel/eventlog-cleared.yaml')
  // --- Wave 4: persistence / lateral (full-kill-chain coverage) ---
  loadYamlContent('../../../detections/sentinel/persistence-service-task-account.yaml')
  loadYamlContent('../../../detections/sentinel/pass-the-hash.yaml')
  // --- Wave 5: generic agent-driven web attack (any web server, tuned on the Harbourlight run) ---
  loadYamlContent('../../../detections/sentinel/agent-driven-web-attack.yaml')
]

// Lab-decoy rules only make sense where the range planted the decoys.
#disable-next-line BCP053 // optional YAML field, absent on most rules
var deployRules = filter(rules, r => includeLabDecoyRules || !(r.?labDecoy ?? false))

// Map the YAML triggerOperator (gt/lt/eq/ne) onto the ARM enum.
var triggerOpMap = {
  gt: 'GreaterThan'
  lt: 'LessThan'
  eq: 'Equal'
  ne: 'NotEqual'
}

resource alertRules 'Microsoft.SecurityInsights/alertRules@2023-12-01-preview' = [
  for r in deployRules: {
    scope: ws
    name: guid(ws.id, r.key)
    kind: 'Scheduled'
    // Optional YAML fields (Sentinel analytics-rule schema): customDetails surface key columns on
    // the alert and incident, alertDetailsOverride gives each alert a title and description built
    // from its own columns, and eventGroupingSettings picks one alert per result row or per run.
    properties: union({
      displayName: r.name
      description: r.description
      severity: r.severity
      enabled: true
      // Rule host-filters carry a __PREFIX__ token. It defaults to '' so the rules are generic
      // (startswith "" matches every host); set hostScopePrefix only to scope to specific hosts.
      query: replace(r.query, '__PREFIX__', hostScopePrefix)
      queryFrequency: r.queryFrequency
      queryPeriod: r.queryPeriod
      triggerOperator: triggerOpMap[r.triggerOperator]
      triggerThreshold: r.triggerThreshold
      suppressionDuration: 'PT1H'
      suppressionEnabled: false
      tactics: r.tactics
      // The alertRules API accepts parent techniques only (T####); the YAML keeps the accurate
      // sub-techniques (e.g. T1552.001) for documentation, so fold them to parents here and dedupe.
      techniques: union(map(r.relevantTechniques, tech => first(split(tech, '.'))), [])
      entityMappings: r.entityMappings
      incidentConfiguration: {
        createIncident: r.incidentConfiguration.createIncident
        // Grouping is off unless a rule's YAML turns it on; any field it sets overrides the default.
        groupingConfiguration: union({
          enabled: false
          reopenClosedIncident: false
          lookbackDuration: 'PT5H'
          matchingMethod: 'AllEntities'
          groupByEntities: []
          groupByAlertDetails: []
          groupByCustomDetails: []
        }, r.incidentConfiguration.?groupingConfiguration ?? {})
      }
    #disable-next-line BCP053 // optional YAML field, absent on most rules
    }, contains(r, 'customDetails') ? { customDetails: r.?customDetails } : {},
      #disable-next-line BCP053 // optional YAML field, absent on most rules
      contains(r, 'alertDetailsOverride') ? { alertDetailsOverride: r.?alertDetailsOverride } : {},
      #disable-next-line BCP053 // optional YAML field, absent on most rules
      contains(r, 'eventGroupingSettings') ? { eventGroupingSettings: r.?eventGroupingSettings } : {})
  }
]
