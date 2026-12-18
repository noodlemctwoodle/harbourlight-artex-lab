#Requires -Version 7.0
<#
.SYNOPSIS
    Deploys the Defender XDR custom detection rules (alert-only) via the Microsoft Graph
    security API, and migrates any existing isolation/containment rules to alert-only.

.DESCRIPTION
    Defender XDR custom detection rules are NOT ARM/Bicep resources, so they are deployed here
    against https://graph.microsoft.com/beta/security/rules/detectionRules.

    Detection-as-code: each rule is a YAML file under detections/defender-xdr/*.yaml (key,
    displayName, description, severity, category, mitreTechniques, period, impactedAssets, and
    the query inline). This script is only the deployer — it reads each YAML and maps it onto the
    Graph detectionRule payload, so the YAML stays the single, pipeline-portable source of truth.

    Everything created here is ALERT-ONLY: detectionAction.responseActions is forced empty, so a
    match raises an alert + incident and performs NO device isolation, app restriction,
    investigation package collection, file quarantine, or user disable. The range is meant to be
    attacked. A `responseActions:` value in a YAML is ignored for safety.

    A rule's `entityMappings:` block (hosts, accounts, processes, files, ips, urls, registryKeys,
    each a list of objects whose *Column values name query output columns) is sent as
    alertTemplate.entityMappings, which replaced the deprecated impactedAssets. Rules without it
    fall back to impactedAssets. A `customDetails:` map (alert field -> query column) is sent as
    alertTemplate.customDetails. category + mitreTechniques are sent as alertTemplate.tactics, each
    technique under a tactic it belongs to, in place of the deprecated fields.

    Rules carrying a `source:` field are adapted from an external project; the attribution travels
    in the rule description and in docs/detections.md.

    --MigrateIsolationRules (default on) also fixes any legacy rules that isolate a host: it finds
    every existing detection rule whose responseActions contain an isolation/containment action
    and PATCHes responseActions to empty (alert-only). This is the durable replacement for
    disabling those rules.

    Requires a Graph token with CustomDetection.ReadWrite.All (admin consent). The script uses
    the Microsoft.Graph SDK if present, otherwise an Az access token for Graph. Parsing the YAML
    needs the powershell-yaml module (installed to CurrentUser scope if missing).

.PARAMETER DetectionsDir
    Folder of *.yaml XDR detections. Default: the defender-xdr folder next to this script.
.PARAMETER MigrateIsolationRules
    Migrate existing isolation/containment rules to alert-only. Default: $true.
.PARAMETER WhatIf
    Show what would be created/changed without calling Graph write APIs.
#>
[CmdletBinding()]
param(
    [string] $DetectionsDir = (Join-Path $PSScriptRoot 'defender-xdr'),
    [bool]   $MigrateIsolationRules = $true,
    # Optional host-name scope for the __PREFIX__ token in each rule's host filter.
    # '' (default) = GENERIC / tenant-wide: detect ARTEX on ANY host (deployable in any
    # environment). Pass a prefix only to scope the rules to specific hosts.
    [string] $NamePrefix = '',
    # Pre-obtained Graph bearer token (e.g. a CI/pipeline SPN app-only token). When set, it is
    # used verbatim instead of the Microsoft.Graph SDK or an Az access token.
    [string] $GraphToken,
    # Also deploy rules marked `labDecoy: true`, which watch decoys planted by the artex-az-lab
    # range. Off by default so the pack stays generic; pass it only when deploying to the range.
    [switch] $IncludeLabDecoyRules,
    [switch] $WhatIf
)

$ErrorActionPreference = 'Stop'
$base = 'https://graph.microsoft.com/beta/security/rules/detectionRules'

# '' (default) = generic/tenant-wide: detect ARTEX on any host. A prefix scopes to those hosts.
if ($NamePrefix) {
    Write-Host ("Scoping rules to hosts matching prefix '{0}'." -f $NamePrefix) -ForegroundColor Cyan
} else {
    Write-Host 'Generic deployment: rules match any host (tenant-wide ARTEX detection).' -ForegroundColor Cyan
}

# Containment/isolation response-action types that must NOT run against the range.
$isolationTypes = @(
    'isolateDeviceResponseAction', 'restrictAppExecutionResponseAction',
    'collectInvestigationPackageResponseAction', 'runAntivirusScanResponseAction',
    'stopAndQuarantineFileResponseAction', 'forceUserPasswordResetResponseAction',
    'disableUserResponseAction', 'markUserAsCompromisedResponseAction'
)

function Import-Yaml {
    if (-not (Get-Module -ListAvailable -Name 'powershell-yaml')) {
        Write-Host 'Installing powershell-yaml (CurrentUser scope)...' -ForegroundColor Cyan
        Install-Module 'powershell-yaml' -Scope CurrentUser -Force -AllowClobber
    }
    Import-Module 'powershell-yaml' -ErrorAction Stop
}

# ATT&CK parent technique -> the tactics it belongs to (first is used when the rule's category is
# not one of them). Graph's alertTemplate.tactics rejects a technique filed under a tactic it does
# not belong to, and when tactics are derived from the deprecated category + mitreTechniques it
# accepts the request (200) but silently discards the whole update.
$TechniqueTactics = @{
    T1003 = 'CredentialAccess'; T1018 = 'Discovery'; T1021 = 'LateralMovement'; T1027 = 'DefenseEvasion'
    T1041 = 'Exfiltration'; T1046 = 'Discovery'; T1047 = 'Execution'; T1048 = 'Exfiltration'
    T1053 = 'Execution,Persistence,PrivilegeEscalation'; T1055 = 'DefenseEvasion,PrivilegeEscalation'
    T1059 = 'Execution'; T1068 = 'PrivilegeEscalation'; T1069 = 'Discovery'; T1070 = 'DefenseEvasion'
    T1071 = 'CommandAndControl'; T1074 = 'Collection'; T1078 = 'DefenseEvasion,Persistence,PrivilegeEscalation,InitialAccess'
    T1082 = 'Discovery'; T1083 = 'Discovery'; T1087 = 'Discovery'; T1105 = 'CommandAndControl'
    T1110 = 'CredentialAccess'; T1135 = 'Discovery'; T1136 = 'Persistence'; T1140 = 'DefenseEvasion'
    T1190 = 'InitialAccess'; T1197 = 'DefenseEvasion,Persistence'; T1203 = 'Execution'; T1218 = 'DefenseEvasion'
    T1482 = 'Discovery'; T1486 = 'Impact'; T1496 = 'Impact'; T1505 = 'Persistence'
    T1546 = 'Persistence,PrivilegeEscalation'; T1547 = 'Persistence,PrivilegeEscalation'; T1552 = 'CredentialAccess'
    T1558 = 'CredentialAccess'; T1560 = 'Collection'; T1562 = 'DefenseEvasion'; T1567 = 'Exfiltration'
    T1569 = 'Execution'; T1570 = 'LateralMovement'; T1588 = 'ResourceDevelopment'; T1595 = 'Reconnaissance'
}

# Build alertTemplate.tactics from the YAML category and mitreTechniques.
function ConvertTo-Tactics {
    param([string] $Category, [string[]] $Techniques)
    $byTactic = [ordered]@{}
    foreach ($t in $Techniques) {
        $parent = ($t -split '\.')[0]
        if (-not $TechniqueTactics.ContainsKey($parent)) { throw "No tactic known for ${parent}: add it to `$TechniqueTactics" }
        $options = $TechniqueTactics[$parent] -split ','
        $tactic = if ($options -contains $Category) { $Category } else { $options[0] }
        if (-not $byTactic.Contains($tactic)) { $byTactic[$tactic] = [ordered]@{} }
        if (-not $byTactic[$tactic].Contains($parent)) { $byTactic[$tactic][$parent] = [System.Collections.Generic.List[string]]::new() }
        if ($t -ne $parent) { $byTactic[$tactic][$parent].Add($t) }
    }
    @(foreach ($tac in $byTactic.Keys) {
        @{ tactic = $tac; techniques = @(foreach ($p in $byTactic[$tac].Keys) { @{ technique = $p; subTechniques = @($byTactic[$tac][$p]) } }) }
    })
}

# Map an impactedAssets kind from YAML onto a Graph impacted-asset object.
function ConvertTo-ImpactedAsset {
    param([string] $Kind)
    switch ($Kind) {
        'device'  { @{ '@odata.type' = '#microsoft.graph.security.impactedDeviceAsset'; identifier = 'deviceId' } }
        'user'    { @{ '@odata.type' = '#microsoft.graph.security.impactedUserAsset';   identifier = 'accountObjectId' } }
        'mailbox' { @{ '@odata.type' = '#microsoft.graph.security.impactedMailboxAsset'; identifier = 'accountUpn' } }
        default   { $null }
    }
}

function Get-GraphToken {
    if ($script:GraphToken) { return $script:GraphToken }
    if (Get-Command Get-MgContext -ErrorAction SilentlyContinue) {
        if (-not (Get-MgContext)) { Connect-MgGraph -Scopes 'CustomDetection.ReadWrite.All' -NoWelcome }
        return $null  # SDK handles auth; use Invoke-MgGraphRequest
    }
    $t = Get-AzAccessToken -ResourceUrl 'https://graph.microsoft.com'
    # Az 12+ returns Token as a SecureString; normalise to plain text for the Bearer header.
    if ($t.Token -is [System.Security.SecureString]) {
        return [System.Net.NetworkCredential]::new('', $t.Token).Password
    }
    return [string]$t.Token
}

function Invoke-Graph {
    param([string] $Method, [string] $Uri, [object] $Body, [string] $Token)
    $json = if ($Body) { $Body | ConvertTo-Json -Depth 20 } else { $null }
    if (-not $Token -and (Get-Command Invoke-MgGraphRequest -ErrorAction SilentlyContinue)) {
        return Invoke-MgGraphRequest -Method $Method -Uri $Uri -Body $json -ContentType 'application/json'
    }
    $headers = @{ Authorization = "Bearer $Token"; 'Content-Type' = 'application/json' }
    # The detection-rules API throttles bursts (429); wait as told and retry rather than fail the rule.
    for ($attempt = 1; ; $attempt++) {
        try {
            return Invoke-RestMethod -Method $Method -Uri $Uri -Headers $headers -Body $json
        } catch {
            $status = $_.Exception.Response.StatusCode.value__
            if ($status -ne 429 -or $attempt -ge 6) { throw }
            $wait = 30
            $ra = $_.Exception.Response.Headers.RetryAfter
            if ($ra -and $ra.Delta) { $wait = [int][math]::Ceiling($ra.Delta.TotalSeconds) + 1 }
            Write-Host ("  throttled, retrying in {0}s" -f $wait) -ForegroundColor Yellow
            Start-Sleep -Seconds $wait
        }
    }
}

Import-Yaml
$token = Get-GraphToken

# ---- Migrate existing isolation/containment rules to alert-only ----------------------
if ($MigrateIsolationRules) {
    Write-Host '== Scanning existing detection rules for isolation/containment actions ==' -ForegroundColor Cyan
    $existing = (Invoke-Graph -Method GET -Uri $base -Token $token).value
    foreach ($rule in $existing) {
        $actions = @($rule.detectionAction.responseActions)
        $hasIso = $actions | Where-Object { $isolationTypes -contains ($_.'@odata.type' -replace '^#microsoft\.graph\.security\.', '') }
        if ($hasIso) {
            Write-Host ("  migrating to alert-only: {0}" -f $rule.displayName) -ForegroundColor Yellow
            if (-not $WhatIf) {
                $patch = @{ detectionAction = @{ responseActions = @() } }
                Invoke-Graph -Method PATCH -Uri "$base/$($rule.id)" -Body $patch -Token $token | Out-Null
            }
        }
    }
}

# ---- Create / update the range custom detections (alert-only) ------------------------
$existing = (Invoke-Graph -Method GET -Uri $base -Token $token).value
$yamlFiles = Get-ChildItem -Path $DetectionsDir -Filter '*.yaml' | Sort-Object Name
$created = 0; $updated = 0; $failures = @()
foreach ($f in $yamlFiles) {
    $rule = Get-Content $f.FullName -Raw | ConvertFrom-Yaml
    if (-not $rule.displayName -or -not $rule.query) { Write-Warning "skipping $($f.Name): missing displayName/query"; continue }
    if ($rule.labDecoy -and -not $IncludeLabDecoyRules) { Write-Host ("skipping lab-decoy rule: {0}" -f $rule.displayName); continue }

    $assets = @()
    foreach ($k in @($rule.impactedAssets)) {
        $a = ConvertTo-ImpactedAsset -Kind $k
        if ($a) { $assets += $a }
    }

    # entityMappings (column -> entity) supersedes the deprecated impactedAssets. When a rule carries
    # it, send it and drop impactedAssets; a PATCH replaces the whole mapping set.
    $entityMappings = $null
    if ($rule.entityMappings) {
        $entityMappings = @{}
        foreach ($kind in $rule.entityMappings.Keys) { $entityMappings[$kind] = @($rule.entityMappings[$kind]) }
        $assets = @()
    }

    $body = @{
        displayName    = $rule.displayName
        isEnabled      = [bool]($rule.isEnabled ?? $true)
        queryCondition = @{ queryText = ([string]$rule.query).Replace('__PREFIX__', $NamePrefix) }
        schedule       = @{ period = [string]$rule.period }
        detectionAction = @{
            alertTemplate = @{
                title              = $rule.displayName
                description        = [string]$rule.description
                severity           = [string]$rule.severity
                tactics            = @(ConvertTo-Tactics -Category ([string]$rule.category) -Techniques @($rule.mitreTechniques))
                recommendedActions = $null
                impactedAssets     = $assets
            }
            responseActions     = @()          # alert-only — forced empty regardless of YAML
            organizationalScope = $null
        }
    }

    if ($entityMappings) {
        $body.detectionAction.alertTemplate.Remove('impactedAssets')
        $body.detectionAction.alertTemplate.entityMappings = $entityMappings
    }
    # customDetails: alert field name -> query column, shown on the alert (Defender allows 20).
    if ($rule.customDetails) {
        $cd = @{}
        foreach ($k in $rule.customDetails.Keys) { $cd[$k] = [string]$rule.customDetails[$k] }
        $body.detectionAction.alertTemplate.customDetails = $cd
    }

    $match = $existing | Where-Object { $_.displayName -eq $rule.displayName } | Select-Object -First 1
    try {
        if ($match) {
            Write-Host ("updating: {0}" -f $rule.displayName) -ForegroundColor Green
            $ruleId = $match.id
            if (-not $WhatIf) { Invoke-Graph -Method PATCH -Uri "$base/$ruleId" -Body $body -Token $token | Out-Null }
            $updated++
        } else {
            Write-Host ("creating: {0}" -f $rule.displayName) -ForegroundColor Green
            $ruleId = $null
            if (-not $WhatIf) { $ruleId = (Invoke-Graph -Method POST -Uri $base -Body $body -Token $token).id }
            $created++
        }
        # Graph can accept a PATCH (200) and apply none of it, so read the rule back and fail loudly.
        if ($ruleId -and -not $WhatIf) {
            $live = Invoke-Graph -Method GET -Uri "$base/$ruleId" -Token $token
            if ($live.queryCondition.queryText.Trim() -ne $body.queryCondition.queryText.Trim()) {
                throw "Graph accepted the update but did not apply it (query unchanged)"
            }
        }
    } catch {
        # One bad rule must not abort the rest; collect and report every failure in this run.
        $msg = if ($_.ErrorDetails.Message) { $_.ErrorDetails.Message } else { $_.Exception.Message }
        Write-Host ("  FAILED: {0}: {1}" -f $rule.displayName, $msg) -ForegroundColor Red
        $failures += ("{0} :: {1}" -f $f.Name, $msg)
    }
}

Write-Host ("Done. created={0} updated={1} failed={2} (all alert-only)." -f $created, $updated, $failures.Count) -ForegroundColor Cyan
if ($failures.Count) {
    Write-Host '--- failures ---' -ForegroundColor Red
    $failures | ForEach-Object { Write-Host ("  {0}" -f $_) -ForegroundColor Red }
}
