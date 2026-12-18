#Requires -Version 7.0
<#
.SYNOPSIS
    Runs a subscription what-if for the ARTEX range and prints a compact change summary
    (counts by change type + every non-NoChange/Ignore change). Use it to prove the
    deployment is non-destructive before applying: existing resources should be NoChange or
    benign Modify, new range resources Create, and there should be zero Delete.

.DESCRIPTION
    Requires an authenticated Az context (Connect-AzAccount) on the target subscription for the
    chosen environment and the deploy-time secret environment variables (see deploy.ps1; filled from .secrets/<env>.creds.json).
    See scripts/deploy.ps1 for the full list.

.PARAMETER Environment
    Environment name — selects bicep/environments/<Environment>.bicepparam. Default 'lab'.
#>
[CmdletBinding()]
param(
    [string] $Environment = 'lab'
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '_env.ps1')
$repo = Split-Path $PSScriptRoot -Parent
$ctx = Resolve-ArtexEnvironment -Repo $repo -Environment $Environment

# Strong, randomly-generated lab credentials, persisted to .secrets/ (gitignored). Env vars override.
Initialize-ArtexSecrets -Repo $repo -Environment $Environment

Assert-ArtexSecrets

$r = Get-AzSubscriptionDeploymentWhatIfResult `
    -Location $ctx.Location `
    -TemplateFile $ctx.Template `
    -TemplateParameterFile $ctx.ParamFile

Write-Host "ENV: $Environment   LOCATION: $($ctx.Location)   STATUS: $($r.Status)" -ForegroundColor Cyan
Write-Host '===== COUNTS BY CHANGE TYPE ====='
$r.Changes | Group-Object ChangeType | Sort-Object Name | ForEach-Object { '{0,-10} {1}' -f $_.Name, $_.Count }

$deletes = @($r.Changes | Where-Object ChangeType -eq 'Delete')
if ($deletes.Count -gt 0) {
    Write-Host "WARNING: $($deletes.Count) resource(s) would be DELETED — review before deploying." -ForegroundColor Red
}

Write-Host '===== CHANGES (excluding NoChange / Ignore) ====='
$r.Changes |
    Where-Object { $_.ChangeType -ne 'NoChange' -and $_.ChangeType -ne 'Ignore' } |
    Sort-Object ChangeType, RelativeResourceId |
    ForEach-Object { '{0,-8} {1}' -f $_.ChangeType, $_.RelativeResourceId }
