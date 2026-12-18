#Requires -Version 7.0
<#
.SYNOPSIS
    Deploys the ARTEX range (subscription-scoped) for a named environment. Non-destructive by
    design — run scripts/whatif.ps1 first and confirm zero deletes.

.DESCRIPTION
    Requires an authenticated Az context (Connect-AzAccount) on the target subscription for the
    chosen environment. Every tenant/subscription-specific value lives in the environment config
    file bicep/environments/<Environment>.bicepparam — nothing is hardcoded in main.bicep.

    Environment variables (secrets, never committed). Initialize-ArtexSecrets fills any that are
    unset from .secrets/<env>.creds.json, generating strong unique values for missing keys:
      ARTEXLAB_DA_PASSWORD            Domain Admin (domain RID 500, the DC built-in admin); domain-join credential.
      ARTEXLAB_DSRM_PASSWORD          DC Directory Services Restore Mode password.
      ARTEXLAB_IISADMIN_PASSWORD      adm-iis, the dedicated Tier 1 web admin (IIS-Admins).
      ARTEXLAB_IIS01_ADMIN_PASSWORD   iis01 local admin   (each host has its own; none is shared).
      ARTEXLAB_LNX01_ADMIN_PASSWORD   lnx01 local admin.
      ARTEXLAB_WS01_ADMIN_PASSWORD    ws01 local admin.
      ARTEXLAB_IIS02_ADMIN_PASSWORD   iis02 local admin.
      ARTEXLAB_HPOT01_ADMIN_PASSWORD  honeypot local admin.
      ARTEXLAB_SVCSQL_PASSWORD  (optional) overrides the seeded svc-sql lab password.
      ARTEXLAB_SVCWEB_PASSWORD  (optional) overrides the seeded svc-web lab password.
      ARTEXLAB_USER_PASSWORD    (optional) overrides the seeded domain-user lab password.
      ARTEXLAB_MDI_ACCESSKEY    (optional) MDI v2.x sensor access key; empty skips the sensor install.
      ARTEXLAB_MDI_PACKAGE_URI  (optional) MDI sensor package download URL (short-lived); empty =
                                the package is already extracted on the DC.

    After this completes, deploy the Defender XDR custom detections separately:
      pwsh detections/deploy-detections.ps1

.PARAMETER Environment
    Environment name — selects bicep/environments/<Environment>.bicepparam. Default 'lab'.
.PARAMETER Name
    Deployment name. Default artex-range-<timestamp>.
.PARAMETER SkipWhatIf
    Skip the pre-deployment what-if confirmation (not recommended).
#>
[CmdletBinding()]
param(
    [string] $Environment = 'lab',
    [string] $Name = "artex-range-$(Get-Date -Format yyyyMMdd-HHmmss)",
    [switch] $SkipWhatIf
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '_env.ps1')
$repo = Split-Path $PSScriptRoot -Parent
$ctx = Resolve-ArtexEnvironment -Repo $repo -Environment $Environment

# Strong, randomly-generated lab credentials, persisted to .secrets/ (gitignored). Env vars override.
Initialize-ArtexSecrets -Repo $repo -Environment $Environment

Assert-ArtexSecrets

if (-not $SkipWhatIf) {
    & (Join-Path $PSScriptRoot 'whatif.ps1') -Environment $Environment
    $ok = Read-Host 'Proceed with deployment? Confirm there are zero deletes above. (yes/no)'
    if ($ok -ne 'yes') { Write-Host 'Aborted.'; return }
}

Write-Host "Deploying '$Name' ($Environment) to $($ctx.Location) ..." -ForegroundColor Cyan
New-AzSubscriptionDeployment `
    -Name $Name `
    -Location $ctx.Location `
    -TemplateFile $ctx.Template `
    -TemplateParameterFile $ctx.ParamFile `
    -Verbose

Write-Host 'Deployment submitted. Next: pwsh detections/deploy-detections.ps1' -ForegroundColor Cyan
