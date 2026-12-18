#Requires -Version 5.1
<#
.SYNOPSIS
    Plants the foothold credential on the vulnerable IIS web box and overlays a
    realistic corporate landing page.

.DESCRIPTION
    LAB ONLY — self-contained. Adds a believable application connection string to the web
    root that leaks the svc-web domain credential (the first hop of the kill-chain), and
    replaces the lab-branded default page with a realistic internal portal page. The
    deliberately vulnerable endpoints (diag/ping.aspx, upload.aspx, admin) are left intact.

    The planted credential authenticates only inside the lab domain — never to
    Azure or anything external.

.PARAMETER SvcWebPassword
    Password for svc-web (intentional lab credential, discoverable by design).
.PARAMETER DomainNetbios
.PARAMETER DefaultAspxB64
    Base64 of the realistic default.aspx landing page.
#>
param(
    [Parameter(Mandatory = $true)][string] $SvcWebPassword,
    [Parameter(Mandatory = $true)][string] $DomainNetbios,
    [Parameter(Mandatory = $true)][string] $DomainFqdn,
    [Parameter(Mandatory = $true)][string] $CompanyName,
    [Parameter(Mandatory = $true)][string] $DefaultAspxB64
)

$ErrorActionPreference = 'Stop'
$root = 'C:\inetpub\wwwroot'
$labDir = 'C:\ProgramData\Provisioning'
New-Item -ItemType Directory -Path $labDir -Force | Out-Null
Start-Transcript -Path "$labDir\plant-iis-loot.log" -Append | Out-Null

try {
    $utf8 = New-Object Text.UTF8Encoding $false

    # 1. Realistic landing page (overwrites default.aspx). The committed page uses a
    #    __COMPANY__ token so the persona comes from config, not a hardcoded name.
    $html = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($DefaultAspxB64))
    $html = $html.Replace('__COMPANY__', $CompanyName)
    [IO.File]::WriteAllText((Join-Path $root 'default.aspx'), $html, $utf8)

    # 2. Planted connection string leaking svc-web (a believable app config include).
    $connDir = Join-Path $root 'App_Config'
    New-Item -ItemType Directory -Path $connDir -Force | Out-Null
    @"
<?xml version="1.0" encoding="utf-8"?>
<!-- $CompanyName logistics app - database configuration -->
<connectionStrings>
  <add name="${CompanyName}App"
       connectionString="Server=sql01.$DomainFqdn;Database=${CompanyName}Logistics;User ID=$DomainNetbios\svc-web;Password=$SvcWebPassword;Integrated Security=False;MultipleActiveResultSets=True"
       providerName="System.Data.SqlClient" />
</connectionStrings>
"@ | Set-Content -Path (Join-Path $connDir 'connectionStrings.config') -Encoding UTF8

    Set-Content -Path "$labDir\iis01-loot-planted.txt" -Value (Get-Date -Format o)
    Write-Output 'iis01 loot planted and landing page overlaid.'
}
finally {
    Stop-Transcript | Out-Null
}
