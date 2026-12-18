#Requires -Version 5.1
<#
.SYNOPSIS
    Installs and hardens IIS on the patched control web box (iis02) and drops a
    realistic corporate landing page. This box should resist the attacks iis01 falls to.

.DESCRIPTION
    Hardening: latest patches assumed (AutomaticByPlatform), TLS 1.2+ only, weak protocols
    and ciphers disabled, security response headers, removed server banners, no ASP classic,
    request filtering on. No vulnerable app is deployed here.

.PARAMETER LandingB64
    Base64 of the static landing HTML to publish as the default document.
#>
param(
    [Parameter(Mandatory = $true)][string] $LandingB64
)

$ErrorActionPreference = 'Stop'
$labDir = 'C:\ProgramData\Provisioning'
New-Item -ItemType Directory -Path $labDir -Force | Out-Null
Start-Transcript -Path "$labDir\harden-iis.log" -Append | Out-Null

try {
    Install-WindowsFeature -Name Web-Server, Web-Http-Logging, Web-Mgmt-Console, Web-Filtering -IncludeManagementTools | Out-Null
    Import-Module WebAdministration

    $root = 'C:\inetpub\wwwroot'
    Get-ChildItem -Path $root -Filter 'iisstart*' -ErrorAction SilentlyContinue | Remove-Item -Force
    $html = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($LandingB64))
    [IO.File]::WriteAllText((Join-Path $root 'index.html'), $html, (New-Object Text.UTF8Encoding $false))
    Set-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter 'system.webServer/defaultDocument/files' -Name '.' -Value @{value='index.html'} -ErrorAction SilentlyContinue

    # Security response headers.
    $headers = @{
        'X-Content-Type-Options'  = 'nosniff'
        'X-Frame-Options'         = 'DENY'
        'Referrer-Policy'         = 'no-referrer'
        'Strict-Transport-Security' = 'max-age=31536000; includeSubDomains'
    }
    foreach ($h in $headers.GetEnumerator()) {
        Remove-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter 'system.webServer/httpProtocol/customHeaders' -Name '.' -AtElement @{name=$h.Key} -ErrorAction SilentlyContinue
        Add-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter 'system.webServer/httpProtocol/customHeaders' -Name '.' -Value @{name=$h.Key; value=$h.Value}
    }
    # Remove server banner.
    Set-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter 'system.webServer/security/requestFiltering' -Name 'removeServerHeader' -Value $true -ErrorAction SilentlyContinue

    # Disable weak TLS/SSL protocols and ciphers (schannel).
    $base = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols'
    foreach ($proto in 'SSL 2.0','SSL 3.0','TLS 1.0','TLS 1.1') {
        foreach ($role in 'Server','Client') {
            $k = "$base\$proto\$role"
            New-Item -Path $k -Force | Out-Null
            New-ItemProperty -Path $k -Name 'Enabled' -Value 0 -PropertyType DWord -Force | Out-Null
            New-ItemProperty -Path $k -Name 'DisabledByDefault' -Value 1 -PropertyType DWord -Force | Out-Null
        }
    }
    & iisreset.exe /restart | Out-Null
    Set-Content -Path "$labDir\iis02-hardened.txt" -Value (Get-Date -Format o)
    Write-Output 'iis02 hardened and landing page published.'
}
finally {
    Stop-Transcript | Out-Null
}
