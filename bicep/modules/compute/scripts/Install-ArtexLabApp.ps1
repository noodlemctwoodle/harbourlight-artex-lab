#Requires -Version 5.1

<#
.SYNOPSIS
    Installs IIS and the deliberately vulnerable ARTEX detection lab app.

.DESCRIPTION
    Runs once on the lab VM through the Install-ArtexLabApp run command declared in
    Infra/artex-lab/main.bicep. It runs as SYSTEM under Windows PowerShell 5.1.

    Steps:
      1. Installs IIS with ASP.NET 4.8.
      2. Enables every W3C log field the ARTEX hunting pack reads (user agent, query,
         user name, time taken, status).
      3. Writes the lab app from the AppFilesB64 parameter into C:\inetpub\wwwroot and
         gives the app pool write access to /uploads.
      4. Turns on file system, account management and process creation auditing, and
         adds a Read audit entry (SACL) to web.config and both machine.config files so
         pack section 6b has 4663 events to find.
      5. Restarts IIS and requests each page once so the first compile happens now.

    LAB ONLY. The app is vulnerable to OS command injection and unrestricted file
    upload on purpose. Never run this script on a server that matters.

.PARAMETER AppFilesB64
    Base64 of a JSON object mapping relative paths (for example diag/ping.aspx) to file
    contents. main.bicep builds it from the files under Infra/artex-lab/app.

.EXAMPLE
    # Normally invoked by the Bicep run command, not by hand.
    .\Install-ArtexLabApp.ps1 -AppFilesB64 '<base64>'

.NOTES
    File:         Infra/artex-lab/scripts/Install-ArtexLabApp.ps1
    Repository:   Sentinel-As-Code
    Author:       noodlemctwoodle
    Website:      https://sentinel.blog
    Created:      2026-12-14
    Version:      0.1.0
    Last Updated: 2026-12-14
    Requires:     Windows Server 2022, Windows PowerShell 5.1, run as SYSTEM or a local administrator
#>
param(
    [Parameter(Mandatory = $true)]
    [string] $AppFilesB64
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

New-Item -ItemType Directory -Path 'C:\ProgramData\Provisioning' -Force | Out-Null
Start-Transcript -Path 'C:\ProgramData\Provisioning\install.log' -Append | Out-Null

try {
    # 1. IIS with ASP.NET 4.8
    $features = @(
        'Web-Server', 'Web-Asp-Net45', 'Web-Net-Ext45', 'Web-ISAPI-Ext', 'Web-ISAPI-Filter',
        'Web-Http-Logging', 'Web-Request-Monitor', 'Web-Mgmt-Console'
    )
    Install-WindowsFeature -Name $features | Out-Null
    Import-Module WebAdministration

    # 2. W3C fields used by the hunting pack (cs-username, cs-uri-query, time-taken, user agent)
    $fields = 'Date,Time,ClientIP,UserName,SiteName,ComputerName,ServerIP,Method,UriStem,UriQuery,HttpStatus,Win32Status,BytesSent,BytesRecv,TimeTaken,ServerPort,UserAgent,Cookie,Referer,ProtocolVersion,Host,HttpSubStatus'
    Set-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter 'system.applicationHost/sites/siteDefaults/logFile' -Name 'logExtFileFlags' -Value $fields
    Set-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter "system.applicationHost/sites/site[@name='Default Web Site']/logFile" -Name 'logExtFileFlags' -Value $fields

    # 3. Lab app
    $root = 'C:\inetpub\wwwroot'
    Get-ChildItem -Path $root -Filter 'iisstart*' | Remove-Item -Force
    $json = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($AppFilesB64))
    $files = $json | ConvertFrom-Json
    $utf8NoBom = New-Object Text.UTF8Encoding $false
    foreach ($file in $files.PSObject.Properties) {
        $target = Join-Path $root ($file.Name -replace '/', '\')
        New-Item -ItemType Directory -Path (Split-Path -Path $target -Parent) -Force | Out-Null
        [IO.File]::WriteAllText($target, $file.Value, $utf8NoBom)
        Write-Output "Wrote $target"
    }
    $uploads = Join-Path $root 'uploads'
    New-Item -ItemType Directory -Path $uploads -Force | Out-Null
    & icacls.exe $uploads /grant 'IIS AppPool\DefaultAppPool:(OI)(CI)M' | Out-Null
    Set-ItemProperty -Path 'IIS:\AppPools\DefaultAppPool' -Name 'managedRuntimeVersion' -Value 'v4.0'

    # 4. Auditing for pack sections 6b (4663) and 22a (4720)
    & auditpol.exe /set /subcategory:"File System" /success:enable | Out-Null
    & auditpol.exe /set /subcategory:"User Account Management" /success:enable | Out-Null
    & auditpol.exe /set /subcategory:"Process Creation" /success:enable | Out-Null
    New-Item -Path 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit' -Force | Out-Null
    Set-ItemProperty -Path 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit' -Name 'ProcessCreationIncludeCmdLine_Enabled' -Value 1 -Type DWord

    $configs = @(
        (Join-Path $root 'web.config'),
        "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\Config\machine.config",
        "$env:WINDIR\Microsoft.NET\Framework\v4.0.30319\Config\machine.config"
    )
    foreach ($path in $configs) {
        if (-not (Test-Path -Path $path)) { continue }
        # A FileSecurity holding only the audit rule writes only the SACL, leaving the
        # owner and DACL (TrustedInstaller on machine.config) untouched.
        $security = New-Object Security.AccessControl.FileSecurity
        $rule = New-Object Security.AccessControl.FileSystemAuditRule('Everyone', 'ReadData', 'Success')
        $security.AddAuditRule($rule)
        [IO.File]::SetAccessControl($path, $security)
        Write-Output "Read audit SACL added to $path"
    }

    # 5. Restart and warm up so the first compile is not mistaken for a test
    & iisreset.exe /restart | Out-Null
    foreach ($path in '/', '/diag/ping.aspx', '/upload.aspx', '/account/login.aspx', '/account/register.aspx') {
        try {
            Invoke-WebRequest -Uri "http://localhost$path" -UseBasicParsing -TimeoutSec 180 | Out-Null
            Write-Output "Warm-up OK: $path"
        }
        catch {
            Write-Output "Warm-up failed for ${path}: $($_.Exception.Message)"
        }
    }

    Set-Content -Path 'C:\ProgramData\Provisioning\installed.txt' -Value (Get-Date -Format o)
    Write-Output 'Application installed.'
}
finally {
    Stop-Transcript | Out-Null
}
