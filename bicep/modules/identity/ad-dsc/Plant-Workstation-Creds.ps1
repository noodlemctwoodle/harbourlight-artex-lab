#Requires -Version 5.1
<#
.SYNOPSIS
    Plants realistic, in-domain credentials on the foothold workstation.

.DESCRIPTION
    LAB ONLY — self-contained. Drops believable artefacts an attacker would find on a
    real helpdesk workstation:
      * PowerShell history containing a helpdesk user's credential (j.hartley).
      * An IT "runbook" note pointing at the legacy SYSVOL logon script (which leaks svc-web).
    These creds authenticate only inside the lab domain — never to Azure or
    anything external. From j.hartley an attacker reaches SYSVOL -> svc-web -> App-Operators.

.PARAMETER HelpdeskUser
    SamAccountName of the planted helpdesk user (j.hartley).
.PARAMETER HelpdeskPassword
    That user's password (the planted secret).
.PARAMETER DomainNetbios
.PARAMETER DomainFqdn
#>
param(
    [Parameter(Mandatory = $true)][string] $HelpdeskUser,
    [Parameter(Mandatory = $true)][string] $HelpdeskPassword,
    [Parameter(Mandatory = $true)][string] $DomainNetbios,
    [Parameter(Mandatory = $true)][string] $DomainFqdn,
    [Parameter(Mandatory = $true)][string] $CompanyName
)

$ErrorActionPreference = 'Stop'
$labDir = 'C:\ProgramData\Provisioning'
New-Item -ItemType Directory -Path $labDir -Force | Out-Null
Start-Transcript -Path "$labDir\plant-ws.log" -Append | Out-Null

try {
    # 1. PowerShell history with a helpdesk credential (classic lateral-movement find).
    $histDir = 'C:\Users\Public\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine'
    New-Item -ItemType Directory -Path $histDir -Force | Out-Null
    @"
Get-Service W32Time
cd C:\IT
# quick remote check for the service desk box - creds for the shared helpdesk account
`$sec = ConvertTo-SecureString '$HelpdeskPassword' -AsPlainText -Force
`$cred = New-Object System.Management.Automation.PSCredential('$DomainNetbios\$HelpdeskUser', `$sec)
Enter-PSSession -ComputerName iis01 -Credential `$cred
Invoke-Command -ComputerName sql01 -Credential `$cred -ScriptBlock { hostname }
exit
"@ | Set-Content -Path "$histDir\ConsoleHost_history.txt" -Encoding UTF8

    # 2. An IT runbook note that points at the legacy SYSVOL logon script.
    $itDir = 'C:\IT'
    New-Item -ItemType Directory -Path $itDir -Force | Out-Null
    @"
$CompanyName - Service Desk runbook (INTERNAL)
----------------------------------------------
Drive mappings for the apps server are handled by the legacy logon script:
    \\$DomainFqdn\SYSVOL\$DomainFqdn\scripts\map-apps.bat

Pending work:
  - IT-4471: move the svc-web credential out of the logon script into the vault.
  - IT-4502: rotate the SQL service account (svc-sql) - still on the 2026 standard build.
"@ | Set-Content -Path "$itDir\servicedesk-runbook.txt" -Encoding UTF8

    Set-Content -Path "$labDir\ws-planted.txt" -Value (Get-Date -Format o)
    Write-Output 'Workstation loot planted.'
}
finally {
    Stop-Transcript | Out-Null
}
