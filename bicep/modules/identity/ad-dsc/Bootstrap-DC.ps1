#Requires -Version 5.1
<#
.SYNOPSIS
    Promotes the domain controller to a new AD forest, then schedules the seed script to run after
    the promotion reboot. Invoked once by the CustomScript extension in domain-controller.bicep.

.DESCRIPTION
    AD DS promotion reboots the machine, so a single extension run cannot finish the job.
    This script:
      1. Installs AD DS + DNS + management tools.
      2. Writes Seed-Identity.ps1 (passed as base64) and the optional MDI installer to disk.
      3. Promotes the forest with Install-ADDSForest (which reboots).
      4. Registers a run-once scheduled task that runs Seed-Identity.ps1 as SYSTEM at the
         next boot, then deletes itself.

    LAB ONLY. The seeded domain is deliberately weak (kerberoastable SPN, AS-REP user, ACL
    misconfig). It is self-contained: no credential is valid outside this resource group.

.PARAMETER DomainFqdn
    e.g. corp.harbourlight.local
.PARAMETER DomainNetbios
    e.g. HARBOURLIGHT
.PARAMETER CompanyName
    Company display name (persona).
.PARAMETER SafeModePassword
    DSRM password (its own unique secret, never the Domain Admin password). On an existing DC
    it is re-synced on every run so the live DSRM value always matches the recorded secret.
.PARAMETER SeedScriptB64
    Base64 of Seed-Identity.ps1.
.PARAMETER SvcSqlPassword / SvcWebPassword / DomainUserPassword
    Intentional lab credentials seeded into AD (written into seed-params.json here).
.PARAMETER IisAdminPassword
    Password for adm-iis, the dedicated Tier 1 IIS administrator (a real admin, not a lure).
#>
param(
    [Parameter(Mandatory = $true)][string] $DomainFqdn,
    [Parameter(Mandatory = $true)][string] $DomainNetbios,
    [Parameter(Mandatory = $true)][string] $CompanyName,
    [Parameter(Mandatory = $true)][string] $SafeModePassword,
    [Parameter(Mandatory = $true)][string] $SeedScriptB64,
    [Parameter(Mandatory = $true)][string] $SvcSqlPassword,
    [Parameter(Mandatory = $true)][string] $SvcWebPassword,
    [Parameter(Mandatory = $true)][string] $DomainUserPassword,
    [Parameter(Mandatory = $true)][string] $IisAdminPassword
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$labDir = 'C:\ProgramData\Provisioning'
New-Item -ItemType Directory -Path $labDir -Force | Out-Null
# seed-params.json holds admin secrets until the seed deletes it: SYSTEM + Administrators only.
& icacls.exe $labDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
Start-Transcript -Path "$labDir\bootstrap-dc.log" -Append | Out-Null

try {
    # Idempotent: if already a DC for this domain, go straight to seeding.
    $alreadyDc = $false
    try {
        $cs = Get-WmiObject Win32_ComputerSystem
        if ($cs.DomainRole -ge 4) { $alreadyDc = $true }
    } catch {}

    # Drop the seed script to disk for the post-reboot task.
    [IO.File]::WriteAllText("$labDir\Seed-Identity.ps1",
        [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($SeedScriptB64)))

    # Build the seed parameters (domain + the intentional lab credentials).
    $seed = @{
        domainFqdn = $DomainFqdn
        netbios    = $DomainNetbios
        company    = $CompanyName
        passwords  = @{
            svcSqlPassword   = $SvcSqlPassword
            svcWebPassword   = $SvcWebPassword
            userPassword     = $DomainUserPassword
            iisAdminPassword = $IisAdminPassword
        }
    } | ConvertTo-Json -Depth 5
    [IO.File]::WriteAllText("$labDir\seed-params.json", $seed)

    # Register the run-once seed task (runs as SYSTEM at startup; self-deletes).
    $taskName = 'ProvisioningSeed'
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' `
        -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$labDir\Seed-Identity.ps1`" -ParamsPath `"$labDir\seed-params.json`""
    $trigger = New-ScheduledTaskTrigger -AtStartup
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Hours 2)
    Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
    Write-Output "Registered seed task $taskName"

    if ($alreadyDc) {
        # Keep DSRM in step with the recorded secret: sync it from a short-lived disabled account.
        Import-Module ActiveDirectory
        $tmp = 'tmp' + [guid]::NewGuid().ToString('N').Substring(0, 10)
        New-ADUser -Name $tmp -SamAccountName $tmp -Enabled $false `
            -AccountPassword (ConvertTo-SecureString $SafeModePassword -AsPlainText -Force) `
            -Path "CN=Users,$((Get-ADDomain).DistinguishedName)"
        try {
            $sync = ntdsutil "set dsrm password" "sync from domain account $tmp" q q 2>&1 | Out-String
            if ($sync -match 'successfully') { Write-Output 'DSRM password synchronised.' }
            else { Write-Output 'DSRM sync did not report success.' }
        }
        finally { Remove-ADUser -Identity $tmp -Confirm:$false }

        Write-Output 'Already a domain controller; running seed now.'
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$labDir\Seed-Identity.ps1" -ParamsPath "$labDir\seed-params.json"
        return
    }

    Install-WindowsFeature -Name AD-Domain-Services, DNS, RSAT-AD-Tools, RSAT-ADDS, GPMC -IncludeManagementTools | Out-Null
    Import-Module ADDSDeployment

    $securePwd = ConvertTo-SecureString $SafeModePassword -AsPlainText -Force
    Install-ADDSForest `
        -DomainName $DomainFqdn `
        -DomainNetbiosName $DomainNetbios `
        -SafeModeAdministratorPassword $securePwd `
        -InstallDns `
        -DomainMode 'WinThreshold' `
        -ForestMode 'WinThreshold' `
        -NoRebootOnCompletion:$false `
        -Force
    # Install-ADDSForest triggers the reboot; the seed task runs on next boot.
    Write-Output 'Forest promotion requested; rebooting.'
}
finally {
    Stop-Transcript | Out-Null
}
