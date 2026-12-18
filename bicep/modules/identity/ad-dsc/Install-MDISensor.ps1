#Requires -Version 5.1
<#
.SYNOPSIS
    Prepares the gMSA Directory Service Account, installs the Microsoft Defender for Identity
    (MDI) v2.x sensor and configures the Windows auditing the sensor needs, on the domain
    controller.

.DESCRIPTION
    Runs after the domain is up. Safe to re-run: each step checks before it changes anything.
      1. Create the KDS root key (effective immediately) if missing.
      2. Create the gMSA DSA (default svc-mdi) and allow the DC to use it.
      3. Grant the gMSA read over the Deleted Objects container (full MDI coverage).
      4. Download the sensor package (when PackageUri is given), check the installer is signed
         by Microsoft, and install it silently with the access key. Skipped when the sensor
         service already exists.
      5. Configure auditing with Microsoft's DefenderForIdentity module (pinned version, signature
         checked): advanced audit policy and NTLM auditing through two GPOs linked to the Domain
         Controllers OU, plus the auditing entries on the domain root. The v2.x sensor does not
         configure auditing itself, and the portal raises health issues until this is done.

    The Identity workspace is created once in the Defender portal (Settings > Identities). The
    package URL and access key come from there, or from Graph
    (/security/identities/sensors/getDeploymentPackageUri and getDeploymentAccessKey). The key
    is only used at install, so regenerate it once the sensor shows up: the installer takes it
    on its command line, which Defender for Endpoint records.

    The DC egress must allow *.atp.azure.com (sensor) and the PowerShell Gallery (step 5).

    After install, add the gMSA as the Directory Service Account in the portal
    (Settings > Identities > Directory services accounts, account name "<gmsa>$", Group managed
    service account ticked). That step is portal-only.

.PARAMETER AccessKey
    MDI workspace access key.
.PARAMETER PackageUri
    Optional. Download URL of the sensor package zip ("Azure ATP Sensor Setup.zip"). The URL the
    portal or Graph hands out is short-lived. Empty = the package is already staged.
.PARAMETER PackageDir
    Where the package is extracted (or already staged). Default C:\ProgramData\Provisioning\mdi.
.PARAMETER GmsaName
    gMSA sAMAccountName (without the trailing $). Default svc-mdi.
.PARAMETER ModuleVersion
    DefenderForIdentity module version used for the audit configuration.
#>
param(
    [Parameter(Mandatory = $true)][string] $AccessKey,
    [string] $PackageUri = '',
    [string] $PackageDir = 'C:\ProgramData\Provisioning\mdi',
    [string] $GmsaName = 'svc-mdi',
    [string] $ModuleVersion = '1.0.0.5'
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$labDir = 'C:\ProgramData\Provisioning'
New-Item -ItemType Directory -Path $labDir -Force | Out-Null
Start-Transcript -Path "$labDir\install-mdi.log" -Append | Out-Null

function Assert-MicrosoftSigned([string] $Path) {
    $sig = Get-AuthenticodeSignature -FilePath $Path
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') {
        throw "$Path is not validly signed by Microsoft (status $($sig.Status)). Stopping."
    }
}

try {
    Import-Module ActiveDirectory
    $domain = Get-ADDomain

    # 1. KDS root key (backdated 10 hours so a single-DC lab can use it at once).
    if (-not (Get-KdsRootKey -ErrorAction SilentlyContinue)) {
        Add-KdsRootKey -EffectiveTime ((Get-Date).AddHours(-10)) | Out-Null
        Write-Output 'Created KDS root key.'
    }

    # 2. gMSA DSA, retrievable by the DCs in MDI-DSA-Hosts.
    $dcGroupName = 'MDI-DSA-Hosts'
    if (-not (Get-ADGroup -Filter "Name -eq '$dcGroupName'" -ErrorAction SilentlyContinue)) {
        New-ADGroup -Name $dcGroupName -GroupScope Global -GroupCategory Security | Out-Null
    }
    Add-ADGroupMember -Identity $dcGroupName -Members (Get-ADComputer -Identity $env:COMPUTERNAME) -ErrorAction SilentlyContinue
    if (-not (Get-ADServiceAccount -Filter "Name -eq '$GmsaName'" -ErrorAction SilentlyContinue)) {
        New-ADServiceAccount -Name $GmsaName -DNSHostName "$GmsaName.$($domain.DNSRoot)" `
            -PrincipalsAllowedToRetrieveManagedPassword $dcGroupName | Out-Null
        Write-Output "Created gMSA $GmsaName."
        # The DC's Kerberos tickets predate the group membership: refresh them so it can read the password now.
        & klist.exe -li 0x3e7 purge | Out-Null
    }
    Write-Output "gMSA $GmsaName usable by this DC: $(Test-ADServiceAccount -Identity $GmsaName)"

    # 3. Grant the gMSA read over the Deleted Objects container.
    $deletedDn = "CN=Deleted Objects,$($domain.DistinguishedName)"
    & dsacls.exe $deletedDn /takeownership | Out-Null
    & dsacls.exe $deletedDn /G "$($domain.NetBIOSName)\$GmsaName`$:LCRP" | Out-Null

    # 4. Sensor install.
    if (Get-Service -Name AATPSensor -ErrorAction SilentlyContinue) {
        Write-Output 'MDI sensor already installed; skipping the installer.'
    }
    else {
        New-Item -ItemType Directory -Path $PackageDir -Force | Out-Null
        if ($PackageUri) {
            $zip = Join-Path $PackageDir 'sensor.zip'
            Invoke-WebRequest -Uri $PackageUri -OutFile $zip -UseBasicParsing
            Expand-Archive -Path $zip -DestinationPath $PackageDir -Force
            Remove-Item -Path $zip -Force
        }
        $setup = Get-ChildItem -Path $PackageDir -Filter 'Azure ATP Sensor Setup.exe' -File | Select-Object -First 1
        if (-not $setup) { throw "MDI installer not found in $PackageDir. Pass PackageUri or stage the extracted package there." }
        Assert-MicrosoftSigned $setup.FullName
        $setupArgs = "/quiet NetFrameworkCommandLineArguments=`"/q`" AccessKey=`"$AccessKey`""
        $proc = Start-Process -FilePath $setup.FullName -ArgumentList $setupArgs -Wait -PassThru
        Write-Output "MDI sensor installer exit code: $($proc.ExitCode)"
        if ($proc.ExitCode -ne 0) { throw "MDI sensor installer failed with exit code $($proc.ExitCode)." }
        Set-Content -Path "$labDir\mdi-installed.txt" -Value (Get-Date -Format o)
    }

    # 5. Windows auditing for the v2.x sensor (Microsoft's module, pinned and signature checked).
    if (-not (Get-Module -ListAvailable -Name DefenderForIdentity | Where-Object Version -eq $ModuleVersion)) {
        Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Force -Scope AllUsers | Out-Null
        Install-Module -Name DefenderForIdentity -RequiredVersion $ModuleVersion -Repository PSGallery -Scope AllUsers -Force
    }
    $module = Get-Module -ListAvailable -Name DefenderForIdentity | Where-Object Version -eq $ModuleVersion | Select-Object -First 1
    Assert-MicrosoftSigned (Join-Path $module.ModuleBase 'DefenderForIdentity.psd1')
    Import-Module -Name $module.Path -Force
    $auditing = 'AdvancedAuditPolicyDCs', 'NTLMAuditing', 'DomainObjectAuditing'
    Set-MDIConfiguration -Mode Domain -Configuration $auditing -Force | Out-Null
    & gpupdate.exe /target:computer /force | Out-Null
    Get-MDIConfiguration -Mode Domain -Configuration $auditing |
        ForEach-Object { Write-Output ("{0}: configured={1}" -f $_.Configuration, $_.Status) }

    $svc = Get-Service -Name AATPSensor -ErrorAction SilentlyContinue
    Write-Output "AATPSensor service: $(if ($svc) { $svc.Status } else { 'missing' })"
}
finally {
    Stop-Transcript | Out-Null
}
