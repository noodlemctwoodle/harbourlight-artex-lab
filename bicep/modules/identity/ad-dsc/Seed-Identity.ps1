#Requires -Version 5.1
<#
.SYNOPSIS
    Seeds the lab domain with realistic identity terrain and deliberate,
    BloodHound-discoverable attack paths. Runs once (via a run-once scheduled task) after
    the DC promotion reboot, as SYSTEM.

.DESCRIPTION
    LAB ONLY — self-contained. Every credential here authenticates only inside this domain;
    none works against Azure, Entra ID or any external service.

    Deliberate lures (all discoverable with SharpHound/BloodHound), and every one DEAD-ENDS
    below Domain Admin:
      * Kerberoast:  svc-sql has an SPN and a crackable password; member of Server-Admins.
      * AS-REP roast: l.bauer has DoesNotRequirePreAuth set.
      * ACL lure:    App-Operators has GenericAll over Server-Admins. Server-Admins holds no
                     rights anywhere, so taking it over gains nothing.
      * Planted cred in SYSVOL (a scripts share) reveals svc-web.

    The kill-chain the planted loot supports stops short of the domain:
      iis01 (web.config leaks svc-web) -> App-Operators -> Server-Admins -> (nothing).

    Tier 0 is hardened so Domain Admin is unreachable:
      * The DA (domain RID 500) is not delegable. It is NOT in Protected Users, because Azure
        Bastion (Developer SKU) signs in with NTLM and Protected Users blocks NTLM.
      * GPO "Tier 0 - Deny Privileged Logon on Member Systems": Domain/Enterprise Admins cannot
        log on to member servers or workstations, so DA credentials never land on a box an
        attacker can reach.
      * ms-DS-MachineAccountQuota = 0, Print Spooler off on the DC, LSA protection on the DC.
      * A dedicated Tier 1 admin (adm-iis, via IIS-Admins) administers the web tier instead of
        the DA.

.PARAMETER ParamsPath
    Path to seed-params.json: { domainFqdn, netbios, company, passwords{...} }.
#>
param(
    [Parameter(Mandatory = $true)][string] $ParamsPath
)

$ErrorActionPreference = 'Stop'
$labDir = 'C:\ProgramData\Provisioning'
Start-Transcript -Path "$labDir\seed-identity.log" -Append | Out-Null

function Wait-ForAdws {
    for ($i = 0; $i -lt 60; $i++) {
        try { Import-Module ActiveDirectory -ErrorAction Stop; Get-ADDomain -ErrorAction Stop | Out-Null; return } catch { Start-Sleep 15 }
    }
    throw 'AD Web Services did not become ready in time.'
}

try {
    $p = Get-Content $ParamsPath -Raw | ConvertFrom-Json
    $pw = $p.passwords
    Wait-ForAdws

    $dom = Get-ADDomain
    $base = $dom.DistinguishedName
    $nb = $p.netbios

    function Sec([string]$v) { ConvertTo-SecureString $v -AsPlainText -Force }
    function Ensure-OU([string]$name, [string]$path) {
        $dn = "OU=$name,$path"
        if (-not (Get-ADOrganizationalUnit -Filter "distinguishedName -eq '$dn'" -ErrorAction SilentlyContinue)) {
            New-ADOrganizationalUnit -Name $name -Path $path -ProtectedFromAccidentalDeletion $false | Out-Null
        }
        return $dn
    }
    function Ensure-Group([string]$name, [string]$path) {
        if (-not (Get-ADGroup -Filter "name -eq '$name'" -ErrorAction SilentlyContinue)) {
            New-ADGroup -Name $name -GroupScope Global -GroupCategory Security -Path $path | Out-Null
        }
        return (Get-ADGroup -Identity $name)
    }
    function Ensure-User([string]$sam, [string]$display, [string]$path, [string]$password, [hashtable]$extra) {
        $u = Get-ADUser -Filter "SamAccountName -eq '$sam'" -ErrorAction SilentlyContinue
        if (-not $u) {
            $params = @{
                Name = $display; SamAccountName = $sam; DisplayName = $display
                UserPrincipalName = "$sam@$($p.domainFqdn)"; Path = $path
                AccountPassword = (Sec $password); Enabled = $true
                PasswordNeverExpires = $true; ChangePasswordAtLogon = $false
            }
            New-ADUser @params | Out-Null
            $u = Get-ADUser -Identity $sam
        }
        if ($extra) { Set-ADUser -Identity $sam @extra }
        return $u
    }

    # --- OU structure --------------------------------------------------------------
    $ouMeridian = Ensure-OU 'Meridian' $base
    $ouUsers    = Ensure-OU 'Users' $ouMeridian
    $ouServers  = Ensure-OU 'Servers' $ouMeridian
    $ouWks      = Ensure-OU 'Workstations' $ouMeridian
    $ouSvc      = Ensure-OU 'ServiceAccounts' $ouMeridian
    $ouAdmins   = Ensure-OU 'Admins' $ouMeridian

    # --- Groups --------------------------------------------------------------------
    $gHelpdesk = Ensure-Group 'Helpdesk' $ouUsers
    $gAppOps   = Ensure-Group 'App-Operators' $ouUsers
    $gServerAd = Ensure-Group 'Server-Admins' $ouUsers
    $gIisAdm   = Ensure-Group 'IIS-Admins' $ouAdmins
    Set-ADGroup -Identity $gIisAdm -Description 'Local administrators for the IIS web tier'

    # --- Regular users (realistic staff) -------------------------------------------
    Ensure-User 'j.hartley'    'James Hartley'      $ouUsers $pw.userPassword @{ Title = 'Service Desk Analyst'; Department = 'IT' } | Out-Null
    Ensure-User 's.okafor'     'Sarah Okafor'       $ouUsers $pw.userPassword @{ Title = 'Logistics Coordinator'; Department = 'Operations' } | Out-Null
    Ensure-User 'r.delacroix'  'Remy Delacroix'     $ouUsers $pw.userPassword @{ Title = 'Finance Manager'; Department = 'Finance' } | Out-Null

    # AS-REP roastable user (DoesNotRequirePreAuth)
    Ensure-User 'l.bauer' 'Lukas Bauer' $ouUsers $pw.userPassword @{ Title = 'Warehouse Supervisor'; Department = 'Operations' } | Out-Null
    Set-ADAccountControl -Identity 'l.bauer' -DoesNotRequirePreAuth $true
    Add-ADGroupMember -Identity $gHelpdesk -Members 'j.hartley', 'l.bauer' -ErrorAction SilentlyContinue

    # --- Service accounts ----------------------------------------------------------
    # Kerberoastable SQL service account (crackable password), member of Server-Admins.
    Ensure-User 'svc-sql' 'SQL Service Account' $ouSvc $pw.svcSqlPassword @{ Description = 'MSSQL service account' } | Out-Null
    Set-ADUser -Identity 'svc-sql' -ServicePrincipalNames @{ Add = "MSSQLSvc/sql01.$($p.domainFqdn):1433" }
    Add-ADGroupMember -Identity $gServerAd -Members 'svc-sql' -ErrorAction SilentlyContinue

    # Web app service account (creds leaked in iis01 web.config), member of App-Operators.
    Ensure-User 'svc-web' 'Web Service Account' $ouSvc $pw.svcWebPassword @{ Description = 'IIS app pool / app service account' } | Out-Null
    Add-ADGroupMember -Identity $gAppOps -Members 'svc-web' -ErrorAction SilentlyContinue

    # --- Dedicated Tier 1 web admin (a real admin account, not a lure) --------------
    # No SPN, pre-auth required, not delegable, and in no group the lures control.
    if (-not (Get-ADUser -Filter "SamAccountName -eq 'adm-iis'" -ErrorAction SilentlyContinue)) {
        New-ADUser -Name 'adm-iis' -SamAccountName 'adm-iis' -UserPrincipalName "adm-iis@$($p.domainFqdn)" `
            -DisplayName 'IIS Administration' -Description 'Web tier administration (IIS)' -Path $ouAdmins `
            -AccountPassword (Sec $pw.iisAdminPassword) -Enabled $true -PasswordNeverExpires $true | Out-Null
    }
    Set-ADUser -Identity 'adm-iis' -AccountNotDelegated $true
    Add-ADGroupMember -Identity $gIisAdm -Members 'adm-iis' -ErrorAction SilentlyContinue

    # --- Deliberate ACL lure (dead end) ------------------------------------------------
    # App-Operators -> GenericAll over Server-Admins. Server-Admins deliberately holds NO rights
    # anywhere, so the lure goes nowhere. (Never grant anything over Domain Admins: SDProp would
    # wipe it hourly anyway, and DA is meant to be unreachable.)
    $saDn = $gServerAd.DistinguishedName
    & dsacls.exe $saDn /G "$nb\App-Operators:GA" | Out-Null

    # --- Tier 0 hardening: Domain Admin is unreachable -----------------------------------
    # The DA is the domain RID-500 account (the DC's built-in admin, renamed by the VM config).
    $da = Get-ADUser -Identity "$($dom.DomainSID.Value)-500"
    Set-ADUser -Identity $da -AccountNotDelegated $true
    # Not in Protected Users on purpose: Azure Bastion (Developer SKU) signs in with NTLM.
    Remove-ADGroupMember -Identity 'Protected Users' -Members $da -Confirm:$false -ErrorAction SilentlyContinue

    # No self-service computer accounts (blocks RBCD / noPac-style machine-account abuse).
    Set-ADObject -Identity $base -Replace @{ 'ms-DS-MachineAccountQuota' = 0 }

    # No Print Spooler on the DC (removes PrinterBug-style coercion of the DC).
    Stop-Service -Name Spooler -Force -ErrorAction SilentlyContinue
    Set-Service -Name Spooler -StartupType Disabled

    # LSA protection on the DC (active from the next reboot).
    New-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name RunAsPPL -PropertyType DWord -Value 1 -Force | Out-Null

    # Tier 0 logon restrictions: Domain/Enterprise Admins may not log on to member systems.
    Import-Module GroupPolicy
    $gpoName = 'Tier 0 - Deny Privileged Logon on Member Systems'
    $gpo = Get-GPO -Name $gpoName -ErrorAction SilentlyContinue
    if (-not $gpo) {
        $gpo = New-GPO -Name $gpoName -Comment 'Domain Admins and Enterprise Admins may not log on to member servers or workstations.'
    }
    $daSid = "*$($dom.DomainSID.Value)-512"
    $eaSid = "*$((Get-ADDomain (Get-ADForest).RootDomain).DomainSID.Value)-519"
    $gpoPath = "C:\Windows\SYSVOL\domain\Policies\{$($gpo.Id)}"
    $secDir = "$gpoPath\Machine\Microsoft\Windows NT\SecEdit"
    New-Item -ItemType Directory -Path $secDir -Force | Out-Null
    $rights = 'SeDenyNetworkLogonRight', 'SeDenyInteractiveLogonRight', 'SeDenyRemoteInteractiveLogonRight',
              'SeDenyBatchLogonRight', 'SeDenyServiceLogonRight'
    $inf = "[Unicode]`r`nUnicode=yes`r`n[Version]`r`nsignature=`"`$CHICAGO`$`"`r`nRevision=1`r`n[Privilege Rights]`r`n" +
           (($rights | ForEach-Object { "$_ = $daSid,$eaSid" }) -join "`r`n") + "`r`n"
    $infFile = "$secDir\GptTmpl.inf"
    $current = if (Test-Path $infFile) { Get-Content $infFile -Raw -Encoding Unicode } else { '' }
    if ($current -ne $inf) {
        Set-Content -Path $infFile -Value $inf -Encoding Unicode -NoNewline
        $gpoDn = "CN={$($gpo.Id)},CN=Policies,CN=System,$base"
        $ver = [int](Get-ADObject $gpoDn -Properties versionNumber).versionNumber + 1
        Set-ADObject $gpoDn -Replace @{
            versionNumber            = $ver
            gPCMachineExtensionNames = '[{827D319E-6EAC-11D2-A4EA-00C04F79F83A}{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}]'
        }
        Set-Content -Path "$gpoPath\GPT.INI" -Value "[General]`r`nVersion=$ver`r`n" -Encoding Ascii
    }
    foreach ($target in @($ouServers, $ouWks)) {
        if (-not ((Get-GPInheritance -Target $target).GpoLinks | Where-Object DisplayName -eq $gpoName)) {
            New-GPLink -Guid $gpo.Id -Target $target -LinkEnabled Yes | Out-Null
        }
    }

    # --- Planted credential in SYSVOL (a legacy logon script that reveals svc-web) ---
    $sysvol = "C:\Windows\SYSVOL\sysvol\$($p.domainFqdn)\scripts"
    New-Item -ItemType Directory -Path $sysvol -Force | Out-Null
    @"
@echo off
REM $($p.company) - map the applications drive (legacy, pending decommission)
REM TODO: move these creds to the vault - raised as IT-4471
net use P: \\sql01\apps /user:$nb\svc-web $($pw.svcWebPassword) /persistent:yes
"@ | Set-Content -Path "$sysvol\map-apps.bat" -Encoding Ascii

    Set-Content -Path "$labDir\seeded.txt" -Value (Get-Date -Format o)
    Write-Output 'Identity terrain seeded and Tier 0 hardened.'

    # The params file holds real admin secrets (adm-iis): remove it once seeding has succeeded.
    Remove-Item -Path $ParamsPath -Force -ErrorAction SilentlyContinue

    # Remove the run-once task now that seeding is complete.
    Unregister-ScheduledTask -TaskName 'ProvisioningSeed' -Confirm:$false -ErrorAction SilentlyContinue
}
finally {
    Stop-Transcript | Out-Null
}
