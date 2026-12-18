#Requires -Version 5.1
<#
.SYNOPSIS
    Member-server / workstation hardening applied after the domain join. Idempotent; safe to
    re-run on every deployment.

.DESCRIPTION
    * Requires SMB signing (closes NTLM relay onto the member).
    * Optionally adds a domain role group (e.g. IIS-Admins) to the local Administrators group,
      so the box is administered by a dedicated Tier 1 account instead of the Domain Admin.
    * Refreshes computer policy so the Tier 0 deny-logon GPO (Domain/Enterprise Admins may not
      log on here) is in force straight away.

.PARAMETER DomainNetbios
    Domain NetBIOS name, e.g. HARBOURLIGHT.
.PARAMETER AdminGroup
    Optional domain group to add to local Administrators (e.g. IIS-Admins). Empty = none.
#>
param(
    [Parameter(Mandatory = $true)][string] $DomainNetbios,
    [string] $AdminGroup = ''
)

$ErrorActionPreference = 'Stop'
$labDir = 'C:\ProgramData\Provisioning'
New-Item -ItemType Directory -Path $labDir -Force | Out-Null
Start-Transcript -Path "$labDir\harden-member.log" -Append | Out-Null

try {
    Set-SmbServerConfiguration -EnableSecuritySignature $true -RequireSecuritySignature $true -Force
    Write-Output "SMB signing required: $((Get-SmbServerConfiguration).RequireSecuritySignature)"

    if ($AdminGroup) {
        $member = "$DomainNetbios\$AdminGroup"
        $isMember = Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -eq $member }
        if (-not $isMember) {
            # The group can take a moment to resolve right after the join; retry briefly.
            for ($i = 0; $i -lt 10; $i++) {
                try { Add-LocalGroupMember -Group 'Administrators' -Member $member -ErrorAction Stop; break }
                catch { if ($_.Exception.Message -match 'already a member') { break }; Start-Sleep 30 }
            }
        }
        # net.exe, not Get-LocalGroupMember: the cmdlet throws on an orphaned SID in the group.
        $admins = & net.exe localgroup Administrators | Select-Object -Skip 6 | Where-Object { $_ -and $_ -notmatch 'command completed' }
        Write-Output "Local Administrators: $($admins -join ', ')"
    }

    & gpupdate.exe /target:computer /force | Out-Null
    Write-Output 'Computer policy refreshed.'
}
finally {
    Stop-Transcript | Out-Null
}
