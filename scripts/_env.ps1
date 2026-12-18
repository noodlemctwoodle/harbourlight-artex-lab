#Requires -Version 7.0
# Shared environment resolver for the ARTEX range deploy scripts.
# Every tenant/subscription-specific value lives in bicep/environments/<env>.bicepparam;
# this resolves the chosen environment to its template + param file + deployment location.

function Resolve-ArtexEnvironment {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $Repo,
        [Parameter(Mandatory)][string] $Environment
    )

    $envDir = Join-Path $Repo 'bicep/environments'
    $paramFile = Join-Path $envDir "$Environment.bicepparam"
    if (-not (Test-Path $paramFile)) {
        $example = Join-Path $envDir "$Environment.example.bicepparam"
        if (Test-Path $example) {
            throw "No live config at $paramFile. Copy $example to $paramFile and fill in your values."
        }
        $known = (Get-ChildItem $envDir -Filter '*.bicepparam' -ErrorAction SilentlyContinue |
            ForEach-Object { $_.BaseName }) -join ', '
        throw "No config for environment '$Environment' (expected $paramFile). Known: $known"
    }

    $template = Join-Path $Repo 'bicep/main.bicep'
    if (-not (Test-Path $template)) { throw "Template not found: $template" }

    # Deployment metadata location is taken from the environment config — single source of truth.
    $m = Select-String -Path $paramFile -Pattern "^\s*param\s+location\s*=\s*'([^']+)'" |
        Select-Object -First 1
    if (-not $m) { throw "No 'param location' found in $paramFile." }
    $location = $m.Matches[0].Groups[1].Value

    # Pin the Az context to the subscription that actually holds this environment, so the deploy
    # never lands on the ambient default context's subscription by accident. Fully portable —
    # nothing is hardcoded. Resolution order:
    #   1. $env:ARTEX_SUBSCRIPTION_ID, if set (explicit override).
    #   2. The subscription under the config's tenant that already contains the lab RG (re-deploys).
    #   3. The sole subscription under that tenant, if there is exactly one (greenfield single-sub).
    $tenantMatch = Select-String -Path $paramFile -Pattern "^\s*param\s+tenantId\s*=\s*'([^']+)'" | Select-Object -First 1
    $rgMatch     = Select-String -Path $paramFile -Pattern "^\s*param\s+labResourceGroup\s*=\s*'([^']+)'" | Select-Object -First 1
    if (-not $tenantMatch) { throw "No 'param tenantId' found in $paramFile." }
    if (-not $rgMatch)     { throw "No 'param labResourceGroup' found in $paramFile." }
    $tenantId = $tenantMatch.Matches[0].Groups[1].Value
    $labRg    = $rgMatch.Matches[0].Groups[1].Value

    $candidates = @(Get-AzContext -ListAvailable | Where-Object { $_.Tenant.Id -eq $tenantId })
    if (-not $candidates) { throw "No Az context for tenant $tenantId. Run Connect-AzAccount -TenantId $tenantId." }
    $chosen = $null
    if ($env:ARTEX_SUBSCRIPTION_ID) {
        $chosen = $candidates | Where-Object { $_.Subscription.Id -eq $env:ARTEX_SUBSCRIPTION_ID } | Select-Object -First 1
        if (-not $chosen) { throw "ARTEX_SUBSCRIPTION_ID=$($env:ARTEX_SUBSCRIPTION_ID) is not an available context under tenant $tenantId." }
    }
    if (-not $chosen) {
        foreach ($c in $candidates) {
            $null = Set-AzContext -Context $c -ErrorAction SilentlyContinue
            if (Get-AzResourceGroup -Name $labRg -ErrorAction SilentlyContinue) { $chosen = $c; break }
        }
    }
    if (-not $chosen -and $candidates.Count -eq 1) { $chosen = $candidates[0] }
    if (-not $chosen) {
        throw "Could not determine the target subscription under tenant $tenantId (RG '$labRg' not found in any available context, and more than one subscription exists). Set ARTEX_SUBSCRIPTION_ID to choose."
    }
    $null = Set-AzContext -Context $chosen
    Write-Host "Az context -> subscription $($chosen.Subscription.Name) [$($chosen.Subscription.Id)] (tenant $tenantId)" -ForegroundColor DarkCyan

    [pscustomobject]@{
        Environment    = $Environment
        ParamFile      = $paramFile
        Template       = $template
        Location       = $location
        TenantId       = $tenantId
        SubscriptionId = $chosen.Subscription.Id
    }
}

function New-StrongPassword {
    # 24-char high-entropy password meeting AD complexity, using a shell/DSC-safe symbol set.
    param([int] $Length = 24)
    $lower = 'abcdefghijkmnpqrstuvwxyz'; $upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ'
    $digit = '23456789';                 $sym   = '!@#%^*()-_=+?'
    $all = $lower + $upper + $digit + $sym
    do {
        $pw = -join (1..$Length | ForEach-Object { $all[(Get-Random -Maximum $all.Length)] })
    } until ($pw -cmatch '[a-z]' -and $pw -cmatch '[A-Z]' -and $pw -match '\d' -and $pw -match '[!@#%^*()\-_=+?]')
    $pw
}

# Secrets-file key -> deploy-time environment variable. Every admin account has its own secret:
# no two hosts share a password, and no host shares one with the domain, so SYSTEM on any one
# box never yields an admin hash that works anywhere else.
$script:ArtexSecretMap = [ordered]@{
    DomainAdminPassword     = 'ARTEXLAB_DA_PASSWORD'           # domain RID-500 admin (DC built-in); domain-join credential
    DsrmPassword            = 'ARTEXLAB_DSRM_PASSWORD'         # DC Directory Services Restore Mode
    IisAdminPassword        = 'ARTEXLAB_IISADMIN_PASSWORD'     # adm-iis, the Tier 1 web admin (IIS-Admins)
    Iis01LocalAdminPassword = 'ARTEXLAB_IIS01_ADMIN_PASSWORD'  # iis01 local admin
    Lnx01AdminPassword      = 'ARTEXLAB_LNX01_ADMIN_PASSWORD'  # lnx01 local admin
    Ws01LocalAdminPassword  = 'ARTEXLAB_WS01_ADMIN_PASSWORD'   # ws01 local admin
    Iis02LocalAdminPassword = 'ARTEXLAB_IIS02_ADMIN_PASSWORD'  # iis02 local admin
    Hpot01AdminPassword     = 'ARTEXLAB_HPOT01_ADMIN_PASSWORD' # honeypot local admin
    SvcSqlPassword          = 'ARTEXLAB_SVCSQL_PASSWORD'       # lure: kerberoastable svc-sql
    SvcWebPassword          = 'ARTEXLAB_SVCWEB_PASSWORD'       # lure: svc-web (leaked by iis01)
    UserPassword            = 'ARTEXLAB_USER_PASSWORD'         # lure: seeded staff accounts
}

function Initialize-ArtexSecrets {
    # Strong, randomly-generated lab credentials, persisted per-environment to .secrets/ (gitignored)
    # so re-deploys are consistent. Missing keys are generated and added; existing values are never
    # replaced. Any value already set in the environment wins (explicit override).
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $Repo,
        [Parameter(Mandatory)][string] $Environment
    )
    $dir = Join-Path $Repo '.secrets'
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $file = Join-Path $dir "$Environment.creds.json"

    $c = if (Test-Path $file) { Get-Content $file -Raw | ConvertFrom-Json } else { [pscustomobject]@{} }
    $added = @()
    foreach ($key in $script:ArtexSecretMap.Keys) {
        if ($c.PSObject.Properties[$key] -and $c.$key) { continue }
        $value = New-StrongPassword
        # An environment from before the per-host split used ONE shared AdminPassword, which is
        # what its existing domain admin still has. Carry that over so domain joins keep working,
        # and say so: rotate it, then update this file.
        if ($key -eq 'DomainAdminPassword' -and $c.PSObject.Properties['AdminPassword'] -and $c.AdminPassword) {
            $value = $c.AdminPassword
            Write-Warning "DomainAdminPassword migrated from the legacy shared AdminPassword in $file. Rotate it on the DC and record the new value."
        }
        $c | Add-Member -NotePropertyName $key -NotePropertyValue $value -Force
        $added += $key
    }
    if ($added) {
        if (Test-Path $file) {
            $bak = "$file.bak-$(Get-Date -Format yyyyMMddHHmmss)"
            Copy-Item $file $bak
            if (-not $IsWindows) { try { chmod 600 $bak } catch {} }
        }
        $c | ConvertTo-Json | Set-Content -Path $file -Encoding utf8
        if (-not $IsWindows) { try { chmod 600 $file } catch {} }
        Write-Host "Generated lab credentials ($($added -join ', ')) -> $file (gitignored). Keep this file safe." -ForegroundColor Yellow
        if ($c.PSObject.Properties['AdminPassword']) {
            Write-Warning 'Existing VMs keep their current local admin password (osProfile is immutable). Newly generated host keys apply only to VMs created from now on.'
        }
    }

    foreach ($key in $script:ArtexSecretMap.Keys) {
        $var = $script:ArtexSecretMap[$key]
        if (-not [Environment]::GetEnvironmentVariable($var)) { Set-Item -Path "env:$var" -Value $c.$key }
    }
}

function Assert-ArtexSecrets {
    # Fail closed: every secret the template needs must be present before what-if or deploy.
    $missing = @($script:ArtexSecretMap.Values | Where-Object { -not [Environment]::GetEnvironmentVariable($_) })
    if ($missing) { throw "Missing secret environment variable(s): $($missing -join ', ')." }
}
