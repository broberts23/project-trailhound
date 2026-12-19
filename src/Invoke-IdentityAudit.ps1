# Copyright 2026 TrailHound contributors
# SPDX-License-Identifier: Apache-2.0
#Requires -Version 7.6

[CmdletBinding(DefaultParameterSetName = 'ConnectionString')]
param(
    [Parameter(Mandatory, ParameterSetName = 'ConnectionString')][string]$ConnectionString,
    [Parameter(Mandatory, ParameterSetName = 'Integrated')][string]$SqlServer,
    [Parameter(ParameterSetName = 'Integrated')][string]$Database = 'TrailHound',
    [Parameter(Mandatory)][string]$Scope,
    [string[]]$Collectors = @('User','Group','Membership'),
    [string]$Server,
    [string[]]$ComputerName,
    [string[]]$CaComputer,
    [string[]]$DomainController
)

Set-StrictMode -Version 3.0
$root = Split-Path -Parent $PSCommandPath
. (Join-Path $root 'Common.ps1')
if ($PSCmdlet.ParameterSetName -eq 'Integrated') { $ConnectionString = New-IdentityConnectionString -SqlServer $SqlServer -Database $Database }
. (Join-Path $root 'Collectors.ps1')

$Collectors = @($Collectors -split ',' | Where-Object { $_ })
if ($ComputerName) { $ComputerName = @($ComputerName -split ',' | Where-Object { $_ }) }
if ($CaComputer) { $CaComputer = @($CaComputer -split ',' | Where-Object { $_ }) }
if ($DomainController) { $DomainController = @($DomainController -split ',' | Where-Object { $_ }) }

$map = @{
    Domain = { Get-AdDomainInventory -Server $Server }
    User = { Get-AdPrincipalInventory -Server $Server -Class user }
    Computer = { Get-AdPrincipalInventory -Server $Server -Class computer }
    Group = { Get-AdPrincipalInventory -Server $Server -Class group }
    Membership = { Get-AdMembershipInventory -Server $Server }
    Structure = { Get-AdStructureInventory -Server $Server }
    Site = { Get-AdSiteInventory -Server $Server }
    Delegation = { Get-AdDelegationInventory -Server $Server }
    Laps = { Get-LapsPosture -Server $Server }
    PasswordPolicy = { Get-AdFineGrainedPasswordPolicy -Server $Server }
    KeyCredentialLink = { Get-AdKeyCredentialLink -Server $Server }
    GppPassword = { Get-GppPasswordPresence }
    Acl = { Get-AdAclInventory -Server $Server }
    CertServices = { Get-AdcsDirectoryInventory -Server $Server }
    CaPosture = { Get-AdcsCaPosture -CaComputer $CaComputer }
    DcProtocol = { Get-DcProtocolPosture -DomainController $DomainController }
    HostProtocol = { Get-HostProtocolPosture -ComputerName $ComputerName }
    GpoLocalGroup = { Get-GpoLocalGroupInventory -Server $Server }
    LocalGroup = { Get-LocalPrivilegedGroupInventory -ComputerName $ComputerName }
    EntraDirectory = { Get-EntraDirectoryInventory }
    EntraApp = { Get-EntraAppInventory }
    EntraRole = { Get-EntraRoleInventory }
    Pim = { Get-EntraPimInventory }
    PimActivation = { Get-EntraPimActivationInventory }
    AuthPosture = { Get-EntraAuthPosture }
    AzureHierarchy = { Get-AzureHierarchyInventory }
    AzureResource = { Get-AzureResourceInventory }
    AzureRbac = { Get-AzureRbacInventory }
    HybridLink = { Get-HybridLinkInventory -ConnectionString $ConnectionString -ScopeId $Scope }
}

foreach ($name in $Collectors) {
    if (-not $map.ContainsKey($name)) { throw "Unknown collector $name" }
    $lock = Lock-IdentityCollector -ConnectionString $ConnectionString -Collector $name
    if (-not $lock) {
        Write-Error "Collector $name is already running."
        continue
    }
    try {
        $runId = Start-IdentityRun -ConnectionString $ConnectionString -ScopeId $Scope -Collector $name -ScriptPath $PSCommandPath
        $count = 0
        $exit = 0
        $errorText = $null
        try {
            $source = if ($name -like 'Entra*' -or $name -like 'Pim*' -or $name -in 'AuthPosture', 'HybridLink') { 'entra' } elseif ($name -like 'Azure*') { 'arm' } else { 'adds' }
            $items = @(& $map[$name])
            foreach ($item in $items) {
                if (-not $item) { continue }
                Write-IdentityDocument -ConnectionString $ConnectionString -RunId $runId -Source $source -Kind $item.Kind -ObjectId $item.ObjectId -ScopeId $Scope -Properties $item.Properties
                $count++
            }
            foreach ($kind in @($items | Where-Object { $_ } | Select-Object -ExpandProperty Kind -Unique)) {
                Publish-IdentitySnapshot -ConnectionString $ConnectionString -RunId $runId -ScopeId $Scope -Kind $kind
            }
        }
        catch {
            $exit = 1
            $errorText = $_.Exception.Message
            Write-Error $errorText
        }
        Complete-IdentityRun -ConnectionString $ConnectionString -RunId $runId -ExitCode $exit -ObjectCount $count -ErrorMessage $errorText
    }
    finally {
        Unlock-IdentityCollector -Connection $lock -Collector $name
    }
}
