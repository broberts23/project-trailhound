# Copyright 2026 TrailHound contributors
# SPDX-License-Identifier: Apache-2.0

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    . (Join-Path $script:SourceRoot 'Common.ps1')
    . (Join-Path $script:SourceRoot 'Collectors.ps1')

    $script:Arm = 'https://management.azure.com'
    $script:SubscriptionsUri = "$script:Arm/subscriptions?api-version=2022-12-01"
    $script:ManagementGroupsUri = "$script:Arm/providers/Microsoft.Management/managementGroups?api-version=2021-04-01"
    $script:FirstSubscription = '291bba3f-e0a5-47bc-a099-3bdcb2a50a05'
    $script:SecondSubscription = '72ac930a-f34e-42d8-b06d-dc2a9e12ed71'
    $script:ArmPages = @{}

    function Set-ArmPage {
        param([Parameter(Mandatory)][string]$Uri, [Parameter(Mandatory)][object]$Page)
        $script:ArmPages[$Uri] = $Page
    }
}

Describe 'Azure collectors' {
    BeforeEach {
        $script:ArmPages.Clear()
        Mock Get-ArmToken { 'arm-token' }
        Mock Invoke-RestMethod {
            if (-not $script:ArmPages.ContainsKey($Uri.OriginalString)) { throw "Unexpected ARM request: $Uri" }
            $script:ArmPages[$Uri.OriginalString]
        }
        $subscriptions = Read-JsonFixture 'arm/subscriptions-list.json'
        Set-ArmPage $script:SubscriptionsUri $subscriptions
        Set-ArmPage $subscriptions.nextLink (New-ODataPage)
        Set-ArmPage $script:ManagementGroupsUri (Read-JsonFixture 'arm/management-groups-list.json')
    }

    Describe 'Get-AzureHierarchyInventory' {
        BeforeEach {
            Set-ArmPage "$script:Arm/subscriptions/$script:FirstSubscription/resourcegroups?api-version=2022-09-01" (Read-JsonFixture 'arm/resource-groups-list.schema-derived.json')
            Set-ArmPage "$script:Arm/subscriptions/$script:SecondSubscription/resourcegroups?api-version=2022-09-01" (New-ODataPage)
            $script:Rows = @(Get-AzureHierarchyInventory)
        }

        It 'maps management groups and stops at a null @nextLink' {
            $groups = @($script:Rows | Where-Object Kind -eq 'ManagementGroup')
            $groups.Count | Should-Be 2
            $groups[0].ObjectId | Should-Be '/providers/Microsoft.Management/managementGroups/20000000-0001-0000-0000-000000000000'
            $groups[0].Properties.displayname | Should-Be 'Group 1 Tenant 2'
            $groups[0].Properties.tenantId | Should-Be '20000000-0000-0000-0000-000000000000'
        }

        It 'follows the subscription nextLink' {
            Should-Invoke Invoke-RestMethod -Times 1 -Exactly -ParameterFilter { $Uri.OriginalString -eq 'https://management.azure.com/subscriptions?api-version=2022-12-01&$skiptoken=page2' }
            $subscriptions = @($script:Rows | Where-Object Kind -eq 'Subscription')
            Should-BeCollection -Expected @($script:FirstSubscription, $script:SecondSubscription) -Actual @($subscriptions.ObjectId)
            $subscriptions[1].Properties.parent.Count | Should-Be 2
            $subscriptions[0].Properties.state | Should-Be 'Enabled'
        }

        It 'maps resource groups under their subscription' {
            $group = $script:Rows | Where-Object Kind -eq 'ResourceGroup'
            $group.ObjectId | Should-Be "/subscriptions/$script:FirstSubscription/resourceGroups/rg-identity"
            $group.Properties.location | Should-Be 'westus'
            $group.Properties.subscriptionId | Should-Be $script:FirstSubscription
        }

        It 'authenticates every ARM request with the bearer token' {
            Should-NotInvoke Invoke-RestMethod -ParameterFilter { $Headers.Authorization -ne 'Bearer arm-token' }
        }
    }

    Describe 'Get-AzureResourceInventory' {
        BeforeEach {
            $types = 'Microsoft.Compute/virtualMachines', 'Microsoft.Compute/virtualMachineScaleSets', 'Microsoft.KeyVault/vaults', 'Microsoft.Web/sites', 'Microsoft.Logic/workflows', 'Microsoft.Automation/automationAccounts', 'Microsoft.ContainerRegistry/registries', 'Microsoft.ContainerService/managedClusters'
            foreach ($subscription in $script:FirstSubscription, $script:SecondSubscription) {
                foreach ($type in $types) {
                    Set-ArmPage "$script:Arm/subscriptions/$subscription/resources?`$filter=resourceType eq '$type'&api-version=2021-04-01" (New-ODataPage)
                }
            }
            $resources = Read-JsonFixture 'arm/resources-list.schema-derived.json'
            Set-ArmPage "$script:Arm/subscriptions/$script:FirstSubscription/resources?`$filter=resourceType eq 'Microsoft.KeyVault/vaults'&api-version=2021-04-01" $resources

            Set-ArmPage "$script:Arm$($resources.value[0].id)?api-version=2023-07-01" (Read-JsonFixture 'arm/keyvault-vault-get.json')
            $rbacVault = Read-JsonFixture 'arm/keyvault-vault-get.json'
            $rbacVault.properties.PSObject.Properties.Remove('accessPolicies')
            $null = Add-DocumentedProperty $rbacVault.properties @{ enableRbacAuthorization = $true }
            Set-ArmPage "$script:Arm$($resources.value[1].id)?api-version=2023-07-01" $rbacVault
            $script:Rows = @(Get-AzureResourceInventory)
        }

        It 'lists each in-scope resource type in each subscription' {
            Should-Invoke Invoke-RestMethod -Times 16 -Exactly -ParameterFilter { $Uri.OriginalString -like '*/resources?$filter=resourceType eq *' }
        }

        It 'records a vault without enableRbacAuthorization as using access policies' {
            $vault = ($script:Rows | Where-Object { $_.Properties.name -eq 'sample-vault' }).Properties
            $vault.enablerbacauthorization | Should-BeFalse
            $vault.accessPolicies.Count | Should-Be 1
            $vault.accessPolicies[0].objectId | Should-Be '00000000-0000-0000-0000-000000000000'
            Should-ContainCollection -Expected @('get', 'list', 'set') -Actual @($vault.accessPolicies[0].permissions.secrets)
            $vault.location | Should-Be 'westus'
        }

        It 'records an RBAC vault with no access policies and no location' {
            $vault = ($script:Rows | Where-Object { $_.Properties.name -eq 'sample-vault-2' }).Properties
            $vault.enablerbacauthorization | Should-BeTrue
            $vault.accessPolicies.Count | Should-Be 0
            $vault.location | Should-BeNull
        }
    }

    Describe 'Get-AzureRbacInventory' {
        BeforeEach {
            $assignments = Read-JsonFixture 'arm/role-assignments-list-for-scope.json'
            Set-ArmPage "$script:Arm/providers/Microsoft.Management/managementGroups/20000000-0001-0000-0000-000000000000/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01&`$filter=atScope()" $assignments
            Set-ArmPage "$script:Arm/providers/Microsoft.Management/managementGroups/20000000-0004-0000-0000-000000000000/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01&`$filter=atScope()" (New-ODataPage)
            Set-ArmPage "$script:Arm/subscriptions/$script:FirstSubscription/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01&`$filter=atScope()" (New-ODataPage -Value @($assignments.value) -NextLinkName nextLink -NextLink "$script:Arm/subscriptions/$script:FirstSubscription/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01&`$filter=atScope()&`$skiptoken=2")
            Set-ArmPage "$script:Arm/subscriptions/$script:FirstSubscription/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01&`$filter=atScope()&`$skiptoken=2" (New-ODataPage)
            Set-ArmPage "$script:Arm/subscriptions/$script:SecondSubscription/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01&`$filter=atScope()" (New-ODataPage)
            $script:Rows = @(Get-AzureRbacInventory)
        }

        It 'collects an assignment once when it is listed at more than one scope' {
            $script:Rows.Count | Should-Be 1
            $script:Rows.Kind | Should-All { $_ -eq 'AzureRoleAssignment' }
        }

        It 'maps the role assignment properties' {
            $row = $script:Rows[0]
            $row.ObjectId | Should-Be '/subscriptions/a925f2f7-5c63-4b7b-8799-25a5f97bc3b2/providers/Microsoft.Authorization/roleAssignments/b0f43c54-e787-4862-89b1-a653fa9cf747'
            $row.Properties.principalId | Should-Be 'ce2ce14e-85d7-4629-bdbc-454d0519d987'
            $row.Properties.roleDefinitionId | Should-Be '/providers/Microsoft.Authorization/roleDefinitions/0b5fe924-9a61-425c-96af-cfe6e287ca2d'
            $row.Properties.scope | Should-Be '/subscriptions/a925f2f7-5c63-4b7b-8799-25a5f97bc3b2'
        }

        It 'lists only assignments made at each scope' {
            Should-Invoke Invoke-RestMethod -Times 5 -Exactly -ParameterFilter { $Uri.OriginalString -like '*/roleAssignments?api-version=2022-04-01&$filter=atScope()*' }
            Should-NotInvoke Invoke-RestMethod -ParameterFilter { $Uri.OriginalString -like '*/roleAssignments?*' -and $Uri.OriginalString -notlike '*$filter=atScope()*' }
        }

        It 'follows role assignment nextLink pages' {
            Should-Invoke Invoke-RestMethod -Times 1 -Exactly -ParameterFilter { $Uri.OriginalString -like '*$skiptoken=2' }
        }
    }
}
