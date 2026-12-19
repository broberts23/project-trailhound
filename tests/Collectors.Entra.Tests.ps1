# Copyright 2026 TrailHound contributors
# SPDX-License-Identifier: Apache-2.0

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    . (Join-Path $script:SourceRoot 'Common.ps1')
    . (Join-Path $script:SourceRoot 'Collectors.ps1')

    $script:Graph = 'https://graph.microsoft.com/v1.0'
    $script:PermissionIds = Read-JsonFixture 'graph/msgraph-application-permission-ids.json'
    $script:GraphPages = @{}

    function Set-GraphPage {
        param([Parameter(Mandatory)][string]$Uri, [Parameter(Mandatory)][object]$Page)
        $script:GraphPages[$Uri] = $Page
    }
}

Describe 'Entra collectors' {
    BeforeEach {
        Mock Get-EntraToken { 'graph-token' }
        $script:GraphPages.Clear()
        Mock Invoke-RestMethod {
            if (-not $script:GraphPages.ContainsKey($Uri.OriginalString)) { throw "Unexpected Graph request: $Uri" }
            $script:GraphPages[$Uri.OriginalString]
        }
    }

    Describe 'Get-EntraDirectoryInventory' {
        BeforeEach {
            $users = Read-JsonFixture 'graph/users-list.json'
            $null = Add-DocumentedProperty $users.value[0] @{
                accountEnabled               = $true
                userType                     = 'Guest'
                userPrincipalName            = 'AdeleV_adatum.com#EXT#@cntoso.com'
                onPremisesSecurityIdentifier = 'S-1-5-21-1111111111-2222222222-3333333333-1105'
                onPremisesSyncEnabled        = $true
                createdDateTime              = '2026-01-02T03:04:05Z'
            }
            $groups = Read-JsonFixture 'graph/groups-list.json'
            $devices = Read-JsonFixture 'graph/devices-list.json'
            $null = Add-DocumentedProperty $devices.value[0] @{ 
                id              = 'c5b6a0f2-6d9a-4ae4-a2e6-0b0c5e2f8d41'
                operatingSystem = 'Android'
                trustType       = 'Workplace' 
            }

            Set-GraphPage "$script:Graph/users?`$select=id,displayName,accountEnabled,userType,userPrincipalName,onPremisesSecurityIdentifier,onPremisesSyncEnabled,createdDateTime" $users
            Set-GraphPage "$script:Graph/groups?`$select=id,displayName,securityEnabled,isAssignableToRole" $groups
            Set-GraphPage "$script:Graph/groups/45b7d2e7-b882-4a80-ba97-10b7a63b8fa4/members?`$select=id" (Read-JsonFixture 'graph/group-members-list.json')
            Set-GraphPage "$script:Graph/groups/45b7d2e7-b882-4a80-ba97-10b7a63b8fa4/owners?`$select=id" (Read-JsonFixture 'graph/group-owners-list.json')
            Set-GraphPage "$script:Graph/groups/d7797254-3084-44d0-99c9-a3b5ab149538/members?`$select=id" (New-ODataPage)
            Set-GraphPage "$script:Graph/groups/d7797254-3084-44d0-99c9-a3b5ab149538/owners?`$select=id" (New-ODataPage)
            Set-GraphPage "$script:Graph/organization?`$select=id,displayName" (Read-JsonFixture 'graph/organization-list.json')
            Set-GraphPage "$script:Graph/devices?`$select=id,displayName,operatingSystem,operatingSystemVersion,trustType,accountEnabled" $devices
            $script:Rows = @(Get-EntraDirectoryInventory)
        }

        It 'maps users, including the on-premises SID used for hybrid links' {
            $user = $script:Rows | Where-Object Kind -eq 'EntraUser'
            $user.ObjectId | Should-Be '39807bd1-3dde-48f3-8165-81ddd4e46de0'
            $user.Properties.displayname | Should-Be 'Adele Vance'
            $user.Properties.usertype | Should-Be 'Guest'
            $user.Properties.onpremid | Should-Be 'S-1-5-21-1111111111-2222222222-3333333333-1105'
            $user.Properties.onpremsyncenabled | Should-BeTrue
            $user.Properties.enabled | Should-BeTrue
        }

        It 'treats a null isAssignableToRole as false' {
            $groups = @($script:Rows | Where-Object Kind -eq 'EntraGroup')
            $groups.Count | Should-Be 2
            $groups.Properties.isassignabletorole | Should-All { $_ -eq $false }
            $groups.Properties.securityenabled | Should-All { $_ -eq $false }
        }

        It 'emits membership and ownership edges per group' {
            $members = @($script:Rows | Where-Object Kind -eq 'EntraMembership')
            $members.Count | Should-Be 1
            $members[0].ObjectId | Should-Be '45b7d2e7-b882-4a80-ba97-10b7a63b8fa4|11111111-2222-3333-4444-555555555555'
            $owners = @($script:Rows | Where-Object Kind -eq 'EntraOwnership')
            Should-BeCollection -Expected @('4562bcc8-c436-4f95-b7c0-4f8ce89dca5e', 'f0206b06-7c5d-461c-ae24-08f68b7ef463', '5c70937c-d9ea-4a47-8852-ab77630f803d') -Actual @($owners.Properties.ownerId)
        }

        It 'records the tenant and devices' {
            ($script:Rows | Where-Object Kind -eq 'Tenant').ObjectId | Should-Be '84841066-274d-4ec0-a5c1-276be684bdd3'
            $device = $script:Rows | Where-Object Kind -eq 'Device'
            $device.Properties.displayname | Should-Be 'contoso_Android'
            $device.Properties.trusttype | Should-Be 'Workplace'
            $device.Properties.operatingsystemversion | Should-Be '10.0'
        }

        It 'sends the bearer token on every request' {
            Should-NotInvoke Invoke-RestMethod -ParameterFilter { $Headers.Authorization -ne 'Bearer graph-token' }
        }
    }

    Describe 'Get-EntraAppInventory' {
        BeforeEach {
            $apps = Read-JsonFixture 'graph/applications-list.json'
            $federated = Read-JsonFixture 'graph/federated-identity-credential-resource.json'
            $federated.issuer = 'https://token.actions.githubusercontent.com'
            $federated.subject = 'repo:contoso/app:ref:refs/heads/main'
            $federated.audiences = @('api://AzureADTokenExchange')
            $credential = Read-JsonFixture 'graph/password-credential-resource.json'
            $credentials = foreach ($window in @(
                    @{ 
                        keyId = '1f0c2a3b-0000-4000-8000-000000000001'
                        start = '2024-01-01T00:00:00Z'
                        end   = '2026-01-01T00:00:00Z' 
                    },
                    @{ 
                        keyId = '1f0c2a3b-0000-4000-8000-000000000002'
                        start = '2026-01-01T00:00:00Z'
                        end   = '2026-04-01T00:00:00Z' 
                    },
                    @{ 
                        keyId = '1f0c2a3b-0000-4000-8000-000000000003'
                        start = '2026-01-01T00:00:00Z'
                        end   = $null 
                    }
                )) {
                $copy = $credential.PSObject.Copy()
                $copy.keyId = $window.keyId
                $copy.startDateTime = $window.start
                $copy.endDateTime = $window.end
                $copy.secretText = $null
                $copy
            }
            $null = Add-DocumentedProperty $apps.value[0] @{
                id                           = '0d8c2b5e-7f1a-4c3d-9e8f-1a2b3c4d5e6f'
                passwordCredentials          = @($credentials)
                federatedIdentityCredentials = @($federated)
            }
            $bare = [pscustomobject]@{ 
                id                  = '7a1b2c3d-0000-4000-8000-00000000000a'
                appId               = '7a1b2c3d-0000-4000-8000-00000000000b'
                displayName         = 'No credentials'
                passwordCredentials = @() 
            }
            $appsPage = ConvertTo-RestResponse ([pscustomobject]@{ value = @($apps.value[0], $bare) })

            $principals = Read-JsonFixture 'graph/serviceprincipals-list.json'
            $null = Add-DocumentedProperty $principals.value[0] @{ 
                id                     = '8e881353-1735-45af-af21-ee1344582a4d'
                appId                  = '0d8c2b5e-0000-4000-8000-0000000000aa'
                appOwnerOrganizationId = '84841066-274d-4ec0-a5c1-276be684bdd3'
                appRoles               = @() 
            }

            $msGraph = Read-JsonFixture 'graph/serviceprincipals-filter-msgraph-approles.json'
            $template = Read-JsonFixture 'graph/app-role-resource.json'
            $roles = foreach ($name in 'Directory.ReadWrite.All', 'Mail.ReadWrite') {
                $role = $template.PSObject.Copy()
                $role.id = $script:PermissionIds.$name
                $role.value = $name
                $role
            }
            $msGraph.value[0].appRoles = @($msGraph.value[0].appRoles) + @($roles)
            $msGraph = ConvertTo-RestResponse $msGraph

            $assignments = Read-JsonFixture 'graph/serviceprincipal-approleassignments-list.json'
            $escalation = $assignments.value[0].PSObject.Copy()
            $escalation.id = 'UxOIjjUXr0WvIe4TRFgqTY4z9Wu5KxpBtlEpoTGjw-B'
            $escalation.appRoleId = $script:PermissionIds.'Directory.ReadWrite.All'
            $unknown = $assignments.value[0].PSObject.Copy()
            $unknown.id = 'UxOIjjUXr0WvIe4TRFgqTY4z9Wu5KxpBtlEpoTGjw-C'
            $unknown.appRoleId = '00000000-0000-0000-0000-000000000000'
            $assignments.value = @($assignments.value[0], $escalation, $unknown)

            Set-GraphPage "$script:Graph/applications?`$select=id,appId,displayName,passwordCredentials&`$expand=federatedIdentityCredentials" $appsPage
            Set-GraphPage "$script:Graph/servicePrincipals?`$select=id,appId,displayName,appRoles,appOwnerOrganizationId" $principals
            Set-GraphPage "$script:Graph/servicePrincipals?`$filter=appId eq '00000003-0000-0000-c000-000000000000'&`$select=id,appRoles" $msGraph
            Set-GraphPage "$script:Graph/servicePrincipals/8e881353-1735-45af-af21-ee1344582a4d/appRoleAssignments" (ConvertTo-RestResponse $assignments)
            $script:Rows = @(Get-EntraAppInventory)
        }

        It 'classifies password credentials longer than a year, or without an end, as long-lived' {
            $app = $script:Rows | Where-Object { $_.Kind -eq 'Application' -and $_.ObjectId -eq '0d8c2b5e-7f1a-4c3d-9e8f-1a2b3c4d5e6f' }
            $app.Properties.displayname | Should-Be 'My app'
            @($app.Properties.passwordCredentials.longLived) | Should-BeCollection @($true, $false, $true)
        }

        It 'stores credential windows as round-trip UTC timestamps whatever the host culture' {
            $app = $script:Rows | Where-Object { $_.Kind -eq 'Application' -and $_.ObjectId -eq '0d8c2b5e-7f1a-4c3d-9e8f-1a2b3c4d5e6f' }
            $first = $app.Properties.passwordCredentials[0]
            $first.startDateTime | Should-Be '2024-01-01T00:00:00.0000000Z'
            $first.endDateTime | Should-Be '2026-01-01T00:00:00.0000000Z'
            $app.Properties.passwordCredentials[2].endDateTime | Should-BeNull
        }

        It 'keeps expanded federated identity credentials' {
            $app = $script:Rows | Where-Object { $_.Kind -eq 'Application' -and $_.ObjectId -eq '0d8c2b5e-7f1a-4c3d-9e8f-1a2b3c4d5e6f' }
            $app.Properties.federatedIdentityCredentials.Count | Should-Be 1
            $app.Properties.federatedIdentityCredentials[0].subject | Should-Be 'repo:contoso/app:ref:refs/heads/main'
            Should-BeCollection -Expected @('api://AzureADTokenExchange') -Actual $app.Properties.federatedIdentityCredentials[0].audiences
        }

        It 'returns empty credential lists for an application without them' {
            $app = $script:Rows | Where-Object { $_.Kind -eq 'Application' -and $_.ObjectId -eq '7a1b2c3d-0000-4000-8000-00000000000a' }
            $app.Properties.passwordCredentials.Count | Should-Be 0
            $app.Properties.federatedIdentityCredentials.Count | Should-Be 0
        }

        It 'resolves Microsoft Graph app role assignments to permission names' {
            $grants = @($script:Rows | Where-Object Kind -eq 'AppRoleAssignment')
            $grants.Count | Should-Be 3
            ($grants | Where-Object ObjectId -eq 'UxOIjjUXr0WvIe4TRFgqTY4z9Wu5KxpBtlEpoTGjw-A').Properties.permission | Should-Be 'Mail.ReadWrite'
            ($grants | Where-Object ObjectId -eq 'UxOIjjUXr0WvIe4TRFgqTY4z9Wu5KxpBtlEpoTGjw-B').Properties.permission | Should-Be 'Directory.ReadWrite.All'
            ($grants | Where-Object ObjectId -eq 'UxOIjjUXr0WvIe4TRFgqTY4z9Wu5KxpBtlEpoTGjw-C').Properties.permission | Should-BeNull
        }

        It 'marks only the listed Graph permissions as high privilege' {
            $grants = @($script:Rows | Where-Object Kind -eq 'AppRoleAssignment')
            ($grants | Where-Object ObjectId -eq 'UxOIjjUXr0WvIe4TRFgqTY4z9Wu5KxpBtlEpoTGjw-B').Properties.highPrivilege | Should-BeTrue
            ($grants | Where-Object ObjectId -eq 'UxOIjjUXr0WvIe4TRFgqTY4z9Wu5KxpBtlEpoTGjw-A').Properties.highPrivilege | Should-BeFalse
            ($grants | Where-Object ObjectId -eq 'UxOIjjUXr0WvIe4TRFgqTY4z9Wu5KxpBtlEpoTGjw-C').Properties.highPrivilege | Should-BeFalse
        }

        It 'records service principal ownership' {
            $sp = $script:Rows | Where-Object Kind -eq 'ServicePrincipal'
            $sp.Properties.displayname | Should-Be 'amasf'
            $sp.Properties.appownerorganizationid | Should-Be '84841066-274d-4ec0-a5c1-276be684bdd3'
        }
    }

    Describe 'Get-EntraRoleInventory' {
        It 'maps role definitions and active assignments' {
            Set-GraphPage "$script:Graph/roleManagement/directory/roleDefinitions" (Read-JsonFixture 'graph/role-definitions-list.json')
            Set-GraphPage "$script:Graph/roleManagement/directory/roleAssignments" (Read-JsonFixture 'graph/role-assignments-list.json')
            $rows = @(Get-EntraRoleInventory)
            $roles = @($rows | Where-Object Kind -eq 'EntraRole')
            $roles.Count | Should-Be 3
            ($roles | Where-Object ObjectId -eq '729827e3-9c14-49f7-bb1b-9608f156bbb8').Properties.displayname | Should-Be 'Helpdesk Administrator'
            $roles.Properties.isbuiltin | Should-All { $_ -eq $true }
            $assigned = @($rows | Where-Object Kind -eq 'RoleAssignment')
            $assigned.Count | Should-Be 2
            $assigned.Properties.state | Should-All { $_ -eq 'active' }
            $assigned[0].Properties.roleDefinitionId | Should-Be '62e90394-69f5-4237-9190-012177145e10'
            $assigned[0].Properties.directoryScopeId | Should-Be '/'
        }
    }

    Describe 'Get-EntraPimInventory' {
        BeforeEach {
            $script:PolicyPage = Read-JsonFixture 'graph/role-management-policy-assignments-expand-policy.json'
            Set-GraphPage "$script:Graph/roleManagement/directory/roleEligibilityScheduleInstances" (Read-JsonFixture 'graph/role-eligibility-schedule-instances-list.json')
            Set-GraphPage "$script:Graph/policies/roleManagementPolicyAssignments?`$expand=policy" $script:PolicyPage
            $script:Rows = @(Get-EntraPimInventory)
            $script:Rules = ($script:Rows | Where-Object Kind -eq 'PimPolicy').Properties.rules
        }

        It 'maps eligibility instances' {
            $eligible = $script:Rows | Where-Object Kind -eq 'PimEligibility'
            $eligible.Properties.principalId | Should-Be '071cc716-8147-4397-a5ba-b2105951cc0b'
            $eligible.Properties.state | Should-Be 'eligible'
        }

        It 'keeps every policy rule with its type' {
            $script:Rules.Count | Should-Be @($script:PolicyPage.value[0].policy.rules).Count
            ($script:Rules | Where-Object { $_.id -eq 'Approval_EndUser_Assignment' }).ruleType | Should-Be '#microsoft.graph.unifiedRoleManagementPolicyApprovalRule'
        }

        It 'reads properties that exist only on some rule types' {
            ($script:Rules | Where-Object { $_.id -eq 'Expiration_Admin_Eligibility' }).maximumDuration | Should-Be 'P365D'
            ($script:Rules | Where-Object { $_.id -eq 'Approval_EndUser_Assignment' }).setting.approvalMode | Should-Be 'SingleStage'
            ($script:Rules | Where-Object { $_.id -eq 'AuthenticationContext_EndUser_Assignment' }).isEnabled | Should-BeFalse
        }

        It 'leaves absent rule properties empty instead of failing' {
            $notification = $script:Rules | Where-Object { $_.id -eq 'Notification_Admin_Admin_Eligibility' }
            $notification.isEnabled | Should-BeNull
            $notification.setting | Should-BeNull
            $notification.maximumDuration | Should-BeNull
        }
    }

    Describe 'Get-EntraPimActivationInventory' {
        It 'maps assignment schedule instances with open-ended windows' {
            Set-GraphPage "$script:Graph/roleManagement/directory/roleAssignmentScheduleInstances" (Read-JsonFixture 'graph/role-assignment-schedule-instances-list.json')
            $rows = @(Get-EntraPimActivationInventory)
            $rows.Count | Should-Be 2
            $rows[0].Properties.principalId | Should-Be '6be4b305-b75e-4efc-bfcc-31bd3b53a5f8'
            $rows[0].Properties.startDateTime | Should-BeNull
            $rows[0].Properties.endDateTime | Should-BeNull
        }
    }

    Describe 'Get-EntraAuthPosture' {
        BeforeEach {
            $registrations = Read-JsonFixture 'graph/user-registration-details-list.json'
            $passkey = $registrations.value[0].PSObject.Copy()
            $passkey.id = '5a0b0c0d-0000-4000-8000-000000000001'
            $passkey.methodsRegistered = @('passKeyDeviceBound')
            $registrations.value = @($registrations.value) + @($passkey)
            $policies = Read-JsonFixture 'graph/conditional-access-policies-list.json'
            $sessionOnly = $policies.value[0].PSObject.Copy()
            $sessionOnly.id = '5a0b0c0d-0000-4000-8000-000000000002'
            $sessionOnly.grantControls = $null
            $policies.value = @($policies.value) + @($sessionOnly)
            Set-GraphPage "$script:Graph/reports/authenticationMethods/userRegistrationDetails" (ConvertTo-RestResponse $registrations)
            Set-GraphPage "$script:Graph/identity/conditionalAccess/policies" (ConvertTo-RestResponse $policies)
            $script:Rows = @(Get-EntraAuthPosture)
        }

        It 'records registered methods and MFA registration' {
            $alex = $script:Rows | Where-Object ObjectId -eq '86462606-fde0-4fc4-9e0c-a20eb73e54c6'
            $alex.Properties.isMfaRegistered | Should-BeTrue
            Should-BeCollection -Expected @('microsoftAuthenticatorPush', 'softwareOneTimePasscode') -Actual $alex.Properties.methodsRegistered
            ($script:Rows | Where-Object ObjectId -eq 'c6ad1942-4afa-47f8-8d48-afb5d8d69d2f').Properties.methodsRegistered.Count | Should-Be 0
        }

        It 'treats passKeyDeviceBound as phishing resistant and push or OTP as not' {
            ($script:Rows | Where-Object ObjectId -eq '5a0b0c0d-0000-4000-8000-000000000001').Properties.phishingResistant | Should-BeTrue
            ($script:Rows | Where-Object ObjectId -eq '86462606-fde0-4fc4-9e0c-a20eb73e54c6').Properties.phishingResistant | Should-BeFalse
            ($script:Rows | Where-Object ObjectId -eq 'c8096958-797c-44fa-8fde-a6fb62567cf0').Properties.phishingResistant | Should-BeFalse
        }

        It 'records grant controls and client app types per Conditional Access policy' {
            $mfa = $script:Rows | Where-Object ObjectId -eq '2b31ac51-b855-40a5-a986-0a4ed23e9008'
            $mfa.Kind | Should-Be 'ConditionalAccess'
            $mfa.Properties.state | Should-Be 'enabled'
            Should-BeCollection -Expected @('mfa') -Actual $mfa.Properties.builtInControls
            Should-BeCollection -Expected @('all') -Actual $mfa.Properties.clientAppTypes
        }

        It 'tolerates a policy without grant controls' {
            ($script:Rows | Where-Object ObjectId -eq '5a0b0c0d-0000-4000-8000-000000000002').Properties.builtInControls.Count | Should-Be 0
        }
    }

    Describe 'Get-HybridLinkInventory' {
        It 'links current Entra users that carry an on-premises SID' {
            Mock Invoke-IdentitySql {
                New-TestDataTable -Rows @(
                    [ordered]@{ ObjectId = '39807bd1-3dde-48f3-8165-81ddd4e46de0'
                        Properties       = '{"displayname":"Adele Vance","onpremid":"S-1-5-21-1111111111-2222222222-3333333333-1105"}' 
                    }
                    [ordered]@{ ObjectId = '5c70937c-d9ea-4a47-8852-ab77630f803d'
                        Properties       = '{"displayname":"Diego Siciliani","onpremid":null}' 
                    }
                )
            }
            $rows = @(Get-HybridLinkInventory -ConnectionString 'Server=sql01' -ScopeId 'contoso.onmicrosoft.com')
            $rows.Count | Should-Be 1
            $rows[0].Kind | Should-Be 'HybridLink'
            $rows[0].Properties.onpremid | Should-Be 'S-1-5-21-1111111111-2222222222-3333333333-1105'
            Should-Invoke Invoke-IdentitySql -Times 1 -Exactly -ParameterFilter {
                $Parameters['@ScopeId'] -eq 'contoso.onmicrosoft.com' -and $Query -match "d.Kind = N'EntraUser'" -and $Query -match 'inventory\.CurrentSnapshot'
            }
        }
    }
}
