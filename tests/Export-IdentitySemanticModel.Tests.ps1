# Copyright 2026 TrailHound contributors
# SPDX-License-Identifier: Apache-2.0

BeforeAll {
    $TestState = @{}
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    . (Join-Path $script:SourceRoot 'Common.ps1')
    $TestState.Export = Join-Path $script:SourceRoot 'Export-IdentitySemanticModel.ps1'
    $TestState.Sid = 'S-1-5-21-1111111111-2222222222-3333333333'
    $TestState.RunId = [guid]'0b7d3c2a-1e4f-4a5b-9c8d-7e6f5a4b3c2d'

    function ConvertTo-StoredDocument {
        param([Parameter(Mandatory)][hashtable]$Properties)
        $Properties | ConvertTo-Json -Depth 8 -Compress
    }

    function New-DocumentRow {
        param([string]$Kind, [string]$ObjectId, [hashtable]$Properties)
        [ordered]@{ Kind = $Kind
            ObjectId     = $ObjectId
            Properties   = (ConvertTo-StoredDocument $Properties)
            RunId        = $TestState.RunId 
        }
    }

    function New-CountTable {
        param([int]$Count)
        New-TestDataTable -Rows @(@{ n = $Count })
    }

    function Set-SqlRoute {
        param([Parameter(Mandatory)][string]$Pattern, [Parameter(Mandatory)][System.Data.DataTable]$Table)
        $TestState.SqlRoutes[$Pattern] = $Table
    }

    function Get-SqlCall {
        param([Parameter(Mandatory)][string]$Pattern)
        @($TestState.SqlCalls | Where-Object { $_.Query -match $Pattern })
    }

    $TestState.SqlRoutes = [ordered]@{}
    $TestState.SqlCalls = [System.Collections.Generic.List[object]]::new()
}

Describe 'Export-IdentitySemanticModel.ps1' {
    BeforeEach {
        $TestState.SqlRoutes.Clear()
        $TestState.SqlCalls.Clear()
        Mock Invoke-IdentitySql {
            $TestState.SqlCalls.Add([pscustomobject]@{ Query = $Query
                    Parameters                               = $Parameters 
                })
            foreach ($pattern in $TestState.SqlRoutes.Keys) {
                if ($Query -match $pattern) { return , $TestState.SqlRoutes[$pattern] }
            }
        }

        $alice = @{ samaccountname = 'alice'
            distinguishedname      = 'CN=alice,CN=Users,DC=contoso,DC=local'
            enabled                = $true
            lastlogontimestamp     = $null 
        }
        $bob = @{ samaccountname = 'bob'
            distinguishedname    = 'CN=bob,CN=Users,DC=contoso,DC=local'
            enabled              = $true
            lastlogontimestamp   = '2026-12-01T08:00:00.0000000Z' 
        }
        Set-SqlRoute '^SELECT ObjectId, Properties FROM model\.DimPrincipal WHERE ScopeId = @Scope$' (New-TestDataTable -Rows @(
                [ordered]@{ ObjectId = "$TestState.Sid-1105"
                    Properties       = ConvertTo-StoredDocument $alice 
                }
                [ordered]@{ ObjectId = "$TestState.Sid-1201"
                    Properties       = ConvertTo-StoredDocument @{ samaccountname = 'Tier0'
                        distinguishedname                                         = 'CN=Tier0,OU=Groups,DC=contoso,DC=local' 
                    } 
                }
                [ordered]@{ ObjectId = "$TestState.Sid-512"
                    Properties       = ConvertTo-StoredDocument @{ samaccountname = 'Domain Admins'
                        distinguishedname                                         = 'CN=Domain Admins,CN=Users,DC=contoso,DC=local' 
                    } 
                }
                [ordered]@{ ObjectId = '39807bd1-3dde-48f3-8165-81ddd4e46de0'
                    Properties       = ConvertTo-StoredDocument @{ displayname = 'Adele Vance'
                        onpremid                                               = "$TestState.Sid-1105" 
                    } 
                }
            ))
        Set-SqlRoute "FROM model\.DimPrincipal WHERE ScopeId = @Scope AND Kind = N'User'" (New-TestDataTable -Rows @(
                [ordered]@{ ObjectId = "$TestState.Sid-1105"
                    Properties       = ConvertTo-StoredDocument $alice
                    RunId            = $TestState.RunId 
                }
                [ordered]@{ ObjectId = "$TestState.Sid-1106"
                    Properties       = ConvertTo-StoredDocument $bob
                    RunId            = $TestState.RunId 
                }
            ))
        Set-SqlRoute "d\.Kind = N'Membership'" (New-TestDataTable -Rows @(
                [ordered]@{ GroupId = "$TestState.Sid-1201"
                    Properties      = ConvertTo-StoredDocument @{ groupId = "$TestState.Sid-1201"
                        members                                           = @('CN=alice,CN=Users,DC=contoso,DC=local') 
                    }
                    RunId           = $TestState.RunId 
                }
                [ordered]@{ GroupId = "$TestState.Sid-512"
                    Properties      = ConvertTo-StoredDocument @{ groupId = "$TestState.Sid-512"
                        members                                           = @('CN=Tier0,OU=Groups,DC=contoso,DC=local', 'CN=Orphan,DC=contoso,DC=local') 
                    }
                    RunId           = $TestState.RunId 
                }
            ))
        Set-SqlRoute 'SELECT d\.Kind, d\.ObjectId, d\.Properties, d\.RunId' (New-TestDataTable -Rows @(
                New-DocumentRow 'Acl' "$TestState.Sid-512" @{ owner = "$TestState.Sid-512"
                    aces                                            = @(
                        @{ trustee     = "$TestState.Sid-1105"
                            right      = 'GenericAll'
                            objecttype = '00000000-0000-0000-0000-000000000000'
                            inherited  = $false 
                        }
                        @{ trustee     = 'S-1-5-32-544'
                            right      = 'ReadProperty, WriteProperty'
                            objecttype = '00000000-0000-0000-0000-000000000000'
                            inherited  = $true 
                        }
                    ) 
                }
                New-DocumentRow 'AppRoleAssignment' 'UxOIjjUXr0WvIe4TRFgqTY4z9Wu5KxpBtlEpoTGjw-B' @{ principalId = '8e881353-1735-45af-af21-ee1344582a4d'
                    resourceId                                                                                   = 'fea94d6d-b5bf-44d2-a887-4f72a8d74f44'
                    appRoleId                                                                                    = '19dbc75e-c2e2-444c-a770-ec69d8559fc7'
                    permission                                                                                   = 'Directory.ReadWrite.All'
                    highPrivilege                                                                                = $true 
                }
                New-DocumentRow 'RoleAssignment' 'lAPpYvVpN0KRkAEhdxReEHJ1hPGqSKpHlqMuxhkE9B8-1' @{ principalId = 'f1847572-48aa-47aa-96a3-2ec61904f41f'
                    roleDefinitionId                                                                            = '62e90394-69f5-4237-9190-012177145e10'
                    directoryScopeId                                                                            = '/'
                    state                                                                                       = 'active' 
                }
                New-DocumentRow 'PimEligibility' '8MYkhImhnkm70CbBdTyW1BbHHAdHgZdDpbqyEFlRzAs-1-e' @{ principalId = '071cc716-8147-4397-a5ba-b2105951cc0b'
                    roleDefinitionId                                                                              = '8424c6f0-a189-499e-bbd0-26c1753c96d4'
                    directoryScopeId                                                                              = '/'
                    state                                                                                         = 'eligible' 
                }
                New-DocumentRow 'AzureRoleAssignment' '/subscriptions/a925f2f7-5c63-4b7b-8799-25a5f97bc3b2/providers/Microsoft.Authorization/roleAssignments/b0f43c54-e787-4862-89b1-a653fa9cf747' @{ principalId = 'ce2ce14e-85d7-4629-bdbc-454d0519d987'
                    roleDefinitionId                                                                                                                                                                              = '/providers/Microsoft.Authorization/roleDefinitions/0b5fe924-9a61-425c-96af-cfe6e287ca2d'
                    scope                                                                                                                                                                                         = '/subscriptions/a925f2f7-5c63-4b7b-8799-25a5f97bc3b2' 
                }
                New-DocumentRow 'PimPolicy' 'DirectoryRole_cab01047-8ad9-4792-8e42-569340767f1b_70c808b5-0d35-4863-a0ba-07888e99d448_62e90394-69f5-4237-9190-012177145e10' @{ scopeId = '/'
                    roleDefinitionId                                                                                                                                                  = '62e90394-69f5-4237-9190-012177145e10'
                    policyId                                                                                                                                                          = 'DirectoryRole_cab01047-8ad9-4792-8e42-569340767f1b_70c808b5-0d35-4863-a0ba-07888e99d448'
                    rules                                                                                                                                                             = @(@{ id         = 'Expiration_Admin_Eligibility'
                            ruleType        = '#microsoft.graph.unifiedRoleManagementPolicyExpirationRule'
                            isEnabled       = $null
                            setting         = $null
                            maximumDuration = 'P365D' 
                        }) 
                }
                New-DocumentRow 'DcProtocol' 'dc01' @{ computer = 'dc01'
                    ldapsigning                                 = '2'
                    ldapsepa                                    = ''
                    ldapavailable                               = $false
                    ldapsavailable                              = $true
                    strongcertificatebindingenforcement         = '2'
                    certificatemappingmethods                   = '24'
                    ntlmminserversec                            = '537395200'
                    ntlmminclientsec                            = '537395200'
                    lmcompatibilitylevel                        = '5' 
                }
                New-DocumentRow 'HostProtocol' 'ws01' @{ computer = 'ws01'
                    requiresecuritysignature                      = '1'
                    enablesecuritysignature                       = '1'
                    restrictoutboundntlm                          = ''
                    restrictreceivingntlm                         = ''
                    webclientrunning                              = $false 
                }
                New-DocumentRow 'HybridLink' '39807bd1-3dde-48f3-8165-81ddd4e46de0' @{ entraObjectId = '39807bd1-3dde-48f3-8165-81ddd4e46de0'
                    onpremid                                                                         = "$TestState.Sid-1105" 
                }
            ))
        Set-SqlRoute "d\.Kind = N'AuthMethod'" (New-TestDataTable -Rows @(
                [ordered]@{ ObjectId = '5a0b0c0d-0000-4000-8000-000000000001'
                    Properties       = ConvertTo-StoredDocument @{ userPrincipalName = 'AlexW@Contoso.com'
                        phishingResistant                                            = $true 
                    } 
                }
            ))
        Set-SqlRoute 'SELECT TOP 1 RunId FROM model\.CollectionQuality' (New-TestDataTable -Rows @(@{ RunId = $TestState.RunId }))
        Set-SqlRoute 'COUNT\(\*\) AS n FROM model\.CollectionQuality' (New-CountTable 12)
        Set-SqlRoute 'COUNT\(\*\) AS n FROM model\.FactProtocol' (New-CountTable 11)
        Set-SqlRoute "d\.Kind = N'LapsPosture'" (New-CountTable 1)
        Set-SqlRoute 'COUNT\(\*\) AS n FROM model\.DimPrincipal' (New-CountTable 3)
        Set-SqlRoute 'COUNT\(\*\) AS n FROM model\.FactPimPolicy' (New-CountTable 1)
        Set-SqlRoute 'COUNT\(\*\) AS n FROM inventory\.CurrentSnapshot' (New-CountTable 2)
    }

    Context 'a populated snapshot' {
        BeforeEach {
            $TestState.Output = & $TestState.Export -ConnectionString 'Server=sql01' -Scope 'contoso.local'
        }

        It 'clears every model table for the scope first' {
            $deletes = Get-SqlCall '^DELETE FROM model\.'
            $deletes.Count | Should-Be 12
            $deletes.Parameters | Should-All { $_['@Scope'] -eq 'contoso.local' }
            $TestState.SqlCalls[0].Query | Should-MatchString '^DELETE FROM model\.DimPrincipal'
            $TestState.Output | Should-Be 'Exported model for contoso.local'
        }

        It 'projects report documents from the current snapshot only' {
            $projection = Get-SqlCall 'INSERT INTO model\.ReportDocument'
            $projection.Count | Should-Be 1
            $projection[0].Query | Should-MatchString '(?s)INSERT INTO model\.ReportDocument.*JOIN inventory\.CurrentSnapshot c ON c\.RunId = d\.RunId'
            $projection[0].Parameters['@Scope'] | Should-Be 'contoso.local'
            foreach ($kind in 'OU', 'CertTemplate', 'HostProtocol', 'AuthMethod', 'ServicePrincipal', 'HybridLink', 'LapsPosture', 'Acl') {
                $projection[0].Query | Should-MatchString "N'$kind'"
            }
        }

        It 'resolves member DNs to SIDs and keeps unresolved DNs' {
            $edges = Get-SqlCall 'INSERT INTO model\.FactMembership \('
            @($edges | ForEach-Object { "$($_.Parameters['@Principal'])>$($_.Parameters['@GroupId'])" }) | Should-BeCollection @(
                "$TestState.Sid-1105>$TestState.Sid-1201"
                "$TestState.Sid-1201>$TestState.Sid-512"
                "CN=Orphan,DC=contoso,DC=local>$TestState.Sid-512"
            )
        }

        It 'walks nested membership with depth and path' {
            $closure = Get-SqlCall 'INSERT INTO model\.FactMembershipClosure'
            $closure.Count | Should-Be 4
            $nested = $closure | Where-Object { $_.Parameters['@Principal'] -eq "$TestState.Sid-1105" -and $_.Parameters['@GroupId'] -eq "$TestState.Sid-512" }
            $nested.Parameters['@Depth'] | Should-Be 2
            $nested.Parameters['@Path'] | Should-Be "$TestState.Sid-1105 > $TestState.Sid-1201 > $TestState.Sid-512"
        }

        It 'flags principals that reach a privileged RID as privileged' {
            $updates = Get-SqlCall 'UPDATE model\.DimPrincipal SET IsPrivileged = 1'
            Should-BeCollection -Expected @(@("$TestState.Sid-1105", "$TestState.Sid-1201", 'CN=Orphan,DC=contoso,DC=local') | Sort-Object) -Actual @($updates | ForEach-Object { $_.Parameters['@Principal'] } | Sort-Object)
        }

        It 'loads ACEs and Graph app roles as permissions' {
            $permissions = Get-SqlCall 'INSERT INTO model\.FactPermission'
            $permissions.Count | Should-Be 3
            ($permissions | Where-Object { $_.Parameters['@Trustee'] -eq 'S-1-5-32-544' }).Parameters['@Inherited'] | Should-Be 1
            $graphRole = $permissions | Where-Object { $_.Query -match "N'GraphAppRole'" }
            $graphRole.Parameters['@ObjectId'] | Should-Be 'fea94d6d-b5bf-44d2-a887-4f72a8d74f44'
            $graphRole.Parameters['@RightName'] | Should-Be 'Directory.ReadWrite.All'
        }

        It 'loads role assignments with state, plane, and scope' {
            $roles = Get-SqlCall 'INSERT INTO model\.FactRoleAssignment'
            $roles.Count | Should-Be 3
            $eligible = $roles | Where-Object { $_.Parameters['@Principal'] -eq '071cc716-8147-4397-a5ba-b2105951cc0b' }
            $eligible.Parameters['@State'] | Should-Be 'eligible'
            $eligible.Parameters['@Plane'] | Should-Be 'entra'
            $eligible.Parameters['@AssignmentScope'] | Should-Be '/'
            $azure = $roles | Where-Object { $_.Parameters['@Plane'] -eq 'azureRbac' }
            $azure.Parameters['@State'] | Should-Be 'active'
            $azure.Parameters['@AssignmentScope'] | Should-Be '/subscriptions/a925f2f7-5c63-4b7b-8799-25a5f97bc3b2'
        }

        It 'stores PIM rules as JSON' {
            $policy = Get-SqlCall 'INSERT INTO model\.FactPimPolicy'
            ($policy.Parameters['@Rules'] | ConvertFrom-Json).maximumDuration | Should-Be 'P365D'
        }

        It 'loads only protocol controls that carry a value' {
            $controls = Get-SqlCall 'INSERT INTO model\.FactProtocol'
            @($controls | Where-Object { $_.Parameters['@Computer'] -eq 'dc01' }).Count | Should-Be 8
            @($controls | Where-Object { $_.Parameters['@Computer'] -eq 'ws01' }).Count | Should-Be 3
            ($controls | Where-Object { $_.Parameters['@ControlName'] -eq 'ldapavailable' }).Parameters['@ControlValue'] | Should-Be 'False'
            Should-BeNull ($controls | Where-Object { $_.Parameters['@ControlName'] -eq 'ldapsepa' })
        }

        It 'loads hybrid links' {
            (Get-SqlCall 'INSERT INTO model\.FactHybridLink').Parameters['@OnPrem'] | Should-Be "$TestState.Sid-1105"
        }

        It 'writes evidence rows against the current run' {
            $evidence = Get-SqlCall 'INSERT INTO model\.FactEvidence'
            $evidence.Parameters | Should-All { $_['@RunId'] -eq $TestState.RunId -and $_['@Scope'] -eq 'contoso.local' }
            $byAction = $evidence | Group-Object { $_.Parameters['@ActionId'] } -AsHashTable -AsString
            $byAction['IT.IDE-01.2'].Parameters['@Condition'] | Should-Be 'true'
            $byAction['IT.PRO-13.4'].Parameters['@Condition'] | Should-Be 'true'
            $byAction['IT.PRO-13.5'].Parameters['@Condition'] | Should-Be 'true'
            $byAction['IT.PRO-13.6'].Parameters['@Condition'] | Should-Be 'true'
            $byAction['IT.PRO-05.2'].Parameters['@Condition'] | Should-Be 'true'
            foreach ($action in 'IT.PRO-12.1', 'IT.PRO-12.2', 'IT.PRO-12.3') { $byAction[$action].Parameters['@Condition'] | Should-Be 'true' }
        }

        It 'flags enabled users without a last logon as unused' {
            $unused = Get-SqlCall 'INSERT INTO model\.FactEvidence' | Where-Object { $_.Parameters['@ActionId'] -eq 'IT.PRO-13.1' }
            ($unused | Where-Object { $_.Parameters['@ObjectId'] -eq "$TestState.Sid-1105" }).Parameters['@Condition'] | Should-Be 'true'
            ($unused | Where-Object { $_.Parameters['@ObjectId'] -eq "$TestState.Sid-1106" }).Parameters['@Condition'] | Should-Be 'false'
        }

        It 'records added and changed drift after the snapshot is modelled' {
            $drift = Get-SqlCall 'INSERT INTO model\.FactDrift'
            $drift.Count | Should-Be 1
            $drift[0].Query | Should-MatchString "N'added'"
            $drift[0].Query | Should-MatchString "N'changed'"
        }

        It 'writes drift evidence after the drift insert, as true when an earlier run exists' {
            $calls = @($TestState.SqlCalls)
            $insert = [array]::FindIndex($calls, [Predicate[object]] { param($c) $c.Query -match 'INSERT INTO model\.FactDrift' })
            $evidence = [array]::FindIndex($calls, [Predicate[object]] { param($c) $c.Query -match 'INSERT INTO model\.FactEvidence' -and $c.Parameters['@ActionId'] -eq 'IT.PRO-04.3' })
            $evidence | Should-BeGreaterThan $insert
            $calls[$evidence].Parameters['@Condition'] | Should-Be 'true'
        }
    }

    It 'reports unknown coverage when nothing backs an action' {
        foreach ($pattern in @('COUNT\(\*\) AS n FROM model\.FactProtocol', "d\.Kind = N'LapsPosture'", 'COUNT\(\*\) AS n FROM model\.DimPrincipal', 'COUNT\(\*\) AS n FROM model\.FactPimPolicy')) {
            Set-SqlRoute $pattern (New-CountTable 0)
        }
        Set-SqlRoute "d\.Kind = N'AuthMethod'" (New-TestDataTable -Columns ObjectId, Properties)
        & $TestState.Export -ConnectionString 'Server=sql01' -Scope 'contoso.local' | Out-Null
        $evidence = Get-SqlCall 'INSERT INTO model\.FactEvidence' | Group-Object { $_.Parameters['@ActionId'] } -AsHashTable -AsString
        foreach ($action in 'IT.PRO-13.4', 'IT.PRO-13.5', 'IT.PRO-13.6', 'IT.PRO-12.1', 'IT.PRO-05.2') {
            $evidence[$action].Parameters['@Condition'] | Should-Be 'unknown'
        }
    }

    It 'reports drift as unknown when no earlier run exists to compare against' {
        Set-SqlRoute 'COUNT\(\*\) AS n FROM inventory\.CurrentSnapshot' (New-CountTable 0)
        & $TestState.Export -ConnectionString 'Server=sql01' -Scope 'contoso.local' | Out-Null
        (Get-SqlCall 'INSERT INTO model\.FactEvidence' | Where-Object { $_.Parameters['@ActionId'] -eq 'IT.PRO-04.3' }).Parameters['@Condition'] | Should-Be 'unknown'
    }

    It 'walks every group a principal reaches, beyond 64 nodes' {
        $groups = @(2000..2069 | ForEach-Object { "$TestState.Sid-$_" }) + "$TestState.Sid-512"
        Set-SqlRoute "d\.Kind = N'Membership'" (New-TestDataTable -Rows @($groups | ForEach-Object {
                    [ordered]@{ GroupId = $_
                        Properties      = ConvertTo-StoredDocument @{ groupId = $_
                            members                                           = @('CN=alice,CN=Users,DC=contoso,DC=local')
                        }
                        RunId           = $TestState.RunId
                    }
                }))
        & $TestState.Export -ConnectionString 'Server=sql01' -Scope 'contoso.local' | Out-Null
        $closure = Get-SqlCall 'INSERT INTO model\.FactMembershipClosure' | Where-Object { $_.Parameters['@Principal'] -eq "$TestState.Sid-1105" }
        @($closure).Count | Should-Be 71
        Should-Invoke Invoke-IdentitySql -Times 1 -Exactly -ParameterFilter { $Query -match 'SET IsPrivileged = 1' -and $Parameters['@Principal'] -eq "$TestState.Sid-1105" }
    }

    It 'refuses to export a scope without a current snapshot' {
        Set-SqlRoute 'SELECT TOP 1 RunId FROM model\.CollectionQuality' (New-TestDataTable -Columns RunId)
        { & $TestState.Export -ConnectionString 'Server=sql01' -Scope 'contoso.local' } | Should-Throw -ExceptionMessage 'No current snapshot exists for scope contoso.local.'
        Should-NotInvoke Invoke-IdentitySql -ParameterFilter { $Query -match 'INSERT INTO model\.FactEvidence' }
    }
}
