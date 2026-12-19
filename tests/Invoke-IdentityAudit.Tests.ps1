# Copyright 2026 TrailHound contributors
# SPDX-License-Identifier: Apache-2.0

BeforeAll {
    $TestState = @{}
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    . (Join-Path $script:SourceRoot 'Common.ps1')
    . (Join-Path $script:SourceRoot 'Collectors.ps1')
    $TestState.Audit = Join-Path $script:SourceRoot 'Invoke-IdentityAudit.ps1'
    $TestState.RunId = [guid]'6f1c2d3e-4a5b-4c6d-8e7f-0a1b2c3d4e5f'
    $TestState.Lock = [pscustomobject]@{ Name = 'lock-connection' }
    $TestState.Events = [System.Collections.Generic.List[string]]::new()
}

Describe 'Invoke-IdentityAudit.ps1' {
    BeforeEach {
        Mock Lock-IdentityCollector { $TestState.Lock }
        Mock Unlock-IdentityCollector { $TestState.Events.Add("unlock:$Collector") }
        Mock Start-IdentityRun { $TestState.RunId }
        Mock Write-IdentityDocument { }
        Mock Publish-IdentitySnapshot { }
        Mock Complete-IdentityRun { $TestState.Events.Add('complete') }
        $TestState.Events.Clear()
    }

    It 'writes each item, publishes each kind once, and completes with the object count' {
        Mock Get-AdPrincipalInventory {
            [pscustomobject]@{ Kind = 'User'
                ObjectId            = 'S-1-5-21-1111111111-2222222222-3333333333-1105'
                Properties          = @{ samaccountname = 'alice' } 
            }
            [pscustomobject]@{ Kind = 'User'
                ObjectId            = 'S-1-5-21-1111111111-2222222222-3333333333-1106'
                Properties          = @{ samaccountname = 'bob' } 
            }
            $null
        }
        & $TestState.Audit -ConnectionString 'Server=sql01' -Scope 'contoso.local' -Collectors User -Server 'dc01.contoso.local'

        Should-Invoke Get-AdPrincipalInventory -Times 1 -Exactly -ParameterFilter { $Server -eq 'dc01.contoso.local' -and $Class -eq 'user' }
        Should-Invoke Start-IdentityRun -Times 1 -Exactly -ParameterFilter { $ScopeId -eq 'contoso.local' -and $Collector -eq 'User' -and $ScriptPath -eq $TestState.Audit }
        Should-Invoke Write-IdentityDocument -Times 2 -Exactly -ParameterFilter { $RunId -eq $TestState.RunId -and $Source -eq 'adds' -and $Kind -eq 'User' -and $ScopeId -eq 'contoso.local' }
        Should-Invoke Write-IdentityDocument -Times 1 -Exactly -ParameterFilter { $ObjectId -eq 'S-1-5-21-1111111111-2222222222-3333333333-1106' -and $Properties.samaccountname -eq 'bob' }
        Should-Invoke Publish-IdentitySnapshot -Times 1 -Exactly -ParameterFilter { $Kind -eq 'User' -and $RunId -eq $TestState.RunId }
        Should-Invoke Complete-IdentityRun -Times 1 -Exactly -ParameterFilter { $RunId -eq $TestState.RunId -and $ExitCode -eq 0 -and $ObjectCount -eq 2 -and $ErrorMessage -eq '' }
    }

    It 'labels <Collector> documents with source <ExpectedSource>' -ForEach @(
        @{ Collector       = 'EntraDirectory'
            Function       = 'Get-EntraDirectoryInventory'
            ExpectedSource = 'entra' 
        }
        @{ Collector       = 'EntraApp'
            Function       = 'Get-EntraAppInventory'
            ExpectedSource = 'entra' 
        }
        @{ Collector       = 'EntraRole'
            Function       = 'Get-EntraRoleInventory'
            ExpectedSource = 'entra' 
        }
        @{ Collector       = 'Pim'
            Function       = 'Get-EntraPimInventory'
            ExpectedSource = 'entra' 
        }
        @{ Collector       = 'PimActivation'
            Function       = 'Get-EntraPimActivationInventory'
            ExpectedSource = 'entra' 
        }
        @{ Collector       = 'AuthPosture'
            Function       = 'Get-EntraAuthPosture'
            ExpectedSource = 'entra' 
        }
        @{ Collector       = 'AzureHierarchy'
            Function       = 'Get-AzureHierarchyInventory'
            ExpectedSource = 'arm' 
        }
        @{ Collector       = 'AzureResource'
            Function       = 'Get-AzureResourceInventory'
            ExpectedSource = 'arm' 
        }
        @{ Collector       = 'AzureRbac'
            Function       = 'Get-AzureRbacInventory'
            ExpectedSource = 'arm' 
        }
        @{ Collector       = 'Membership'
            Function       = 'Get-AdMembershipInventory'
            ExpectedSource = 'adds' 
        }
        @{ Collector       = 'HybridLink'
            Function       = 'Get-HybridLinkInventory'
            ExpectedSource = 'entra' 
        }
        @{ Collector       = 'GppPassword'
            Function       = 'Get-GppPasswordPresence'
            ExpectedSource = 'adds' 
        }
    ) {
        Mock $Function { [pscustomobject]@{ Kind = 'Probe'
                ObjectId                         = 'probe'
                Properties                       = @{} 
            } }
        & $TestState.Audit -ConnectionString 'Server=sql01' -Scope 'contoso.local' -Collectors $Collector
        Should-Invoke $Function -Times 1 -Exactly
        Should-Invoke Write-IdentityDocument -Times 1 -Exactly -ParameterFilter { $Source -eq $ExpectedSource }
    }

    It 'passes <Parameter> to the <Collector> collector' -ForEach @(
        @{ Collector  = 'CaPosture'
            Function  = 'Get-AdcsCaPosture'
            Parameter = 'CaComputer'
            Value     = 'ca01' 
        }
        @{ Collector  = 'DcProtocol'
            Function  = 'Get-DcProtocolPosture'
            Parameter = 'DomainController'
            Value     = 'dc01' 
        }
        @{ Collector  = 'HostProtocol'
            Function  = 'Get-HostProtocolPosture'
            Parameter = 'ComputerName'
            Value     = 'ws01' 
        }
        @{ Collector  = 'LocalGroup'
            Function  = 'Get-LocalPrivilegedGroupInventory'
            Parameter = 'ComputerName'
            Value     = 'ws01' 
        }
    ) {
        Mock $Function { }
        $arguments = @{ ConnectionString = 'Server=sql01'
            Scope                        = 'contoso.local'
            Collectors                   = $Collector
            $Parameter                   = @($Value) 
        }
        & $TestState.Audit @arguments
        $filter = [scriptblock]::Create("@(`$$Parameter) -contains '$Value'")
        Should-Invoke $Function -Times 1 -Exactly -ParameterFilter $filter
        Should-Invoke Complete-IdentityRun -Times 1 -Exactly -ParameterFilter { $ObjectCount -eq 0 -and $ExitCode -eq 0 }
    }

    It 'passes the connection and scope to the hybrid link collector' {
        Mock Get-HybridLinkInventory { }
        & $TestState.Audit -ConnectionString 'Server=sql01' -Scope 'contoso.local' -Collectors HybridLink
        Should-Invoke Get-HybridLinkInventory -Times 1 -Exactly -ParameterFilter { $ConnectionString -eq 'Server=sql01' -and $ScopeId -eq 'contoso.local' }
    }

    It 'skips a collector whose lock is held and reports it' {
        Mock Lock-IdentityCollector { }
        Mock Get-AdPrincipalInventory { }
        & $TestState.Audit -ConnectionString 'Server=sql01' -Scope 'contoso.local' -Collectors User -ErrorVariable failures -ErrorAction SilentlyContinue
        @($failures).Count | Should-Be 1
        "$($failures[0])" | Should-Be 'Collector User is already running.'
        Should-NotInvoke Start-IdentityRun
        Should-NotInvoke Get-AdPrincipalInventory
        Should-NotInvoke Complete-IdentityRun
        Should-NotInvoke Unlock-IdentityCollector
    }

    It 'records a failed run when the collector throws' {
        Mock Get-AdMembershipInventory { throw 'The LDAP server is unavailable.' }
        & $TestState.Audit -ConnectionString 'Server=sql01' -Scope 'contoso.local' -Collectors Membership -ErrorVariable failures -ErrorAction SilentlyContinue
        "$($failures[0])" | Should-Be 'The LDAP server is unavailable.'
        Should-NotInvoke Publish-IdentitySnapshot
        Should-Invoke Complete-IdentityRun -Times 1 -Exactly -ParameterFilter { $ExitCode -eq 1 -and $ObjectCount -eq 0 -and $ErrorMessage -eq 'The LDAP server is unavailable.' }
    }

    It 'runs each requested collector under its own lock and run' {
        Mock Get-AdPrincipalInventory { [pscustomobject]@{ Kind = 'Group'
                ObjectId                                        = 'g'
                Properties                                      = @{} 
            } }
        Mock Get-AdMembershipInventory { [pscustomobject]@{ Kind = 'Membership'
                ObjectId                                         = 'g'
                Properties                                       = @{} 
            } }
        & $TestState.Audit -ConnectionString 'Server=sql01' -Scope 'contoso.local' -Collectors Group, Membership
        Should-Invoke Lock-IdentityCollector -Times 1 -Exactly -ParameterFilter { $Collector -eq 'Group' }
        Should-Invoke Lock-IdentityCollector -Times 1 -Exactly -ParameterFilter { $Collector -eq 'Membership' }
        Should-Invoke Complete-IdentityRun -Times 2 -Exactly
        Should-Invoke Publish-IdentitySnapshot -Times 1 -Exactly -ParameterFilter { $Kind -eq 'Membership' }
    }

    It 'releases the lock on the locking connection after completing the run' {
        Mock Get-AdPrincipalInventory { }
        & $TestState.Audit -ConnectionString 'Server=sql01' -Scope 'contoso.local' -Collectors User
        Should-Invoke Unlock-IdentityCollector -Times 1 -Exactly -ParameterFilter { [object]::ReferenceEquals($Connection, $TestState.Lock) -and $Collector -eq 'User' }
        Should-BeCollection -Expected @('complete', 'unlock:User') -Actual @($TestState.Events)
    }

    It 'releases the lock when the run cannot be recorded' {
        Mock Start-IdentityRun { throw 'Cannot insert into inventory.Run.' }
        { & $TestState.Audit -ConnectionString 'Server=sql01' -Scope 'contoso.local' -Collectors User } | Should-Throw -ExceptionMessage 'Cannot insert into inventory.Run.'
        Should-Invoke Unlock-IdentityCollector -Times 1 -Exactly -ParameterFilter { $Collector -eq 'User' }
    }

    It 'splits comma-joined collector and target lists passed by a scheduled task' {
        Mock Get-AdPrincipalInventory { }
        Mock Get-LocalPrivilegedGroupInventory { }
        & $TestState.Audit -ConnectionString 'Server=sql01' -Scope 'contoso.local' -Collectors 'User,LocalGroup' -ComputerName 'ws01,srv01'
        Should-Invoke Lock-IdentityCollector -Times 1 -Exactly -ParameterFilter { $Collector -eq 'User' }
        Should-Invoke Get-LocalPrivilegedGroupInventory -Times 1 -Exactly -ParameterFilter { (@($ComputerName) -join '|') -eq 'ws01|srv01' }
    }

    It 'rejects an unknown collector before taking any lock' {
        { & $TestState.Audit -ConnectionString 'Server=sql01' -Scope 'contoso.local' -Collectors Nope } | Should-Throw -ExceptionMessage 'Unknown collector Nope'
        Should-NotInvoke Lock-IdentityCollector
    }
}
