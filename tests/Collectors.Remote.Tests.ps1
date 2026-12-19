# Copyright 2026 Identity Evidence contributors
# SPDX-License-Identifier: Apache-2.0

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    . (Join-Path $script:SourceRoot 'Common.ps1')
    . (Join-Path $script:SourceRoot 'Collectors.ps1')

    function Test-LoopbackPort { param([int]$Port) }

    $script:Registry = @{
        Ntds     = 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters'
        Msv1     = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0'
        Lsa      = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
        Kdc      = 'HKLM:\SYSTEM\CurrentControlSet\Services\Kdc'
        Schannel = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\Schannel'
        Lanman   = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
        CertSvc  = 'HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration'
    }
}

Describe 'Remote collectors' {
    BeforeEach {
        Mock Invoke-Command {
            Set-StrictMode -Off
            & $ScriptBlock @ArgumentList
        }
        Mock Get-ItemProperty { }
    }

    Describe 'Get-AdcsCaPosture' {
        BeforeEach {
            $caKey = "Microsoft.PowerShell.Core\Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\contoso-CA"
            Mock Test-Path { $true } -ParameterFilter { $Path -eq $script:Registry.CertSvc }
            Mock Get-ChildItem { [pscustomobject]@{ PSPath = $caKey
                    PSChildName                            = 'contoso-CA' 
                } } -ParameterFilter { $Path -eq $script:Registry.CertSvc }
            $script:CaKey = $caKey
        }

        It 'queries every CA computer over remoting' {
            Mock Test-Path { $false } -ParameterFilter { $Path -eq $script:Registry.CertSvc }
            @(Get-AdcsCaPosture -CaComputer 'ca01', 'ca02').Count | Should-Be 0
            Should-Invoke Invoke-Command -Times 1 -Exactly -ParameterFilter { $ComputerName -eq 'ca01' }
            Should-Invoke Invoke-Command -Times 1 -Exactly -ParameterFilter { $ComputerName -eq 'ca02' }
        }

        It 'reports SAN flag <Expected> for CA EditFlags <CaFlags> and policy EditFlags <PolicyFlags>' -ForEach @(
            @{ CaFlags      = 0
                PolicyFlags = $null
                Expected    = $false 
            }
            @{ CaFlags      = -1
                PolicyFlags = $null
                Expected    = $true 
            }
            @{ CaFlags      = 0
                PolicyFlags = 0
                Expected    = $false 
            }
            @{ CaFlags      = 0
                PolicyFlags = -1
                Expected    = $true 
            }
        ) {
            Mock Get-ItemProperty { [pscustomobject]@{ EditFlags = [int]$CaFlags
                    RoleSeparationEnabled                        = 1
                    InterfaceFlags                               = 641 
                } } -ParameterFilter { $Path -eq $script:CaKey }
            if ($null -ne $PolicyFlags) {
                Mock Get-ItemProperty { [pscustomobject]@{ EditFlags = [int]$PolicyFlags } } -ParameterFilter { $Path -like '*PolicyModules\CertificateAuthority_MicrosoftDefault.Policy' }
            }
            $row = Get-AdcsCaPosture -CaComputer 'ca01'
            $row.ObjectId | Should-Be 'ca01|contoso-CA'
            $row.Properties.isuserspecifiessanenabled | Should-Be $Expected
            $row.Properties.editflags | Should-Be ([string]$CaFlags)
            $row.Properties.roleseparationenabled | Should-Be '1'
            $row.Properties.interfaceflags | Should-Be '641'
            $row.Properties.restrictenrollmentagents | Should-Be ''
        }
    }

    Describe 'Get-DcProtocolPosture' {
        It 'stringifies the documented DWORD settings and probes LDAP and LDAPS on loopback' {
            Mock Get-ItemProperty { [pscustomobject]@{ LDAPServerIntegrity = 2
                    LdapEnforceChannelBinding                              = 2 
                } } -ParameterFilter { $Path -eq $script:Registry.Ntds }
            Mock Get-ItemProperty { [pscustomobject]@{ NtlmMinServerSec = 537395200
                    NtlmMinClientSec                                    = 537395200 
                } } -ParameterFilter { $Path -eq $script:Registry.Msv1 }
            Mock Get-ItemProperty { [pscustomobject]@{ LmCompatibilityLevel = 5 } } -ParameterFilter { $Path -eq $script:Registry.Lsa }
            Mock Get-ItemProperty { [pscustomobject]@{ StrongCertificateBindingEnforcement = 2 } } -ParameterFilter { $Path -eq $script:Registry.Kdc }
            Mock Get-ItemProperty { [pscustomobject]@{ CertificateMappingMethods = 0x18 } } -ParameterFilter { $Path -eq $script:Registry.Schannel }
            Mock Test-LoopbackPort { $false } -ParameterFilter { $Port -eq 389 }
            Mock Test-LoopbackPort { $true } -ParameterFilter { $Port -eq 636 }

            $row = Get-DcProtocolPosture -DomainController 'dc01'
            $row.Kind | Should-Be 'DcProtocol'
            $row.ObjectId | Should-Be 'dc01'
            $row.Properties.ldapsigning | Should-Be '2'
            $row.Properties.ldapsepa | Should-Be '2'
            $row.Properties.strongcertificatebindingenforcement | Should-Be '2'
            $row.Properties.certificatemappingmethods | Should-Be '24'
            $row.Properties.ntlmminserversec | Should-Be '537395200'
            $row.Properties.ntlmminclientsec | Should-Be '537395200'
            $row.Properties.lmcompatibilitylevel | Should-Be '5'
            $row.Properties.ldapavailable | Should-BeFalse
            $row.Properties.ldapsavailable | Should-BeTrue
        }

        It 'reports empty settings when the keys or values are absent' {
            Mock Get-ItemProperty { [pscustomobject]@{ LDAPServerIntegrity = 1 } } -ParameterFilter { $Path -eq $script:Registry.Ntds }
            Mock Test-LoopbackPort { $true }
            $row = Get-DcProtocolPosture -DomainController 'dc02'
            $row.Properties.ldapsigning | Should-Be '1'
            $row.Properties.ldapsepa | Should-Be ''
            $row.Properties.lmcompatibilitylevel | Should-Be ''
            $row.Properties.strongcertificatebindingenforcement | Should-Be ''
        }
    }

    Describe 'Get-HostProtocolPosture' {
        BeforeEach {
            Mock Get-ItemProperty { [pscustomobject]@{ RequireSecuritySignature = 1
                    EnableSecuritySignature                                     = 1 
                } } -ParameterFilter { $Path -eq $script:Registry.Lanman }
            Mock Get-ItemProperty { [pscustomobject]@{ RestrictSendingNTLMTraffic = 2
                    RestrictReceivingNTLMTraffic                                  = 1 
                } } -ParameterFilter { $Path -eq $script:Registry.Msv1 }
        }

        It 'reports WebClient <Status> as running <Expected>' -ForEach @(
            @{ Status    = 'Running'
                Expected = $true 
            }
            @{ Status    = 'Stopped'
                Expected = $false 
            }
        ) {
            Mock Get-Service { [pscustomobject]@{ Name = 'WebClient'
                    Status                             = [System.ServiceProcess.ServiceControllerStatus]$Status 
                } } -ParameterFilter { $Name -eq 'WebClient' }
            $row = Get-HostProtocolPosture -ComputerName 'ws01'
            $row.Properties.webclientrunning | Should-Be $Expected
            $row.Properties.requiresecuritysignature | Should-Be '1'
            $row.Properties.enablesecuritysignature | Should-Be '1'
            $row.Properties.restrictoutboundntlm | Should-Be '2'
            $row.Properties.restrictreceivingntlm | Should-Be '1'
        }

        It 'treats a missing WebClient service as not running' {
            Mock Get-Service { }
            (Get-HostProtocolPosture -ComputerName 'ws01').Properties.webclientrunning | Should-BeFalse
        }
    }

    Describe 'Get-LocalPrivilegedGroupInventory' {
        BeforeEach {
            Mock Get-LocalGroupMember { }
            Mock Get-LocalGroupMember {
                [pscustomobject]@{ 
                    Name            = 'WS01\Administrator'
                    SID             = [System.Security.Principal.SecurityIdentifier]'S-1-5-21-1111111111-2222222222-3333333333-500'
                    ObjectClass     = 'User'
                    PrincipalSource = 'Local' 
                }
                [pscustomobject]@{ 
                    Name            = 'CONTOSO\Domain Admins'
                    SID             = [System.Security.Principal.SecurityIdentifier]'S-1-5-21-1111111111-2222222222-3333333333-512'
                    ObjectClass     = 'Group'
                    PrincipalSource = 'ActiveDirectory' 
                }
            } -ParameterFilter { $Name -eq 'Administrators' }
            $script:Rows = @(Get-LocalPrivilegedGroupInventory -ComputerName 'ws01')
        }

        It 'emits one row per privileged group' {
            Should-BeCollection -Expected @('ws01|Administrators', 'ws01|Remote Desktop Users', 'ws01|Distributed COM Users', 'ws01|Remote Management Users') -Actual @($script:Rows.ObjectId)
            Should-Invoke Invoke-Command -Times 4 -Exactly -ParameterFilter { $ComputerName -eq 'ws01' }
        }

        It 'lists member names as DOMAIN\name' {
            Should-BeCollection -Expected @('WS01\Administrator', 'CONTOSO\Domain Admins') -Actual $script:Rows[0].Properties.members
        }

        It 'returns an empty member list for an empty group' {
            $script:Rows[1].Properties.members.Count | Should-Be 0
        }
    }
}
