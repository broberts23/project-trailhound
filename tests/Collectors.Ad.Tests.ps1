# Copyright 2026 TrailHound contributors
# SPDX-License-Identifier: Apache-2.0

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    . (Join-Path $script:SourceRoot 'Common.ps1')
    . (Join-Path $script:SourceRoot 'Collectors.ps1')

    $script:DomainDn = 'DC=contoso,DC=local'
    $script:ConfigDn = 'CN=Configuration,DC=contoso,DC=local'
    $script:DomainSid = 'S-1-5-21-1111111111-2222222222-3333333333'
    $script:PkiDn = "CN=Public Key Services,CN=Services,$script:ConfigDn"
}

Describe 'AD DS collectors' {
    BeforeEach {
        Mock Get-RootDseAttribute { $script:DomainDn } -ParameterFilter { $Name -eq 'defaultNamingContext' }
        Mock Get-RootDseAttribute { $script:ConfigDn } -ParameterFilter { $Name -eq 'configurationNamingContext' }
        Mock Invoke-LdapSearch { }
    }

    Describe 'Get-AdDomainInventory' {
        BeforeEach {
            Mock Invoke-LdapSearch {
                New-LdapSearchResult @{
                    objectSid                                     = ConvertTo-SidBytes $script:DomainSid
                    name                                          = 'contoso'
                    distinguishedName                             = $script:DomainDn
                    'msDS-Behavior-Version'                       = 7
                    'ms-DS-MachineAccountQuota'                   = 10
                    dSHeuristics                                  = '00000000010000000002000000011'
                    'msDS-ExpirePasswordsOnSmartCardOnlyAccounts' = $true
                }
            } -ParameterFilter { $Filter -eq '(objectClass=domain)' }
            Mock Invoke-LdapSearch {
                New-LdapSearchResult @{
                    distinguishedName  = "CN=fabrikam.local,CN=System,$script:DomainDn"
                    name               = 'fabrikam.local'
                    trustDirection     = 3
                    trustType          = 2
                    trustAttributes    = (Get-FlagValue trustAttributes TRUST_ATTRIBUTE_QUARANTINED_DOMAIN) -bor (Get-FlagValue trustAttributes TRUST_ATTRIBUTE_FOREST_TRANSITIVE)
                    securityIdentifier = ConvertTo-SidBytes 'S-1-5-21-1234567890-1234567890-1234567890'
                }
                New-LdapSearchResult @{
                    distinguishedName = "CN=tailspin.local,CN=System,$script:DomainDn"
                    name              = 'tailspin.local'
                    trustDirection    = 2
                    trustType         = 2
                    trustAttributes   = Get-FlagValue trustAttributes TRUST_ATTRIBUTE_FOREST_TRANSITIVE
                }
            } -ParameterFilter { $Filter -eq '(objectClass=trustedDomain)' }
            $script:Rows = @(Get-AdDomainInventory -Server 'dc01.contoso.local')
        }

        It 'keys the domain by its SID in SDDL form' {
            $domain = $script:Rows | Where-Object Kind -eq 'Domain'
            $domain.ObjectId | Should-Be $script:DomainSid
            $domain.Properties.functionallevel | Should-Be '7'
            $domain.Properties.machineaccountquota | Should-Be '10'
            $domain.Properties.dsheuristics | Should-Be '00000000010000000002000000011'
            $domain.Properties.expirepasswordsonsmartcardonlyaccounts | Should-Be 'True'
        }

        It 'reads trusts from CN=System over LDAPS' {
            Should-Invoke Invoke-LdapSearch -Times 1 -Exactly -ParameterFilter {
                $Filter -eq '(objectClass=trustedDomain)' -and $SearchBase -eq "CN=System,$script:DomainDn" -and $Server -eq 'dc01.contoso.local'
            }
        }

        It 'derives SID filtering from TRUST_ATTRIBUTE_QUARANTINED_DOMAIN' {
            $trusts = $script:Rows | Where-Object Kind -eq 'Trust'
            ($trusts | Where-Object { $_.Properties.name -eq 'fabrikam.local' }).Properties.spoofsidhistoryblocked | Should-BeTrue
            ($trusts | Where-Object { $_.Properties.name -eq 'tailspin.local' }).Properties.spoofsidhistoryblocked | Should-BeFalse
        }

        It 'renders the trusted domain SID and tolerates its absence' {
            $trusts = $script:Rows | Where-Object Kind -eq 'Trust'
            ($trusts | Where-Object { $_.Properties.name -eq 'fabrikam.local' }).Properties.securityidentifier | Should-Be 'S-1-5-21-1234567890-1234567890-1234567890'
            ($trusts | Where-Object { $_.Properties.name -eq 'tailspin.local' }).Properties.securityidentifier | Should-BeNull
        }
    }

    Describe 'Get-AccountFlags' {
        It 'decodes <Flag> into <Key>' -ForEach @(
            @{ Flag = 'DONT_REQ_PREAUTH'
                Key = 'dontreqpreauth' 
            }
            @{ Flag = 'DONT_EXPIRE_PASSWORD'
                Key = 'pwdneverexpires' 
            }
            @{ Flag = 'PASSWD_NOTREQD'
                Key = 'passwordnotreqd' 
            }
            @{ Flag = 'ENCRYPTED_TEXT_PWD_ALLOWED'
                Key = 'encryptedtextpwdallowed' 
            }
            @{ Flag = 'USE_DES_KEY_ONLY'
                Key = 'usedeskeyonly' 
            }
            @{ Flag = 'TRUSTED_FOR_DELEGATION'
                Key = 'unconstraineddelegation' 
            }
            @{ Flag = 'SMARTCARD_REQUIRED'
                Key = 'smartcardrequired' 
            }
        ) {
            $value = Get-FlagValue userAccountControl $Flag
            (Get-AccountFlags $value)[$Key] | Should-BeTrue
            (Get-AccountFlags 0)[$Key] | Should-BeFalse
        }

        It 'reports ACCOUNTDISABLE as not enabled' {
            (Get-AccountFlags (Get-FlagValue userAccountControl ACCOUNTDISABLE)).enabled | Should-BeFalse
            (Get-AccountFlags 0).enabled | Should-BeTrue
        }

        It 'treats a missing userAccountControl as zero' {
            $flags = Get-AccountFlags $null
            $flags.useraccountcontrol | Should-Be 0
            $flags.enabled | Should-BeTrue
        }
    }

    Describe 'Get-AdPrincipalInventory' {
        It 'searches <Class> objects with <ExpectedFilter>' -ForEach @(
            @{ Class           = 'user'
                ExpectedFilter = '(&(objectCategory=person)(objectClass=user))' 
            }
            @{ Class           = 'computer'
                ExpectedFilter = '(objectClass=computer)' 
            }
            @{ Class           = 'group'
                ExpectedFilter = '(objectClass=group)' 
            }
        ) {
            Get-AdPrincipalInventory -Server 'dc01' -Class $Class | Out-Null
            Should-Invoke Invoke-LdapSearch -Times 1 -Exactly -ParameterFilter { $Filter -eq $ExpectedFilter -and $SearchBase -eq $script:DomainDn }
        }

        Context 'a user with every collected attribute' {
            BeforeEach {
                Mock Invoke-LdapSearch {
                    New-LdapSearchResult @{
                        objectSid            = ConvertTo-SidBytes "$script:DomainSid-1105"
                        sAMAccountName       = 'svc_sql'
                        distinguishedName    = "CN=svc_sql,CN=Users,$script:DomainDn"
                        adminCount           = 1
                        pwdLastSet           = [long]116444736000000000
                        lastLogon            = [long]0
                        lastLogonTimestamp   = [long]116444736000000000
                        whenCreated          = [datetime]::new(2026, 1, 2, 3, 4, 5)
                        servicePrincipalName = @('MSSQLSvc/sql01.contoso.local:1433', 'MSSQLSvc/sql01.contoso.local')
                        userAccountControl   = (Get-FlagValue userAccountControl DONT_REQ_PREAUTH) -bor (Get-FlagValue userAccountControl DONT_EXPIRE_PASSWORD)
                        sIDHistory           = ConvertTo-SidBytes 'S-1-5-21-1234567890-1234567890-1234567890-1105'
                    }
                }
                $script:User = Get-AdPrincipalInventory -Server 'dc01' -Class user
            }

            It 'keys the user by SID' {
                $script:User.Kind | Should-Be 'User'
                $script:User.ObjectId | Should-Be "$script:DomainSid-1105"
            }

            It 'converts FILETIME values and treats zero as never' {
                $script:User.Properties.pwdlastset | Should-Be '1970-01-01T00:00:00.0000000Z'
                $script:User.Properties.lastlogon | Should-BeNull
                $script:User.Properties.lastlogontimestamp | Should-Be '1970-01-01T00:00:00.0000000Z'
            }

            It 'keeps every SPN' {
                $script:User.Properties.hasspn | Should-BeTrue
                Should-BeCollection -Expected @('MSSQLSvc/sql01.contoso.local:1433', 'MSSQLSvc/sql01.contoso.local') -Actual $script:User.Properties.serviceprincipalnames
            }

            It 'stores SID history as SID strings' {
                Should-BeCollection -Expected @('S-1-5-21-1234567890-1234567890-1234567890-1105') -Actual $script:User.Properties.sidhistory
            }

            It 'merges account flags' {
                $script:User.Properties.dontreqpreauth | Should-BeTrue
                $script:User.Properties.pwdneverexpires | Should-BeTrue
                $script:User.Properties.enabled | Should-BeTrue
                $script:User.Properties.admincount | Should-Be '1'
                $script:User.Properties.ContainsKey('haslaps') | Should-BeFalse
            }
        }

        It 'returns empty collections for a user with no SPN or SID history' {
            Mock Invoke-LdapSearch { New-LdapSearchResult @{ objectSid = ConvertTo-SidBytes "$script:DomainSid-1106"
                    sAMAccountName                                     = 'alice'
                    userAccountControl                                 = 0 
                } }
            $user = Get-AdPrincipalInventory -Class user
            $user.Properties.hasspn | Should-BeFalse
            $user.Properties.serviceprincipalnames.Count | Should-Be 0
            $user.Properties.sidhistory.Count | Should-Be 0
            $user.Properties.pwdlastset | Should-BeNull
            $user.Properties.operatingsystem | Should-BeNull
        }

        It 'reports LAPS for a computer with <Attribute>' -ForEach @(
            @{ Attribute = 'ms-Mcs-AdmPwdExpirationTime'
                Expected = $true 
            }
            @{ Attribute = 'msLAPS-PasswordExpirationTime'
                Expected = $true 
            }
            @{ Attribute = $null
                Expected = $false 
            }
        ) {
            $attributes = @{ objectSid = ConvertTo-SidBytes "$script:DomainSid-2101"
                sAMAccountName         = 'WS01$'
                operatingSystem        = 'Windows 11 Enterprise' 
            }
            if ($Attribute) { $attributes[$Attribute] = [long]134000000000000000 }
            Mock Invoke-LdapSearch { New-LdapSearchResult $attributes }
            $computer = Get-AdPrincipalInventory -Class computer
            $computer.Kind | Should-Be 'Computer'
            $computer.Properties.haslaps | Should-Be $Expected
            $computer.Properties.operatingsystem | Should-Be 'Windows 11 Enterprise'
        }

        It 'passes groupType through for groups' {
            Mock Invoke-LdapSearch { New-LdapSearchResult @{ objectSid = ConvertTo-SidBytes "$script:DomainSid-512"
                    sAMAccountName                                     = 'Domain Admins'
                    groupType                                          = [int]-2147483646 
                } }
            $group = Get-AdPrincipalInventory -Class group
            $group.Kind | Should-Be 'Group'
            $group.ObjectId | Should-Be "$script:DomainSid-512"
            $group.Properties.groupscope | Should-Be '-2147483646'
        }
    }

    Describe 'Get-AdMembershipInventory' {
        BeforeEach {
            Mock Invoke-LdapSearch {
                New-LdapSearchResult @{
                    objectSid = ConvertTo-SidBytes "$script:DomainSid-512"
                    member    = @("CN=Administrator,CN=Users,$script:DomainDn", "CN=svc_sql,CN=Users,$script:DomainDn")
                }
                New-LdapSearchResult @{ objectSid = ConvertTo-SidBytes "$script:DomainSid-1201" }
            }
            $script:Rows = @(Get-AdMembershipInventory -Server 'dc01')
        }

        It 'loads only member, objectSid and distinguishedName' {
            Should-Invoke Invoke-LdapSearch -Times 1 -Exactly -ParameterFilter {
                $Filter -eq '(objectClass=group)' -and (@($PropertiesToLoad) -join ',') -eq 'member,objectSid,distinguishedName'
            }
        }

        It 'lists member DNs per group SID' {
            $script:Rows[0].ObjectId | Should-Be "$script:DomainSid-512"
            Should-BeCollection -Expected @("CN=Administrator,CN=Users,$script:DomainDn", "CN=svc_sql,CN=Users,$script:DomainDn") -Actual $script:Rows[0].Properties.members
        }

        It 'returns an empty member list for a group without members' {
            $script:Rows[1].Properties.members.Count | Should-Be 0
        }

        It 'reads the naming context from the requested domain controller' {
            Should-Invoke Get-RootDseAttribute -Times 1 -Exactly -ParameterFilter { $Name -eq 'defaultNamingContext' -and $Server -eq 'dc01' }
        }

        It 'does not page a group that returned member in full' {
            Should-Invoke Invoke-LdapSearch -Times 1 -Exactly
        }
    }

    Describe 'Get-AdMembershipInventory with ranged member values' {
        BeforeEach {
            $script:GroupDn = "CN=Large Group,CN=Users,$script:DomainDn"
            $script:FirstPage = @(0..1499 | ForEach-Object { "CN=User$_,CN=Users,$script:DomainDn" })
            $script:LastPage = @(1500..1749 | ForEach-Object { "CN=User$_,CN=Users,$script:DomainDn" })
            Mock Invoke-LdapSearch {
                New-LdapSearchResult ([ordered]@{
                        objectSid              = ConvertTo-SidBytes "$script:DomainSid-1300"
                        distinguishedName      = $script:GroupDn
                        'member;range=0-1499'  = $script:FirstPage
                    })
            } -ParameterFilter { $Filter -eq '(objectClass=group)' }
            Mock Invoke-LdapSearch {
                New-LdapSearchResult ([ordered]@{ 'member;range=1500-*' = $script:LastPage })
            } -ParameterFilter { $Filter -eq '(objectClass=*)' }
            $script:Rows = @(Get-AdMembershipInventory -Server 'dc01')
        }

        It 'merges both ranges into one member list' {
            $script:Rows[0].Properties.members.Count | Should-Be 1750
            $script:Rows[0].Properties.members[0] | Should-Be "CN=User0,CN=Users,$script:DomainDn"
            $script:Rows[0].Properties.members[1749] | Should-Be "CN=User1749,CN=Users,$script:DomainDn"
        }

        It 'requests the next range from the group object over LDAPS and stops at the open-ended range' {
            Should-Invoke Invoke-LdapSearch -Times 1 -Exactly -ParameterFilter {
                $Filter -eq '(objectClass=*)' -and $SearchBase -eq "CN=Large Group,CN=Users,$script:DomainDn" -and
                $SearchScope -eq 'Base' -and $Server -eq 'dc01' -and $First -and
                (@($PropertiesToLoad) -join ',') -eq 'member;range=1500-*'
            }
        }
    }

    Describe 'Get-AdStructureInventory' {
        It 'emits <Kind> rows for <ExpectedFilter>' -ForEach @(
            @{ Kind            = 'OU'
                ExpectedFilter = '(objectClass=organizationalUnit)' 
            }
            @{ Kind            = 'Container'
                ExpectedFilter = '(&(objectClass=container)(!(objectClass=organizationalUnit)))' 
            }
            @{ Kind            = 'GPO'
                ExpectedFilter = '(objectClass=groupPolicyContainer)' 
            }
        ) {
            $dn = "CN=$Kind,$script:DomainDn"
            Mock Invoke-LdapSearch {
                New-LdapSearchResult @{ distinguishedName = $dn
                    name                                  = $Kind
                    gPLink                                = "[LDAP://cn={31B2F340-016D-11D2-945F-00C04FB984F9},cn=policies,cn=system,$script:DomainDn;0]"
                    gPOptions                             = 1
                    displayName                           = "$Kind display" 
                }
            } -ParameterFilter { $Filter -eq $ExpectedFilter }
            $row = @(Get-AdStructureInventory) | Where-Object Kind -eq $Kind
            $row.ObjectId | Should-Be $dn
            $row.Properties.gplink | Should-MatchString '31B2F340'
            $row.Properties.gpoptions | Should-Be '1'
            $row.Properties.displayname | Should-Be "$Kind display"
        }
    }

    Describe 'Get-AdSiteInventory' {
        It 'reads sites, servers, and subnets from the configuration partition' {
            Mock Invoke-LdapSearch { New-LdapSearchResult @{ 
                    distinguishedName = "CN=Default-First-Site-Name,CN=Sites,$script:ConfigDn"
                    name              = 'Default-First-Site-Name' 
                } } -ParameterFilter { $Filter -eq '(objectClass=site)' }
            Mock Invoke-LdapSearch { New-LdapSearchResult @{ 
                    distinguishedName = "CN=10.0.0.0/24,CN=Subnets,CN=Sites,$script:ConfigDn"
                    name              = '10.0.0.0/24'
                    siteObject        = "CN=Default-First-Site-Name,CN=Sites,$script:ConfigDn" 
                } } -ParameterFilter { $Filter -eq '(objectClass=subnet)' }
            $rows = @(Get-AdSiteInventory)
            Should-BeCollection -Expected @('Site', 'SiteSubnet') -Actual @($rows.Kind)
            $rows[1].Properties.siteobject | Should-Be "CN=Default-First-Site-Name,CN=Sites,$script:ConfigDn"
            Should-Invoke Invoke-LdapSearch -Times 3 -Exactly -ParameterFilter { $SearchBase -eq "CN=Sites,$script:ConfigDn" }
        }
    }

    Describe 'Get-AdDelegationInventory' {
        It 'uses the documented LDAP_MATCHING_RULE_BIT_AND for TRUSTED_FOR_DELEGATION' {
            Get-AdDelegationInventory | Out-Null
            $rule = [regex]::Escape("(userAccountControl:1.2.840.113556.1.4.803:=$(Get-FlagValue userAccountControl TRUSTED_FOR_DELEGATION))")
            Should-Invoke Invoke-LdapSearch -Times 1 -Exactly -ParameterFilter { $Filter -match $rule }
        }

        It 'distinguishes unconstrained, constrained, and resource-based delegation' {
            Mock Invoke-LdapSearch {
                New-LdapSearchResult @{ 
                    objectSid          = ConvertTo-SidBytes "$script:DomainSid-1000"
                    sAMAccountName     = 'DC01$'
                    userAccountControl = Get-FlagValue userAccountControl TRUSTED_FOR_DELEGATION 
                }
                New-LdapSearchResult @{ 
                    objectSid                  = ConvertTo-SidBytes "$script:DomainSid-1107"
                    sAMAccountName             = 'svc_web'
                    userAccountControl         = 0
                    'msDS-AllowedToDelegateTo' = @('HTTP/web01.contoso.local', 'HTTP/web01') 
                }
                New-LdapSearchResult @{ 
                    objectSid                                  = ConvertTo-SidBytes "$script:DomainSid-2102"
                    sAMAccountName                             = 'FS01$'
                    userAccountControl                         = 0
                    'msDS-AllowedToActOnBehalfOfOtherIdentity' = ConvertTo-SecurityDescriptorBytes "O:BAD:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;$script:DomainSid-1107)" 
                }
            }
            $rows = @(Get-AdDelegationInventory)
            $rows[0].Properties.unconstraineddelegation | Should-BeTrue
            $rows[0].Properties.msdsallowedtodelegateto.Count | Should-Be 0
            $rows[1].Properties.unconstraineddelegation | Should-BeFalse
            Should-BeCollection -Expected @('HTTP/web01.contoso.local', 'HTTP/web01') -Actual $rows[1].Properties.msdsallowedtodelegateto
            $rows[2].Properties.allowedtoactpresent | Should-BeTrue
            $rows[1].Properties.allowedtoactpresent | Should-BeFalse
            $rows[2].ObjectId | Should-Be "$script:DomainSid-2102"
        }
    }

    Describe 'Get-LapsPosture' {
        It 'reports which LAPS generation has an expiration time' {
            Mock Invoke-LdapSearch {
                New-LdapSearchResult @{ 
                    objectSid                     = ConvertTo-SidBytes "$script:DomainSid-2101"
                    sAMAccountName                = 'WS01$'
                    'ms-Mcs-AdmPwdExpirationTime' = [long]134000000000000000 
                }
                New-LdapSearchResult @{ 
                    objectSid                       = ConvertTo-SidBytes "$script:DomainSid-2103"
                    sAMAccountName                  = 'WS02$'
                    'msLAPS-PasswordExpirationTime' = [long]134000000000000000 
                }
                New-LdapSearchResult @{ 
                    objectSid      = ConvertTo-SidBytes "$script:DomainSid-2104"
                    sAMAccountName = 'WS03$' 
                }
            }
            $rows = @(Get-LapsPosture)
            $rows.Kind | Should-All { $_ -eq 'LapsPosture' }
            @($rows.Properties.legacyexpirationpresent) | Should-BeCollection @($true, $false, $false)
            @($rows.Properties.windowsexpirationpresent) | Should-BeCollection @($false, $true, $false)
            Should-Invoke Invoke-LdapSearch -Times 1 -Exactly -ParameterFilter {
                (@($PropertiesToLoad) -join ',') -eq 'objectSid,sAMAccountName,ms-Mcs-AdmPwdExpirationTime,msLAPS-PasswordExpirationTime'
            }
        }
    }

    Describe 'Get-AdFineGrainedPasswordPolicy' {
        BeforeEach {
            Mock Invoke-LdapSearch { New-LdapSearchResult @{ minPwdLength = 14 } } -ParameterFilter { $Filter -eq '(objectClass=domainDNS)' }
            Mock Invoke-LdapSearch {
                New-LdapSearchResult @{
                    distinguishedName                 = "CN=ServiceAccounts,CN=Password Settings Container,CN=System,$script:DomainDn"
                    name                              = 'ServiceAccounts'
                    'msDS-PasswordSettingsPrecedence' = 10
                    'msDS-MinimumPasswordLength'      = 8
                    'msDS-PasswordComplexityEnabled'  = $true
                    'msDS-PSOAppliesTo'               = @("CN=Service Accounts,OU=Groups,$script:DomainDn")
                }
                New-LdapSearchResult @{ 
                    distinguishedName            = "CN=Admins,CN=Password Settings Container,CN=System,$script:DomainDn"
                    name                         = 'Admins'
                    'msDS-MinimumPasswordLength' = 20 
                }
            } -ParameterFilter { $Filter -eq '(objectClass=msDS-PasswordSettings)' }
            $script:Rows = @(Get-AdFineGrainedPasswordPolicy)
        }

        It 'reads the domain minimum with a single-result search' {
            Should-Invoke Invoke-LdapSearch -Times 1 -Exactly -ParameterFilter { $Filter -eq '(objectClass=domainDNS)' -and $First }
            Should-Invoke Invoke-LdapSearch -Times 1 -Exactly -ParameterFilter { $SearchBase -eq "CN=Password Settings Container,CN=System,$script:DomainDn" }
        }

        It 'flags a PSO weaker than the domain policy' {
            $script:Rows[0].Properties.weakerThanDomain | Should-BeTrue
            $script:Rows[0].Properties.domainminimumpasswordlength | Should-Be 14
            $script:Rows[0].Properties.precedence | Should-Be '10'
            $script:Rows[0].Properties.passwordcomplexity | Should-Be 'True'
            Should-BeCollection -Expected @("CN=Service Accounts,OU=Groups,$script:DomainDn") -Actual $script:Rows[0].Properties.appliesTo
        }

        It 'does not flag a stronger PSO and tolerates no targets' {
            $script:Rows[1].Properties.weakerThanDomain | Should-BeFalse
            $script:Rows[1].Properties.appliesTo.Count | Should-Be 0
        }
    }

    Describe 'Get-AdKeyCredentialLink' {
        It 'counts DN-Binary key credential values' {
            Mock Invoke-LdapSearch {
                New-LdapSearchResult @{
                    objectSid                = ConvertTo-SidBytes "$script:DomainSid-1105"
                    sAMAccountName           = 'alice'
                    'msDS-KeyCredentialLink' = @("B:8:0102ABCD:CN=alice,CN=Users,$script:DomainDn", "B:8:0304EF01:CN=alice,CN=Users,$script:DomainDn")
                }
            }
            $row = Get-AdKeyCredentialLink
            $row.ObjectId | Should-Be "$script:DomainSid-1105"
            $row.Properties.valuecount | Should-Be 2
            Should-Invoke Invoke-LdapSearch -Times 1 -Exactly -ParameterFilter {
                $Filter -eq '(msDS-KeyCredentialLink=*)' -and (@($PropertiesToLoad) -join ',') -eq 'objectSid,sAMAccountName,msDS-KeyCredentialLink'
            }
        }
    }

    Describe 'LDAP attribute lists' {
        It 'names the attributes on every directory search' {
            $source = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\src\Collectors.ps1') -Raw
            $calls = [regex]::Matches($source, 'Invoke-LdapSearch [^\r\n]*')
            $calls.Count | Should-BeGreaterThan 0
            foreach ($call in $calls) {
                $call.Value | Should-MatchString '-PropertiesToLoad |Invoke-LdapSearch @search'
            }
        }

        It 'never loads LAPS passwords' {
            $source = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\src\Collectors.ps1') -Raw
            $source | Should-NotMatchString "'?ms-Mcs-AdmPwd'?[,\s)]|msLAPS-Password[,'\s)]|msLAPS-EncryptedPassword"
        }
    }

    Describe 'Get-AdAclInventory' {
        BeforeEach {
            $sddl = "O:$script:DomainSid-512G:$script:DomainSid-512D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;$script:DomainSid-512)(OA;;CR;00299570-246d-11d0-a768-00aa006e0529;;$script:DomainSid-1105)(A;ID;RPWP;;;S-1-5-32-544)"
            Mock Invoke-LdapSearch {
                New-LdapSearchResult @{ 
                    nTSecurityDescriptor = ConvertTo-SecurityDescriptorBytes $sddl
                    objectSid            = ConvertTo-SidBytes "$script:DomainSid-1106"
                    distinguishedName    = "CN=alice,CN=Users,$script:DomainDn" 
                }
                New-LdapSearchResult @{ 
                    nTSecurityDescriptor = ConvertTo-SecurityDescriptorBytes $sddl
                    distinguishedName    = "OU=Servers,$script:DomainDn" 
                }
                New-LdapSearchResult @{ distinguishedName = "CN=NoAccess,$script:DomainDn" }
            }
            $script:Rows = @(Get-AdAclInventory -Server 'dc01')
        }

        It 'requests the owner and DACL parts of the security descriptor' {
            Should-Invoke Invoke-LdapSearch -Times 1 -Exactly -ParameterFilter {
                $SecurityMasks -eq 'Owner, Dacl' -and (@($PropertiesToLoad) -join ',') -eq 'ntSecurityDescriptor,objectSid,distinguishedName'
            }
        }

        It 'skips entries whose descriptor was not returned' {
            $script:Rows.Count | Should-Be 2
        }

        It 'keys by SID when present and by DN otherwise' {
            $script:Rows[0].ObjectId | Should-Be "$script:DomainSid-1106"
            $script:Rows[1].ObjectId | Should-Be "OU=Servers,$script:DomainDn"
        }

        It 'decodes owner and every ACE' {
            $acl = $script:Rows[0].Properties
            $acl.owner | Should-Be "$script:DomainSid-512"
            $acl.aces.Count | Should-Be 3
            ($acl.aces | Where-Object { $_.trustee -eq "$script:DomainSid-512" }).right | Should-Be 'GenericAll'
            $reset = $acl.aces | Where-Object { $_.trustee -eq "$script:DomainSid-1105" }
            $reset.right | Should-Be 'ExtendedRight'
            $reset.objecttype | Should-Be '00299570-246d-11d0-a768-00aa006e0529'
            $reset.inherited | Should-BeFalse
            ($acl.aces | Where-Object { $_.trustee -eq 'S-1-5-32-544' }).inherited | Should-BeTrue
        }
    }

    Describe 'Get-AdcsDirectoryInventory' {
        BeforeEach {
            Mock Invoke-LdapSearch {
                New-LdapSearchResult @{
                    distinguishedName               = "CN=ESC1,CN=Certificate Templates,$script:PkiDn"
                    name                            = 'ESC1'
                    displayName                     = 'ESC1 Template'
                    'msPKI-Cert-Template-OID'       = '1.3.6.1.4.1.311.21.8.1.2.3'
                    pKIExtendedKeyUsage             = @('1.3.6.1.5.5.7.3.2')
                    'msPKI-Certificate-Name-Flag'   = Get-FlagValue 'msPKI-Certificate-Name-Flag' CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT
                    'msPKI-Enrollment-Flag'         = (Get-FlagValue 'msPKI-Enrollment-Flag' CT_FLAG_PEND_ALL_REQUESTS) -bor (Get-FlagValue 'msPKI-Enrollment-Flag' CT_FLAG_NO_SECURITY_EXTENSION)
                    'msPKI-Template-Schema-Version' = 2
                    'msPKI-RA-Signature'            = 0
                }
                New-LdapSearchResult @{ 
                    distinguishedName             = "CN=User,CN=Certificate Templates,$script:PkiDn"
                    name                          = 'User'
                    'msPKI-Certificate-Name-Flag' = 0
                    'msPKI-Enrollment-Flag'       = 0 
                }
            } -ParameterFilter { $Filter -eq '(objectClass=pKICertificateTemplate)' }
            Mock Invoke-LdapSearch {
                New-LdapSearchResult @{ 
                    distinguishedName    = "CN=contoso-CA,CN=Enrollment Services,$script:PkiDn"
                    name                 = 'contoso-CA'
                    certificateTemplates = @('ESC1', 'User') 
                }
            } -ParameterFilter { $Filter -eq '(objectClass=pKIEnrollmentService)' }
            Mock Invoke-LdapSearch {
                New-LdapSearchResult @{ 
                    distinguishedName = "CN=NTAuthCertificates,$script:PkiDn" 
                }
            } -ParameterFilter { $Filter -eq '(cn=NTAuthCertificates)' }
            $script:Rows = @(Get-AdcsDirectoryInventory)
        }

        It 'searches <Container> under Public Key Services' -ForEach @(
            @{ 
                ExpectedFilter = '(objectClass=pKIEnrollmentService)'
                Container      = 'CN=Enrollment Services' 
            }
            @{ 
                ExpectedFilter = '(objectClass=pKICertificateTemplate)'
                Container      = 'CN=Certificate Templates' 
            }
            @{ 
                ExpectedFilter = '(objectClass=certificationAuthority)'
                Container      = 'CN=Certification Authorities' 
            }
            @{ 
                ExpectedFilter = '(objectClass=certificationAuthority)'
                Container      = 'CN=AIA' 
            }
            @{ 
                ExpectedFilter = '(objectClass=msPKI-Enterprise-Oid)'
                Container      = 'CN=OID' 
            }
        ) {
            Should-Invoke Invoke-LdapSearch -Times 1 -Exactly -ParameterFilter { $Filter -eq $ExpectedFilter -and $SearchBase -eq "$Container,$script:PkiDn" }
        }

        It 'decodes template flags from the documented bits' {
            $template = ($script:Rows | Where-Object { $_.Kind -eq 'CertTemplate' -and $_.Properties.name -eq 'ESC1' }).Properties
            $template.enrolleesuppliessubject | Should-BeTrue
            $template.requiresmanagerapproval | Should-BeTrue
            $template.nosecurityextension | Should-BeTrue
            $template.authorizedsignatures | Should-Be '0'
            Should-BeCollection -Expected @('1.3.6.1.5.5.7.3.2') -Actual $template.ekus
        }

        It 'leaves a plain template unflagged with empty collections' {
            $template = ($script:Rows | Where-Object { $_.Kind -eq 'CertTemplate' -and $_.Properties.name -eq 'User' }).Properties
            $template.enrolleesuppliessubject | Should-BeFalse
            $template.requiresmanagerapproval | Should-BeFalse
            $template.nosecurityextension | Should-BeFalse
            $template.ekus.Count | Should-Be 0
            $template.certificateTemplates.Count | Should-Be 0
        }

        It 'lists published templates on the enterprise CA and finds the NTAuth store' {
            $ca = $script:Rows | Where-Object Kind -eq 'EnterpriseCA'
            Should-BeCollection -Expected @('ESC1', 'User') -Actual $ca.Properties.certificateTemplates
            ($script:Rows | Where-Object Kind -eq 'NTAuthStore').ObjectId | Should-Be "CN=NTAuthCertificates,$script:PkiDn"
        }
    }

    Describe 'Get-GppPasswordPresence' {
        BeforeEach {
            $script:Policies = Join-Path $TestDrive 'Policies'
            $gpoFolder = Join-Path $script:Policies '{31B2F340-016D-11D2-945F-00C04FB984F9}\Machine\Preferences\Groups'
            $cleanFolder = Join-Path $script:Policies '{6AC1786C-016F-11D2-945F-00C04FB984F9}\Machine\Preferences\Drives'
            New-Item -ItemType Directory -Path $gpoFolder, $cleanFolder -Force | Out-Null
            Copy-Item -LiteralPath (Get-FixturePath 'ad/Groups.xml') -Destination (Join-Path $gpoFolder 'Groups.xml')
            Set-Content -LiteralPath (Join-Path $cleanFolder 'Drives.xml') -Value '<?xml version="1.0" encoding="utf-8"?><Drives clsid="{8FDDCC1A-0C3C-43cd-A6B4-71A6DF20DA8C}"/>'
            Mock Get-ChildItem { Microsoft.PowerShell.Management\Get-ChildItem -Path $script:Policies -Recurse -Include $Include -ErrorAction Stop }
        }

        It 'reports the GPO and file of every cpassword it finds' {
            $rows = @(Get-GppPasswordPresence -Domain 'contoso.local')
            $rows.Count | Should-Be 1
            $rows[0].ObjectId | Should-Be '{31B2F340-016D-11D2-945F-00C04FB984F9}|Groups.xml'
            $rows[0].Properties.present | Should-BeTrue
            Should-Invoke Get-ChildItem -Times 1 -Exactly -ParameterFilter {
                $Path -eq '\\contoso.local\SYSVOL\contoso.local\Policies' -and $Recurse -and (@($Include) -contains 'Groups.xml') -and (@($Include) -contains 'Services.xml')
            }
        }

        It 'derives the SYSVOL path from the default naming context' {
            Get-GppPasswordPresence | Out-Null
            Should-Invoke Get-ChildItem -Times 1 -Exactly -ParameterFilter { $Path -eq '\\contoso.local\SYSVOL\contoso.local\Policies' }
        }
    }

    Describe 'Get-GpoLocalGroupInventory' {
        BeforeEach {
            $gpoDn = "CN={31B2F340-016D-11D2-945F-00C04FB984F9},CN=Policies,CN=System,$script:DomainDn"
            $script:GptPath = '\\contoso.local\SYSVOL\contoso.local\Policies\{31B2F340-016D-11D2-945F-00C04FB984F9}\Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf'
            Mock Invoke-LdapSearch { New-LdapSearchResult @{ distinguishedName = $gpoDn
                    name                                                       = '{31B2F340-016D-11D2-945F-00C04FB984F9}' 
                } } -ParameterFilter { $Filter -eq '(objectClass=groupPolicyContainer)' }
            Mock Test-Path { $false }
            Mock Test-Path { $true } -ParameterFilter { $Path -eq $script:GptPath }
            Mock Get-Content { Microsoft.PowerShell.Management\Get-Content -LiteralPath (Get-FixturePath 'ad/GptTmpl.inf') } -ParameterFilter { $LiteralPath -eq $script:GptPath }
            $script:Rows = @(Get-GpoLocalGroupInventory)
        }

        It 'parses restricted group membership from the UTF-16 security template' {
            $row = $script:Rows | Where-Object Kind -eq 'GpoLocalGroup'
            $row.ObjectId | Should-Be '{31B2F340-016D-11D2-945F-00C04FB984F9}|Administrators'
            Should-BeCollection -Expected @("*$script:DomainSid-512") -Actual $row.Properties.members
        }

        It 'parses privilege rights' {
            $row = $script:Rows | Where-Object Kind -eq 'UserRight'
            $row.Properties.right | Should-Be 'SeRemoteInteractiveLogonRight'
            Should-BeCollection -Expected @('*S-1-5-32-544') -Actual $row.Properties.members
        }

        It 'skips GPOs without a security template' {
            Mock Test-Path { $false } -ParameterFilter { $Path -eq $script:GptPath }
            @(Get-GpoLocalGroupInventory).Count | Should-Be 0
        }
    }
}
