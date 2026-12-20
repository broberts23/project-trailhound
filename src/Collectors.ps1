# Copyright 2026 TrailHound contributors
# SPDX-License-Identifier: Apache-2.0

Set-StrictMode -Version 3.0

function Get-AdDomainInventory {
    param([string]$Server)
    $base = Get-RootDseAttribute defaultNamingContext -Server $Server
    foreach ($item in (Invoke-LdapSearch -Filter '(objectClass=domain)' -SearchBase $base -Server $Server -PropertiesToLoad objectSid, name, distinguishedName, msDS-Behavior-Version, ms-DS-MachineAccountQuota, dsHeuristics, msDS-ExpirePasswordsOnSmartCardOnlyAccounts)) {
        [pscustomobject]@{
            Kind = 'Domain'
            ObjectId = ConvertFrom-LdapSid (Get-LdapProperty $item 'objectSid')
            Properties = @{
                name = [string](Get-LdapProperty $item 'name')
                distinguishedname = [string](Get-LdapProperty $item 'distinguishedName')
                functionallevel = [string](Get-LdapProperty $item 'msDS-Behavior-Version')
                machineaccountquota = [string](Get-LdapProperty $item 'ms-DS-MachineAccountQuota')
                dsheuristics = [string](Get-LdapProperty $item 'dsHeuristics')
                expirepasswordsonsmartcardonlyaccounts = [string](Get-LdapProperty $item 'msDS-ExpirePasswordsOnSmartCardOnlyAccounts')
            }
        }
    }
    foreach ($item in (Invoke-LdapSearch -Filter '(objectClass=trustedDomain)' -SearchBase "CN=System,$base" -Server $Server -PropertiesToLoad distinguishedName, name, trustDirection, trustType, trustAttributes, securityIdentifier)) {
        [pscustomobject]@{
            Kind = 'Trust'
            ObjectId = [string](Get-LdapProperty $item 'distinguishedName')
            Properties = @{
                name = [string](Get-LdapProperty $item 'name')
                trustdirection = [string](Get-LdapProperty $item 'trustDirection')
                trusttype = [string](Get-LdapProperty $item 'trustType')
                trustattributes = [string](Get-LdapProperty $item 'trustAttributes')
                securityidentifier = ConvertFrom-LdapSid (Get-LdapProperty $item 'securityIdentifier')
                spoofsidhistoryblocked = (([int](Get-LdapProperty $item 'trustAttributes')) -band 4) -ne 0
            }
        }
    }
}

function Get-AccountFlags {
    param($Uac)
    $value = 0
    [void][int]::TryParse([string]$Uac, [ref]$value)
    @{
        enabled = (($value -band 2) -eq 0)
        dontreqpreauth = (($value -band 4194304) -ne 0)
        pwdneverexpires = (($value -band 65536) -ne 0)
        passwordnotreqd = (($value -band 32) -ne 0)
        encryptedtextpwdallowed = (($value -band 128) -ne 0)
        usedeskeyonly = (($value -band 2097152) -ne 0)
        unconstraineddelegation = (($value -band 524288) -ne 0)
        smartcardrequired = (($value -band 262144) -ne 0)
        useraccountcontrol = $value
    }
}

function Get-AdPrincipalInventory {
    param([string]$Server, [ValidateSet('user','computer','group')][string]$Class = 'user')
    $base = Get-RootDseAttribute defaultNamingContext -Server $Server
    $filter = @{ user = '(&(objectCategory=person)(objectClass=user))'; computer = '(objectClass=computer)'; group = '(objectClass=group)' }[$Class]
    $kind = @{ user = 'User'; computer = 'Computer'; group = 'Group' }[$Class]
    $properties = @(
        'objectSid', 'userAccountControl', 'servicePrincipalName', 'sAMAccountName', 'distinguishedName', 'adminCount',
        'pwdLastSet', 'lastLogon', 'lastLogonTimestamp', 'whenCreated', 'operatingSystem', 'groupType', 'sIDHistory'
    )
    if ($Class -eq 'computer') { $properties += 'ms-Mcs-AdmPwdExpirationTime', 'msLAPS-PasswordExpirationTime' }
    foreach ($item in (Invoke-LdapSearch -Filter $filter -SearchBase $base -Server $Server -PropertiesToLoad $properties)) {
        $sidBytes = Get-LdapProperty $item 'objectSid'
        $sid = ConvertFrom-LdapSid $sidBytes
        $flags = Get-AccountFlags (Get-LdapProperty $item 'userAccountControl')
        $spn = Get-LdapProperty $item 'servicePrincipalName'
        $props = @{
            samaccountname = [string](Get-LdapProperty $item 'sAMAccountName')
            distinguishedname = [string](Get-LdapProperty $item 'distinguishedName')
            admincount = [string](Get-LdapProperty $item 'adminCount')
            pwdlastset = ConvertTo-FileTimeUtc (Get-LdapProperty $item 'pwdLastSet')
            lastlogon = ConvertTo-FileTimeUtc (Get-LdapProperty $item 'lastLogon')
            lastlogontimestamp = ConvertTo-FileTimeUtc (Get-LdapProperty $item 'lastLogonTimestamp')
            whencreated = [string](Get-LdapProperty $item 'whenCreated')
            hasspn = [bool]$spn
            serviceprincipalnames = @($spn)
            operatingsystem = [string](Get-LdapProperty $item 'operatingSystem')
            groupscope = [string](Get-LdapProperty $item 'groupType')
            sidhistory = @(ConvertFrom-LdapSid (Get-LdapProperty $item 'sIDHistory'))
        }
        foreach ($key in $flags.Keys) { $props[$key] = $flags[$key] }
        if ($Class -eq 'computer') {
            $props['haslaps'] = [bool]((Get-LdapProperty $item 'ms-Mcs-AdmPwdExpirationTime') -or (Get-LdapProperty $item 'msLAPS-PasswordExpirationTime'))
        }
        [pscustomobject]@{ Kind = $kind; ObjectId = $sid; Properties = $props }
    }
}

function Get-AdMembershipInventory {
    param([string]$Server)
    $base = Get-RootDseAttribute defaultNamingContext -Server $Server
    foreach ($item in (Invoke-LdapSearch -Filter '(objectClass=group)' -SearchBase $base -Server $Server -PropertiesToLoad member, objectSid, distinguishedName)) {
        $sidBytes = Get-LdapProperty $item 'objectSid'
        $groupSid = ConvertFrom-LdapSid $sidBytes
        $members = Get-LdapRangedValues -Result $item -Name 'member' -Server $Server
        [pscustomobject]@{
            Kind = 'Membership'
            ObjectId = $groupSid
            Properties = @{ groupId = $groupSid; members = $members }
        }
    }
}

function Get-AdStructureInventory {
    param([string]$Server)
    $base = Get-RootDseAttribute defaultNamingContext -Server $Server
    foreach ($pair in @(@{ Filter = '(objectClass=organizationalUnit)'; Kind = 'OU' }, @{ Filter = '(&(objectClass=container)(!(objectClass=organizationalUnit)))'; Kind = 'Container' }, @{ Filter = '(objectClass=groupPolicyContainer)'; Kind = 'GPO' })) {
        foreach ($item in (Invoke-LdapSearch -Filter $pair.Filter -SearchBase $base -Server $Server -PropertiesToLoad distinguishedName, name, gPLink, gPOptions, displayName)) {
            [pscustomobject]@{
                Kind = $pair.Kind
                ObjectId = [string](Get-LdapProperty $item 'distinguishedName')
                Properties = @{
                    name = [string](Get-LdapProperty $item 'name')
                    distinguishedname = [string](Get-LdapProperty $item 'distinguishedName')
                    gplink = [string](Get-LdapProperty $item 'gPLink')
                    gpoptions = [string](Get-LdapProperty $item 'gPOptions')
                    displayname = [string](Get-LdapProperty $item 'displayName')
                }
            }
        }
    }
}

function Get-AdSiteInventory {
    param([string]$Server)
    $config = Get-RootDseAttribute configurationNamingContext -Server $Server
    foreach ($item in (Invoke-LdapSearch -Filter '(objectClass=site)' -SearchBase "CN=Sites,$config" -Server $Server -PropertiesToLoad distinguishedName, name, gPLink)) {
        [pscustomobject]@{
            Kind = 'Site'
            ObjectId = [string](Get-LdapProperty $item 'distinguishedName')
            Properties = @{
                name = [string](Get-LdapProperty $item 'name')
                distinguishedname = [string](Get-LdapProperty $item 'distinguishedName')
                gplink = [string](Get-LdapProperty $item 'gPLink')
            }
        }
    }
    foreach ($pair in @(@{ Filter = '(objectClass=server)'; Kind = 'SiteServer' }, @{ Filter = '(objectClass=subnet)'; Kind = 'SiteSubnet' })) {
        foreach ($item in (Invoke-LdapSearch -Filter $pair.Filter -SearchBase "CN=Sites,$config" -Server $Server -PropertiesToLoad distinguishedName, name, siteObject)) {
            [pscustomobject]@{
                Kind = $pair.Kind
                ObjectId = [string](Get-LdapProperty $item 'distinguishedName')
                Properties = @{
                    name = [string](Get-LdapProperty $item 'name')
                    distinguishedname = [string](Get-LdapProperty $item 'distinguishedName')
                    siteobject = [string](Get-LdapProperty $item 'siteObject')
                }
            }
        }
    }
}

function Get-AdDelegationInventory {
    param([string]$Server)
    $base = Get-RootDseAttribute defaultNamingContext -Server $Server
    $filter = '(|(userAccountControl:1.2.840.113556.1.4.803:=524288)(msDS-AllowedToDelegateTo=*)(msDS-AllowedToActOnBehalfOfOtherIdentity=*))'
    $properties = 'objectSid', 'sAMAccountName', 'userAccountControl', 'msDS-AllowedToDelegateTo', 'msDS-AllowedToActOnBehalfOfOtherIdentity'
    foreach ($item in (Invoke-LdapSearch -Filter $filter -SearchBase $base -Server $Server -PropertiesToLoad $properties)) {
        $sidBytes = Get-LdapProperty $item 'objectSid'
        $sid = ConvertFrom-LdapSid $sidBytes
        [pscustomobject]@{
            Kind = 'Delegation'
            ObjectId = $sid
            Properties = @{
                samaccountname = [string](Get-LdapProperty $item 'sAMAccountName')
                unconstraineddelegation = (([int](Get-LdapProperty $item 'userAccountControl')) -band 524288) -ne 0
                msdsallowedtodelegateto = @((Get-LdapProperty $item 'msDS-AllowedToDelegateTo'))
                allowedtoactpresent = [bool](Get-LdapProperty $item 'msDS-AllowedToActOnBehalfOfOtherIdentity')
            }
        }
    }
}

function Get-LapsPosture {
    param([string]$Server)
    $base = Get-RootDseAttribute defaultNamingContext -Server $Server
    foreach ($item in (Invoke-LdapSearch -Filter '(objectClass=computer)' -SearchBase $base -Server $Server -PropertiesToLoad objectSid, sAMAccountName, ms-Mcs-AdmPwdExpirationTime, msLAPS-PasswordExpirationTime)) {
        $sidBytes = Get-LdapProperty $item 'objectSid'
        $sid = ConvertFrom-LdapSid $sidBytes
        $legacy = Get-LdapProperty $item 'ms-Mcs-AdmPwdExpirationTime'
        $windows = Get-LdapProperty $item 'msLAPS-PasswordExpirationTime'
        [pscustomobject]@{
            Kind = 'LapsPosture'
            ObjectId = $sid
            Properties = @{
                samaccountname = [string](Get-LdapProperty $item 'sAMAccountName')
                legacyexpirationpresent = [bool]$legacy
                windowsexpirationpresent = [bool]$windows
            }
        }
    }
}

function Get-AdFineGrainedPasswordPolicy {
    param([string]$Server)
    $base = Get-RootDseAttribute defaultNamingContext -Server $Server
    $domainItem = Invoke-LdapSearch -Filter '(objectClass=domainDNS)' -SearchBase $base -Server $Server -PropertiesToLoad minPwdLength -First
    $domainMin = [int](Get-LdapProperty $domainItem 'minPwdLength')
    $properties = 'distinguishedName', 'name', 'msDS-PasswordSettingsPrecedence', 'msDS-MinimumPasswordLength', 'msDS-PasswordComplexityEnabled', 'msDS-PSOAppliesTo'
    foreach ($item in (Invoke-LdapSearch -Filter '(objectClass=msDS-PasswordSettings)' -SearchBase "CN=Password Settings Container,CN=System,$base" -Server $Server -PropertiesToLoad $properties)) {
        $min = [int](Get-LdapProperty $item 'msDS-MinimumPasswordLength')
        [pscustomobject]@{
            Kind = 'PasswordSettings'
            ObjectId = [string](Get-LdapProperty $item 'distinguishedName')
            Properties = @{
                name = [string](Get-LdapProperty $item 'name')
                precedence = [string](Get-LdapProperty $item 'msDS-PasswordSettingsPrecedence')
                minimumpasswordlength = $min
                passwordcomplexity = [string](Get-LdapProperty $item 'msDS-PasswordComplexityEnabled')
                appliesTo = @((Get-LdapProperty $item 'msDS-PSOAppliesTo'))
                weakerThanDomain = ($min -lt $domainMin)
                domainminimumpasswordlength = $domainMin
            }
        }
    }
}

function Get-AdKeyCredentialLink {
    param([string]$Server)
    $base = Get-RootDseAttribute defaultNamingContext -Server $Server
    foreach ($item in (Invoke-LdapSearch -Filter '(msDS-KeyCredentialLink=*)' -SearchBase $base -Server $Server -PropertiesToLoad objectSid, sAMAccountName, msDS-KeyCredentialLink)) {
        $count = 0
        if ($item.Properties.Contains('msds-keycredentiallink')) { $count = $item.Properties['msds-keycredentiallink'].Count }
        $sidBytes = Get-LdapProperty $item 'objectSid'
        $sid = ConvertFrom-LdapSid $sidBytes
        [pscustomobject]@{
            Kind = 'KeyCredentialLink'
            ObjectId = $sid
            Properties = @{
                samaccountname = [string](Get-LdapProperty $item 'sAMAccountName')
                populated = $true
                valuecount = $count
            }
        }
    }
}

function Get-GppPasswordPresence {
    param([string]$Domain)
    $sysvol = if ($Domain) { "\\$Domain\SYSVOL\$Domain\Policies" } else { $null }
    if (-not $sysvol) {
        $base = Get-RootDseAttribute defaultNamingContext
        $name = ($base -split ',' | ForEach-Object { $_.Substring(3) }) -join '.'
        $sysvol = "\\$name\SYSVOL\$name\Policies"
    }
    $files = @('Groups.xml','Services.xml','ScheduledTasks.xml','DataSources.xml','Drives.xml','Printers.xml')
    Get-ChildItem -Path $sysvol -Recurse -Include $files -ErrorAction Stop | ForEach-Object {
        $text = [System.IO.File]::ReadAllText($_.FullName)
        if ($text -match 'cpassword=') {
            $gpo = if ($_.FullName -match '\{[0-9A-Fa-f-]+\}') { $Matches[0] } else { $_.Directory.Name }
            [pscustomobject]@{
                Kind = 'GppPasswordPresence'
                ObjectId = "$gpo|$($_.Name)"
                Properties = @{ gpoid = $gpo; filename = $_.Name; present = $true }
            }
        }
    }
}

function Get-AdAclInventory {
    param([string]$Server)
    $base = Get-RootDseAttribute defaultNamingContext -Server $Server
    $search = @{
        Filter = '(objectClass=*)'
        SearchBase = $base
        Server = $Server
        SecurityMasks = 'Owner, Dacl'
        PropertiesToLoad = @('ntSecurityDescriptor', 'objectSid', 'distinguishedName')
    }
    foreach ($item in (Invoke-LdapSearch @search)) {
        $raw = Get-LdapProperty $item 'ntSecurityDescriptor'
        if ($raw -isnot [byte[]]) { continue }
        $sd = [System.DirectoryServices.ActiveDirectorySecurity]::new()
        $sd.SetSecurityDescriptorBinaryForm($raw)
        $sidBytes = Get-LdapProperty $item 'objectSid'
        $objectId = if ($sidBytes -is [byte[]]) { ConvertFrom-LdapSid $sidBytes } else { [string](Get-LdapProperty $item 'distinguishedName') }
        $aces = foreach ($ace in $sd.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
            @{
                trustee = $ace.IdentityReference.Value
                right = $ace.ActiveDirectoryRights.ToString()
                objecttype = [string]$ace.ObjectType
                inherited = [bool]$ace.IsInherited
            }
        }
        [pscustomobject]@{
            Kind = 'Acl'
            ObjectId = $objectId
            Properties = @{ owner = $sd.GetOwner([System.Security.Principal.SecurityIdentifier]).Value; aces = @($aces) }
        }
    }
}

function Get-AdcsDirectoryInventory {
    param([string]$Server)
    $config = Get-RootDseAttribute configurationNamingContext -Server $Server
    $pki = "CN=Public Key Services,CN=Services,$config"
    $filters = @(
        @{ Filter = '(objectClass=pKIEnrollmentService)'; Kind = 'EnterpriseCA'; Base = "CN=Enrollment Services,$pki" },
        @{ Filter = '(objectClass=pKICertificateTemplate)'; Kind = 'CertTemplate'; Base = "CN=Certificate Templates,$pki" },
        @{ Filter = '(objectClass=certificationAuthority)'; Kind = 'RootCA'; Base = "CN=Certification Authorities,$pki" },
        @{ Filter = '(objectClass=certificationAuthority)'; Kind = 'AIACA'; Base = "CN=AIA,$pki" },
        @{ Filter = '(objectClass=msPKI-Enterprise-Oid)'; Kind = 'IssuancePolicy'; Base = "CN=OID,$pki" }
    )
    $pkiProperties = @(
        'distinguishedName', 'name', 'displayName', 'certificateTemplates', 'msPKI-Cert-Template-OID', 'pKIExtendedKeyUsage',
        'msPKI-Enrollment-Flag', 'msPKI-Certificate-Name-Flag', 'msPKI-Template-Schema-Version', 'msPKI-RA-Signature',
        'pKIExpirationPeriod', 'pKIOverlapPeriod', 'msPKI-Certificate-Policy'
    )
    foreach ($pair in $filters) {
        foreach ($item in (Invoke-LdapSearch -Filter $pair.Filter -SearchBase $pair.Base -Server $Server -PropertiesToLoad $pkiProperties)) {
            [pscustomobject]@{
                Kind = $pair.Kind
                ObjectId = [string](Get-LdapProperty $item 'distinguishedName')
                Properties = @{
                    name = [string](Get-LdapProperty $item 'name')
                    displayname = [string](Get-LdapProperty $item 'displayName')
                    certificateTemplates = @((Get-LdapProperty $item 'certificateTemplates'))
                    mspkiCertTemplateOid = [string](Get-LdapProperty $item 'msPKI-Cert-Template-OID')
                    ekus = @((Get-LdapProperty $item 'pKIExtendedKeyUsage'))
                    enrollmentflag = [string](Get-LdapProperty $item 'msPKI-Enrollment-Flag')
                    certificatenameflag = [string](Get-LdapProperty $item 'msPKI-Certificate-Name-Flag')
                    schemaversion = [string](Get-LdapProperty $item 'msPKI-Template-Schema-Version')
                    enrolleesuppliessubject = (([int](Get-LdapProperty $item 'msPKI-Certificate-Name-Flag')) -band 1) -ne 0
                    requiresmanagerapproval = (([int](Get-LdapProperty $item 'msPKI-Enrollment-Flag')) -band 2) -ne 0
                    nosecurityextension = (([int](Get-LdapProperty $item 'msPKI-Enrollment-Flag')) -band 524288) -ne 0
                    authorizedsignatures = [string](Get-LdapProperty $item 'msPKI-RA-Signature')
                    validityperiod = [string](Get-LdapProperty $item 'pKIExpirationPeriod')
                    renewalperiod = [string](Get-LdapProperty $item 'pKIOverlapPeriod')
                    oidgrouplink = [string](Get-LdapProperty $item 'msPKI-Certificate-Policy')
                }
            }
        }
    }
    foreach ($item in (Invoke-LdapSearch -Filter '(cn=NTAuthCertificates)' -SearchBase $pki -Server $Server -PropertiesToLoad distinguishedName)) {
        [pscustomobject]@{
            Kind = 'NTAuthStore'
            ObjectId = [string](Get-LdapProperty $item 'distinguishedName')
            Properties = @{
                name = 'NTAuthCertificates'
                distinguishedname = [string](Get-LdapProperty $item 'distinguishedName')
            }
        }
    }
}

function Get-AdcsCaPosture {
    param([Parameter(Mandatory)][string[]]$CaComputer)
    foreach ($computer in $CaComputer) {
        $rows = Invoke-Command -ComputerName $computer -ScriptBlock {
            $path = 'HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration'
            if (-not (Test-Path $path)) { return @() }
            Get-ChildItem $path | ForEach-Object {
                $props = Get-ItemProperty $_.PSPath
                $edit = 0
                [void][int]::TryParse([string]$props.EditFlags, [ref]$edit)
                $policy = Get-ItemProperty (Join-Path $_.PSPath 'PolicyModules\CertificateAuthority_MicrosoftDefault.Policy') -ErrorAction SilentlyContinue
                $policyEdit = 0
                if ($policy) { [void][int]::TryParse([string]$policy.EditFlags, [ref]$policyEdit) }
                [pscustomobject]@{
                    caname = $_.PSChildName
                    roleseparationenabled = [string]$props.RoleSeparationEnabled
                    editflags = [string]$edit
                    isuserspecifiessanenabled = (($edit -band 0x00040000) -ne 0) -or (($policyEdit -band 0x00040000) -ne 0)
                    restrictenrollmentagents = [string]$props.EnrollmentAgentRights
                    interfaceflags = [string]$props.InterfaceFlags
                }
            }
        }
        foreach ($row in @($rows)) {
            [pscustomobject]@{
                Kind = 'CaPosture'
                ObjectId = "$computer|$($row.caname)"
                Properties = @{
                    computer = $computer
                    caname = $row.caname
                    roleseparationenabled = $row.roleseparationenabled
                    editflags = $row.editflags
                    isuserspecifiessanenabled = [bool]$row.isuserspecifiessanenabled
                    restrictenrollmentagents = $row.restrictenrollmentagents
                    interfaceflags = $row.interfaceflags
                }
            }
        }
    }
}

function Get-DcProtocolPosture {
    param([Parameter(Mandatory)][string[]]$DomainController)
    foreach ($dc in $DomainController) {
        $row = Invoke-Command -ComputerName $dc -ScriptBlock {
            function Test-LoopbackPort {
                param([int]$Port)
                $client = [System.Net.Sockets.TcpClient]::new()
                try { $client.ConnectAsync('127.0.0.1', $Port).Wait(2000) -and $client.Connected }
                catch [System.AggregateException], [System.Net.Sockets.SocketException] { $false }
                finally { $client.Dispose() }
            }
            $ldap = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' -ErrorAction SilentlyContinue
            $ntlm = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0' -ErrorAction SilentlyContinue
            $lsa = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -ErrorAction SilentlyContinue
            $kdc = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Kdc' -ErrorAction SilentlyContinue
            $schannel = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\Schannel' -ErrorAction SilentlyContinue
            [pscustomobject]@{
                ldapsigning = [string]$ldap.LDAPServerIntegrity
                ldapsepa = [string]$ldap.LdapEnforceChannelBinding
                ldapavailable = Test-LoopbackPort -Port 389
                ldapsavailable = Test-LoopbackPort -Port 636
                strongcertificatebindingenforcement = [string]$kdc.StrongCertificateBindingEnforcement
                certificatemappingmethods = [string]$schannel.CertificateMappingMethods
                ntlmminserversec = [string]$ntlm.NtlmMinServerSec
                ntlmminclientsec = [string]$ntlm.NtlmMinClientSec
                lmcompatibilitylevel = [string]$lsa.LmCompatibilityLevel
            }
        }
        [pscustomobject]@{ Kind = 'DcProtocol'; ObjectId = $dc; Properties = @{
            computer = $dc
            ldapsigning = $row.ldapsigning
            ldapsepa = $row.ldapsepa
            ldapavailable = [bool]$row.ldapavailable
            ldapsavailable = [bool]$row.ldapsavailable
            strongcertificatebindingenforcement = $row.strongcertificatebindingenforcement
            certificatemappingmethods = $row.certificatemappingmethods
            ntlmminserversec = $row.ntlmminserversec
            ntlmminclientsec = $row.ntlmminclientsec
            lmcompatibilitylevel = $row.lmcompatibilitylevel
        } }
    }
}

function Get-HostProtocolPosture {
    param([Parameter(Mandatory)][string[]]$ComputerName)
    foreach ($computer in $ComputerName) {
        $row = Invoke-Command -ComputerName $computer -ScriptBlock {
            $lanman = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' -ErrorAction SilentlyContinue
            $lsa = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0' -ErrorAction SilentlyContinue
            $web = Get-Service WebClient -ErrorAction SilentlyContinue
            [pscustomobject]@{
                requiresecuritysignature = [string]$lanman.RequireSecuritySignature
                enablesecuritysignature = [string]$lanman.EnableSecuritySignature
                restrictoutboundntlm = [string]$lsa.RestrictSendingNTLMTraffic
                restrictreceivingntlm = [string]$lsa.RestrictReceivingNTLMTraffic
                webclient = if ($web) { $web.Status.ToString() } else { 'Absent' }
            }
        }
        [pscustomobject]@{ Kind = 'HostProtocol'; ObjectId = $computer; Properties = @{
            computer = $computer
            requiresecuritysignature = $row.requiresecuritysignature
            enablesecuritysignature = $row.enablesecuritysignature
            restrictoutboundntlm = $row.restrictoutboundntlm
            restrictreceivingntlm = $row.restrictreceivingntlm
            webclientrunning = ($row.webclient -eq 'Running')
        } }
    }
}

function Get-GpoLocalGroupInventory {
    param([string]$Server)
    $domainDn = Get-RootDseAttribute defaultNamingContext -Server $Server
    $domain = ($domainDn -split ',' | ForEach-Object { $_.Substring(3) }) -join '.'
    $wanted = @{
        '*S-1-5-32-544__Members' = 'Administrators'
        '*S-1-5-32-555__Members' = 'Remote Desktop Users'
        '*S-1-5-32-562__Members' = 'Distributed COM Users'
        '*S-1-5-32-580__Members' = 'Remote Management Users'
    }
    $gpos = Get-AdStructureInventory -Server $Server | Where-Object Kind -eq 'GPO'
    foreach ($gpo in $gpos) {
        $guid = if ($gpo.Properties.distinguishedname -match '\{[0-9A-Fa-f-]+\}') { $Matches[0] } else { continue }
        $path = "\\$domain\SYSVOL\$domain\Policies\$guid\Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf"
        if (-not (Test-Path $path)) { continue }
        $section = ''
        foreach ($line in (Get-Content -LiteralPath $path)) {
            if ($line -match '^\[(.+)\]$') { $section = $Matches[1]; continue }
            if ($section -eq 'Group Membership' -and $line -match '^(\*S-1-5-32-\d+__Members)\s*=\s*(.*)$' -and $wanted.ContainsKey($Matches[1])) {
                [pscustomobject]@{
                    Kind = 'GpoLocalGroup'
                    ObjectId = "$guid|$($wanted[$Matches[1]])"
                    Properties = @{ gpoid = $guid; group = $wanted[$Matches[1]]; members = @($Matches[2] -split ',' | Where-Object { $_ }) }
                }
            }
            if ($section -eq 'Privilege Rights' -and $line -match '^(Se\w+)\s*=\s*(.*)$') {
                [pscustomobject]@{
                    Kind = 'UserRight'
                    ObjectId = "$guid|$($Matches[1])"
                    Properties = @{ gpoid = $guid; right = $Matches[1]; members = @($Matches[2] -split ',' | Where-Object { $_ }) }
                }
            }
        }
    }
}

function Get-LocalPrivilegedGroupInventory {
    param([Parameter(Mandatory)][string[]]$ComputerName)
    $groups = @('Administrators','Remote Desktop Users','Distributed COM Users','Remote Management Users')
    foreach ($computer in $ComputerName) {
        foreach ($group in $groups) {
            $members = @(Invoke-Command -ComputerName $computer -ArgumentList $group -ScriptBlock {
                param($Name)
                Get-LocalGroupMember -Name $Name -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name
            })
            [pscustomobject]@{
                Kind = 'LocalPrivilegedGroup'
                ObjectId = "$computer|$group"
                Properties = @{ computer = $computer; group = $group; members = $members }
            }
        }
    }
}

$script:HighPrivilegeGraphRoles = @(
    'Directory.ReadWrite.All',
    'RoleManagement.ReadWrite.Directory',
    'Application.ReadWrite.All',
    'AppRoleAssignment.ReadWrite.All',
    'Group.ReadWrite.All',
    'GroupMember.ReadWrite.All',
    'ServicePrincipalEndpoint.ReadWrite.All'
)

function Get-EntraDirectoryInventory {
    $token = Get-EntraToken
    $users = Invoke-GraphGet -Token $token -Uri 'https://graph.microsoft.com/v1.0/users?$select=id,displayName,accountEnabled,userType,userPrincipalName,onPremisesSecurityIdentifier,onPremisesSyncEnabled,createdDateTime'
    foreach ($user in $users) {
        [pscustomobject]@{ Kind = 'EntraUser'; ObjectId = $user.id; Properties = @{
            displayname = $user.displayName; enabled = [bool]$user.accountEnabled; usertype = $user.userType
            userprincipalname = $user.userPrincipalName; onpremid = $user.onPremisesSecurityIdentifier
            onpremsyncenabled = [bool]$user.onPremisesSyncEnabled
        } }
    }
    $groups = Invoke-GraphGet -Token $token -Uri 'https://graph.microsoft.com/v1.0/groups?$select=id,displayName,securityEnabled,isAssignableToRole'
    foreach ($group in $groups) {
        [pscustomobject]@{ Kind = 'EntraGroup'; ObjectId = $group.id; Properties = @{
            displayname = $group.displayName; securityenabled = [bool]$group.securityEnabled
            isassignabletorole = [bool]$group.isAssignableToRole
        } }
        $members = Invoke-GraphGet -Token $token -Uri "https://graph.microsoft.com/v1.0/groups/$($group.id)/members?`$select=id"
        foreach ($member in $members) {
            [pscustomobject]@{ Kind = 'EntraMembership'; ObjectId = "$($group.id)|$($member.id)"; Properties = @{ groupId = $group.id; principalId = $member.id } }
        }
        $owners = Invoke-GraphGet -Token $token -Uri "https://graph.microsoft.com/v1.0/groups/$($group.id)/owners?`$select=id"
        foreach ($owner in $owners) {
            [pscustomobject]@{ Kind = 'EntraOwnership'; ObjectId = "$($group.id)|$($owner.id)"; Properties = @{ targetId = $group.id; ownerId = $owner.id } }
        }
    }
    $org = Invoke-GraphGet -Token $token -Uri 'https://graph.microsoft.com/v1.0/organization?$select=id,displayName'
    foreach ($tenant in $org) {
        [pscustomobject]@{ Kind = 'Tenant'; ObjectId = $tenant.id; Properties = @{ displayname = $tenant.displayName } }
    }
    $devices = Invoke-GraphGet -Token $token -Uri 'https://graph.microsoft.com/v1.0/devices?$select=id,displayName,operatingSystem,operatingSystemVersion,trustType,accountEnabled'
    foreach ($device in $devices) {
        [pscustomobject]@{ Kind = 'Device'; ObjectId = $device.id; Properties = @{
            displayname = $device.displayName; operatingsystem = $device.operatingSystem
            operatingsystemversion = $device.operatingSystemVersion; trusttype = $device.trustType
            enabled = [bool]$device.accountEnabled
        } }
    }
}

function Get-EntraAppInventory {
    $token = Get-EntraToken
    $apps = Invoke-GraphGet -Token $token -Uri 'https://graph.microsoft.com/v1.0/applications?$select=id,appId,displayName,passwordCredentials&$expand=federatedIdentityCredentials'
    foreach ($app in $apps) {
        $credentials = @()
        foreach ($cred in @($app.passwordCredentials)) {
            $start = [datetime]$cred.startDateTime
            $end = if ($cred.endDateTime) { [datetime]$cred.endDateTime } else { $null }
            $long = (-not $end) -or (($end - $start).TotalDays -gt 365)
            $credentials += @{ keyId = [string]$cred.keyId; displayName = [string]$cred.displayName; startDateTime = ConvertTo-UtcTimestamp $cred.startDateTime; endDateTime = ConvertTo-UtcTimestamp $cred.endDateTime; longLived = $long }
        }
        $federated = @()
        foreach ($cred in @(Get-OptionalProperty $app 'federatedIdentityCredentials')) {
            $federated += @{ issuer = [string]$cred.issuer; subject = [string]$cred.subject; audiences = @($cred.audiences) }
        }
        [pscustomobject]@{ Kind = 'Application'; ObjectId = $app.id; Properties = @{
            appid = $app.appId; displayname = $app.displayName; passwordCredentials = $credentials
            federatedIdentityCredentials = $federated
        } }
    }
    $principals = Invoke-GraphGet -Token $token -Uri 'https://graph.microsoft.com/v1.0/servicePrincipals?$select=id,appId,displayName,appRoles,appOwnerOrganizationId'
    $graph = Invoke-GraphGet -Token $token -Uri "https://graph.microsoft.com/v1.0/servicePrincipals?`$filter=appId eq '00000003-0000-0000-c000-000000000000'&`$select=id,appRoles"
    $graphRoles = @{}
    foreach ($role in @($graph[0].appRoles)) { $graphRoles[[string]$role.id] = [string]$role.value }
    foreach ($sp in $principals) {
        [pscustomobject]@{ Kind = 'ServicePrincipal'; ObjectId = $sp.id; Properties = @{
            appid = $sp.appId; displayname = $sp.displayName; appownerorganizationid = $sp.appOwnerOrganizationId
        } }
        $assigned = Invoke-GraphGet -Token $token -Uri "https://graph.microsoft.com/v1.0/servicePrincipals/$($sp.id)/appRoleAssignments"
        foreach ($row in $assigned) {
            $value = $graphRoles[[string]$row.appRoleId]
            [pscustomobject]@{ Kind = 'AppRoleAssignment'; ObjectId = [string]$row.id; Properties = @{
                principalId = [string]$row.principalId
                resourceId = [string]$row.resourceId
                appRoleId = [string]$row.appRoleId
                permission = $value
                highPrivilege = ($script:HighPrivilegeGraphRoles -contains $value)
            } }
        }
    }
}

function Get-EntraRoleInventory {
    $token = Get-EntraToken
    $roles = Invoke-GraphGet -Token $token -Uri 'https://graph.microsoft.com/v1.0/roleManagement/directory/roleDefinitions'
    foreach ($role in $roles) {
        [pscustomobject]@{ Kind = 'EntraRole'; ObjectId = $role.id; Properties = @{ displayname = $role.displayName; templateid = $role.templateId; isbuiltin = [bool]$role.isBuiltIn } }
    }
    $assigned = Invoke-GraphGet -Token $token -Uri 'https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignments'
    foreach ($row in $assigned) {
        [pscustomobject]@{ Kind = 'RoleAssignment'; ObjectId = $row.id; Properties = @{
            principalId = $row.principalId; roleDefinitionId = $row.roleDefinitionId; directoryScopeId = $row.directoryScopeId; state = 'active'
        } }
    }
}

function Get-EntraPimInventory {
    $token = Get-EntraToken
    $eligible = Invoke-GraphGet -Token $token -Uri 'https://graph.microsoft.com/v1.0/roleManagement/directory/roleEligibilityScheduleInstances'
    foreach ($row in $eligible) {
        [pscustomobject]@{ Kind = 'PimEligibility'; ObjectId = $row.id; Properties = @{
            principalId = $row.principalId; roleDefinitionId = $row.roleDefinitionId; directoryScopeId = $row.directoryScopeId; state = 'eligible'
        } }
    }
    $policies = Invoke-GraphGet -Token $token -Uri 'https://graph.microsoft.com/v1.0/policies/roleManagementPolicyAssignments?$expand=policy'
    foreach ($row in $policies) {
        $rules = @()
        foreach ($rule in @($row.policy.rules)) {
            $rules += @{
                id = [string]$rule.id
                ruleType = [string]$rule.'@odata.type'
                isEnabled = Get-OptionalProperty $rule 'isEnabled'
                setting = Get-OptionalProperty $rule 'setting'
                maximumDuration = [string](Get-OptionalProperty $rule 'maximumDuration')
            }
        }
        [pscustomobject]@{ Kind = 'PimPolicy'; ObjectId = $row.id; Properties = @{
            scopeId = $row.scopeId; roleDefinitionId = $row.roleDefinitionId; policyId = $row.policyId; rules = $rules
        } }
    }
}

function Get-EntraPimActivationInventory {
    $token = Get-EntraToken
    $rows = Invoke-GraphGet -Token $token -Uri 'https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignmentScheduleInstances'
    foreach ($row in $rows) {
        [pscustomobject]@{ Kind = 'PimActivation'; ObjectId = $row.id; Properties = @{
            principalId = $row.principalId; roleDefinitionId = $row.roleDefinitionId
            startDateTime = ConvertTo-UtcTimestamp $row.startDateTime; endDateTime = ConvertTo-UtcTimestamp $row.endDateTime
        } }
    }
}

function Get-EntraAuthPosture {
    $token = Get-EntraToken
    $methods = Invoke-GraphGet -Token $token -Uri 'https://graph.microsoft.com/v1.0/reports/authenticationMethods/userRegistrationDetails'
    foreach ($row in $methods) {
        [pscustomobject]@{ Kind = 'AuthMethod'; ObjectId = $row.id; Properties = @{
            userPrincipalName = $row.userPrincipalName
            isMfaRegistered = [bool]$row.isMfaRegistered
            methodsRegistered = @($row.methodsRegistered)
            phishingResistant = (@($row.methodsRegistered) -contains 'windowsHelloForBusiness' -or @($row.methodsRegistered) -contains 'passKeyDeviceBound' -or @($row.methodsRegistered) -contains 'fido2')
        } }
    }
    $policies = Invoke-GraphGet -Token $token -Uri 'https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies'
    foreach ($policy in $policies) {
        [pscustomobject]@{ Kind = 'ConditionalAccess'; ObjectId = $policy.id; Properties = @{
            displayname = $policy.displayName; state = $policy.state
            builtInControls = @(Get-OptionalProperty $policy.grantControls 'builtInControls')
            clientAppTypes = @($policy.conditions.clientAppTypes)
        } }
    }
}

function Get-AzureHierarchyInventory {
    $token = Get-ArmToken
    foreach ($group in (Invoke-ArmGet -Token $token -Uri 'https://management.azure.com/providers/Microsoft.Management/managementGroups?api-version=2021-04-01')) {
        [pscustomobject]@{ Kind = 'ManagementGroup'; ObjectId = $group.id; Properties = @{
            name = $group.name; displayname = $group.properties.displayName; tenantId = $group.properties.tenantId
        } }
    }
    foreach ($sub in (Invoke-ArmGet -Token $token -Uri 'https://management.azure.com/subscriptions?api-version=2022-12-01')) {
        [pscustomobject]@{ Kind = 'Subscription'; ObjectId = $sub.subscriptionId; Properties = @{ displayname = $sub.displayName; state = $sub.state; parent = $sub.managedByTenants } }
        foreach ($rg in (Invoke-ArmGet -Token $token -Uri "https://management.azure.com/subscriptions/$($sub.subscriptionId)/resourcegroups?api-version=2022-09-01")) {
            [pscustomobject]@{ Kind = 'ResourceGroup'; ObjectId = $rg.id; Properties = @{ name = $rg.name; location = $rg.location; subscriptionId = $sub.subscriptionId } }
        }
    }
}

function Get-AzureResourceInventory {
    $token = Get-ArmToken
    $headers = @{ Authorization = "Bearer $token" }
    $subs = Invoke-ArmGet -Token $token -Uri 'https://management.azure.com/subscriptions?api-version=2022-12-01'
    $types = @(
        'Microsoft.Compute/virtualMachines',
        'Microsoft.Compute/virtualMachineScaleSets',
        'Microsoft.KeyVault/vaults',
        'Microsoft.Web/sites',
        'Microsoft.Logic/workflows',
        'Microsoft.Automation/automationAccounts',
        'Microsoft.ContainerRegistry/registries',
        'Microsoft.ContainerService/managedClusters'
    )
    foreach ($sub in $subs) {
        foreach ($type in $types) {
            $uri = "https://management.azure.com/subscriptions/$($sub.subscriptionId)/resources?`$filter=resourceType eq '$type'&api-version=2021-04-01"
            foreach ($resource in (Invoke-ArmGet -Token $token -Uri $uri)) {
                $props = @{ name = $resource.name; type = $resource.type; location = Get-OptionalProperty $resource 'location' }
                if ($type -eq 'Microsoft.KeyVault/vaults') {
                    $vault = Invoke-RestMethod -Headers $headers -Uri "https://management.azure.com$($resource.id)?api-version=2023-07-01"
                    $props['enablerbacauthorization'] = [bool](Get-OptionalProperty $vault.properties 'enableRbacAuthorization')
                    $props['accessPolicies'] = @(Get-OptionalProperty $vault.properties 'accessPolicies' | ForEach-Object {
                        @{ objectId = [string]$_.objectId; tenantId = [string]$_.tenantId; permissions = $_.permissions }
                    })
                }
                [pscustomobject]@{ Kind = 'AzureResource'; ObjectId = $resource.id; Properties = $props }
            }
        }
    }
}

function Get-AzureRbacInventory {
    $token = Get-ArmToken
    $scopes = @(Invoke-ArmGet -Token $token -Uri 'https://management.azure.com/providers/Microsoft.Management/managementGroups?api-version=2021-04-01' | ForEach-Object { $_.id })
    $scopes += @(Invoke-ArmGet -Token $token -Uri 'https://management.azure.com/subscriptions?api-version=2022-12-01' | ForEach-Object { "/subscriptions/$($_.subscriptionId)" })
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($scope in $scopes) {
        $uri = "https://management.azure.com$scope/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01&`$filter=atScope()"
        foreach ($row in (Invoke-ArmGet -Token $token -Uri $uri)) {
            if (-not $seen.Add([string]$row.id)) { continue }
            [pscustomobject]@{ Kind = 'AzureRoleAssignment'; ObjectId = $row.id; Properties = @{
                principalId = $row.properties.principalId
                roleDefinitionId = $row.properties.roleDefinitionId
                scope = $row.properties.scope
            } }
        }
    }
}

function Get-HybridLinkInventory {
    param([string]$ConnectionString, [string]$ScopeId)
    $rows = Invoke-IdentitySql -ConnectionString $ConnectionString -Query @"
SELECT d.ObjectId, d.Properties
FROM inventory.Document d
JOIN inventory.CurrentSnapshot c ON c.RunId = d.RunId AND c.ScopeId = d.ScopeId AND c.Kind = d.Kind
WHERE d.Kind = N'EntraUser' AND d.ScopeId = @ScopeId
"@ -Parameters @{ '@ScopeId' = $ScopeId }
    foreach ($row in $rows.Rows) {
        $props = $row.Properties | ConvertFrom-Json
        if ($props.onpremid) {
            [pscustomobject]@{ Kind = 'HybridLink'; ObjectId = [string]$row.ObjectId; Properties = @{
                entraObjectId = [string]$row.ObjectId; onpremid = [string]$props.onpremid
            } }
        }
    }
}
