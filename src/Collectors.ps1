# Copyright 2026 Identity Evidence contributors
# SPDX-License-Identifier: Apache-2.0

Set-StrictMode -Version 3.0

function Get-DirectoryRoot {
    $root = [ADSI]'LDAP://RootDSE'
    [string]$root.defaultNamingContext
}

function Get-AdDomainInventory {
    param([string]$Server)
    $base = Get-DirectoryRoot
    $searcher = Get-LdapSearcher -Filter '(objectClass=domain)' -SearchBase $base -Server $Server -UseSsl
    foreach ($item in $searcher.FindAll()) {
        [pscustomobject]@{
            Kind = 'Domain'
            ObjectId = [string](Get-LdapProperty $item 'objectSid')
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
    $trusts = Get-LdapSearcher -Filter '(objectClass=trustedDomain)' -SearchBase "CN=System,$base" -Server $Server -UseSsl
    foreach ($item in $trusts.FindAll()) {
        [pscustomobject]@{
            Kind = 'Trust'
            ObjectId = [string](Get-LdapProperty $item 'distinguishedName')
            Properties = @{
                name = [string](Get-LdapProperty $item 'name')
                trustdirection = [string](Get-LdapProperty $item 'trustDirection')
                trusttype = [string](Get-LdapProperty $item 'trustType')
                trustattributes = [string](Get-LdapProperty $item 'trustAttributes')
                securityidentifier = [string](Get-LdapProperty $item 'securityIdentifier')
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
    $base = Get-DirectoryRoot
    $searcher = Get-LdapSearcher -Filter '(&(objectCategory=person)(objectClass=user))' -SearchBase $base -Server $Server -UseSsl
    if ($Class -eq 'computer') { $searcher.Filter = '(objectClass=computer)' }
    if ($Class -eq 'group') { $searcher.Filter = '(objectClass=group)' }
    $kind = @{ user = 'User'; computer = 'Computer'; group = 'Group' }[$Class]
    foreach ($item in $searcher.FindAll()) {
        $sidBytes = Get-LdapProperty $item 'objectSid'
        $sid = if ($sidBytes -is [byte[]]) { (New-Object System.Security.Principal.SecurityIdentifier($sidBytes, 0)).Value } else { [string]$sidBytes }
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
            sidhistory = @((Get-LdapProperty $item 'sIDHistory'))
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
    $base = Get-DirectoryRoot
    $searcher = Get-LdapSearcher -Filter '(objectClass=group)' -SearchBase $base -Server $Server -UseSsl
    $null = $searcher.PropertiesToLoad.Add('member')
    $null = $searcher.PropertiesToLoad.Add('objectSid')
    foreach ($item in $searcher.FindAll()) {
        $sidBytes = Get-LdapProperty $item 'objectSid'
        $groupSid = (New-Object System.Security.Principal.SecurityIdentifier($sidBytes, 0)).Value
        $members = @()
        if ($item.Properties.Contains('member')) { $members = @($item.Properties['member']) }
        [pscustomobject]@{
            Kind = 'Membership'
            ObjectId = $groupSid
            Properties = @{ groupId = $groupSid; members = $members }
        }
    }
}

function Get-AdStructureInventory {
    param([string]$Server)
    $base = Get-DirectoryRoot
    foreach ($pair in @(@{ Filter = '(objectClass=organizationalUnit)'; Kind = 'OU' }, @{ Filter = '(objectClass=groupPolicyContainer)'; Kind = 'GPO' })) {
        $searcher = Get-LdapSearcher -Filter $pair.Filter -SearchBase $base -Server $Server -UseSsl
        foreach ($item in $searcher.FindAll()) {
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
    $config = [string]([ADSI]'LDAP://RootDSE').configurationNamingContext
    $searcher = Get-LdapSearcher -Filter '(objectClass=site)' -SearchBase "CN=Sites,$config" -Server $Server -UseSsl
    foreach ($item in $searcher.FindAll()) {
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
}

function Get-AdDelegationInventory {
    param([string]$Server)
    $base = Get-DirectoryRoot
    $filter = '(|(userAccountControl:1.2.840.113556.1.4.803:=524288)(msDS-AllowedToDelegateTo=*)(msDS-AllowedToActOnBehalfOfOtherIdentity=*))'
    $searcher = Get-LdapSearcher -Filter $filter -SearchBase $base -Server $Server -UseSsl
    foreach ($item in $searcher.FindAll()) {
        $sidBytes = Get-LdapProperty $item 'objectSid'
        $sid = (New-Object System.Security.Principal.SecurityIdentifier($sidBytes, 0)).Value
        [pscustomobject]@{
            Kind = 'Delegation'
            ObjectId = $sid
            Properties = @{
                samaccountname = [string](Get-LdapProperty $item 'sAMAccountName')
                unconstraineddelegation = $true
                msdsallowedtodelegateto = @((Get-LdapProperty $item 'msDS-AllowedToDelegateTo'))
                allowedtoactpresent = [bool](Get-LdapProperty $item 'msDS-AllowedToActOnBehalfOfOtherIdentity')
            }
        }
    }
}

function Get-LapsPosture {
    param([string]$Server)
    $base = Get-DirectoryRoot
    $searcher = Get-LdapSearcher -Filter '(objectClass=computer)' -SearchBase $base -Server $Server -UseSsl
    foreach ($item in $searcher.FindAll()) {
        $sidBytes = Get-LdapProperty $item 'objectSid'
        $sid = (New-Object System.Security.Principal.SecurityIdentifier($sidBytes, 0)).Value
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
    $base = Get-DirectoryRoot
    $domain = Get-LdapSearcher -Filter '(objectClass=domainDNS)' -SearchBase $base -Server $Server -UseSsl
    $domainItem = $domain.FindOne()
    $domainMin = [int](Get-LdapProperty $domainItem 'minPwdLength')
    $searcher = Get-LdapSearcher -Filter '(objectClass=msDS-PasswordSettings)' -SearchBase "CN=Password Settings Container,CN=System,$base" -Server $Server -UseSsl
    foreach ($item in $searcher.FindAll()) {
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
    $base = Get-DirectoryRoot
    $searcher = Get-LdapSearcher -Filter '(msDS-KeyCredentialLink=*)' -SearchBase $base -Server $Server -UseSsl
    foreach ($item in $searcher.FindAll()) {
        $count = 0
        if ($item.Properties.Contains('msds-keycredentiallink')) { $count = $item.Properties['msds-keycredentiallink'].Count }
        $sidBytes = Get-LdapProperty $item 'objectSid'
        $sid = (New-Object System.Security.Principal.SecurityIdentifier($sidBytes, 0)).Value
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
        $base = Get-DirectoryRoot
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
    $base = Get-DirectoryRoot
    $searcher = Get-LdapSearcher -Filter '(objectClass=*)' -SearchBase $base -Server $Server -UseSsl
    $searcher.SecurityMasks = [System.DirectoryServices.SecurityMasks]::Dacl
    $searcher.PropertiesToLoad.Add('ntSecurityDescriptor') | Out-Null
    $searcher.PropertiesToLoad.Add('objectSid') | Out-Null
    $searcher.SizeLimit = 5000
    foreach ($item in $searcher.FindAll()) {
        $raw = Get-LdapProperty $item 'ntSecurityDescriptor'
        if ($raw -isnot [byte[]]) { continue }
        $sd = [System.DirectoryServices.ActiveDirectorySecurity]::new()
        $sd.SetSecurityDescriptorBinaryForm($raw)
        $sidBytes = Get-LdapProperty $item 'objectSid'
        $objectId = if ($sidBytes -is [byte[]]) { (New-Object System.Security.Principal.SecurityIdentifier($sidBytes, 0)).Value } else { [string](Get-LdapProperty $item 'distinguishedName') }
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
    $config = [string]([ADSI]'LDAP://RootDSE').configurationNamingContext
    $services = "CN=Services,$config"
    $filters = @(
        @{ Filter = '(objectClass=pKIEnrollmentService)'; Kind = 'EnterpriseCA' },
        @{ Filter = '(objectClass=pKICertificateTemplate)'; Kind = 'CertTemplate' },
        @{ Filter = '(objectClass=certificationAuthority)'; Kind = 'RootCA' },
        @{ Filter = '(objectClass=msPKI-Enterprise-Oid)'; Kind = 'IssuancePolicy' }
    )
    foreach ($pair in $filters) {
        $searcher = Get-LdapSearcher -Filter $pair.Filter -SearchBase $services -Server $Server -UseSsl
        foreach ($item in $searcher.FindAll()) {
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
                }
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
                [pscustomobject]@{
                    caname = $_.PSChildName
                    roleseparationenabled = [string]$props.RoleSeparationEnabled
                    userspecifiessan = [string]$props.'EditFlags'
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
                    editflags = $row.userspecifiessan
                }
            }
        }
    }
}

function Get-DcProtocolPosture {
    param([Parameter(Mandatory)][string[]]$DomainController)
    foreach ($dc in $DomainController) {
        $row = Invoke-Command -ComputerName $dc -ScriptBlock {
            $ldap = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' -ErrorAction SilentlyContinue
            $ntlm = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0' -ErrorAction SilentlyContinue
            $lsa = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -ErrorAction SilentlyContinue
            [pscustomobject]@{
                ldapsigning = [string]$ldap.LDAPServerIntegrity
                ntlmminserversec = [string]$ntlm.NtlmMinServerSec
                ntlmminclientsec = [string]$ntlm.NtlmMinClientSec
                lmcompatibilitylevel = [string]$lsa.LmCompatibilityLevel
            }
        }
        [pscustomobject]@{ Kind = 'DcProtocol'; ObjectId = $dc; Properties = @{
            computer = $dc
            ldapsigning = $row.ldapsigning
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
                webclient = if ($web) { $web.Status.ToString() } else { 'Absent' }
            }
        }
        [pscustomobject]@{ Kind = 'HostProtocol'; ObjectId = $computer; Properties = @{
            computer = $computer
            requiresecuritysignature = $row.requiresecuritysignature
            enablesecuritysignature = $row.enablesecuritysignature
            restrictoutboundntlm = $row.restrictoutboundntlm
            webclientrunning = ($row.webclient -eq 'Running')
        } }
    }
}

function Get-GpoLocalGroupInventory {
    param([string]$Server)
    Get-AdStructureInventory -Server $Server | Where-Object { $_.Kind -eq 'GPO' -and $_.Properties.displayname }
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
    }
}

function Get-EntraAppInventory {
    $token = Get-EntraToken
    $apps = Invoke-GraphGet -Token $token -Uri 'https://graph.microsoft.com/v1.0/applications?$select=id,appId,displayName,passwordCredentials,federatedIdentityCredentials'
    foreach ($app in $apps) {
        $credentials = @()
        foreach ($cred in @($app.passwordCredentials)) {
            $start = [datetime]$cred.startDateTime
            $end = if ($cred.endDateTime) { [datetime]$cred.endDateTime } else { $null }
            $long = (-not $end) -or (($end - $start).TotalDays -gt 365)
            $credentials += @{ keyId = [string]$cred.keyId; displayName = [string]$cred.displayName; startDateTime = [string]$cred.startDateTime; endDateTime = [string]$cred.endDateTime; longLived = $long }
        }
        [pscustomobject]@{ Kind = 'Application'; ObjectId = $app.id; Properties = @{
            appid = $app.appId; displayname = $app.displayName; passwordCredentials = $credentials
        } }
    }
    $assignments = Invoke-GraphGet -Token $token -Uri "https://graph.microsoft.com/v1.0/servicePrincipals?`$select=id,appId,displayName,appRoles,appRoleAssignedTo"
    foreach ($sp in $assignments) {
        $roles = @()
        foreach ($role in @($sp.appRoles)) {
            $roles += @{ id = [string]$role.id; value = [string]$role.value; highPrivilege = ($script:HighPrivilegeGraphRoles -contains $role.value) }
        }
        [pscustomobject]@{ Kind = 'ServicePrincipal'; ObjectId = $sp.id; Properties = @{
            appid = $sp.appId; displayname = $sp.displayName; appRoles = $roles
        } }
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
        [pscustomobject]@{ Kind = 'PimPolicy'; ObjectId = $row.id; Properties = @{
            scopeId = $row.scopeId; roleDefinitionId = $row.roleDefinitionId; policyId = $row.policyId
        } }
    }
}

function Get-EntraPimActivationInventory {
    $token = Get-EntraToken
    $rows = Invoke-GraphGet -Token $token -Uri 'https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignmentScheduleInstances'
    foreach ($row in $rows) {
        [pscustomobject]@{ Kind = 'PimActivation'; ObjectId = $row.id; Properties = @{
            principalId = $row.principalId; roleDefinitionId = $row.roleDefinitionId
            startDateTime = [string]$row.startDateTime; endDateTime = [string]$row.endDateTime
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
            builtInControls = @($policy.grantControls.builtInControls)
            clientAppTypes = @($policy.conditions.clientAppTypes)
        } }
    }
}

function Get-AzureHierarchyInventory {
    $token = Get-ArmToken
    $headers = @{ Authorization = "Bearer $token" }
    $subs = Invoke-RestMethod -Headers $headers -Uri 'https://management.azure.com/subscriptions?api-version=2022-12-01'
    foreach ($sub in @($subs.value)) {
        [pscustomobject]@{ Kind = 'Subscription'; ObjectId = $sub.subscriptionId; Properties = @{ displayname = $sub.displayName; state = $sub.state } }
        $groups = Invoke-RestMethod -Headers $headers -Uri "https://management.azure.com/subscriptions/$($sub.subscriptionId)/resourcegroups?api-version=2022-09-01"
        foreach ($rg in @($groups.value)) {
            [pscustomobject]@{ Kind = 'ResourceGroup'; ObjectId = $rg.id; Properties = @{ name = $rg.name; location = $rg.location; subscriptionId = $sub.subscriptionId } }
        }
    }
}

function Get-AzureResourceInventory {
    $token = Get-ArmToken
    $headers = @{ Authorization = "Bearer $token" }
    $subs = Invoke-RestMethod -Headers $headers -Uri 'https://management.azure.com/subscriptions?api-version=2022-12-01'
    $types = @(
        'Microsoft.Compute/virtualMachines',
        'Microsoft.KeyVault/vaults',
        'Microsoft.Web/sites',
        'Microsoft.Automation/automationAccounts',
        'Microsoft.ContainerRegistry/registries',
        'Microsoft.ContainerService/managedClusters'
    )
    foreach ($sub in @($subs.value)) {
        foreach ($type in $types) {
            $uri = "https://management.azure.com/subscriptions/$($sub.subscriptionId)/resources?`$filter=resourceType eq '$type'&api-version=2021-04-01"
            $page = Invoke-RestMethod -Headers $headers -Uri $uri
            foreach ($resource in @($page.value)) {
                [pscustomobject]@{ Kind = 'AzureResource'; ObjectId = $resource.id; Properties = @{
                    name = $resource.name; type = $resource.type; location = $resource.location
                } }
            }
        }
    }
}

function Get-AzureRbacInventory {
    $token = Get-ArmToken
    $headers = @{ Authorization = "Bearer $token" }
    $subs = Invoke-RestMethod -Headers $headers -Uri 'https://management.azure.com/subscriptions?api-version=2022-12-01'
    foreach ($sub in @($subs.value)) {
        $uri = "https://management.azure.com/subscriptions/$($sub.subscriptionId)/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01"
        $page = Invoke-RestMethod -Headers $headers -Uri $uri
        foreach ($row in @($page.value)) {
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
