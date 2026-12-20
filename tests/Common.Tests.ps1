# Copyright 2026 TrailHound contributors
# SPDX-License-Identifier: Apache-2.0

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    . (Join-Path $script:SourceRoot 'Common.ps1')
}

Describe 'Package identity' {
    It 'pins the BloodHound commit recorded in docs/SOURCES.md' {
        $sources = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'docs\SOURCES.md') -Raw
        $sources | Should-MatchString ([regex]::Escape((Get-IdentitySchemaCommit)))
    }

    It 'reports the package version' {
        Get-IdentityPackageVersion | Should-Be '0.1.0'
    }

    It 'hashes a script with lowercase SHA-256 hex' {
        $path = Join-Path $TestDrive 'abc.txt'
        [System.IO.File]::WriteAllBytes($path, [System.Text.Encoding]::ASCII.GetBytes('abc'))
        Get-IdentityScriptHash -Path $path | Should-Be 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
    }
}

Describe 'New-IdentitySqlConnection' {
    It 'imports the SqlServer module when Microsoft.Data.SqlClient is not loaded' -Skip:([bool]('Microsoft.Data.SqlClient.SqlConnection' -as [type])) {
        Mock Import-Module { throw 'SqlServer is not installed.' } -ParameterFilter { $Name -eq 'SqlServer' }
        { New-IdentitySqlConnection -ConnectionString 'Server=sql01' } | Should-Throw -ExceptionMessage 'SqlServer is not installed.'
        Should-Invoke Import-Module -Times 1 -Exactly -ParameterFilter { $Name -eq 'SqlServer' -and $ErrorAction -eq 'Stop' }
    }
}

Describe 'Invoke-IdentitySql' {
    BeforeEach {
        $script:Connection = New-FakeSqlConnection -Result (New-TestDataTable -Rows @(@{ 
                    Collector = 'User'
                    Overdue   = $true 
                }))
        Mock New-IdentitySqlConnection { $script:Connection }
    }

    It 'runs <Statement> as a non-query and returns nothing' -ForEach @(
        @{ Statement = 'INSERT'
            Query    = 'INSERT INTO inventory.Run (RunId) VALUES (@RunId)' 
        }
        @{ Statement = 'UPDATE'
            Query    = 'UPDATE inventory.Run SET Status = N''failed''' 
        }
        @{ Statement = 'MERGE'
            Query    = 'MERGE health.Heartbeat AS target USING (SELECT 1 AS x) AS source ON 1 = 0 WHEN NOT MATCHED THEN INSERT (Collector) VALUES (N''x'')
' 
        }
        @{ Statement = 'DELETE'
            Query    = 'DELETE FROM model.FactEvidence WHERE ScopeId = @Scope' 
        }
        @{ Statement = 'commented INSERT'
            Query    = "/* header */`n-- note`n  INSERT INTO model.FactDrift (ScopeId) VALUES (@Scope)" 
        }
    ) {
        $result = Invoke-IdentitySql -ConnectionString 'Server=sql01' -Query $Query
        $result | Should-BeNull
        $script:Connection.State.NonQuery | Should-Be 1
        $script:Connection.State.Reader | Should-Be 0
    }

    It 'returns a DataTable for <Statement>' -ForEach @(
        @{ Statement = 'SELECT'
            Query    = 'SELECT Collector, Overdue FROM health.Heartbeat' 
        }
        @{ Statement = 'DECLARE'
            Query    = "DECLARE @result int
`nSELECT 0 AS LockResult
" 
        }
    ) {
        $result = Invoke-IdentitySql -ConnectionString 'Server=sql01' -Query $Query
        Should-HaveType -Expected ([System.Data.DataTable]) -Actual $result
        $result.Rows.Count | Should-Be 1
        $result.Rows[0].Collector | Should-Be 'User'
        $result.Rows[0].Overdue | Should-BeTrue
        $script:Connection.State.Reader | Should-Be 1
    }

    It 'binds named parameters and converts null to DBNull' {
        Invoke-IdentitySql -ConnectionString 'Server=sql01' -Query 'INSERT INTO t (a, b) VALUES (@A, @B)' -Parameters @{ '@A' = 'x'
            '@B'                                                                                                              = $null 
        }
        $values = $script:Connection.State.Commands[0].Parameters.Values
        $values['@A'] | Should-Be 'x'
        $values['@B'] | Should-Be ([DBNull]::Value)
        $script:Connection.State.Commands[0].CommandText | Should-Be 'INSERT INTO t (a, b) VALUES (@A, @B)'
    }

    It 'opens the connection string it was given' {
        Invoke-IdentitySql -ConnectionString 'Server=sql02;Database=TrailHound' -Query 'SELECT 1 AS n' | Out-Null
        Should-Invoke New-IdentitySqlConnection -Times 1 -Exactly -ParameterFilter { $ConnectionString -eq 'Server=sql02;Database=TrailHound' }
        $script:Connection.State.Opened | Should-Be 1
    }

    It 'closes the connection after a <Kind> failure' -ForEach @(
        @{ Kind   = 'Reader'
            Query = 'SELECT 1 AS n' 
        }
        @{ Kind   = 'NonQuery'
            Query = 'DELETE FROM t' 
        }
    ) {
        $script:Connection.State.ThrowOn = $Kind
        { Invoke-IdentitySql -ConnectionString 'Server=sql01' -Query $Query } | Should-Throw
        $script:Connection.State.Closed | Should-Be 1
    }
}

Describe 'New-IdentityConnectionString' {
    It 'builds an encrypted integrated-authentication connection string' {
        New-IdentityConnectionString -SqlServer 'sql01' | Should-Be 'Server=sql01;Database=TrailHound;Integrated Security=true;Encrypt=true'
    }

    It 'quotes a database name that contains a separator' {
        New-IdentityConnectionString -SqlServer 'sql01\inst' -Database 'Trail;Hound' | Should-Be 'Server=sql01\inst;Database="Trail;Hound";Integrated Security=true;Encrypt=true'
    }
}

Describe 'Lock-IdentityCollector' {
    It 'holds the connection open when sp_getapplock returns <Code>' -ForEach @(
        @{ Code = 0 }
        @{ Code = 1 }
    ) {
        $connection = New-FakeSqlConnection -Result (New-TestDataTable -Rows @(@{ LockResult = [int]$Code }))
        Mock New-IdentitySqlConnection { $connection }
        $lock = Lock-IdentityCollector -ConnectionString 'Server=sql01' -Collector 'User'
        [object]::ReferenceEquals($lock, $connection) | Should-BeTrue
        $connection.State.Opened | Should-Be 1
        $connection.State.Closed | Should-Be 0
    }

    It 'closes the connection and returns nothing when sp_getapplock returns <Code>' -ForEach @(
        @{ Code = -1 }
        @{ Code = -3 }
        @{ Code = -999 }
    ) {
        $connection = New-FakeSqlConnection -Result (New-TestDataTable -Rows @(@{ LockResult = [int]$Code }))
        Mock New-IdentitySqlConnection { $connection }
        Lock-IdentityCollector -ConnectionString 'Server=sql01' -Collector 'User' | Should-BeNull
        $connection.State.Closed | Should-Be 1
    }

    It 'closes the connection when the lock query fails' {
        $connection = New-FakeSqlConnection -ThrowOn Reader
        Mock New-IdentitySqlConnection { $connection }
        { Lock-IdentityCollector -ConnectionString 'Server=sql01' -Collector 'User' } | Should-Throw -ExceptionMessage '*reader failed*'
        $connection.State.Closed | Should-Be 1
    }

    It 'requests an exclusive session lock with no wait, namespaced by collector' {
        $connection = New-FakeSqlConnection -Result (New-TestDataTable -Rows @(@{ LockResult = 0 }))
        Mock New-IdentitySqlConnection { $connection }
        Lock-IdentityCollector -ConnectionString 'Server=sql01' -Collector 'Membership' | Out-Null
        $command = $connection.State.Commands[0]
        $command.Parameters.Values['@Collector'] | Should-Be 'identity:Membership'
        $command.CommandText | Should-MatchString "@LockMode = 'Exclusive'"
        $command.CommandText | Should-MatchString "@LockOwner = 'Session'"
        $command.CommandText | Should-MatchString '@LockTimeout = 0'
    }
}

Describe 'Unlock-IdentityCollector' {
    It 'releases the session lock on the locking connection and closes it' {
        $connection = New-FakeSqlConnection -Result (New-TestDataTable -Rows @(@{ ReleaseResult = 0 }))
        Unlock-IdentityCollector -Connection $connection -Collector 'Membership'
        $command = $connection.State.Commands[0]
        $command.CommandText | Should-MatchString 'sp_releaseapplock @Resource = @Collector, @LockOwner = ''Session'''
        $command.Parameters.Values['@Collector'] | Should-Be 'identity:Membership'
        $connection.State.Closed | Should-Be 1
    }

    It 'closes the connection even when the release fails' {
        $connection = New-FakeSqlConnection -ThrowOn Reader
        { Unlock-IdentityCollector -Connection $connection -Collector 'User' } | Should-Throw -ExceptionMessage '*reader failed*'
        $connection.State.Closed | Should-Be 1
    }
}

Describe 'Start-IdentityRun' {
    BeforeEach { Mock Invoke-IdentitySql { } }

    It 'inserts a running row stamped with the schema commit and package version' {
        $runId = Start-IdentityRun -ConnectionString 'Server=sql01' -ScopeId 'contoso.local' -Collector 'User'
        Should-HaveType -Expected ([guid]) -Actual $runId
        Should-Invoke Invoke-IdentitySql -Times 1 -Exactly -ParameterFilter {
            $Query -match "N'running'" -and
            $Parameters['@RunId'] -eq $runId -and
            $Parameters['@ScopeId'] -eq 'contoso.local' -and
            $Parameters['@Collector'] -eq 'User' -and
            $Parameters['@SchemaCommit'] -eq '4d788d206fd1ad14ed463f5723c83bf69d728796' -and
            $Parameters['@PackageVersion'] -eq '0.1.0' -and
            $null -eq $Parameters['@ScriptHash']
        }
    }

    It 'records the hash of an existing script' {
        $path = Join-Path $TestDrive 'abc.ps1'
        [System.IO.File]::WriteAllBytes($path, [System.Text.Encoding]::ASCII.GetBytes('abc'))
        Start-IdentityRun -ConnectionString 'Server=sql01' -ScopeId 'contoso.local' -Collector 'User' -ScriptPath $path | Out-Null
        Should-Invoke Invoke-IdentitySql -Times 1 -Exactly -ParameterFilter {
            $Parameters['@ScriptHash'] -eq 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
        }
    }
}

Describe 'Complete-IdentityRun' {
    BeforeEach { Mock Invoke-IdentitySql { } }

    It 'marks exit code <ExitCode> as <Status> and updates the heartbeat' -ForEach @(
        @{ ExitCode = 0
            Status  = 'succeeded' 
        }
        @{ ExitCode = 1
            Status  = 'failed' 
        }
    ) {
        $runId = [guid]::NewGuid()
        Complete-IdentityRun -ConnectionString 'Server=sql01' -RunId $runId -ExitCode $ExitCode -ObjectCount 7 -ErrorMessage 'detail'
        Should-Invoke Invoke-IdentitySql -Times 1 -Exactly -ParameterFilter {
            $Query -match 'UPDATE inventory\.Run' -and
            $Query -match 'MERGE health\.Heartbeat' -and
            $Parameters['@Status'] -eq $Status -and
            $Parameters['@RunId'] -eq $runId -and
            $Parameters['@ObjectCount'] -eq 7 -and
            $Parameters['@ErrorMessage'] -eq 'detail'
        }
    }
}

Describe 'Write-IdentityDocument' {
    It 'stores the properties as compressed JSON with the schema commit' {
        Mock Invoke-IdentitySql { }
        $runId = [guid]::NewGuid()
        Write-IdentityDocument -ConnectionString 'Server=sql01' -RunId $runId -Source 'adds' -Kind 'User' -ObjectId 'S-1-5-21-1-2-3-1105' -ScopeId 'contoso.local' -Properties @{ samaccountname = 'alice'
            enabled                                                                                                                                                                              = $true 
        }
        Should-Invoke Invoke-IdentitySql -Times 1 -Exactly -ParameterFilter {
            $json = $Parameters['@Properties'] | ConvertFrom-Json
            $Query -match 'INSERT INTO inventory\.Document' -and
            $Parameters['@Properties'] -notmatch '\s' -and
            $json.samaccountname -eq 'alice' -and $json.enabled -eq $true -and
            $Parameters['@Kind'] -eq 'User' -and $Parameters['@Source'] -eq 'adds' -and
            $Parameters['@SchemaCommit'] -eq '4d788d206fd1ad14ed463f5723c83bf69d728796'
        }
    }
}

Describe 'Publish-IdentitySnapshot' {
    It 'merges the current snapshot pointer for one scope and kind' {
        Mock Invoke-IdentitySql { }
        $runId = [guid]::NewGuid()
        Publish-IdentitySnapshot -ConnectionString 'Server=sql01' -RunId $runId -ScopeId 'contoso.local' -Kind 'Group'
        Should-Invoke Invoke-IdentitySql -Times 1 -Exactly -ParameterFilter {
            $Query -match 'MERGE inventory\.CurrentSnapshot' -and
            $Parameters['@ScopeId'] -eq 'contoso.local' -and $Parameters['@Kind'] -eq 'Group' -and $Parameters['@RunId'] -eq $runId
        }
    }
}

Describe 'ConvertTo-UtcTimestamp' {
    It 'formats <Label> as round-trip UTC under a de-DE culture' -ForEach @(
        @{ Label = 'a DateTime from ConvertFrom-Json'; Value = ('{"d":"2026-03-04T05:06:07Z"}' | ConvertFrom-Json).d; Expected = '2026-03-04T05:06:07.0000000Z' }
        @{ Label = 'an offset string'; Value = '2026-03-04T07:06:07+02:00'; Expected = '2026-03-04T05:06:07.0000000Z' }
    ) {
        $culture = [cultureinfo]::CurrentCulture
        try {
            [cultureinfo]::CurrentCulture = 'de-DE'
            ConvertTo-UtcTimestamp $Value | Should-Be $Expected
        }
        finally {
            [cultureinfo]::CurrentCulture = $culture
        }
    }

    It 'returns nothing for <Label>' -ForEach @(
        @{ Label = 'null'; Value = $null }
        @{ Label = 'an empty string'; Value = '' }
    ) {
        ConvertTo-UtcTimestamp $Value | Should-BeNull
    }
}

Describe 'Resolve-LdapServer' {
    It 'returns the requested server unchanged' {
        Resolve-LdapServer -Server 'dc01.contoso.local' | Should-Be 'dc01.contoso.local'
    }
}

Describe 'New-LdapDirectoryEntry' {
    BeforeEach { Mock Resolve-LdapServer { if ($Server) { $Server } else { 'dc02.contoso.local' } } }

    It 'binds <Path> over LDAPS without contacting the server' -ForEach @(
        @{ Server = 'dc01.contoso.local'; DistinguishedName = 'DC=contoso,DC=local'; Path = 'LDAP://dc01.contoso.local:636/DC=contoso,DC=local' }
        @{ Server = 'dc01.contoso.local'; DistinguishedName = 'RootDSE'; Path = 'LDAP://dc01.contoso.local:636/RootDSE' }
        @{ Server = 'dc01.contoso.local'; DistinguishedName = ''; Path = 'LDAP://dc01.contoso.local:636' }
        @{ Server = ''; DistinguishedName = 'DC=contoso,DC=local'; Path = 'LDAP://dc02.contoso.local:636/DC=contoso,DC=local' }
        @{ Server = ''; DistinguishedName = 'RootDSE'; Path = 'LDAP://dc02.contoso.local:636/RootDSE' }
    ) {
        $entry = New-LdapDirectoryEntry -Server $Server -DistinguishedName $DistinguishedName
        $entry.psbase.Path | Should-Be $Path
        $entry.psbase.AuthenticationType | Should-Be ([System.DirectoryServices.AuthenticationTypes]'Secure, SecureSocketsLayer')
    }

    It 'binds as the calling identity rather than with empty credentials' {
        $entry = New-LdapDirectoryEntry -Server 'dc01.contoso.local' -DistinguishedName 'RootDSE'
        [System.DirectoryServices.DirectoryEntry].GetField('_userNameIsNull', 'NonPublic, Instance').GetValue($entry.PSObject.BaseObject) | Should-BeTrue
        [System.DirectoryServices.DirectoryEntry].GetField('_passwordIsNull', 'NonPublic, Instance').GetValue($entry.PSObject.BaseObject) | Should-BeTrue
    }
}

Describe 'Get-LdapSearcher' {
    It 'searches from an LDAPS entry for <SearchBase> on <Server>' -ForEach @(
        @{ Server = 'dc01.contoso.local'; SearchBase = 'DC=contoso,DC=local' }
        @{ Server = ''; SearchBase = '' }
    ) {
        Mock New-LdapDirectoryEntry { [System.DirectoryServices.DirectoryEntry]::new('LDAP://dc01.contoso.local:636/DC=contoso,DC=local') }
        $searcher = Get-LdapSearcher -Filter '(objectClass=user)' -SearchBase $SearchBase -Server $Server
        Should-Invoke New-LdapDirectoryEntry -Times 1 -Exactly -ParameterFilter { $DistinguishedName -eq $SearchBase }
        $searcher.SearchRoot.psbase.Path | Should-Be 'LDAP://dc01.contoso.local:636/DC=contoso,DC=local'
        $searcher.Filter | Should-Be '(objectClass=user)'
        $searcher.PageSize | Should-Be 500
        $searcher.SearchScope | Should-Be ([System.DirectoryServices.SearchScope]::Subtree)
    }

    It 'applies a base search scope' {
        Mock New-LdapDirectoryEntry { [System.DirectoryServices.DirectoryEntry]::new('LDAP://dc01.contoso.local:636/CN=Group,DC=contoso,DC=local') }
        (Get-LdapSearcher -Filter '(objectClass=*)' -SearchBase 'CN=Group,DC=contoso,DC=local' -Server 'dc01' -SearchScope Base).SearchScope | Should-Be ([System.DirectoryServices.SearchScope]::Base)
    }
}

Describe 'Get-RootDseAttribute' {
    It 'reads RootDSE from the requested server over LDAPS' {
        $root = [pscustomobject]@{ Properties = @{ defaultNamingContext = [pscustomobject]@{ Value = 'DC=fabrikam,DC=local' } } }
        Mock New-LdapDirectoryEntry { $root }
        Get-RootDseAttribute defaultNamingContext -Server 'dc01.fabrikam.local' | Should-Be 'DC=fabrikam,DC=local'
        Should-Invoke New-LdapDirectoryEntry -Times 1 -Exactly -ParameterFilter { $Server -eq 'dc01.fabrikam.local' -and $DistinguishedName -eq 'RootDSE' }
    }
}

Describe 'Invoke-LdapSearch' {
    BeforeEach {
        $script:Searcher = [pscustomobject]@{
            PropertiesToLoad = [System.Collections.Specialized.StringCollection]::new()
            SecurityMasks    = $null
            Mode             = $null
        }
        $script:Searcher | Add-Member -MemberType ScriptMethod -Name FindAll -Value { $this.Mode = 'All'
            'all-results' }
        $script:Searcher | Add-Member -MemberType ScriptMethod -Name FindOne -Value { $this.Mode = 'One'
            'one-result' }
        Mock Get-LdapSearcher { $script:Searcher }
    }

    It 'forwards the search definition to the searcher wrapper' {
        Invoke-LdapSearch -Filter '(objectClass=group)' -SearchBase 'DC=contoso,DC=local' -Server 'dc01' -SearchScope Base -PropertiesToLoad objectSid | Should-Be 'all-results'
        Should-Invoke Get-LdapSearcher -Times 1 -Exactly -ParameterFilter {
            $Filter -eq '(objectClass=group)' -and $SearchBase -eq 'DC=contoso,DC=local' -and $Server -eq 'dc01' -and $SearchScope -eq 'Base'
        }
        $script:Searcher.SecurityMasks | Should-Be 'None'
    }

    It 'loads the requested attributes and security mask' {
        Invoke-LdapSearch -Filter '(objectClass=*)' -PropertiesToLoad ntSecurityDescriptor, objectSid -SecurityMasks Dacl | Out-Null
        Should-BeCollection -Expected @('ntSecurityDescriptor', 'objectSid') -Actual @($script:Searcher.PropertiesToLoad)
        $script:Searcher.SecurityMasks | Should-Be 'Dacl'
    }

    It 'uses FindOne for -First' {
        Invoke-LdapSearch -Filter '(objectClass=domainDNS)' -PropertiesToLoad minPwdLength -First | Should-Be 'one-result'
        $script:Searcher.Mode | Should-Be 'One'
    }

    It 'refuses an empty attribute list, which would load every readable attribute' -ForEach @(
        @{ Properties = @() }
        @{ Properties = $null }
    ) {
        { Invoke-LdapSearch -Filter '(objectClass=*)' -PropertiesToLoad $Properties } | Should-Throw -ExceptionMessage '*PropertiesToLoad*'
        Should-Invoke Get-LdapSearcher -Times 0 -Exactly
    }

    It 'passes security mask text <Mask> that the real DirectorySearcher accepts' -ForEach @(
        @{ Mask      = 'None'
            Expected = [System.DirectoryServices.SecurityMasks]::None 
        }
        @{ Mask      = 'Owner, Dacl'
            Expected = [System.DirectoryServices.SecurityMasks]'Owner, Dacl' 
        }
    ) {
        $real = [System.DirectoryServices.DirectorySearcher]::new()
        $real.SecurityMasks = $Mask
        $real.SecurityMasks | Should-Be $Expected
    }
}

Describe 'Get-LdapProperty' {
    BeforeAll {
        $script:SidBytes = ConvertTo-SidBytes 'S-1-5-21-1111111111-2222222222-3333333333-1105'
        $script:Result = New-LdapSearchResult @{
            sAMAccountName       = 'alice'
            objectSid            = $script:SidBytes
            servicePrincipalName = @('HTTP/web01.contoso.local', 'HTTP/web01')
            userAccountControl   = 512
        }
    }

    It 'returns no value for an attribute the result does not carry' {
        @(Get-LdapProperty $script:Result 'operatingSystem').Count | Should-Be 0
    }

    It 'matches attribute names case-insensitively, as ResultPropertyCollection does' {
        Get-LdapProperty $script:Result 'SAMACCOUNTNAME' | Should-Be 'alice'
    }

    It 'returns a single octet-string value as an intact byte array' {
        $value = Get-LdapProperty $script:Result 'objectSid'
        Should-HaveType -Expected ([byte[]]) -Actual $value
        ([System.Security.Principal.SecurityIdentifier]::new($value, 0)).Value | Should-Be 'S-1-5-21-1111111111-2222222222-3333333333-1105'
    }

    It 'returns every value of a multi-valued attribute' {
        Should-BeCollection -Expected @('HTTP/web01.contoso.local', 'HTTP/web01') -Actual @(Get-LdapProperty $script:Result 'servicePrincipalName')
    }

    It 'returns ADSTYPE_INTEGER values as Int32' {
        Should-HaveType -Expected ([int]) -Actual (Get-LdapProperty $script:Result 'userAccountControl')
    }
}

Describe 'ConvertFrom-LdapSid' {
    It 'converts one String(Sid) value to SDDL form' {
        ConvertFrom-LdapSid (ConvertTo-SidBytes 'S-1-5-32-544') | Should-Be 'S-1-5-32-544'
    }

    It 'converts every value of a multi-valued String(Sid) attribute' {
        $result = New-LdapSearchResult @{ sIDHistory = @((ConvertTo-SidBytes 'S-1-5-21-4-5-6-1105'), (ConvertTo-SidBytes 'S-1-5-21-7-8-9-1106')) }
        Should-BeCollection -Expected @('S-1-5-21-4-5-6-1105', 'S-1-5-21-7-8-9-1106') -Actual @(ConvertFrom-LdapSid (Get-LdapProperty $result 'sIDHistory'))
    }

    It 'returns no value for a missing attribute' {
        @(ConvertFrom-LdapSid $null).Count | Should-Be 0
    }
}

Describe 'ConvertTo-FileTimeUtc' {
    It 'returns null for <Case>' -ForEach @(
        @{ Case   = 'a missing value'
            Value = $null 
        }
        @{ Case   = 'zero'
            Value = [long]0 
        }
        @{ Case   = 'a value past DateTime.MaxValue'
            Value = [long]::MaxValue 
        }
    ) {
        ConvertTo-FileTimeUtc $Value | Should-BeNull
    }

    It 'converts a FILETIME large integer to round-trip UTC text' {
        ConvertTo-FileTimeUtc ([long]116444736000000000) | Should-Be '1970-01-01T00:00:00.0000000Z'
    }
}

Describe 'Get-OptionalProperty' {
    It 'returns a property that exists' {
        Get-OptionalProperty ([pscustomobject]@{ a = 'x' }) 'a' | Should-Be 'x'
    }

    It 'returns no value for a property that is absent, without a strict-mode error' {
        Set-StrictMode -Version 3.0
        @(Get-OptionalProperty ([pscustomobject]@{ a = 'x' }) 'b').Count | Should-Be 0
    }

    It 'returns no value for a null object' {
        @(Get-OptionalProperty $null 'a').Count | Should-Be 0
    }

    It 'returns a property whose value is null' {
        $value = Get-OptionalProperty ([pscustomobject]@{ a = $null }) 'a'
        $value | Should-BeNull
    }

    It 'enumerates a collection value' {
        Should-BeCollection -Expected @(1, 2) -Actual @(Get-OptionalProperty ([pscustomobject]@{ a = @(1, 2) }) 'a')
    }
}

Describe 'Client credential tokens' {
    BeforeAll {
        $script:TokenResponse = Read-JsonFixture 'graph/token-client-credentials.json'
        $request = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
            'CN=trailhound-test', [System.Security.Cryptography.RSA]::Create(2048),
            [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $script:Certificate = $request.CreateSelfSigned([DateTimeOffset]::UtcNow.AddMinutes(-5), [DateTimeOffset]::UtcNow.AddHours(1))
    }

    AfterAll {
        $script:Certificate.Dispose()
    }

    BeforeEach {
        $script:SavedEnvironment = @{}
        foreach ($name in 'ENTRA_TENANT_ID', 'ENTRA_CLIENT_ID', 'ENTRA_CERT_THUMBPRINT', 'ENTRA_CLIENT_SECRET') {
            $script:SavedEnvironment[$name] = [Environment]::GetEnvironmentVariable($name)
        }
        $env:ENTRA_TENANT_ID = '11111111-2222-3333-4444-555555555555'
        $env:ENTRA_CLIENT_ID = '66666666-7777-8888-9999-000000000000'
        $env:ENTRA_CERT_THUMBPRINT = $script:Certificate.Thumbprint
        $env:ENTRA_CLIENT_SECRET = 'must-not-be-sent'
        Mock Get-EntraClientCertificate { $script:Certificate }
        Mock Invoke-RestMethod { $script:TokenResponse }
    }

    AfterEach {
        foreach ($name in $script:SavedEnvironment.Keys) {
            [Environment]::SetEnvironmentVariable($name, $script:SavedEnvironment[$name])
        }
    }

    It '<Function> posts a client credentials grant for <Scope>' -ForEach @(
        @{ Function = 'Get-EntraToken'
            Scope   = 'https://graph.microsoft.com/.default' 
        }
        @{ Function = 'Get-ArmToken'
            Scope   = 'https://management.azure.com/.default' 
        }
    ) {
        & $Function | Should-Be $script:TokenResponse.access_token
        Should-Invoke Invoke-RestMethod -Times 1 -Exactly -ParameterFilter {
            $Method -eq 'Post' -and
            $Uri -eq 'https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/oauth2/v2.0/token' -and
            $Body.grant_type -eq 'client_credentials' -and
            $Body.scope -eq $Scope -and
            $Body.client_id -eq '66666666-7777-8888-9999-000000000000' -and
            $Body.client_assertion_type -eq 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer' -and
            $Body.client_assertion.Split('.').Count -eq 3 -and
            -not $Body.ContainsKey('client_secret')
        }
        Should-Invoke Get-EntraClientCertificate -Times 1 -Exactly -ParameterFilter { $Thumbprint -eq $script:Certificate.Thumbprint }
    }

    It '<Function> refuses to run without <Missing>' -ForEach @(
        @{ Function = 'Get-EntraToken'; Missing = 'ENTRA_TENANT_ID' }
        @{ Function = 'Get-EntraToken'; Missing = 'ENTRA_CLIENT_ID' }
        @{ Function = 'Get-EntraToken'; Missing = 'ENTRA_CERT_THUMBPRINT' }
        @{ Function = 'Get-ArmToken'; Missing = 'ENTRA_CERT_THUMBPRINT' }
    ) {
        [Environment]::SetEnvironmentVariable($Missing, $null)
        { & $Function } | Should-Throw -ExceptionMessage 'ENTRA_TENANT_ID, ENTRA_CLIENT_ID, and ENTRA_CERT_THUMBPRINT are required.'
        Should-Invoke Invoke-RestMethod -Times 0
    }

    It 'signs a PS256 client assertion with the documented header and claims' {
        $before = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
        $assertion = New-EntraClientAssertion -TenantId $env:ENTRA_TENANT_ID -ClientId $env:ENTRA_CLIENT_ID -Certificate $script:Certificate
        $parts = $assertion.Split('.')
        $decode = { param($Text) $padded = $Text.Replace('-', '+').Replace('_', '/'); $padded += '=' * ((4 - $padded.Length % 4) % 4); [Convert]::FromBase64String($padded) }
        $header = [Text.Encoding]::UTF8.GetString((& $decode $parts[0])) | ConvertFrom-Json
        $claims = [Text.Encoding]::UTF8.GetString((& $decode $parts[1])) | ConvertFrom-Json
        $header.alg | Should-Be 'PS256'
        $header.typ | Should-Be 'JWT'
        $header.'x5t#S256' | Should-Be (ConvertTo-Base64Url ([System.Security.Cryptography.SHA256]::HashData($script:Certificate.RawData)))
        $claims.aud | Should-Be 'https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/oauth2/v2.0/token'
        $claims.iss | Should-Be '66666666-7777-8888-9999-000000000000'
        $claims.sub | Should-Be '66666666-7777-8888-9999-000000000000'
        [guid]::Parse($claims.jti) | Should-NotBeNull
        $claims.nbf | Should-BeGreaterThanOrEqual $before
        ($claims.exp - $claims.nbf) | Should-Be 300
        $publicKey = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($script:Certificate)
        $publicKey.VerifyData([Text.Encoding]::ASCII.GetBytes("$($parts[0]).$($parts[1])"), (& $decode $parts[2]),
            [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pss) | Should-BeTrue
    }

    It 'gives each assertion a fresh jti' {
        $first = New-EntraClientAssertion -TenantId 't' -ClientId 'c' -Certificate $script:Certificate
        $second = New-EntraClientAssertion -TenantId 't' -ClientId 'c' -Certificate $script:Certificate
        $first.Split('.')[1] | Should-NotBe $second.Split('.')[1]
    }

    It 'refuses a certificate without a private key' {
        $publicOnly = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($script:Certificate.RawData)
        { New-EntraClientAssertion -TenantId 't' -ClientId 'c' -Certificate $publicOnly } | Should-Throw -ExceptionMessage '*has no RSA private key*'
    }
}

Describe 'Get-EntraClientCertificate' {
    It 'refuses a thumbprint that is not in the LocalMachine personal store' {
        { Get-EntraClientCertificate -Thumbprint ('0' * 40) } | Should-Throw -ExceptionMessage "Certificate $('0' * 40) is not in Cert:\LocalMachine\My."
    }
}

Describe 'Invoke-GraphGet' {
    BeforeAll {
        $script:FirstPage = Read-JsonFixture 'graph/paging-first-page.json'
        $script:LastPage = Read-JsonFixture 'graph/applications-list.json'
    }

    It 'follows @odata.nextLink until a page has none' {
        Mock Invoke-RestMethod { $script:LastPage } -ParameterFilter { $Uri -eq $script:FirstPage.'@odata.nextLink' }
        Mock Invoke-RestMethod { $script:FirstPage } -ParameterFilter { $Uri -eq 'https://graph.microsoft.com/v1.0/applications' }
        $items = @(Invoke-GraphGet -Token 'token-value' -Uri 'https://graph.microsoft.com/v1.0/applications')
        $items.Count | Should-Be 2
        $items[0].id | Should-Be '000101ef-c7d0-47a0-83bd-d234347da0f3'
        $items[1].displayName | Should-Be 'My app'
        Should-Invoke Invoke-RestMethod -Times 2 -Exactly -ParameterFilter { $Headers.Authorization -eq 'Bearer token-value' }
    }

    It 'returns nothing for an empty collection' {
        Mock Invoke-RestMethod { '{"@odata.context":"https://graph.microsoft.com/v1.0/$metadata#groups","value":[]}' | ConvertFrom-Json }
        @(Invoke-GraphGet -Token 't' -Uri 'https://graph.microsoft.com/v1.0/groups').Count | Should-Be 0
    }

    It 'returns a single entity response as one item' {
        $entity = Read-JsonFixture 'graph/serviceprincipal-get-approles.json'
        Mock Invoke-RestMethod { $entity }
        $items = @(Invoke-GraphGet -Token 't' -Uri 'https://graph.microsoft.com/v1.0/servicePrincipals/x')
        $items.Count | Should-Be 1
        $items[0].appId | Should-Be '00000003-0000-0000-c000-000000000000'
    }

    It 'refuses a <Link> next link without sending the token again' -ForEach @(
        @{ Link = 'https://attacker.example/v1.0/applications?$skiptoken=x' }
        @{ Link = 'http://graph.microsoft.com/v1.0/applications?$skiptoken=x' }
        @{ Link = '/v1.0/applications?$skiptoken=x' }
    ) {
        Mock Invoke-RestMethod { [pscustomobject]@{ value = @([pscustomobject]@{ id = 'a' }); '@odata.nextLink' = $Link } }
        { Invoke-GraphGet -Token 't' -Uri 'https://graph.microsoft.com/v1.0/applications' } | Should-Throw -ExceptionMessage '*Refusing to follow next link*'
        Should-Invoke Invoke-RestMethod -Times 1 -Exactly
    }
}

Describe 'Invoke-ArmGet' {
    It 'follows nextLink until a page omits it' {
        $first = Read-JsonFixture 'arm/subscriptions-list.json'
        Mock Invoke-RestMethod { New-ODataPage } -ParameterFilter { $Uri.OriginalString -eq $first.nextLink }
        Mock Invoke-RestMethod { $first } -ParameterFilter { $Uri.OriginalString -eq 'https://management.azure.com/subscriptions?api-version=2022-12-01' }
        $items = @(Invoke-ArmGet -Token 'arm-token' -Uri 'https://management.azure.com/subscriptions?api-version=2022-12-01')
        $items.Count | Should-Be 2
        $items[1].subscriptionId | Should-Be '72ac930a-f34e-42d8-b06d-dc2a9e12ed71'
        Should-Invoke Invoke-RestMethod -Times 2 -Exactly -ParameterFilter { $Headers.Authorization -eq 'Bearer arm-token' }
    }

    It 'stops at a null @nextLink, as management groups return it' {
        $groups = Read-JsonFixture 'arm/management-groups-list.json'
        Mock Invoke-RestMethod { $groups }
        @(Invoke-ArmGet -Token 't' -Uri 'https://management.azure.com/providers/Microsoft.Management/managementGroups?api-version=2021-04-01').Count | Should-Be 2
        Should-Invoke Invoke-RestMethod -Times 1 -Exactly
    }

    It 'follows a non-null @nextLink' {
        Mock Invoke-RestMethod { New-ODataPage -Value @([pscustomobject]@{ id = 'b' }) } -ParameterFilter { $Uri.OriginalString -eq 'https://management.azure.com/next' }
        Mock Invoke-RestMethod { New-ODataPage -Value @([pscustomobject]@{ id = 'a' }) -NextLinkName '@nextLink' -NextLink 'https://management.azure.com/next' } -ParameterFilter { $Uri.OriginalString -eq 'https://management.azure.com/first' }
        Should-BeCollection -Expected @('a', 'b') -Actual @((Invoke-ArmGet -Token 't' -Uri 'https://management.azure.com/first').id)
    }

    It 'refuses a <Link> next link without sending the token again' -ForEach @(
        @{ Link = 'https://attacker.example/subscriptions' }
        @{ Link = 'http://management.azure.com/subscriptions' }
        @{ Link = 'https://management.azure.com.attacker.example/subscriptions' }
        @{ Link = 'https://management.azure.com:8443/subscriptions' }
    ) {
        Mock Invoke-RestMethod { New-ODataPage -Value @([pscustomobject]@{ id = 'a' }) -NextLinkName 'nextLink' -NextLink $Link }
        { @(Invoke-ArmGet -Token 't' -Uri 'https://management.azure.com/first') } | Should-Throw -ExceptionMessage '*Refusing to follow next link*'
        Should-Invoke Invoke-RestMethod -Times 1 -Exactly
    }
}

Describe 'ConvertTo-IdentityHealthHtml' {
    It 'renders one encoded row per collector' {
        $rows = (New-TestDataTable -Rows @(
                [ordered]@{ Collector = 'User'
                    CronHint          = 'daily 02:00'
                    LastSuccess       = [datetime]'2026-12-19T02:00:00'
                    LastFailure       = $null
                    LastObjectCount   = 1842
                    LastExitCode      = 0
                    Overdue           = $false
                    Detail            = '<script>alert(1)</script>' 
                }
            )).Rows
        $html = ConvertTo-IdentityHealthHtml -Rows @($rows)
        $html | Should-MatchString '<td>User</td><td>daily 02:00</td>'
        $html | Should-MatchString '<td>1842</td><td>0</td><td>False</td></tr>'
        $html | Should-NotMatchString 'alert|Detail'
    }

    It 'HTML-encodes cell values' {
        $rows = (New-TestDataTable -Rows @([ordered]@{ Collector = '<script>alert(1)</script>'; CronHint = 'daily'; LastSuccess = $null; LastFailure = $null; LastObjectCount = $null; LastExitCode = $null; Overdue = $false })).Rows
        $html = ConvertTo-IdentityHealthHtml -Rows @($rows)
        $html | Should-MatchString '&lt;script&gt;alert\(1\)&lt;/script&gt;'
        $html | Should-NotMatchString '<script>'
    }

    It 'renders a null column as an empty cell' {
        $rows = (New-TestDataTable -Rows @(
                [ordered]@{ Collector = 'Laps'
                    CronHint          = 'daily 03:40'
                    LastSuccess       = $null
                    LastFailure       = $null
                    LastObjectCount   = $null
                    LastExitCode      = $null
                    Overdue           = $true
                }
            )).Rows
        ConvertTo-IdentityHealthHtml -Rows @($rows) | Should-MatchString '<td>Laps</td><td>daily 03:40</td><td></td><td></td><td></td><td></td><td>True</td></tr>'
    }

    It 'renders an empty table without rows' {
        ConvertTo-IdentityHealthHtml | Should-MatchString '</tr></table>'
    }
}
