# Copyright 2026 TrailHound contributors
# SPDX-License-Identifier: Apache-2.0

Set-StrictMode -Version 3.0

$script:SchemaCommit = '4d788d206fd1ad14ed463f5723c83bf69d728796'
$script:PackageVersion = '0.1.0'

function Get-IdentitySchemaCommit {
    $script:SchemaCommit
}

function Get-IdentityPackageVersion {
    $script:PackageVersion
}

function Get-IdentityScriptHash {
    param([Parameter(Mandatory)][string]$Path)
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    $hash = [System.Security.Cryptography.SHA256]::HashData($bytes)
    [System.Convert]::ToHexString($hash).ToLowerInvariant()
}

function New-IdentitySqlConnection {
    param([Parameter(Mandatory)][string]$ConnectionString)
    if (-not ('Microsoft.Data.SqlClient.SqlConnection' -as [type])) {
        Import-Module SqlServer -ErrorAction Stop
    }
    [Microsoft.Data.SqlClient.SqlConnection]::new($ConnectionString)
}

function New-IdentityConnectionString {
    param([Parameter(Mandatory)][string]$SqlServer, [string]$Database = 'TrailHound')
    $builder = [System.Data.Common.DbConnectionStringBuilder]::new()
    $builder['Server'] = $SqlServer
    $builder['Database'] = $Database
    $builder['Integrated Security'] = 'true'
    $builder['Encrypt'] = 'true'
    $builder.ConnectionString
}

function Invoke-IdentitySqlCommand {
    param(
        [Parameter(Mandatory)]$Connection,
        [Parameter(Mandatory)][string]$Query,
        [hashtable]$Parameters = @{}
    )
    $command = $Connection.CreateCommand()
    $command.CommandText = $Query
    foreach ($key in $Parameters.Keys) {
        $value = $Parameters[$key]
        if ($null -eq $value) { $value = [DBNull]::Value }
        $null = $command.Parameters.AddWithValue($key, $value)
    }
    $first = ($Query -replace '(?s)/\*.*?\*/', '' -replace '(?m)^\s*--.*$', '').TrimStart()
    if ($first -match '^(INSERT|UPDATE|MERGE|DELETE)\b') {
        $null = $command.ExecuteNonQuery()
        return $null
    }
    $table = [System.Data.DataTable]::new()
    $reader = $command.ExecuteReader()
    $table.Load($reader)
    $reader.Close()
    , $table
}

function Invoke-IdentitySql {
    param(
        [Parameter(Mandatory)][string]$ConnectionString,
        [Parameter(Mandatory)][string]$Query,
        [hashtable]$Parameters = @{}
    )
    $connection = New-IdentitySqlConnection -ConnectionString $ConnectionString
    $connection.Open()
    try {
        Invoke-IdentitySqlCommand -Connection $connection -Query $Query -Parameters $Parameters
    }
    finally {
        $connection.Close()
    }
}

function Lock-IdentityCollector {
    param(
        [Parameter(Mandatory)][string]$ConnectionString,
        [Parameter(Mandatory)][string]$Collector
    )
    $query = @"
DECLARE @result int;
EXEC @result = sp_getapplock @Resource = @Collector, @LockMode = 'Exclusive', @LockOwner = 'Session', @LockTimeout = 0;
SELECT @result AS LockResult;
"@
    $connection = New-IdentitySqlConnection -ConnectionString $ConnectionString
    $connection.Open()
    try {
        $table = Invoke-IdentitySqlCommand -Connection $connection -Query $query -Parameters @{ '@Collector' = "identity:$Collector" }
    }
    catch {
        $connection.Close()
        throw
    }
    if ([int]$table.Rows[0].LockResult -ge 0) { return $connection }
    $connection.Close()
}

function Unlock-IdentityCollector {
    param(
        [Parameter(Mandatory)]$Connection,
        [Parameter(Mandatory)][string]$Collector
    )
    $query = @"
DECLARE @result int;
EXEC @result = sp_releaseapplock @Resource = @Collector, @LockOwner = 'Session';
SELECT @result AS ReleaseResult;
"@
    try {
        Invoke-IdentitySqlCommand -Connection $Connection -Query $query -Parameters @{ '@Collector' = "identity:$Collector" } | Out-Null
    }
    finally {
        $Connection.Close()
    }
}

function Start-IdentityRun {
    param(
        [Parameter(Mandatory)][string]$ConnectionString,
        [Parameter(Mandatory)][string]$ScopeId,
        [Parameter(Mandatory)][string]$Collector,
        [string]$ScriptPath
    )
    $runId = [guid]::NewGuid()
    $hash = if ($ScriptPath -and (Test-Path $ScriptPath)) { Get-IdentityScriptHash -Path $ScriptPath } else { $null }
    Invoke-IdentitySql -ConnectionString $ConnectionString -Query @"
INSERT INTO inventory.Run (RunId, ScopeId, Collector, StartedAt, Status, PackageVersion, ScriptHash, SchemaCommit)
VALUES (@RunId, @ScopeId, @Collector, SYSUTCDATETIME(), N'running', @PackageVersion, @ScriptHash, @SchemaCommit);
"@ -Parameters @{
        '@RunId' = $runId
        '@ScopeId' = $ScopeId
        '@Collector' = $Collector
        '@PackageVersion' = $script:PackageVersion
        '@ScriptHash' = $hash
        '@SchemaCommit' = $script:SchemaCommit
    } | Out-Null
    $runId
}

function Complete-IdentityRun {
    param(
        [Parameter(Mandatory)][string]$ConnectionString,
        [Parameter(Mandatory)][guid]$RunId,
        [Parameter(Mandatory)][int]$ExitCode,
        [Parameter(Mandatory)][int]$ObjectCount,
        [string]$ErrorMessage
    )
    $status = if ($ExitCode -eq 0) { 'succeeded' } else { 'failed' }
    Invoke-IdentitySql -ConnectionString $ConnectionString -Query @"
UPDATE inventory.Run
SET FinishedAt = SYSUTCDATETIME(), ExitCode = @ExitCode, Status = @Status, ObjectCount = @ObjectCount, ErrorMessage = @ErrorMessage
WHERE RunId = @RunId;
MERGE health.Heartbeat AS target
USING (SELECT Collector FROM inventory.Run WHERE RunId = @RunId) AS source
ON target.Collector = source.Collector
WHEN MATCHED THEN UPDATE SET
    LastAttempt = SYSUTCDATETIME(),
    LastSuccess = CASE WHEN @ExitCode = 0 THEN SYSUTCDATETIME() ELSE LastSuccess END,
    LastFailure = CASE WHEN @ExitCode <> 0 THEN SYSUTCDATETIME() ELSE LastFailure END,
    LastObjectCount = @ObjectCount,
    LastExitCode = @ExitCode,
    Overdue = 0,
    Detail = @ErrorMessage
WHEN NOT MATCHED THEN INSERT (Collector, LastAttempt, LastSuccess, LastFailure, LastObjectCount, LastExitCode, Overdue, Detail)
VALUES (source.Collector, SYSUTCDATETIME(),
    CASE WHEN @ExitCode = 0 THEN SYSUTCDATETIME() ELSE NULL END,
    CASE WHEN @ExitCode <> 0 THEN SYSUTCDATETIME() ELSE NULL END,
    @ObjectCount, @ExitCode, 0, @ErrorMessage);
"@ -Parameters @{
        '@RunId' = $RunId
        '@ExitCode' = $ExitCode
        '@Status' = $status
        '@ObjectCount' = $ObjectCount
        '@ErrorMessage' = $ErrorMessage
    } | Out-Null
}

function Write-IdentityDocument {
    param(
        [Parameter(Mandatory)][string]$ConnectionString,
        [Parameter(Mandatory)][guid]$RunId,
        [Parameter(Mandatory)][string]$Source,
        [Parameter(Mandatory)][string]$Kind,
        [Parameter(Mandatory)][string]$ObjectId,
        [Parameter(Mandatory)][string]$ScopeId,
        [Parameter(Mandatory)][hashtable]$Properties
    )
    $json = $Properties | ConvertTo-Json -Depth 8 -Compress
    Invoke-IdentitySql -ConnectionString $ConnectionString -Query @"
INSERT INTO inventory.Document (RunId, CollectedAt, Source, Kind, ObjectId, ScopeId, SchemaCommit, Properties)
VALUES (@RunId, SYSUTCDATETIME(), @Source, @Kind, @ObjectId, @ScopeId, @SchemaCommit, @Properties);
"@ -Parameters @{
        '@RunId' = $RunId
        '@Source' = $Source
        '@Kind' = $Kind
        '@ObjectId' = $ObjectId
        '@ScopeId' = $ScopeId
        '@SchemaCommit' = $script:SchemaCommit
        '@Properties' = $json
    } | Out-Null
}

function Publish-IdentitySnapshot {
    param(
        [Parameter(Mandatory)][string]$ConnectionString,
        [Parameter(Mandatory)][guid]$RunId,
        [Parameter(Mandatory)][string]$ScopeId,
        [Parameter(Mandatory)][string]$Kind
    )
    Invoke-IdentitySql -ConnectionString $ConnectionString -Query @"
MERGE inventory.CurrentSnapshot AS target
USING (SELECT @ScopeId AS ScopeId, @Kind AS Kind, @RunId AS RunId) AS source
ON target.ScopeId = source.ScopeId AND target.Kind = source.Kind
WHEN MATCHED THEN UPDATE SET RunId = source.RunId
WHEN NOT MATCHED THEN INSERT (ScopeId, Kind, RunId) VALUES (source.ScopeId, source.Kind, source.RunId);
"@ -Parameters @{ '@ScopeId' = $ScopeId; '@Kind' = $Kind; '@RunId' = $RunId } | Out-Null
}

function Resolve-LdapServer {
    param([string]$Server)
    if ($Server) { return $Server }
    [System.DirectoryServices.ActiveDirectory.Domain]::GetComputerDomain().FindDomainController().Name
}

function New-LdapDirectoryEntry {
    param([string]$Server, [string]$DistinguishedName)
    $path = "LDAP://$(Resolve-LdapServer -Server $Server):636"
    if ($DistinguishedName) { $path += "/$DistinguishedName" }
    [System.DirectoryServices.DirectoryEntry]::new($path, [NullString]::Value, [NullString]::Value, [System.DirectoryServices.AuthenticationTypes]'Secure, SecureSocketsLayer')
}

function Get-LdapSearcher {
    param(
        [Parameter(Mandatory)][string]$Filter,
        [string]$SearchBase,
        [string]$Server,
        [System.DirectoryServices.SearchScope]$SearchScope = 'Subtree'
    )
    $searcher = [System.DirectoryServices.DirectorySearcher]::new((New-LdapDirectoryEntry -Server $Server -DistinguishedName $SearchBase))
    $searcher.Filter = $Filter
    $searcher.PageSize = 500
    $searcher.SearchScope = $SearchScope
    $searcher
}

function Invoke-LdapSearch {
    param(
        [Parameter(Mandatory)][string]$Filter,
        [string]$SearchBase,
        [string]$Server,
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string[]]$PropertiesToLoad,
        [string]$SecurityMasks = 'None',
        [System.DirectoryServices.SearchScope]$SearchScope = 'Subtree',
        [switch]$First
    )
    $searcher = Get-LdapSearcher -Filter $Filter -SearchBase $SearchBase -Server $Server -SearchScope $SearchScope
    foreach ($name in $PropertiesToLoad) { $null = $searcher.PropertiesToLoad.Add($name) }
    $searcher.SecurityMasks = $SecurityMasks
    if ($First) { $searcher.FindOne() } else { $searcher.FindAll() }
}

function Get-RootDseAttribute {
    param([Parameter(Mandatory)][string]$Name, [string]$Server)
    $root = New-LdapDirectoryEntry -Server $Server -DistinguishedName 'RootDSE'
    [string]$root.Properties[$Name].Value
}

function Get-OptionalProperty {
    param($InputObject, [Parameter(Mandatory)][string]$Name)
    if ($null -eq $InputObject) { return }
    $property = $InputObject.PSObject.Properties[$Name]
    if ($property) { $property.Value }
}

function ConvertTo-FileTimeUtc {
    param($Value)
    if ($null -eq $Value -or [string]$Value -eq '0') { return $null }
    try { [DateTime]::FromFileTimeUtc([int64]$Value).ToString('o') } catch { $null }
}

function ConvertTo-UtcTimestamp {
    param($Value)
    if ($null -eq $Value -or [string]$Value -eq '') { return $null }
    if ($Value -isnot [datetime]) { $Value = [datetime]::Parse([string]$Value, [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::RoundtripKind) }
    $Value.ToUniversalTime().ToString('o')
}

function Get-LdapProperty {
    param($Result, [string]$Name)
    if (-not $Result.Properties.Contains($Name)) { return }
    $values = $Result.Properties[$Name]
    if ($values.Count -eq 0) { return }
    if ($values.Count -eq 1) { return , $values[0] }
    @($values)
}

function Get-LdapRangedValues {
    param($Result, [Parameter(Mandatory)][string]$Name, [string]$Server)
    $attribute = $Result.Properties.PropertyNames | Where-Object { $_ -like "$Name;range=*" } | Select-Object -First 1
    if (-not $attribute) {
        if ($Result.Properties.Contains($Name)) { return , @($Result.Properties[$Name]) }
        return , @()
    }
    $dn = Get-LdapProperty $Result 'distinguishedName'
    $values = [System.Collections.Generic.List[object]]::new()
    $page = $Result
    while ($attribute) {
        foreach ($value in $page.Properties[$attribute]) { $values.Add($value) }
        if ($attribute -notmatch ';range=\d+-(\d+)$') { break }
        $next = [int]$Matches[1] + 1
        $page = Invoke-LdapSearch -Filter '(objectClass=*)' -SearchBase $dn -Server $Server -SearchScope Base -PropertiesToLoad "$Name;range=$next-*" -First
        $attribute = $page.Properties.PropertyNames | Where-Object { $_ -like "$Name;range=*" } | Select-Object -First 1
    }
    , $values.ToArray()
}

function ConvertFrom-LdapSid {
    param($Value)
    if ($null -eq $Value) { return }
    if ($Value -is [byte[]]) { return [System.Security.Principal.SecurityIdentifier]::new($Value, 0).Value }
    foreach ($item in $Value) { [System.Security.Principal.SecurityIdentifier]::new([byte[]]$item, 0).Value }
}

function New-IdentityHealthListener {
    param([Parameter(Mandatory)][string]$Prefix)
    $listener = [System.Net.HttpListener]::new()
    $listener.Prefixes.Add($Prefix)
    $listener.Start()
    $listener
}

function ConvertTo-IdentityHealthHtml {
    param([object[]]$Rows = @())
    $columns = 'Collector', 'CronHint', 'LastSuccess', 'LastFailure', 'LastObjectCount', 'LastExitCode', 'Overdue'
    $body = [System.Text.StringBuilder]::new()
    [void]$body.Append('<!DOCTYPE html><html><head><meta charset="utf-8"><title>TrailHound health</title></head><body>')
    [void]$body.Append('<h1>Collector health</h1><table border="1"><tr><th>Collector</th><th>Schedule</th><th>Last success</th><th>Last failure</th><th>Objects</th><th>Exit</th><th>Overdue</th></tr>')
    foreach ($row in $Rows) {
        [void]$body.Append('<tr>')
        foreach ($column in $columns) {
            [void]$body.Append("<td>$([System.Net.WebUtility]::HtmlEncode([string]$row.$column))</td>")
        }
        [void]$body.Append('</tr>')
    }
    [void]$body.Append('</table></body></html>')
    $body.ToString()
}

function ConvertTo-Base64Url {
    param([Parameter(Mandatory)][byte[]]$Bytes)
    [Convert]::ToBase64String($Bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
}

function Get-EntraClientCertificate {
    param([Parameter(Mandatory)][string]$Thumbprint)
    $store = [System.Security.Cryptography.X509Certificates.X509Store]::new('My', 'LocalMachine')
    $store.Open('ReadOnly')
    try {
        $found = $store.Certificates.Find('FindByThumbprint', $Thumbprint, $false)
    }
    finally {
        $store.Close()
    }
    if ($found.Count -eq 0) { throw "Certificate $Thumbprint is not in Cert:\LocalMachine\My." }
    if (-not $found[0].HasPrivateKey) { throw "Certificate $Thumbprint has no private key on this host." }
    $found[0]
}

function New-EntraClientAssertion {
    param(
        [Parameter(Mandatory)][string]$TenantId,
        [Parameter(Mandatory)][string]$ClientId,
        [Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate
    )
    $key = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Certificate)
    if (-not $key) { throw "Certificate $($Certificate.Thumbprint) has no RSA private key." }
    $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    $header = [ordered]@{
        alg        = 'PS256'
        typ        = 'JWT'
        'x5t#S256' = ConvertTo-Base64Url ([System.Security.Cryptography.SHA256]::HashData($Certificate.RawData))
    }
    $claims = [ordered]@{
        aud = "https://login.microsoftonline.com/$TenantId/oauth2/v2.0/token"
        iss = $ClientId
        sub = $ClientId
        jti = [guid]::NewGuid().ToString()
        nbf = $now
        exp = $now + 300
    }
    $unsigned = '{0}.{1}' -f (ConvertTo-Base64Url ([Text.Encoding]::UTF8.GetBytes(($header | ConvertTo-Json -Compress)))),
        (ConvertTo-Base64Url ([Text.Encoding]::UTF8.GetBytes(($claims | ConvertTo-Json -Compress))))
    $signature = $key.SignData([Text.Encoding]::ASCII.GetBytes($unsigned), [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pss)
    "$unsigned.$(ConvertTo-Base64Url $signature)"
}

function Get-ClientCredentialToken {
    param([Parameter(Mandatory)][string]$Scope)
    $tenant = $env:ENTRA_TENANT_ID
    $client = $env:ENTRA_CLIENT_ID
    $thumbprint = $env:ENTRA_CERT_THUMBPRINT
    if (-not $tenant -or -not $client -or -not $thumbprint) {
        throw 'ENTRA_TENANT_ID, ENTRA_CLIENT_ID, and ENTRA_CERT_THUMBPRINT are required.'
    }
    $certificate = Get-EntraClientCertificate -Thumbprint $thumbprint
    $body = @{
        client_id             = $client
        scope                 = $Scope
        grant_type            = 'client_credentials'
        client_assertion_type = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'
        client_assertion      = New-EntraClientAssertion -TenantId $tenant -ClientId $client -Certificate $certificate
    }
    $token = Invoke-RestMethod -Method Post -Uri "https://login.microsoftonline.com/$tenant/oauth2/v2.0/token" -Body $body
    $token.access_token
}

function Get-EntraToken {
    Get-ClientCredentialToken -Scope 'https://graph.microsoft.com/.default'
}

function Assert-TrustedNextLink {
    param([Parameter(Mandatory)][string]$Uri, [Parameter(Mandatory)][string]$HostName)
    $parsed = $null
    if (-not [Uri]::TryCreate($Uri, [UriKind]::Absolute, [ref]$parsed) -or $parsed.Scheme -ne 'https' -or $parsed.Host -ne $HostName -or -not $parsed.IsDefaultPort) {
        throw "Refusing to follow next link '$Uri': only https://$HostName is trusted with the bearer token."
    }
}

function Invoke-GraphGet {
    param([Parameter(Mandatory)][string]$Token, [Parameter(Mandatory)][string]$Uri)
    $headers = @{ Authorization = "Bearer $Token" }
    $items = @()
    $next = $Uri
    while ($next) {
        $page = Invoke-RestMethod -Headers $headers -Uri $next
        $value = $page.PSObject.Properties['value']
        if (-not $value) { $items += $page; break }
        $items += @($value.Value)
        $next = Get-OptionalProperty $page '@odata.nextLink'
        if ($next) { Assert-TrustedNextLink -Uri $next -HostName 'graph.microsoft.com' }
    }
    $items
}

function Invoke-ArmGet {
    param([Parameter(Mandatory)][string]$Token, [Parameter(Mandatory)][string]$Uri)
    $headers = @{ Authorization = "Bearer $Token" }
    $next = $Uri
    while ($next) {
        $page = Invoke-RestMethod -Headers $headers -Uri $next
        @($page.value)
        $next = Get-OptionalProperty $page 'nextLink'
        if (-not $next) { $next = Get-OptionalProperty $page '@nextLink' }
        if ($next) { Assert-TrustedNextLink -Uri $next -HostName 'management.azure.com' }
    }
}

function Get-ArmToken {
    Get-ClientCredentialToken -Scope 'https://management.azure.com/.default'
}
