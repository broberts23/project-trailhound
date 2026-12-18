# Copyright 2026 Identity Evidence contributors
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

function Invoke-IdentitySql {
    param(
        [Parameter(Mandatory)][string]$ConnectionString,
        [Parameter(Mandatory)][string]$Query,
        [hashtable]$Parameters = @{}
    )
    if (-not ('Microsoft.Data.SqlClient.SqlConnection' -as [type])) {
        Import-Module SqlServer -ErrorAction Stop
    }
    $connection = [Microsoft.Data.SqlClient.SqlConnection]::new($ConnectionString)
    $connection.Open()
    try {
        $command = $connection.CreateCommand()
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
        $table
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
    $table = Invoke-IdentitySql -ConnectionString $ConnectionString -Query $query -Parameters @{ '@Collector' = "identity:$Collector" }
    [int]$table.Rows[0].LockResult -ge 0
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

function Get-LdapSearcher {
    param(
        [Parameter(Mandatory)][string]$Filter,
        [string]$SearchBase,
        [string]$Server,
        [switch]$UseSsl
    )
    $ldapPath = if ($Server) {
        $port = if ($UseSsl) { 636 } else { 389 }
        if ($SearchBase) { "LDAP://${Server}:$port/$SearchBase" } else { "LDAP://${Server}:$port" }
    }
    elseif ($SearchBase) { "LDAP://$SearchBase" }
    else { 'LDAP://RootDSE' }
    $entry = [System.DirectoryServices.DirectoryEntry]::new($ldapPath)
    $searcher = [System.DirectoryServices.DirectorySearcher]::new($entry)
    $searcher.Filter = $Filter
    $searcher.PageSize = 500
    $searcher.SearchScope = [System.DirectoryServices.SearchScope]::Subtree
    $searcher
}

function ConvertTo-FileTimeUtc {
    param($Value)
    if ($null -eq $Value -or [string]$Value -eq '0') { return $null }
    try { [DateTime]::FromFileTimeUtc([int64]$Value).ToString('o') } catch { $null }
}

function Get-LdapProperty {
    param($Result, [string]$Name)
    if (-not $Result.Properties.Contains($Name)) { return $null }
    $values = $Result.Properties[$Name]
    if ($values.Count -eq 0) { return $null }
    if ($values.Count -eq 1) { return $values[0] }
    @($values)
}

function Get-EntraToken {
    $tenant = $env:ENTRA_TENANT_ID
    $client = $env:ENTRA_CLIENT_ID
    $secret = $env:ENTRA_CLIENT_SECRET
    if (-not $tenant -or -not $client -or -not $secret) {
        throw 'ENTRA_TENANT_ID, ENTRA_CLIENT_ID, and ENTRA_CLIENT_SECRET are required.'
    }
    $body = @{
        client_id     = $client
        client_secret = $secret
        scope         = 'https://graph.microsoft.com/.default'
        grant_type    = 'client_credentials'
    }
    $token = Invoke-RestMethod -Method Post -Uri "https://login.microsoftonline.com/$tenant/oauth2/v2.0/token" -Body $body
    $token.access_token
}

function Invoke-GraphGet {
    param([Parameter(Mandatory)][string]$Token, [Parameter(Mandatory)][string]$Uri)
    $headers = @{ Authorization = "Bearer $Token" }
    $items = @()
    $next = $Uri
    while ($next) {
        $page = Invoke-RestMethod -Headers $headers -Uri $next
        if ($page.value) { $items += @($page.value) } elseif ($page.id -or $page.displayName) { $items += $page; break }
        $next = $page.'@odata.nextLink'
    }
    $items
}

function Get-ArmToken {
    $tenant = $env:ENTRA_TENANT_ID
    $client = $env:ENTRA_CLIENT_ID
    $secret = $env:ENTRA_CLIENT_SECRET
    $body = @{
        client_id     = $client
        client_secret = $secret
        scope         = 'https://management.azure.com/.default'
        grant_type    = 'client_credentials'
    }
    $token = Invoke-RestMethod -Method Post -Uri "https://login.microsoftonline.com/$tenant/oauth2/v2.0/token" -Body $body
    $token.access_token
}
