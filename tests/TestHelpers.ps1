# Copyright 2026 TrailHound contributors
# SPDX-License-Identifier: Apache-2.0

Set-StrictMode -Version 3.0

$script:RepoRoot = Split-Path -Parent $PSScriptRoot
$script:SourceRoot = Join-Path $script:RepoRoot 'src'
$script:FixtureRoot = Join-Path $PSScriptRoot 'fixtures'

function Get-FixturePath {
    param([Parameter(Mandatory)][string]$RelativePath)
    Join-Path $script:FixtureRoot $RelativePath
}

function Read-JsonFixture {
    param([Parameter(Mandatory)][string]$RelativePath)
    Get-Content -LiteralPath (Get-FixturePath $RelativePath) -Raw | ConvertFrom-Json
}

function Add-DocumentedProperty {
    param(
        [Parameter(Mandatory)][object]$InputObject,
        [Parameter(Mandatory)][hashtable]$Property
    )
    foreach ($name in $Property.Keys) {
        $InputObject | Add-Member -NotePropertyName $name -NotePropertyValue $Property[$name] -Force
    }
    $InputObject
}

function ConvertTo-RestResponse {
    param([Parameter(Mandatory)][object]$InputObject)
    ConvertTo-Json -InputObject $InputObject -Depth 16 | ConvertFrom-Json
}

function New-ODataPage {
    param([object[]]$Value = @(), [string]$NextLinkName, [string]$NextLink)
    $page = [ordered]@{ value = $Value }
    if ($NextLinkName) { $page[$NextLinkName] = $NextLink }
    ConvertTo-RestResponse ([pscustomobject]$page)
}

$script:FlagContracts = Read-JsonFixture 'ad/flag-contracts.json'

function Get-FlagValue {
    param(
        [Parameter(Mandatory)][string]$Attribute,
        [Parameter(Mandatory)][string]$Name
    )
    $flag = $script:FlagContracts.$Attribute.flags.$Name
    if (-not $flag) { throw "Flag $Attribute.$Name is not in flag-contracts.json." }
    [int]$flag.value
}

$script:LdapContracts = Read-JsonFixture 'ad/ldap-attribute-contracts.json'
$script:LdapTypeBySyntax = @{
    'Integer'                  = [int]
    'LargeInteger'             = [long]
    'Boolean'                  = [bool]
    'String(Generalized-Time)' = [datetime]
    'String(Octet)'            = [byte[]]
    'String(Sid)'              = [byte[]]
    'String(NT-Sec-Desc)'      = [byte[]]
    'String(Unicode)'          = [string]
    'Object(DS-DN)'            = [string]
    'Object(DN-Binary)'        = [string]
}

Add-Type -AssemblyName System.DirectoryServices
$script:NonPublicInstance = [System.Reflection.BindingFlags]'NonPublic,Instance'
$script:SearchResultConstructor = [System.DirectoryServices.SearchResult].GetConstructor(
    $script:NonPublicInstance, $null,
    [type[]]@([System.Net.NetworkCredential], [System.DirectoryServices.AuthenticationTypes]), $null)
$script:ValueCollectionConstructor = [System.DirectoryServices.ResultPropertyValueCollection].GetConstructor(
    $script:NonPublicInstance, $null, [type[]]@([object[]]), $null)
$script:PropertyCollectionAdd = [System.DirectoryServices.ResultPropertyCollection].GetMethod('Add', $script:NonPublicInstance)

function New-LdapSearchResult {
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Attributes)
    $result = $script:SearchResultConstructor.Invoke(@($null, [System.DirectoryServices.AuthenticationTypes]::Secure))
    foreach ($name in $Attributes.Keys) {
        $contract = $script:LdapContracts.PSObject.Properties[($name -replace ';range=.*$', '')]
        if (-not $contract) { throw "Attribute $name has no entry in ldap-attribute-contracts.json." }
        $expectedType = $script:LdapTypeBySyntax[$contract.Value.syntax]
        $raw = $Attributes[$name]
        $values = [System.Collections.Generic.List[object]]::new()
        if ($raw -is [byte[]]) { $values.Add($raw) } else { foreach ($value in @($raw)) { $values.Add($value) } }
        if ($contract.Value.singleValued -and $values.Count -gt 1) { throw "Attribute $name is single-valued." }
        foreach ($value in $values) {
            if ($value -isnot $expectedType) {
                throw "Attribute $name ($($contract.Value.syntax)) must be $($expectedType.Name), got $($value.GetType().Name)."
            }
        }
        $collection = $script:ValueCollectionConstructor.Invoke(@(, $values.ToArray()))
        $null = $script:PropertyCollectionAdd.Invoke($result.Properties, @($name, $collection))
    }
    $result
}

function ConvertTo-SidBytes {
    param([Parameter(Mandatory)][string]$Sid)
    $identifier = [System.Security.Principal.SecurityIdentifier]::new($Sid)
    $bytes = [byte[]]::new($identifier.BinaryLength)
    $identifier.GetBinaryForm($bytes, 0)
    , $bytes
}

function ConvertTo-SecurityDescriptorBytes {
    param([Parameter(Mandatory)][string]$Sddl)
    $descriptor = [System.DirectoryServices.ActiveDirectorySecurity]::new()
    $descriptor.SetSecurityDescriptorSddlForm($Sddl)
    , $descriptor.GetSecurityDescriptorBinaryForm()
}

function New-TestDataTable {
    param([System.Collections.IDictionary[]]$Rows = @(), [string[]]$Columns = @())
    $table = [System.Data.DataTable]::new()
    $names = if ($Columns) { $Columns } elseif ($Rows) { @($Rows[0].Keys) } else { @() }
    foreach ($name in $names) {
        $sample = $Rows | Where-Object { $null -ne $_[$name] } | Select-Object -First 1
        $type = if ($sample) { $sample[$name].GetType() } else { [object] }
        $null = $table.Columns.Add($name, $type)
    }
    foreach ($row in $Rows) {
        $dataRow = $table.NewRow()
        foreach ($name in $names) {
            $dataRow[$name] = if ($null -eq $row[$name]) { [DBNull]::Value } else { $row[$name] }
        }
        $table.Rows.Add($dataRow)
    }
    , $table
}

function New-FakeSqlConnection {
    param([System.Data.DataTable]$Result = (New-TestDataTable), [string]$ThrowOn)
    $state = [pscustomobject]@{
        Opened   = 0
        Closed   = 0
        NonQuery = 0
        Reader   = 0
        Result   = $Result
        ThrowOn  = $ThrowOn
        Commands = [System.Collections.Generic.List[object]]::new()
    }
    $connection = [pscustomobject]@{ State = $state }
    $connection | Add-Member -MemberType ScriptMethod -Name Open -Value { $this.State.Opened++ }
    $connection | Add-Member -MemberType ScriptMethod -Name Close -Value { $this.State.Closed++ }
    $connection | Add-Member -MemberType ScriptMethod -Name CreateCommand -Value {
        $parameters = [pscustomobject]@{ Values = [ordered]@{} }
        $parameters | Add-Member -MemberType ScriptMethod -Name AddWithValue -Value {
            param([string]$ParameterName, [object]$Value)
            $this.Values[$ParameterName] = $Value
            [pscustomobject]@{ ParameterName = $ParameterName; Value = $Value }
        }
        $command = [pscustomobject]@{ CommandText = $null; Parameters = $parameters; State = $this.State }
        $command | Add-Member -MemberType ScriptMethod -Name ExecuteNonQuery -Value {
            if ($this.State.ThrowOn -eq 'NonQuery') { throw [System.InvalidOperationException]::new('nonquery failed') }
            $this.State.NonQuery++
            1
        }
        $command | Add-Member -MemberType ScriptMethod -Name ExecuteReader -Value {
            if ($this.State.ThrowOn -eq 'Reader') { throw [System.InvalidOperationException]::new('reader failed') }
            $this.State.Reader++
            , $this.State.Result.CreateDataReader()
        }
        $this.State.Commands.Add($command)
        $command
    }
    $connection
}

function New-FakeHealthListener {
    $response = [pscustomobject]@{ ContentType = $null; OutputStream = [System.IO.MemoryStream]::new(); Closed = $false }
    $response | Add-Member -MemberType ScriptMethod -Name Close -Value { $this.Closed = $true }
    $listener = [pscustomobject]@{ IsListening = $true; Stopped = $false; Response = $response }
    $listener | Add-Member -MemberType ScriptMethod -Name GetContext -Value {
        $this.IsListening = $false
        [pscustomobject]@{ Response = $this.Response }
    }
    $listener | Add-Member -MemberType ScriptMethod -Name Stop -Value { $this.Stopped = $true }
    $listener
}
