# Copyright 2026 TrailHound contributors
# SPDX-License-Identifier: Apache-2.0
#Requires -Version 7.6

[CmdletBinding(DefaultParameterSetName = 'ConnectionString')]
param(
    [Parameter(Mandatory, ParameterSetName = 'ConnectionString')][string]$ConnectionString,
    [Parameter(Mandatory, ParameterSetName = 'Integrated')][string]$SqlServer,
    [Parameter(ParameterSetName = 'Integrated')][string]$Database = 'TrailHound',
    [Parameter(Mandatory)][string]$Scope
)

Set-StrictMode -Version 3.0
. (Join-Path $PSScriptRoot 'Common.ps1')
if ($PSCmdlet.ParameterSetName -eq 'Integrated') { $ConnectionString = New-IdentityConnectionString -SqlServer $SqlServer -Database $Database }

$tables = @(
    'DimPrincipal', 'FactMembership', 'FactMembershipClosure', 'FactEvidence', 'FactDrift',
    'CollectionQuality', 'FactPermission', 'FactRoleAssignment', 'FactPimPolicy', 'FactProtocol', 'FactHybridLink', 'ReportDocument'
)
foreach ($table in $tables) {
    Invoke-IdentitySql -ConnectionString $ConnectionString -Query "DELETE FROM model.$table WHERE ScopeId = @Scope" -Parameters @{ '@Scope' = $Scope } | Out-Null
}

Invoke-IdentitySql -ConnectionString $ConnectionString -Query @"
INSERT INTO model.CollectionQuality (ScopeId, Kind, ObjectCount, RunId)
SELECT d.ScopeId, d.Kind, COUNT(*), c.RunId
FROM inventory.Document d
JOIN inventory.CurrentSnapshot c ON c.RunId = d.RunId AND c.ScopeId = d.ScopeId AND c.Kind = d.Kind
WHERE d.ScopeId = @Scope
GROUP BY d.ScopeId, d.Kind, c.RunId;

INSERT INTO model.DimPrincipal (ScopeId, ObjectId, Kind, Name, Enabled, IsPrivileged, Properties, RunId)
SELECT d.ScopeId, d.ObjectId, d.Kind,
    COALESCE(JSON_VALUE(d.Properties, '$.samaccountname'), JSON_VALUE(d.Properties, '$.displayname'), JSON_VALUE(d.Properties, '$.userprincipalname')),
    CASE WHEN JSON_VALUE(d.Properties, '$.enabled') = 'false' THEN 0 ELSE 1 END,
    0, d.Properties, d.RunId
FROM inventory.Document d
JOIN inventory.CurrentSnapshot c ON c.RunId = d.RunId AND c.ScopeId = d.ScopeId AND c.Kind = d.Kind
WHERE d.ScopeId = @Scope AND d.Kind IN (N'User', N'Computer', N'Group', N'EntraUser', N'ServicePrincipal', N'Device');

INSERT INTO model.ReportDocument (ScopeId, Kind, ObjectId, Properties, RunId)
SELECT d.ScopeId, d.Kind, d.ObjectId, d.Properties, d.RunId
FROM inventory.Document d
JOIN inventory.CurrentSnapshot c ON c.RunId = d.RunId AND c.ScopeId = d.ScopeId AND c.Kind = d.Kind
WHERE d.ScopeId = @Scope AND d.Kind IN (
    N'OU', N'GPO', N'Site', N'Trust', N'Domain',
    N'EnterpriseCA', N'CertTemplate', N'RootCA', N'IssuancePolicy', N'CaPosture', N'DcProtocol', N'HostProtocol',
    N'EntraRole', N'RoleAssignment', N'PimEligibility', N'PimActivation', N'PimPolicy', N'AuthMethod', N'ConditionalAccess',
    N'Application', N'ServicePrincipal', N'HybridLink',
    N'PasswordSettings', N'KeyCredentialLink', N'GppPasswordPresence', N'LapsPosture', N'Delegation', N'Acl'
);
"@ -Parameters @{ '@Scope' = $Scope } | Out-Null

$dnToSid = @{}
$principals = Invoke-IdentitySql -ConnectionString $ConnectionString -Query "SELECT ObjectId, Properties FROM model.DimPrincipal WHERE ScopeId = @Scope" -Parameters @{ '@Scope' = $Scope }
foreach ($row in $principals.Rows) {
    $props = $row.Properties | ConvertFrom-Json
    $dn = Get-OptionalProperty $props 'distinguishedname'
    if ($dn) { $dnToSid[[string]$dn] = [string]$row.ObjectId }
}

$privilegedRids = @('512', '519', '544', '518', '548', '549', '551', '526', '527')
$privilegedGroups = @{}
foreach ($row in $principals.Rows) {
    if (($row.ObjectId -split '-')[-1] -in $privilegedRids) { $privilegedGroups[[string]$row.ObjectId] = $true }
}

$membership = Invoke-IdentitySql -ConnectionString $ConnectionString -Query @"
SELECT d.ObjectId AS GroupId, d.Properties, d.RunId
FROM inventory.Document d
JOIN inventory.CurrentSnapshot c ON c.RunId = d.RunId AND c.Kind = d.Kind AND c.ScopeId = d.ScopeId
WHERE d.ScopeId = @Scope AND d.Kind = N'Membership'
"@ -Parameters @{ '@Scope' = $Scope }

$children = @{}
$membershipRun = $null
foreach ($row in $membership.Rows) {
    $membershipRun = $row.RunId
    $props = $row.Properties | ConvertFrom-Json
    foreach ($member in @($props.members)) {
        $principal = [string]$member
        if ($dnToSid.ContainsKey($principal)) { $principal = $dnToSid[$principal] }
        Invoke-IdentitySql -ConnectionString $ConnectionString -Query @"
INSERT INTO model.FactMembership (ScopeId, PrincipalId, GroupId, RunId) VALUES (@Scope, @Principal, @GroupId, @RunId)
"@ -Parameters @{ '@Scope' = $Scope; '@Principal' = $principal; '@GroupId' = [string]$row.GroupId; '@RunId' = $membershipRun } | Out-Null
        if (-not $children.ContainsKey($principal)) { $children[$principal] = @() }
        $children[$principal] += [string]$row.GroupId
    }
}

foreach ($start in @($children.Keys)) {
    $queue = [System.Collections.Generic.Queue[object]]::new()
    $queue.Enqueue([pscustomobject]@{ Id = $start; Depth = 0; Path = $start })
    $seen = @{}
    while ($queue.Count -gt 0) {
        $node = $queue.Dequeue()
        if ($seen.ContainsKey([string]$node.Id)) { continue }
        $seen[[string]$node.Id] = $true
        if ($node.Depth -gt 0) {
            Invoke-IdentitySql -ConnectionString $ConnectionString -Query @"
INSERT INTO model.FactMembershipClosure (ScopeId, PrincipalId, GroupId, Depth, PathNames, RunId)
VALUES (@Scope, @Principal, @GroupId, @Depth, @Path, @RunId)
"@ -Parameters @{ '@Scope' = $Scope; '@Principal' = $start; '@GroupId' = [string]$node.Id; '@Depth' = $node.Depth; '@Path' = $node.Path; '@RunId' = $membershipRun } | Out-Null
            if ($privilegedGroups.ContainsKey([string]$node.Id)) {
                Invoke-IdentitySql -ConnectionString $ConnectionString -Query "UPDATE model.DimPrincipal SET IsPrivileged = 1 WHERE ScopeId = @Scope AND ObjectId = @Principal" -Parameters @{ '@Scope' = $Scope; '@Principal' = $start } | Out-Null
            }
        }
        if ($node.Depth -ge 15) { continue }
        if ($children.ContainsKey([string]$node.Id)) {
            foreach ($next in $children[[string]$node.Id]) {
                $queue.Enqueue([pscustomobject]@{ Id = $next; Depth = $node.Depth + 1; Path = ($node.Path + ' > ' + $next) })
            }
        }
    }
}

$docs = Invoke-IdentitySql -ConnectionString $ConnectionString -Query @"
SELECT d.Kind, d.ObjectId, d.Properties, d.RunId
FROM inventory.Document d
JOIN inventory.CurrentSnapshot c ON c.RunId = d.RunId AND c.ScopeId = d.ScopeId AND c.Kind = d.Kind
WHERE d.ScopeId = @Scope
"@ -Parameters @{ '@Scope' = $Scope }

foreach ($row in $docs.Rows) {
    $props = $row.Properties | ConvertFrom-Json
    switch ([string]$row.Kind) {
        'Acl' {
            foreach ($ace in @($props.aces)) {
                Invoke-IdentitySql -ConnectionString $ConnectionString -Query @"
INSERT INTO model.FactPermission (ScopeId, ObjectId, TrusteeId, RightName, ObjectType, Inherited, RunId)
VALUES (@Scope, @ObjectId, @Trustee, @RightName, @ObjectType, @Inherited, @RunId)
"@ -Parameters @{
                    '@Scope' = $Scope; '@ObjectId' = [string]$row.ObjectId; '@Trustee' = [string]$ace.trustee
                    '@RightName' = [string]$ace.right; '@ObjectType' = [string]$ace.objecttype
                    '@Inherited' = [int][bool]$ace.inherited; '@RunId' = $row.RunId
                } | Out-Null
            }
        }
        'AppRoleAssignment' {
            Invoke-IdentitySql -ConnectionString $ConnectionString -Query @"
INSERT INTO model.FactPermission (ScopeId, ObjectId, TrusteeId, RightName, ObjectType, Inherited, RunId)
VALUES (@Scope, @ObjectId, @Trustee, @RightName, N'GraphAppRole', 0, @RunId)
"@ -Parameters @{
                '@Scope' = $Scope; '@ObjectId' = [string]$props.resourceId; '@Trustee' = [string]$props.principalId
                '@RightName' = [string]$props.permission; '@RunId' = $row.RunId
            } | Out-Null
        }
        { $_ -in @('RoleAssignment', 'PimEligibility', 'AzureRoleAssignment') } {
            $state = if ($row.Kind -eq 'PimEligibility') { 'eligible' } else { 'active' }
            $plane = if ($row.Kind -eq 'AzureRoleAssignment') { 'azureRbac' } else { 'entra' }
            $roleId = if ($props.roleDefinitionId) { [string]$props.roleDefinitionId } else { [string]$row.ObjectId }
            Invoke-IdentitySql -ConnectionString $ConnectionString -Query @"
INSERT INTO model.FactRoleAssignment (ScopeId, PrincipalId, RoleId, AssignmentScope, State, Plane, RunId)
VALUES (@Scope, @Principal, @RoleId, @AssignmentScope, @State, @Plane, @RunId)
"@ -Parameters @{
                '@Scope' = $Scope; '@Principal' = [string]$props.principalId; '@RoleId' = $roleId
                '@AssignmentScope' = [string]$(if (Get-OptionalProperty $props 'directoryScopeId') { $props.directoryScopeId } else { Get-OptionalProperty $props 'scope' })
                '@State' = $state; '@Plane' = $plane; '@RunId' = $row.RunId
            } | Out-Null
        }
        'PimPolicy' {
            Invoke-IdentitySql -ConnectionString $ConnectionString -Query @"
INSERT INTO model.FactPimPolicy (ScopeId, RoleId, PolicyId, Rules, RunId)
VALUES (@Scope, @RoleId, @PolicyId, @Rules, @RunId)
"@ -Parameters @{
                '@Scope' = $Scope; '@RoleId' = [string]$props.roleDefinitionId; '@PolicyId' = [string]$props.policyId
                '@Rules' = ($props.rules | ConvertTo-Json -Compress -Depth 6); '@RunId' = $row.RunId
            } | Out-Null
        }
        { $_ -in @('DcProtocol', 'HostProtocol') } {
            foreach ($control in @('ldapsigning', 'ldapsepa', 'ldapavailable', 'ldapsavailable', 'strongcertificatebindingenforcement', 'certificatemappingmethods', 'ntlmminserversec', 'ntlmminclientsec', 'lmcompatibilitylevel', 'requiresecuritysignature', 'enablesecuritysignature', 'restrictoutboundntlm', 'restrictreceivingntlm', 'webclientrunning')) {
                $value = Get-OptionalProperty $props $control
                if ($null -eq $value -or [string]$value -eq '') { continue }
                Invoke-IdentitySql -ConnectionString $ConnectionString -Query @"
INSERT INTO model.FactProtocol (ScopeId, Computer, ControlName, ControlValue, RunId)
VALUES (@Scope, @Computer, @ControlName, @ControlValue, @RunId)
"@ -Parameters @{
                    '@Scope' = $Scope; '@Computer' = [string]$row.ObjectId; '@ControlName' = $control
                    '@ControlValue' = [string]$value; '@RunId' = $row.RunId
                } | Out-Null
            }
        }
        'HybridLink' {
            Invoke-IdentitySql -ConnectionString $ConnectionString -Query @"
INSERT INTO model.FactHybridLink (ScopeId, EntraObjectId, OnPremId, RunId)
VALUES (@Scope, @Entra, @OnPrem, @RunId)
"@ -Parameters @{ '@Scope' = $Scope; '@Entra' = [string]$props.entraObjectId; '@OnPrem' = [string]$props.onpremid; '@RunId' = $row.RunId } | Out-Null
        }
    }
}

$quality = Invoke-IdentitySql -ConnectionString $ConnectionString -Query "SELECT TOP 1 RunId FROM model.CollectionQuality WHERE ScopeId = @Scope" -Parameters @{ '@Scope' = $Scope }
if ($quality.Rows.Count -eq 0) { throw "No current snapshot exists for scope $Scope." }
$runId = $quality.Rows[0].RunId

function Add-Evidence([string]$ActionId, [string]$Domain, [string]$Condition, [string]$Proves, [string]$Note, [string]$ObjectId) {
    Invoke-IdentitySql -ConnectionString $ConnectionString -Query @"
INSERT INTO model.FactEvidence (ScopeId, ActionId, DomainName, Condition, Proves, CoverageNote, ObjectId, RunId)
VALUES (@Scope, @ActionId, @Domain, @Condition, @Proves, @Note, @ObjectId, @RunId)
"@ -Parameters @{
        '@Scope' = $Scope; '@ActionId' = $ActionId; '@Domain' = $Domain; '@Condition' = $Condition
        '@Proves' = $Proves; '@Note' = $Note; '@ObjectId' = $ObjectId; '@RunId' = $runId
    } | Out-Null
}

$count = [int](Invoke-IdentitySql -ConnectionString $ConnectionString -Query "SELECT COUNT(*) AS n FROM model.CollectionQuality WHERE ScopeId = @Scope" -Parameters @{ '@Scope' = $Scope }).Rows[0].n
Add-Evidence 'IT.IDE-01.2' 'Identity services' $(if ($count -gt 0) { 'true' } else { 'unknown' }) 'configuration' 'Directory and cloud objects collected by this run only.' $null

$users = Invoke-IdentitySql -ConnectionString $ConnectionString -Query "SELECT ObjectId, Properties, RunId FROM model.DimPrincipal WHERE ScopeId = @Scope AND Kind = N'User'" -Parameters @{ '@Scope' = $Scope }
foreach ($user in $users.Rows) {
    $props = $user.Properties | ConvertFrom-Json
    $unused = ($props.enabled -eq $true) -and -not $props.lastlogontimestamp
    Add-Evidence 'IT.PRO-13.1' 'Identity services' $(if ($unused) { 'true' } else { 'false' }) 'configuration' 'Last logon is directory state. A review record is not inferred.' ([string]$user.ObjectId)
}

$auth = Invoke-IdentitySql -ConnectionString $ConnectionString -Query @"
SELECT ObjectId, Properties FROM inventory.Document d
JOIN inventory.CurrentSnapshot c ON c.RunId = d.RunId AND c.Kind = d.Kind AND c.ScopeId = d.ScopeId
WHERE d.ScopeId = @Scope AND d.Kind = N'AuthMethod'
"@ -Parameters @{ '@Scope' = $Scope }
if ($auth.Rows.Count -eq 0) {
    Add-Evidence 'IT.PRO-13.4' 'Identity services' 'unknown' 'configuration' 'Authentication methods were not collected. Coverage outside Entra is unknown.' $null
}
else {
    foreach ($row in $auth.Rows) {
        $props = $row.Properties | ConvertFrom-Json
        Add-Evidence 'IT.PRO-13.4' 'Identity services' $(if ($props.phishingResistant) { 'true' } else { 'false' }) 'configuration' 'Method registration only. Conditional Access enforcement is a separate row set.' ([string]$row.ObjectId)
    }
}

$protocol = Invoke-IdentitySql -ConnectionString $ConnectionString -Query "SELECT COUNT(*) AS n FROM model.FactProtocol WHERE ScopeId = @Scope" -Parameters @{ '@Scope' = $Scope }
Add-Evidence 'IT.PRO-13.5' 'Identity services' $(if ([int]$protocol.Rows[0].n -gt 0) { 'true' } else { 'unknown' }) 'configuration' 'Protocol settings observed. A decommissioning plan is not inferred.' $null

$laps = Invoke-IdentitySql -ConnectionString $ConnectionString -Query @"
SELECT COUNT(*) AS n FROM inventory.Document d
JOIN inventory.CurrentSnapshot c ON c.RunId = d.RunId AND c.Kind = d.Kind AND c.ScopeId = d.ScopeId
WHERE d.ScopeId = @Scope AND d.Kind = N'LapsPosture' AND (JSON_VALUE(d.Properties, '$.legacyexpirationpresent') = 'true' OR JSON_VALUE(d.Properties, '$.windowsexpirationpresent') = 'true')
"@ -Parameters @{ '@Scope' = $Scope }
Add-Evidence 'IT.PRO-13.6' 'Privileged environments' $(if ([int]$laps.Rows[0].n -gt 0) { 'true' } else { 'unknown' }) 'configuration' 'LAPS expiration attribute presence. Password uniqueness is unknown.' $null

$priv = Invoke-IdentitySql -ConnectionString $ConnectionString -Query "SELECT COUNT(*) AS n FROM model.DimPrincipal WHERE ScopeId = @Scope AND IsPrivileged = 1" -Parameters @{ '@Scope' = $Scope }
foreach ($action in @('IT.PRO-12.1', 'IT.PRO-12.2', 'IT.PRO-12.3')) {
    Add-Evidence $action 'Privileged environments' $(if ([int]$priv.Rows[0].n -gt 0) { 'true' } else { 'unknown' }) 'configuration' 'Access inventory only. A completed access review is unknown.' $null
}

$pim = Invoke-IdentitySql -ConnectionString $ConnectionString -Query "SELECT COUNT(*) AS n FROM model.FactPimPolicy WHERE ScopeId = @Scope" -Parameters @{ '@Scope' = $Scope }
Add-Evidence 'IT.PRO-05.2' 'Privileged environments' $(if ([int]$pim.Rows[0].n -gt 0) { 'true' } else { 'unknown' }) 'configuration' 'PIM policy and activation records. Dedicated admin workstations are out of catalogue.' $null

Invoke-IdentitySql -ConnectionString $ConnectionString -Query @"
INSERT INTO model.FactDrift (ScopeId, ObjectId, Kind, ChangeType, Detail, RunId, PreviousRunId)
SELECT c.ScopeId, d.ObjectId, d.Kind, N'added', N'Present in the current snapshot and absent from earlier runs.', c.RunId, NULL
FROM inventory.Document d
JOIN inventory.CurrentSnapshot c ON c.RunId = d.RunId AND c.ScopeId = d.ScopeId AND c.Kind = d.Kind
WHERE c.ScopeId = @Scope
  AND NOT EXISTS (
    SELECT 1 FROM inventory.Document older
    WHERE older.ScopeId = d.ScopeId AND older.Kind = d.Kind AND older.ObjectId = d.ObjectId AND older.RunId <> d.RunId
  );

INSERT INTO model.FactDrift (ScopeId, ObjectId, Kind, ChangeType, Detail, RunId, PreviousRunId)
SELECT c.ScopeId, d.ObjectId, d.Kind, N'changed', N'Properties differ from the previous run of this kind.', c.RunId, older.RunId
FROM inventory.Document d
JOIN inventory.CurrentSnapshot c ON c.RunId = d.RunId AND c.ScopeId = d.ScopeId AND c.Kind = d.Kind
JOIN inventory.Document older ON older.ScopeId = d.ScopeId AND older.Kind = d.Kind AND older.ObjectId = d.ObjectId AND older.RunId <> d.RunId
WHERE c.ScopeId = @Scope
  AND older.CollectedAt = (
      SELECT MAX(x.CollectedAt) FROM inventory.Document x
      WHERE x.ScopeId = d.ScopeId AND x.Kind = d.Kind AND x.ObjectId = d.ObjectId AND x.RunId <> d.RunId
  )
  AND older.Properties <> d.Properties;
"@ -Parameters @{ '@Scope' = $Scope } | Out-Null

$compared = Invoke-IdentitySql -ConnectionString $ConnectionString -Query @"
SELECT COUNT(*) AS n FROM inventory.CurrentSnapshot c
WHERE c.ScopeId = @Scope
  AND EXISTS (SELECT 1 FROM inventory.Document older WHERE older.ScopeId = c.ScopeId AND older.Kind = c.Kind AND older.RunId <> c.RunId)
"@ -Parameters @{ '@Scope' = $Scope }
Add-Evidence 'IT.PRO-04.3' 'Identity services' $(if ([int]$compared.Rows[0].n -gt 0) { 'true' } else { 'unknown' }) 'configuration' 'Drift of collected settings against earlier runs. An approved baseline is not inferred.' $null

Write-Output "Exported model for $Scope"
