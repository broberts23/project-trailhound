# Copyright 2026 Identity Evidence contributors
# SPDX-License-Identifier: Apache-2.0
#Requires -Version 7.6

[CmdletBinding()]
param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Scope)

Set-StrictMode -Version 3.0
. (Join-Path $PSScriptRoot 'Common.ps1')

Invoke-IdentitySql -ConnectionString $ConnectionString -Query @"
DELETE FROM model.DimPrincipal WHERE ScopeId = @Scope;
DELETE FROM model.FactMembership WHERE ScopeId = @Scope;
DELETE FROM model.FactMembershipClosure WHERE ScopeId = @Scope;
DELETE FROM model.FactEvidence WHERE ScopeId = @Scope;
DELETE FROM model.CollectionQuality WHERE ScopeId = @Scope;
INSERT INTO model.CollectionQuality (ScopeId, Kind, ObjectCount, RunId)
SELECT d.ScopeId, d.Kind, COUNT(*), c.RunId
FROM inventory.Document d
JOIN inventory.CurrentSnapshot c ON c.RunId = d.RunId AND c.ScopeId = d.ScopeId AND c.Kind = d.Kind
WHERE d.ScopeId = @Scope
GROUP BY d.ScopeId, d.Kind, c.RunId;

INSERT INTO model.DimPrincipal (ScopeId, ObjectId, Kind, Name, Enabled, IsPrivileged, Properties, RunId)
SELECT d.ScopeId, d.ObjectId, d.Kind,
    JSON_VALUE(d.Properties, '$.samaccountname'),
    CASE WHEN JSON_VALUE(d.Properties, '$.enabled') = 'true' THEN 1 ELSE 0 END,
    0,
    d.Properties,
    d.RunId
FROM inventory.Document d
JOIN inventory.CurrentSnapshot c ON c.RunId = d.RunId AND c.ScopeId = d.ScopeId AND c.Kind = d.Kind
WHERE d.ScopeId = @Scope AND d.Kind IN (N'User', N'Computer', N'Group', N'EntraUser', N'ServicePrincipal');
"@ -Parameters @{ '@Scope' = $Scope } | Out-Null

$privilegedRids = @('512','519','544','518','548','549','551','526','527')
$groups = Invoke-IdentitySql -ConnectionString $ConnectionString -Query @"
SELECT ObjectId, JSON_VALUE(Properties, '$.samaccountname') AS Name
FROM model.DimPrincipal WHERE ScopeId = @Scope AND Kind = N'Group'
"@ -Parameters @{ '@Scope' = $Scope }

$privilegedGroups = @{}
foreach ($row in $groups.Rows) {
    $rid = ($row.ObjectId -split '-')[-1]
    if ($privilegedRids -contains $rid) { $privilegedGroups[$row.ObjectId] = [string]$row.Name }
}

$membership = Invoke-IdentitySql -ConnectionString $ConnectionString -Query @"
SELECT d.ObjectId AS GroupId, d.Properties
FROM inventory.Document d
JOIN inventory.CurrentSnapshot c ON c.RunId = d.RunId AND c.Kind = d.Kind AND c.ScopeId = d.ScopeId
WHERE d.ScopeId = @Scope AND d.Kind = N'Membership'
"@ -Parameters @{ '@Scope' = $Scope }

$children = @{}
foreach ($row in $membership.Rows) {
    $props = $row.Properties | ConvertFrom-Json
    foreach ($member in @($props.members)) {
        Invoke-IdentitySql -ConnectionString $ConnectionString -Query @"
INSERT INTO model.FactMembership (ScopeId, PrincipalId, GroupId, RunId)
VALUES (@Scope, @Principal, @GroupId, (SELECT RunId FROM inventory.CurrentSnapshot WHERE ScopeId = @Scope AND Kind = N'Membership'))
"@ -Parameters @{ '@Scope' = $Scope; '@Principal' = [string]$member; '@GroupId' = [string]$row.GroupId } | Out-Null
        if (-not $children.ContainsKey([string]$member)) { $children[[string]$member] = @() }
        $children[[string]$member] += [string]$row.GroupId
    }
}

foreach ($start in @($children.Keys)) {
    $queue = [System.Collections.Generic.Queue[object]]::new()
    $queue.Enqueue([pscustomobject]@{ Id = $start; Depth = 0; Path = $start })
    $seen = @{}
    while ($queue.Count -gt 0 -and $seen.Count -lt 50) {
        $node = $queue.Dequeue()
        if ($seen.ContainsKey($node.Id)) { continue }
        $seen[$node.Id] = $true
        if ($node.Depth -gt 0) {
            Invoke-IdentitySql -ConnectionString $ConnectionString -Query @"
INSERT INTO model.FactMembershipClosure (ScopeId, PrincipalId, GroupId, Depth, PathNames, RunId)
VALUES (@Scope, @Principal, @GroupId, @Depth, @Path, (SELECT TOP 1 RunId FROM model.FactMembership WHERE ScopeId = @Scope))
"@ -Parameters @{
                '@Scope' = $Scope; '@Principal' = $start; '@GroupId' = $node.Id
                '@Depth' = $node.Depth; '@Path' = $node.Path
            } | Out-Null
            if ($privilegedGroups.ContainsKey($node.Id)) {
                Invoke-IdentitySql -ConnectionString $ConnectionString -Query @"
UPDATE model.DimPrincipal SET IsPrivileged = 1 WHERE ScopeId = @Scope AND ObjectId = @Principal
"@ -Parameters @{ '@Scope' = $Scope; '@Principal' = $start } | Out-Null
            }
        }
        if ($node.Depth -ge 15) { continue }
        if ($children.ContainsKey($node.Id)) {
            foreach ($next in $children[$node.Id]) {
                $queue.Enqueue([pscustomobject]@{ Id = $next; Depth = $node.Depth + 1; Path = ($node.Path + ' > ' + $next) })
            }
        }
    }
}

$highRoles = 'Global Administrator|User Administrator|Cloud Application Administrator|Authentication Policy Administrator|Exchange Administrator|Helpdesk Administrator|Privileged Authentication Administrator|Privileged Role Administrator'
Invoke-IdentitySql -ConnectionString $ConnectionString -Query @"
INSERT INTO model.FactEvidence (ScopeId, ActionId, DomainName, Condition, Proves, CoverageNote, ObjectId, RunId)
SELECT @Scope, N'IT.IDE-01.2', N'Identity services',
    CASE WHEN COUNT(*) > 0 THEN N'true' ELSE N'unknown' END,
    N'configuration', N'Directory and cloud objects collected by this run only.', NULL, MAX(RunId)
FROM model.CollectionQuality WHERE ScopeId = @Scope;

INSERT INTO model.FactEvidence (ScopeId, ActionId, DomainName, Condition, Proves, CoverageNote, ObjectId, RunId)
SELECT p.ScopeId, N'IT.PRO-13.1', N'Identity services',
    CASE WHEN JSON_VALUE(p.Properties, '$.enabled') = 'true' AND JSON_VALUE(p.Properties, '$.lastlogontimestamp') IS NULL THEN N'true' ELSE N'false' END,
    N'configuration', N'Last logon is directory state. A review record is not inferred.', p.ObjectId, p.RunId
FROM model.DimPrincipal p
WHERE p.ScopeId = @Scope AND p.Kind = N'User';

INSERT INTO model.FactDrift (ScopeId, ObjectId, Kind, ChangeType, Detail, RunId, PreviousRunId)
SELECT c.ScopeId, d.ObjectId, d.Kind, N'added', N'Present in the current snapshot only.', c.RunId, NULL
FROM inventory.Document d
JOIN inventory.CurrentSnapshot c ON c.RunId = d.RunId AND c.ScopeId = d.ScopeId AND c.Kind = d.Kind
WHERE c.ScopeId = @Scope
  AND NOT EXISTS (
    SELECT 1 FROM inventory.Document older
    WHERE older.ScopeId = d.ScopeId AND older.Kind = d.Kind AND older.ObjectId = d.ObjectId AND older.RunId <> d.RunId
  );
"@ -Parameters @{ '@Scope' = $Scope } | Out-Null

Write-Output "Exported model for $Scope. High-privilege role name pattern: $highRoles"
