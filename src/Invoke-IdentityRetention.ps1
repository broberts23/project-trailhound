# Copyright 2026 TrailHound contributors
# SPDX-License-Identifier: Apache-2.0
#Requires -Version 7.6

[CmdletBinding(DefaultParameterSetName = 'ConnectionString')]
param(
    [Parameter(Mandatory, ParameterSetName = 'ConnectionString')][string]$ConnectionString,
    [Parameter(Mandatory, ParameterSetName = 'Integrated')][string]$SqlServer,
    [Parameter(ParameterSetName = 'Integrated')][string]$Database = 'TrailHound',
    [int]$RetentionDays = 400
)

Set-StrictMode -Version 3.0
. (Join-Path $PSScriptRoot 'Common.ps1')
if ($PSCmdlet.ParameterSetName -eq 'Integrated') { $ConnectionString = New-IdentityConnectionString -SqlServer $SqlServer -Database $Database }

Invoke-IdentitySql -ConnectionString $ConnectionString -Query @"
DELETE d
FROM inventory.Document d
JOIN inventory.Run r ON r.RunId = d.RunId
WHERE r.FinishedAt < DATEADD(day, -@Days, SYSUTCDATETIME())
  AND NOT EXISTS (
      SELECT 1 FROM inventory.CurrentSnapshot c
      WHERE c.RunId = d.RunId AND c.ScopeId = d.ScopeId AND c.Kind = d.Kind
  );

DELETE r
FROM inventory.Run r
WHERE r.FinishedAt < DATEADD(day, -@Days, SYSUTCDATETIME())
  AND NOT EXISTS (SELECT 1 FROM inventory.Document d WHERE d.RunId = r.RunId)
  AND NOT EXISTS (SELECT 1 FROM inventory.CurrentSnapshot c WHERE c.RunId = r.RunId);
"@ -Parameters @{ '@Days' = $RetentionDays } | Out-Null

Write-Output "Removed inventory rows older than $RetentionDays days, keeping the current snapshot."
