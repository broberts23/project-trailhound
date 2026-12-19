# Copyright 2026 TrailHound contributors
# SPDX-License-Identifier: Apache-2.0
#Requires -Version 7.6

[CmdletBinding(DefaultParameterSetName = 'ConnectionString')]
param(
    [Parameter(Mandatory, ParameterSetName = 'ConnectionString')][string]$ConnectionString,
    [Parameter(Mandatory, ParameterSetName = 'Integrated')][string]$SqlServer,
    [Parameter(ParameterSetName = 'Integrated')][string]$Database = 'TrailHound',
    [string]$SchedulePath = (Join-Path (Split-Path $PSScriptRoot -Parent) 'schedule\collectors.json')
)

Set-StrictMode -Version 3.0
. (Join-Path $PSScriptRoot 'Common.ps1')
if ($PSCmdlet.ParameterSetName -eq 'Integrated') { $ConnectionString = New-IdentityConnectionString -SqlServer $SqlServer -Database $Database }

$schedule = Get-Content $SchedulePath -Raw | ConvertFrom-Json
foreach ($item in @($schedule.collectors)) {
    Invoke-IdentitySql -ConnectionString $ConnectionString -Query @"
MERGE health.Schedule AS target
USING (SELECT @Collector AS Collector) AS source
ON target.Collector = source.Collector
WHEN MATCHED THEN UPDATE SET CronHint = @CronHint, GraceMinutes = @GraceMinutes, Enabled = @Enabled
WHEN NOT MATCHED THEN INSERT (Collector, CronHint, GraceMinutes, Enabled)
VALUES (@Collector, @CronHint, @GraceMinutes, @Enabled);
"@ -Parameters @{
        '@Collector' = $item.name
        '@CronHint' = $item.cronHint
        '@GraceMinutes' = [int]$item.graceMinutes
        '@Enabled' = [int][bool]$item.enabled
    } | Out-Null

    $beat = Invoke-IdentitySql -ConnectionString $ConnectionString -Query @"
SELECT LastSuccess FROM health.Heartbeat WHERE Collector = @Collector
"@ -Parameters @{ '@Collector' = $item.name }

    $overdue = $false
    $detail = 'No successful run is recorded.'
    if ($beat.Rows.Count -eq 0 -or $beat.Rows[0].LastSuccess -is [DBNull]) {
        $overdue = [bool]$item.enabled
    }
    else {
        $last = [datetime]::SpecifyKind($beat.Rows[0].LastSuccess, [System.DateTimeKind]::Utc)
        $hours = [int]($item.intervalHours)
        if ((Get-Date).ToUniversalTime() -gt $last.AddHours($hours).AddMinutes([int]$item.graceMinutes)) {
            $overdue = $true
            $detail = "Last success $last is outside the schedule plus grace."
        }
        else { $detail = "Last success $last." }
    }
    if ($overdue) {
        Write-EventLog -LogName Application -Source TrailHound -EventId 4701 -EntryType Warning -Message "Collector $($item.name) never finished inside its window. $detail" -ErrorAction SilentlyContinue
    }
    Invoke-IdentitySql -ConnectionString $ConnectionString -Query @"
MERGE health.Heartbeat AS target
USING (SELECT @Collector AS Collector) AS source
ON target.Collector = source.Collector
WHEN MATCHED THEN UPDATE SET Overdue = @Overdue, NextDue = DATEADD(hour, @Hours, ISNULL(LastSuccess, SYSUTCDATETIME())), Detail = @Detail
WHEN NOT MATCHED THEN INSERT (Collector, Overdue, NextDue, Detail)
VALUES (@Collector, @Overdue, DATEADD(hour, @Hours, SYSUTCDATETIME()), @Detail);
"@ -Parameters @{
        '@Collector' = $item.name
        '@Overdue' = [int]$overdue
        '@Hours' = [int]$item.intervalHours
        '@Detail' = $detail
    } | Out-Null
}
