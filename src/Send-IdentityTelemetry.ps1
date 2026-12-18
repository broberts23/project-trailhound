# Copyright 2026 Identity Evidence contributors
# SPDX-License-Identifier: Apache-2.0
#Requires -Version 7.6

[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ConnectionString,
    [string]$OtlpEndpoint = 'http://127.0.0.1:4318/v1/logs'
)

Set-StrictMode -Version 3.0
. (Join-Path $PSScriptRoot 'Common.ps1')
$rows = Invoke-IdentitySql -ConnectionString $ConnectionString -Query @"
SELECT Collector, LastSuccess, LastFailure, LastObjectCount, LastExitCode, Overdue, Detail
FROM health.Heartbeat
"@
$records = foreach ($row in $rows.Rows) {
    @{
        timeUnixNano = [string]([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() * 1000000)
        severityText = if ([int]$row.Overdue -eq 1 -or ([string]$row.LastExitCode -ne '' -and [int]$row.LastExitCode -ne 0)) { 'WARN' } else { 'INFO' }
        body = @{ stringValue = "$($row.Collector) overdue=$($row.Overdue) exit=$($row.LastExitCode) objects=$($row.LastObjectCount) $($row.Detail)" }
    }
}
$payload = @{ resourceLogs = @(@{ scopeLogs = @(@{ logRecords = @($records) }) }) } | ConvertTo-Json -Depth 8
try {
    Invoke-RestMethod -Method Post -Uri $OtlpEndpoint -ContentType 'application/json' -Body $payload | Out-Null
}
catch {
    $dir = Join-Path (Split-Path $PSScriptRoot -Parent) 'output'
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    Add-Content -Path (Join-Path $dir 'telemetry-fallback.jsonl') -Value $payload
    throw
}
