# Copyright 2026 Identity Evidence contributors
# SPDX-License-Identifier: Apache-2.0
#Requires -Version 7.6

[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ConnectionString,
    [string]$Prefix = 'http://localhost:8088/'
)

Set-StrictMode -Version 3.0
. (Join-Path $PSScriptRoot 'Common.ps1')

$listener = [System.Net.HttpListener]::new()
$listener.Prefixes.Add($Prefix)
$listener.Start()
Write-Output "Health site listening on $Prefix"
try {
    while ($listener.IsListening) {
        $context = $listener.GetContext()
        $rows = Invoke-IdentitySql -ConnectionString $ConnectionString -Query @"
SELECT s.Collector, s.CronHint, s.GraceMinutes, h.LastAttempt, h.LastSuccess, h.LastFailure,
       h.LastObjectCount, h.LastExitCode, h.Overdue, h.PackageHash, h.Detail
FROM health.Schedule s
LEFT JOIN health.Heartbeat h ON h.Collector = s.Collector
ORDER BY s.Collector
"@
        $body = New-Object System.Text.StringBuilder
        [void]$body.Append('<!DOCTYPE html><html><head><meta charset="utf-8"><title>Identity evidence health</title></head><body>')
        [void]$body.Append('<h1>Collector health</h1><table border="1"><tr><th>Collector</th><th>Schedule</th><th>Last success</th><th>Last failure</th><th>Objects</th><th>Exit</th><th>Overdue</th><th>Detail</th></tr>')
        foreach ($row in $rows.Rows) {
            $overdue = [string]$row.Overdue
            [void]$body.Append("<tr><td>$($row.Collector)</td><td>$($row.CronHint)</td><td>$($row.LastSuccess)</td><td>$($row.LastFailure)</td><td>$($row.LastObjectCount)</td><td>$($row.LastExitCode)</td><td>$overdue</td><td>$($row.Detail)</td></tr>")
        }
        [void]$body.Append('</table></body></html>')
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($body.ToString())
        $context.Response.ContentType = 'text/html; charset=utf-8'
        $context.Response.OutputStream.Write($bytes, 0, $bytes.Length)
        $context.Response.Close()
    }
}
finally {
    $listener.Stop()
}
