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

$listener = New-IdentityHealthListener -Prefix $Prefix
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
        $bytes = [System.Text.Encoding]::UTF8.GetBytes((ConvertTo-IdentityHealthHtml -Rows @($rows.Rows)))
        $context.Response.ContentType = 'text/html; charset=utf-8'
        $context.Response.OutputStream.Write($bytes, 0, $bytes.Length)
        $context.Response.Close()
    }
}
finally {
    $listener.Stop()
}
