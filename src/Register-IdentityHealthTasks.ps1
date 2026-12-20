# Copyright 2026 TrailHound contributors
# SPDX-License-Identifier: Apache-2.0
#Requires -Version 7.6

# Run elevated: registering tasks for another account and reserving an HTTP.sys URL need local administrator rights.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$SqlServer,
    [string]$Database = 'TrailHound',
    [Parameter(Mandatory)]
    [ValidateScript({ $_.Trim() -notin 'NT AUTHORITY\SYSTEM', 'SYSTEM', 'LocalSystem', 'NT AUTHORITY\NETWORK SERVICE', 'NETWORK SERVICE', 'NT AUTHORITY\LOCAL SERVICE', 'LOCAL SERVICE' },
        ErrorMessage = "Run the health tasks as a dedicated least-privilege account such as a gMSA, not the built-in account '{0}'.")]
    [string]$Account,
    [ValidatePattern('^https?://(localhost|127\.0\.0\.1|\[::1\])(:\d+)?/$', ErrorMessage = 'The health site has no authentication, so -Prefix must bind to localhost, 127.0.0.1, or [::1]. Publish it through an authenticating TLS reverse proxy for remote viewing.')]
    [string]$Prefix = 'http://localhost:8088/'
)

Set-StrictMode -Version 3.0
$site = Join-Path $PSScriptRoot 'Start-IdentityHealthSite.ps1'
$telemetry = Join-Path $PSScriptRoot 'Send-IdentityTelemetry.ps1'

$reservation = netsh http show urlacl url=$Prefix | Out-String
if ($reservation -match 'Reserved URL') {
    $users = @([regex]::Matches($reservation, '(?m)^\s*User:\s*(.+?)\s*$') | ForEach-Object { $_.Groups[1].Value })
    if ($users -notcontains $Account) {
        throw "$Prefix is already reserved for $($users -join ', '). Remove that reservation with 'netsh http delete urlacl url=$Prefix' before granting it to $Account."
    }
}
else {
    netsh http add urlacl url=$Prefix user=$Account listen=yes | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "netsh could not reserve $Prefix for $Account (exit code $LASTEXITCODE)." }
}

$principal = New-ScheduledTaskPrincipal -UserId $Account -LogonType Password -RunLevel Limited
$sql = "-SqlServer `"$SqlServer`" -Database `"$Database`""

$siteAction = New-ScheduledTaskAction -Execute 'pwsh.exe' -Argument "-NoProfile -File `"$site`" $sql -Prefix `"$Prefix`""
$siteSettings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName 'TrailHound-HealthSite' -Action $siteAction -Trigger (New-ScheduledTaskTrigger -AtStartup) -Principal $principal -Settings $siteSettings -Force | Out-Null

$telemetryAction = New-ScheduledTaskAction -Execute 'pwsh.exe' -Argument "-NoProfile -File `"$telemetry`" $sql"
$telemetryTrigger = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 15)
Register-ScheduledTask -TaskName 'TrailHound-Telemetry' -Action $telemetryAction -Trigger $telemetryTrigger -Principal $principal -Force | Out-Null
Write-Output "Health site and telemetry tasks registered for $Account; $Prefix is reserved for that account."
