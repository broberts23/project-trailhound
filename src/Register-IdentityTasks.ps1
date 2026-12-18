# Copyright 2026 Identity Evidence contributors
# SPDX-License-Identifier: Apache-2.0
#Requires -Version 7.6

[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ConnectionString,
    [Parameter(Mandatory)][string]$Scope,
    [string]$Account = 'NT AUTHORITY\SYSTEM'
)

Set-StrictMode -Version 3.0
$schedule = Get-Content (Join-Path (Split-Path $PSScriptRoot -Parent) 'schedule\collectors.json') -Raw | ConvertFrom-Json
$audit = Join-Path $PSScriptRoot 'Invoke-IdentityAudit.ps1'
$supervisor = Join-Path $PSScriptRoot 'Invoke-IdentitySupervisor.ps1'
foreach ($item in @($schedule.collectors)) {
    $action = New-ScheduledTaskAction -Execute 'pwsh.exe' -Argument "-NoProfile -File `"$audit`" -ConnectionString `"$ConnectionString`" -Scope `"$Scope`" -Collectors $($item.name)"
    $trigger = New-ScheduledTaskTrigger -Daily -At '02:00'
    Register-ScheduledTask -TaskName "IdentityEvidence-$($item.name)" -Action $action -Trigger $trigger -User $Account -Force | Out-Null
}
$watch = New-ScheduledTaskAction -Execute 'pwsh.exe' -Argument "-NoProfile -File `"$supervisor`" -ConnectionString `"$ConnectionString`""
Register-ScheduledTask -TaskName 'IdentityEvidence-Supervisor' -Action $watch -Trigger (New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 15)) -User $Account -Force | Out-Null
Write-Output 'Scheduled tasks registered. Adjust each trigger to schedule/collectors.json before production use.'
