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
    if (-not $item.enabled) { continue }
    $action = New-ScheduledTaskAction -Execute 'pwsh.exe' -Argument "-NoProfile -File `"$audit`" -ConnectionString `"$ConnectionString`" -Scope `"$Scope`" -Collectors $($item.name)"
    $hint = [string]$item.cronHint
    if ($hint -eq 'hourly') {
        $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).Date.AddHours((Get-Date).Hour + 1) -RepetitionInterval (New-TimeSpan -Hours 1)
    }
    elseif ($hint -match '^weekly (\w+) (\d{2}:\d{2})$') {
        $trigger = New-ScheduledTaskTrigger -Weekly -DaysOfWeek $Matches[1] -At $Matches[2]
    }
    elseif ($hint -match '^daily (\d{2}:\d{2})$') {
        $trigger = New-ScheduledTaskTrigger -Daily -At $Matches[1]
    }
    else {
        throw "Unsupported schedule hint '$hint' for $($item.name)."
    }
    Register-ScheduledTask -TaskName "IdentityEvidence-$($item.name)" -Action $action -Trigger $trigger -User $Account -Force | Out-Null
}

$watch = New-ScheduledTaskAction -Execute 'pwsh.exe' -Argument "-NoProfile -File `"$supervisor`" -ConnectionString `"$ConnectionString`""
$watchTrigger = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 15)
Register-ScheduledTask -TaskName 'IdentityEvidence-Supervisor' -Action $watch -Trigger $watchTrigger -User $Account -Force | Out-Null
Write-Output 'Scheduled tasks registered from schedule/collectors.json.'
