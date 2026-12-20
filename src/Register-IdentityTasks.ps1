# Copyright 2026 TrailHound contributors
# SPDX-License-Identifier: Apache-2.0
#Requires -Version 7.6

[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$SqlServer,
    [string]$Database = 'TrailHound',
    [Parameter(Mandatory)][string]$Scope,
    [Parameter(Mandatory)]
    [ValidateScript({ $_.Trim() -notin 'NT AUTHORITY\SYSTEM', 'SYSTEM', 'LocalSystem', 'NT AUTHORITY\NETWORK SERVICE', 'NETWORK SERVICE', 'NT AUTHORITY\LOCAL SERVICE', 'LOCAL SERVICE' },
        ErrorMessage = "Run the collection tasks as a dedicated least-privilege account such as a gMSA, not the built-in account '{0}'.")]
    [string]$Account
)

Set-StrictMode -Version 3.0
$schedule = Get-Content (Join-Path (Split-Path $PSScriptRoot -Parent) 'schedule\collectors.json') -Raw | ConvertFrom-Json
$audit = Join-Path $PSScriptRoot 'Invoke-IdentityAudit.ps1'
$supervisor = Join-Path $PSScriptRoot 'Invoke-IdentitySupervisor.ps1'
# Password logon lets Task Scheduler fetch the gMSA password and run with nobody logged on.
$principal = New-ScheduledTaskPrincipal -UserId $Account -LogonType Password -RunLevel Limited

$requiredTargets = @{
    CaPosture = 'CaComputer'
    DcProtocol = 'DomainController'
    HostProtocol = 'ComputerName'
    LocalGroup = 'ComputerName'
}

foreach ($item in @($schedule.collectors)) {
    if (-not $item.enabled) { continue }
    $arguments = $item.PSObject.Properties['arguments']
    $required = $requiredTargets[[string]$item.name]
    if ($required) {
        $targets = if ($arguments) { $arguments.Value.PSObject.Properties[$required] }
        if (-not $targets -or -not @($targets.Value | Where-Object { $_ }).Count) {
            throw "Collector $($item.name) is enabled but schedule/collectors.json lists no $required targets for it."
        }
    }
    $extra = if ($arguments) {
        foreach ($property in $arguments.Value.PSObject.Properties) { " -$($property.Name) `"$(@($property.Value) -join ',')`"" }
    }
    $action = New-ScheduledTaskAction -Execute 'pwsh.exe' -Argument "-NoProfile -File `"$audit`" -SqlServer `"$SqlServer`" -Database `"$Database`" -Scope `"$Scope`" -Collectors $($item.name)$(-join $extra)"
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
    Register-ScheduledTask -TaskName "TrailHound-$($item.name)" -Action $action -Trigger $trigger -Principal $principal -Force | Out-Null
}

$watch = New-ScheduledTaskAction -Execute 'pwsh.exe' -Argument "-NoProfile -File `"$supervisor`" -SqlServer `"$SqlServer`" -Database `"$Database`""
$watchTrigger = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 15)
Register-ScheduledTask -TaskName 'TrailHound-Supervisor' -Action $watch -Trigger $watchTrigger -Principal $principal -Force | Out-Null
Write-Output 'Scheduled tasks registered from schedule/collectors.json.'
