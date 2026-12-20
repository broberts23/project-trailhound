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
        ErrorMessage = "Run the export task as a dedicated least-privilege account such as a gMSA, not the built-in account '{0}'.")]
    [string]$Account,
    # The shipped daily collectors finish by 07:40 with up to three hours of grace.
    [ValidatePattern('^\d{2}:\d{2}$')][string]$At = '10:00'
)

Set-StrictMode -Version 3.0
$export = Join-Path $PSScriptRoot 'Export-IdentitySemanticModel.ps1'
$principal = New-ScheduledTaskPrincipal -UserId $Account -LogonType Password -RunLevel Limited
$action = New-ScheduledTaskAction -Execute 'pwsh.exe' -Argument "-NoProfile -File `"$export`" -SqlServer `"$SqlServer`" -Database `"$Database`" -Scope `"$Scope`""
Register-ScheduledTask -TaskName "TrailHound-Export-$Scope" -Action $action -Trigger (New-ScheduledTaskTrigger -Daily -At $At) -Principal $principal -Force | Out-Null
Write-Output "Export task for $Scope registered for $Account at $At."
