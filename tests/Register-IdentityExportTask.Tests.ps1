# Copyright 2026 TrailHound contributors
# SPDX-License-Identifier: Apache-2.0

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    $script:Register = Join-Path $script:SourceRoot 'Register-IdentityExportTask.ps1'
    $script:Export = Join-Path $script:SourceRoot 'Export-IdentitySemanticModel.ps1'
    $script:Account = 'CONTOSO\gmsa-export$'
}

Describe 'Register-IdentityExportTask.ps1' {
    BeforeEach {
        Mock New-ScheduledTaskAction { [pscustomobject]@{ Execute = $Execute; Arguments = $Argument } }
        Mock New-ScheduledTaskTrigger { [pscustomobject]@{ Daily = [bool]$Daily; At = $At } }
        Mock New-ScheduledTaskPrincipal { [pscustomobject]@{ UserId = $UserId; LogonType = [string]$LogonType; RunLevel = [string]$RunLevel } }
        Mock Register-ScheduledTask { } -RemoveParameterType Action, Trigger, Principal
    }

    It 'runs the export for the scope daily after the collection window as the export account' {
        & $script:Register -SqlServer 'sql01' -Scope 'contoso.local' -Account $script:Account | Should-Be "Export task for contoso.local registered for $script:Account at 10:00."
        Should-Invoke Register-ScheduledTask -Times 1 -Exactly -ParameterFilter {
            $TaskName -eq 'TrailHound-Export-contoso.local' -and $Force -and
            $Trigger.Daily -and $Trigger.At.TimeOfDay -eq [TimeSpan]'10:00' -and
            $Principal.UserId -eq $script:Account -and $Principal.LogonType -eq 'Password' -and
            $Action.Arguments -eq "-NoProfile -File `"$script:Export`" -SqlServer `"sql01`" -Database `"TrailHound`" -Scope `"contoso.local`""
        }
    }

    It 'accepts a different start time and database' {
        & $script:Register -SqlServer 'sql01\audit' -Database 'TrailHoundTest' -Scope 'contoso.local' -Account $script:Account -At '11:30' | Out-Null
        Should-Invoke Register-ScheduledTask -Times 1 -Exactly -ParameterFilter {
            $Trigger.At.TimeOfDay -eq [TimeSpan]'11:30' -and $Action.Arguments -like '* -SqlServer "sql01\audit" -Database "TrailHoundTest" *'
        }
    }

    It 'refuses the built-in account <Account>' -ForEach @(
        @{ Account = 'NT AUTHORITY\SYSTEM' }
        @{ Account = 'LocalSystem' }
        @{ Account = 'NT AUTHORITY\LOCAL SERVICE' }
    ) {
        { & $script:Register -SqlServer 'sql01' -Scope 'contoso.local' -Account $Account } | Should-Throw -ExceptionMessage '*dedicated least-privilege account*'
        Should-NotInvoke Register-ScheduledTask
    }
}
