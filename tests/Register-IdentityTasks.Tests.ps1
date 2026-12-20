# Copyright 2026 TrailHound contributors
# SPDX-License-Identifier: Apache-2.0

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    $script:Register = Join-Path $script:SourceRoot 'Register-IdentityTasks.ps1'
    $script:Audit = Join-Path $script:SourceRoot 'Invoke-IdentityAudit.ps1'
    $script:Account = 'CONTOSO\gmsa-identity$'
    $script:Schedule = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'schedule\collectors.json') -Raw | ConvertFrom-Json
}

Describe 'Register-IdentityTasks.ps1' {
    BeforeEach {
        Mock New-ScheduledTaskAction { [pscustomobject]@{ 
                Execute   = $Execute
                Arguments = $Argument 
            } }
        Mock New-ScheduledTaskTrigger {
            [pscustomobject]@{ Once = [bool]$Once
                Daily               = [bool]$Daily
                Weekly              = [bool]$Weekly
                At                  = $At
                DaysOfWeek          = $DaysOfWeek
                RepetitionInterval  = $RepetitionInterval 
            }
        }
        Mock New-ScheduledTaskPrincipal { [pscustomobject]@{ UserId = $UserId; LogonType = [string]$LogonType; RunLevel = [string]$RunLevel } }
        Mock Register-ScheduledTask { } -RemoveParameterType Action, Trigger, Principal
    }

    Context 'with the shipped schedule' {
        BeforeEach {
            $script:Output = & $script:Register -SqlServer 'sql01' -Scope 'contoso.local' -Account $script:Account
        }

        It 'registers one task per enabled collector plus the supervisor' {
            $enabled = @($script:Schedule.collectors | Where-Object enabled).Count
            Should-Invoke Register-ScheduledTask -Times ($enabled + 1) -Exactly
            Should-Invoke Register-ScheduledTask -Times 1 -Exactly -ParameterFilter { $TaskName -eq 'TrailHound-Supervisor' }
            $script:Output | Should-Be 'Scheduled tasks registered from schedule/collectors.json.'
        }

        It 'skips disabled collectors' {
            foreach ($name in @($script:Schedule.collectors | Where-Object { -not $_.enabled } | ForEach-Object name)) {
                Should-NotInvoke Register-ScheduledTask -ParameterFilter { $TaskName -eq "TrailHound-$name" }
            }
        }

        It 'runs the audit script for exactly one collector per task' {
            Should-Invoke Register-ScheduledTask -Times 1 -Exactly -ParameterFilter {
                $TaskName -eq 'TrailHound-User' -and
                $Action.Execute -eq 'pwsh.exe' -and
                $Action.Arguments -eq "-NoProfile -File `"$script:Audit`" -SqlServer `"sql01`" -Database `"TrailHound`" -Scope `"contoso.local`" -Collectors User" -and
                $Principal.UserId -eq $script:Account -and $Force
            }
        }

        It 'maps a daily hint to a daily trigger' {
            Should-Invoke Register-ScheduledTask -Times 1 -Exactly -ParameterFilter {
                $TaskName -eq 'TrailHound-User' -and $Trigger.Daily -and $Trigger.At.TimeOfDay -eq [timespan]'02:00'
            }
        }

        It 'maps a weekly hint to a weekly trigger on the named day' {
            Should-Invoke Register-ScheduledTask -Times 1 -Exactly -ParameterFilter {
                $TaskName -eq 'TrailHound-Acl' -and $Trigger.Weekly -and @($Trigger.DaysOfWeek) -contains [System.DayOfWeek]::Sunday -and $Trigger.At.TimeOfDay -eq [timespan]'01:00'
            }
        }

        It 'maps an hourly hint to a repeating trigger starting on the next hour' {
            Should-Invoke Register-ScheduledTask -Times 1 -Exactly -ParameterFilter {
                $TaskName -eq 'TrailHound-PimActivation' -and $Trigger.Once -and $Trigger.RepetitionInterval -eq [timespan]::FromHours(1) -and
                $Trigger.At.Minute -eq 0 -and $Trigger.At -gt (Get-Date).AddHours(-1)
            }
        }

        It 'runs the supervisor every 15 minutes' {
            Should-Invoke Register-ScheduledTask -Times 1 -Exactly -ParameterFilter {
                $TaskName -eq 'TrailHound-Supervisor' -and $Trigger.RepetitionInterval -eq [timespan]::FromMinutes(15) -and
                $Action.Arguments -like '*Invoke-IdentitySupervisor.ps1" -SqlServer "sql01" -Database "TrailHound"'
            }
        }

        It 'runs every task with a password logon so a gMSA needs nobody logged on' {
            Should-Invoke New-ScheduledTaskPrincipal -Times 1 -Exactly -ParameterFilter {
                $UserId -eq $script:Account -and $LogonType -eq 'Password' -and $RunLevel -eq 'Limited'
            }
            Should-NotInvoke Register-ScheduledTask -ParameterFilter { $Principal.UserId -ne $script:Account -or $Principal.LogonType -ne 'Password' }
            Should-NotInvoke Register-ScheduledTask -ParameterFilter { $PSBoundParameters.ContainsKey('User') -or $PSBoundParameters.ContainsKey('Password') }
        }

        It 'never writes a connection string into a task action' {
            Should-NotInvoke Register-ScheduledTask -ParameterFilter { $Action.Arguments -match '-ConnectionString|Password\s*=|User ID\s*=|Pwd\s*=' }
        }
    }

    It 'does not accept a connection string' {
        (Get-Command $script:Register).Parameters.ContainsKey('ConnectionString') | Should-BeFalse
    }

    It 'passes a named database through to every task' {
        & $script:Register -SqlServer 'sql01\audit' -Database 'TrailHoundTest' -Scope 'contoso.local' -Account $script:Account | Out-Null
        Should-NotInvoke Register-ScheduledTask -ParameterFilter { $Action.Arguments -notlike '* -SqlServer "sql01\audit" -Database "TrailHoundTest"*' }
    }

    It 'registers tasks under a supplied account' {
        & $script:Register -SqlServer 'sql01' -Scope 'contoso.local' -Account 'CONTOSO\svc-other$' | Out-Null
        Should-NotInvoke Register-ScheduledTask -ParameterFilter { $Principal.UserId -ne 'CONTOSO\svc-other$' }
    }

    It 'requires the task account' {
        (Get-Command $script:Register).Parameters['Account'].Attributes.Where({ $_ -is [System.Management.Automation.ParameterAttribute] }).Mandatory | Should-BeTrue
    }

    It 'refuses the built-in account <Account>' -ForEach @(
        @{ Account = 'NT AUTHORITY\SYSTEM' }
        @{ Account = 'SYSTEM' }
        @{ Account = 'nt authority\system' }
        @{ Account = 'NT AUTHORITY\NETWORK SERVICE' }
        @{ Account = 'NT AUTHORITY\LOCAL SERVICE' }
    ) {
        { & $script:Register -SqlServer 'sql01' -Scope 'contoso.local' -Account $Account } | Should-Throw -ExceptionMessage '*dedicated least-privilege account*'
        Should-NotInvoke Register-ScheduledTask
    }

    It 'schedules every collector the audit script can run' {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($script:Audit, [ref]$null, [ref]$null)
        $map = $ast.Find({ param($node) $node -is [System.Management.Automation.Language.AssignmentStatementAst] -and "$($node.Left)" -eq '$map' }, $true)
        $collectors = @($map.Right.Expression.KeyValuePairs | ForEach-Object { "$($_.Item1)" } | Sort-Object)
        Should-BeCollection -Expected $collectors -Actual @($script:Schedule.collectors.name | Sort-Object)
    }

    It 'ships target-bound collectors disabled with empty target lists' {
        foreach ($pair in @(@('CaPosture', 'CaComputer'), @('DcProtocol', 'DomainController'), @('HostProtocol', 'ComputerName'), @('LocalGroup', 'ComputerName'))) {
            $entry = $script:Schedule.collectors | Where-Object name -EQ $pair[0]
            $entry.enabled | Should-BeFalse
            @($entry.arguments.($pair[1])).Count | Should-Be 0
        }
    }

    It 'appends schedule arguments as comma-joined values' {
        Mock Get-Content { '{"collectors":[{"name":"LocalGroup","cronHint":"daily 02:00","intervalHours":24,"graceMinutes":60,"enabled":true,"arguments":{"ComputerName":["ws01","srv01"]}}]}' } -ParameterFilter { $Path -like '*schedule\collectors.json' }
        & $script:Register -SqlServer 'sql01' -Scope 'contoso.local' -Account $script:Account | Out-Null
        Should-Invoke Register-ScheduledTask -Times 1 -Exactly -ParameterFilter {
            $TaskName -eq 'TrailHound-LocalGroup' -and $Action.Arguments -like '*-Collectors LocalGroup -ComputerName "ws01,srv01"'
        }
    }

    It 'refuses an enabled <Name> entry without <Target> targets' -ForEach @(
        @{ Name = 'CaPosture'; Target = 'CaComputer'; Arguments = '' }
        @{ Name = 'DcProtocol'; Target = 'DomainController'; Arguments = ',"arguments":{"DomainController":[]}' }
        @{ Name = 'LocalGroup'; Target = 'ComputerName'; Arguments = ',"arguments":{"Server":"dc01"}' }
    ) {
        $json = '{"collectors":[{"name":"' + $Name + '","cronHint":"daily 02:00","intervalHours":24,"graceMinutes":60,"enabled":true' + $Arguments + '}]}'
        Mock Get-Content { $json } -ParameterFilter { $Path -like '*schedule\collectors.json' }
        { & $script:Register -SqlServer 'sql01' -Scope 'contoso.local' -Account $script:Account } | Should-Throw -ExceptionMessage "Collector $Name is enabled but schedule/collectors.json lists no $Target targets for it."
        Should-NotInvoke Register-ScheduledTask
    }

    It 'refuses a schedule hint it cannot translate' {
        Mock Get-Content { '{"collectors":[{"name":"User","cronHint":"monthly 1 02:00","intervalHours":720,"graceMinutes":60,"enabled":true}]}' } -ParameterFilter { $Path -like '*schedule\collectors.json' }
        { & $script:Register -SqlServer 'sql01' -Scope 'contoso.local' -Account $script:Account } | Should-Throw -ExceptionMessage "Unsupported schedule hint 'monthly 1 02:00' for User."
        Should-NotInvoke Register-ScheduledTask
    }
}
