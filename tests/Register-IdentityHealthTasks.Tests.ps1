# Copyright 2026 TrailHound contributors
# SPDX-License-Identifier: Apache-2.0

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    $script:Register = Join-Path $script:SourceRoot 'Register-IdentityHealthTasks.ps1'
    $script:Site = Join-Path $script:SourceRoot 'Start-IdentityHealthSite.ps1'
    $script:Telemetry = Join-Path $script:SourceRoot 'Send-IdentityTelemetry.ps1'
    $script:Account = 'CONTOSO\gmsa-health$'
}

Describe 'Register-IdentityHealthTasks.ps1' {
    BeforeEach {
        Mock netsh { $global:LASTEXITCODE = 0; '', 'URL Reservations:', '-----------------', '' } -ParameterFilter { $args -contains 'show' }
        Mock netsh { $global:LASTEXITCODE = 0; 'URL reservation successfully added' } -ParameterFilter { $args -contains 'add' }
        Mock New-ScheduledTaskAction { [pscustomobject]@{ Execute = $Execute; Arguments = $Argument } }
        Mock New-ScheduledTaskTrigger { [pscustomobject]@{ AtStartup = [bool]$AtStartup; Once = [bool]$Once; RepetitionInterval = $RepetitionInterval } }
        Mock New-ScheduledTaskPrincipal { [pscustomobject]@{ UserId = $UserId; LogonType = [string]$LogonType; RunLevel = [string]$RunLevel } }
        Mock New-ScheduledTaskSettingsSet { [pscustomobject]@{ ExecutionTimeLimit = $ExecutionTimeLimit; RestartCount = $RestartCount; RestartInterval = $RestartInterval } }
        Mock Register-ScheduledTask { } -RemoveParameterType Action, Trigger, Principal, Settings
    }

    Context 'with a fresh host' {
        BeforeEach {
            $script:Output = & $script:Register -SqlServer 'sql01' -Account $script:Account
        }

        It 'reserves the loopback prefix for the health account' {
            Should-Invoke netsh -Times 1 -Exactly -ParameterFilter {
                ($args -join ' ') -eq "http add urlacl url=http://localhost:8088/ user=$script:Account listen=yes"
            }
        }

        It 'starts the health site at boot with no execution time limit' {
            Should-Invoke Register-ScheduledTask -Times 1 -Exactly -ParameterFilter {
                $TaskName -eq 'TrailHound-HealthSite' -and $Trigger.AtStartup -and
                $Settings.ExecutionTimeLimit -eq [TimeSpan]::Zero -and $Settings.RestartCount -eq 3 -and
                $Action.Arguments -eq "-NoProfile -File `"$script:Site`" -SqlServer `"sql01`" -Database `"TrailHound`" -Prefix `"http://localhost:8088/`""
            }
        }

        It 'sends telemetry every 15 minutes' {
            Should-Invoke Register-ScheduledTask -Times 1 -Exactly -ParameterFilter {
                $TaskName -eq 'TrailHound-Telemetry' -and $Trigger.RepetitionInterval -eq [TimeSpan]::FromMinutes(15) -and
                $Action.Arguments -eq "-NoProfile -File `"$script:Telemetry`" -SqlServer `"sql01`" -Database `"TrailHound`""
            }
        }

        It 'runs both tasks as the health account with a password logon' {
            Should-Invoke Register-ScheduledTask -Times 2 -Exactly
            Should-NotInvoke Register-ScheduledTask -ParameterFilter { $Principal.UserId -ne $script:Account -or $Principal.LogonType -ne 'Password' }
        }

        It 'never writes a connection string into a task action' {
            Should-NotInvoke Register-ScheduledTask -ParameterFilter { $Action.Arguments -match '-ConnectionString|Password\s*=|User ID\s*=|Pwd\s*=' }
        }
    }

    It 'keeps an existing reservation for the same account' {
        Mock netsh { $global:LASTEXITCODE = 0; '', '    Reserved URL            : http://localhost:8088/', "        User: $script:Account", '            Listen: Yes' } -ParameterFilter { $args -contains 'show' }
        & $script:Register -SqlServer 'sql01' -Account $script:Account | Out-Null
        Should-NotInvoke netsh -ParameterFilter { $args -contains 'add' }
        Should-Invoke Register-ScheduledTask -Times 2 -Exactly
    }

    It 'refuses a prefix already reserved for another account' {
        Mock netsh { $global:LASTEXITCODE = 0; '', '    Reserved URL            : http://localhost:8088/', '        User: CONTOSO\someone-else', '            Listen: Yes' } -ParameterFilter { $args -contains 'show' }
        { & $script:Register -SqlServer 'sql01' -Account $script:Account } | Should-Throw -ExceptionMessage '*already reserved for CONTOSO\someone-else*'
        Should-NotInvoke netsh -ParameterFilter { $args -contains 'add' }
        Should-NotInvoke Register-ScheduledTask
    }

    It 'stops when the reservation cannot be added' {
        Mock netsh { $global:LASTEXITCODE = 1; 'Url reservation add failed, Error: 5' } -ParameterFilter { $args -contains 'add' }
        { & $script:Register -SqlServer 'sql01' -Account $script:Account } | Should-Throw -ExceptionMessage '*could not reserve http://localhost:8088/*'
        Should-NotInvoke Register-ScheduledTask
    }

    It 'reserves exactly the prefix it binds' {
        & $script:Register -SqlServer 'sql01' -Account $script:Account -Prefix 'http://127.0.0.1:9099/' | Out-Null
        Should-Invoke netsh -Times 1 -Exactly -ParameterFilter { ($args -join ' ') -like '*add urlacl url=http://127.0.0.1:9099/ *' }
        Should-Invoke Register-ScheduledTask -Times 1 -Exactly -ParameterFilter { $TaskName -eq 'TrailHound-HealthSite' -and $Action.Arguments -like '*-Prefix "http://127.0.0.1:9099/"' }
    }

    It 'refuses the non-loopback prefix <Prefix>' -ForEach @(
        @{ Prefix = 'http://+:8088/' }
        @{ Prefix = 'http://health01.contoso.local:8088/' }
    ) {
        { & $script:Register -SqlServer 'sql01' -Account $script:Account -Prefix $Prefix } | Should-Throw -ExceptionMessage '*must bind to localhost*'
        Should-NotInvoke netsh
    }

    It 'refuses the built-in account <Account>' -ForEach @(
        @{ Account = 'NT AUTHORITY\SYSTEM' }
        @{ Account = 'SYSTEM' }
        @{ Account = 'NT AUTHORITY\NETWORK SERVICE' }
    ) {
        { & $script:Register -SqlServer 'sql01' -Account $Account } | Should-Throw -ExceptionMessage '*dedicated least-privilege account*'
        Should-NotInvoke netsh
        Should-NotInvoke Register-ScheduledTask
    }
}
