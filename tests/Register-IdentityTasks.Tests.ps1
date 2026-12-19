# Copyright 2026 Identity Evidence contributors
# SPDX-License-Identifier: Apache-2.0

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    $script:Register = Join-Path $script:SourceRoot 'Register-IdentityTasks.ps1'
    $script:Audit = Join-Path $script:SourceRoot 'Invoke-IdentityAudit.ps1'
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
        Mock Register-ScheduledTask { } -RemoveParameterType Action, Trigger
    }

    Context 'with the shipped schedule' {
        BeforeEach {
            $script:Output = & $script:Register -ConnectionString 'Server=sql01;Database=IdentityEvidence' -Scope 'contoso.local'
        }

        It 'registers one task per enabled collector plus the supervisor' {
            $enabled = @($script:Schedule.collectors | Where-Object enabled).Count
            Should-Invoke Register-ScheduledTask -Times ($enabled + 1) -Exactly
            Should-Invoke Register-ScheduledTask -Times 1 -Exactly -ParameterFilter { $TaskName -eq 'IdentityEvidence-Supervisor' }
            $script:Output | Should-Be 'Scheduled tasks registered from schedule/collectors.json.'
        }

        It 'skips disabled collectors' {
            foreach ($name in @($script:Schedule.collectors | Where-Object { -not $_.enabled } | ForEach-Object name)) {
                Should-NotInvoke Register-ScheduledTask -ParameterFilter { $TaskName -eq "IdentityEvidence-$name" }
            }
        }

        It 'runs the audit script for exactly one collector per task' {
            Should-Invoke Register-ScheduledTask -Times 1 -Exactly -ParameterFilter {
                $TaskName -eq 'IdentityEvidence-User' -and
                $Action.Execute -eq 'pwsh.exe' -and
                $Action.Arguments -eq "-NoProfile -File `"$script:Audit`" -ConnectionString `"Server=sql01;Database=IdentityEvidence`" -Scope `"contoso.local`" -Collectors User" -and
                $User -eq 'NT AUTHORITY\SYSTEM' -and $Force
            }
        }

        It 'maps a daily hint to a daily trigger' {
            Should-Invoke Register-ScheduledTask -Times 1 -Exactly -ParameterFilter {
                $TaskName -eq 'IdentityEvidence-User' -and $Trigger.Daily -and $Trigger.At.TimeOfDay -eq [timespan]'02:00'
            }
        }

        It 'maps a weekly hint to a weekly trigger on the named day' {
            Should-Invoke Register-ScheduledTask -Times 1 -Exactly -ParameterFilter {
                $TaskName -eq 'IdentityEvidence-Acl' -and $Trigger.Weekly -and @($Trigger.DaysOfWeek) -contains [System.DayOfWeek]::Sunday -and $Trigger.At.TimeOfDay -eq [timespan]'01:00'
            }
        }

        It 'maps an hourly hint to a repeating trigger starting on the next hour' {
            Should-Invoke Register-ScheduledTask -Times 1 -Exactly -ParameterFilter {
                $TaskName -eq 'IdentityEvidence-PimActivation' -and $Trigger.Once -and $Trigger.RepetitionInterval -eq [timespan]::FromHours(1) -and
                $Trigger.At.Minute -eq 0 -and $Trigger.At -gt (Get-Date).AddHours(-1)
            }
        }

        It 'runs the supervisor every 15 minutes' {
            Should-Invoke Register-ScheduledTask -Times 1 -Exactly -ParameterFilter {
                $TaskName -eq 'IdentityEvidence-Supervisor' -and $Trigger.RepetitionInterval -eq [timespan]::FromMinutes(15) -and
                $Action.Arguments -like '*Invoke-IdentitySupervisor.ps1" -ConnectionString "Server=sql01;Database=IdentityEvidence"'
            }
        }
    }

    It 'registers tasks under a supplied account' {
        & $script:Register -ConnectionString 'Server=sql01' -Scope 'contoso.local' -Account 'CONTOSO\svc-identity$' | Out-Null
        Should-NotInvoke Register-ScheduledTask -ParameterFilter { $User -ne 'CONTOSO\svc-identity$' }
    }

    It 'refuses a schedule hint it cannot translate' {
        Mock Get-Content { '{"collectors":[{"name":"User","cronHint":"monthly 1 02:00","intervalHours":720,"graceMinutes":60,"enabled":true}]}' } -ParameterFilter { $Path -like '*schedule\collectors.json' }
        { & $script:Register -ConnectionString 'Server=sql01' -Scope 'contoso.local' } | Should-Throw -ExceptionMessage "Unsupported schedule hint 'monthly 1 02:00' for User."
        Should-NotInvoke Register-ScheduledTask
    }
}
