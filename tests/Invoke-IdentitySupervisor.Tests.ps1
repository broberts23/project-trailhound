# Copyright 2026 Identity Evidence contributors
# SPDX-License-Identifier: Apache-2.0

BeforeAll {
    $TestState = @{}
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    . (Join-Path $script:SourceRoot 'Common.ps1')
    $TestState.Supervisor = Join-Path $script:SourceRoot 'Invoke-IdentitySupervisor.ps1'

    function New-SqlUtcValue {
        param([Parameter(Mandatory)][timespan]$Age)
        [datetime]::SpecifyKind([datetime]::UtcNow - $Age, [System.DateTimeKind]::Unspecified)
    }
}

Describe 'Invoke-IdentitySupervisor.ps1' {
    BeforeEach {
        $TestState.SchedulePath = Join-Path $TestDrive 'collectors.json'
        @{ collectors = @(
                @{ name           = 'NeverRan'
                    cronHint      = 'daily 02:00'
                    intervalHours = 24
                    graceMinutes  = 120
                    enabled       = $true 
                }
                @{ name           = 'Disabled'
                    cronHint      = 'weekly Sunday 02:00'
                    intervalHours = 168
                    graceMinutes  = 360
                    enabled       = $false 
                }
                @{ name           = 'Fresh'
                    cronHint      = 'daily 03:00'
                    intervalHours = 24
                    graceMinutes  = 60
                    enabled       = $true 
                }
                @{ name           = 'InsideGrace'
                    cronHint      = 'daily 04:00'
                    intervalHours = 24
                    graceMinutes  = 60
                    enabled       = $true 
                }
                @{ name           = 'Late'
                    cronHint      = 'daily 05:00'
                    intervalHours = 24
                    graceMinutes  = 60
                    enabled       = $true 
                }
                @{ name           = 'NullSuccess'
                    cronHint      = 'hourly'
                    intervalHours = 1
                    graceMinutes  = 30
                    enabled       = $true 
                }
            ) 
        } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $TestState.SchedulePath

        $TestState.Heartbeats = @{
            Fresh       = New-SqlUtcValue ([timespan]::FromHours(1))
            InsideGrace = New-SqlUtcValue ([timespan]::FromMinutes(24 * 60 + 50))
            Late        = New-SqlUtcValue ([timespan]::FromHours(30))
            NullSuccess = $null
        }
        Mock Invoke-IdentitySql {
            $name = $Parameters['@Collector']
            if ($Query -notmatch '^SELECT LastSuccess') { return }
            if (-not $TestState.Heartbeats.ContainsKey($name)) { return , (New-TestDataTable -Columns LastSuccess) }
            , (New-TestDataTable -Rows @(@{ LastSuccess = $TestState.Heartbeats[$name] }) -Columns LastSuccess)
        }
        Mock Write-EventLog { }
        & $TestState.Supervisor -ConnectionString 'Server=sql01' -SchedulePath $TestState.SchedulePath
    }

    It 'syncs every schedule entry into health.Schedule' {
        Should-Invoke Invoke-IdentitySql -Times 6 -Exactly -ParameterFilter { $Query -match 'MERGE health\.Schedule' }
        Should-Invoke Invoke-IdentitySql -Times 1 -Exactly -ParameterFilter {
            $Query -match 'MERGE health\.Schedule' -and $Parameters['@Collector'] -eq 'Disabled' -and $Parameters['@Enabled'] -eq 0 -and $Parameters['@GraceMinutes'] -eq 360 -and $Parameters['@CronHint'] -eq 'weekly Sunday 02:00'
        }
    }

    It 'marks <Collector> overdue: <Overdue>' -ForEach @(
        @{ Collector = 'NeverRan'
            Overdue  = 1 
        }
        @{ Collector = 'Disabled'
            Overdue  = 0 
        }
        @{ Collector = 'Fresh'
            Overdue  = 0 
        }
        @{ Collector = 'InsideGrace'
            Overdue  = 0 
        }
        @{ Collector = 'Late'
            Overdue  = 1 
        }
        @{ Collector = 'NullSuccess'
            Overdue  = 1 
        }
    ) {
        Should-Invoke Invoke-IdentitySql -Times 1 -Exactly -ParameterFilter {
            $Query -match 'MERGE health\.Heartbeat' -and $Parameters['@Collector'] -eq $Collector -and $Parameters['@Overdue'] -eq $Overdue
        }
    }

    It 'raises event 4701 only for overdue collectors' {
        Should-Invoke Write-EventLog -Times 3 -Exactly
        Should-Invoke Write-EventLog -Times 1 -Exactly -ParameterFilter {
            $LogName -eq 'Application' -and $Source -eq 'IdentityEvidence' -and $EventId -eq 4701 -and $EntryType -eq 'Warning' -and $Message -like 'Collector Late never finished inside its window.*'
        }
        Should-NotInvoke Write-EventLog -ParameterFilter { $Message -like '*Collector Disabled *' -or $Message -like '*Collector Fresh *' }
    }

    It 'passes the schedule interval to the next-due calculation' {
        Should-Invoke Invoke-IdentitySql -Times 1 -Exactly -ParameterFilter { $Query -match 'MERGE health\.Heartbeat' -and $Parameters['@Collector'] -eq 'NullSuccess' -and $Parameters['@Hours'] -eq 1 }
    }

    It 'explains why a collector is overdue' {
        Should-Invoke Invoke-IdentitySql -Times 1 -Exactly -ParameterFilter { $Parameters['@Collector'] -eq 'NeverRan' -and $Parameters['@Detail'] -eq 'No successful run is recorded.' }
        Should-Invoke Invoke-IdentitySql -Times 1 -Exactly -ParameterFilter { $Parameters['@Collector'] -eq 'Late' -and $Parameters['@Detail'] -like '*is outside the schedule plus grace.' }
    }
}
