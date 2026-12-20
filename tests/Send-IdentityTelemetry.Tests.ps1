# Copyright 2026 TrailHound contributors
# SPDX-License-Identifier: Apache-2.0

BeforeAll {
    $TestState = @{}
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    . (Join-Path $script:SourceRoot 'Common.ps1')
    $TestState.Telemetry = Join-Path $script:SourceRoot 'Send-IdentityTelemetry.ps1'
    $TestState.OtlpRecord = (Read-JsonFixture 'otlp/logs-request-example.json').resourceLogs[0].scopeLogs[0].logRecords[0]
    $TestState.Heartbeat = New-TestDataTable -Rows @(
        [ordered]@{ Collector = 'User'
            LastSuccess       = [datetime]'2026-12-19T02:00:00'
            LastFailure       = $null
            LastObjectCount   = 1842
            LastExitCode      = 0
            Overdue           = $false
            Detail            = 'Last success.' 
        }
        [ordered]@{ Collector = 'Laps'
            LastSuccess       = $null
            LastFailure       = $null
            LastObjectCount   = $null
            LastExitCode      = $null
            Overdue           = $true
            Detail            = 'No successful run is recorded.' 
        }
        [ordered]@{ Collector = 'Acl'
            LastSuccess       = $null
            LastFailure       = [datetime]'2026-12-19T01:00:00'
            LastObjectCount   = 0
            LastExitCode      = 1
            Overdue           = $false
            Detail            = $null 
        }
    )
}

Describe 'Send-IdentityTelemetry.ps1' {
    BeforeEach {
        Mock Invoke-IdentitySql { , $TestState.Heartbeat }
        Mock Invoke-RestMethod { }
        Mock New-Item { }
        Mock Add-Content { }
    }

    It 'posts an OTLP/HTTP JSON logs request to the collector' {
        & $TestState.Telemetry -ConnectionString 'Server=sql01'
        Should-Invoke Invoke-RestMethod -Times 1 -Exactly -ParameterFilter {
            $Method -eq 'Post' -and $Uri.OriginalString -eq 'http://127.0.0.1:4318/v1/logs' -and $ContentType -eq 'application/json'
        }
        Should-NotInvoke Add-Content
    }

    Context 'payload' {
        BeforeEach {
            Mock Invoke-RestMethod { $TestState.Body = $Body }
            & $TestState.Telemetry -ConnectionString 'Server=sql01' -OtlpEndpoint 'https://otel.contoso.local:4318/v1/logs'
            $TestState.Records = @(($TestState.Body | ConvertFrom-Json).resourceLogs[0].scopeLogs[0].logRecords)
        }

        It 'sends one log record per collector using only fields of the OTLP LogRecord' {
            $TestState.Records.Count | Should-Be 3
            $allowed = @($TestState.OtlpRecord.PSObject.Properties.Name)
            foreach ($record in $TestState.Records) {
                $record.PSObject.Properties.Name | Should-All { $_ -in $allowed }
            }
        }

        It 'encodes timeUnixNano as a decimal string, as the OTLP JSON example does' {
            Should-HaveType -Expected ([string]) -Actual $TestState.OtlpRecord.timeUnixNano
            foreach ($record in $TestState.Records) {
                Should-HaveType -Expected ([string]) -Actual $record.timeUnixNano
                $record.timeUnixNano | Should-MatchString '^\d{19}$'
            }
        }

        It 'warns for overdue collectors and non-zero exits' {
            @($TestState.Records.severityText) | Should-BeCollection @('INFO', 'WARN', 'WARN')
        }

        It 'summarises each heartbeat in the body' {
            $TestState.Records[0].body.stringValue | Should-Be 'User overdue=False exit=0 objects=1842 Last success.'
            $TestState.Records[1].body.stringValue | Should-Be 'Laps overdue=True exit= objects= No successful run is recorded.'
        }
    }

    It 'accepts the endpoint <Endpoint>' -ForEach @(
        @{ Endpoint = 'http://localhost:4318/v1/logs' }
        @{ Endpoint = 'http://[::1]:4318/v1/logs' }
        @{ Endpoint = 'https://otel.contoso.local:4318/v1/logs' }
    ) {
        & $TestState.Telemetry -ConnectionString 'Server=sql01' -OtlpEndpoint $Endpoint
        Should-Invoke Invoke-RestMethod -Times 1 -Exactly -ParameterFilter { $Uri.OriginalString -eq $Endpoint }
    }

    It 'refuses the cleartext or malformed endpoint <Endpoint>' -ForEach @(
        @{ Endpoint = 'http://otel.contoso.local:4318/v1/logs' }
        @{ Endpoint = 'http://10.0.0.5:4318/v1/logs' }
        @{ Endpoint = 'ftp://127.0.0.1/v1/logs' }
        @{ Endpoint = 'otel.contoso.local:4318' }
    ) {
        { & $TestState.Telemetry -ConnectionString 'Server=sql01' -OtlpEndpoint $Endpoint } | Should-Throw -ExceptionMessage '*must use https unless it is a loopback collector*'
        Should-NotInvoke Invoke-RestMethod
        Should-NotInvoke Invoke-IdentitySql
    }

    It 'sends an empty record list when no heartbeat exists' {
        Mock Invoke-IdentitySql { , (New-TestDataTable -Columns Collector, LastSuccess, LastFailure, LastObjectCount, LastExitCode, Overdue, Detail) }
        Mock Invoke-RestMethod { $TestState.Body = $Body }
        & $TestState.Telemetry -ConnectionString 'Server=sql01'
        @(($TestState.Body | ConvertFrom-Json).resourceLogs[0].scopeLogs[0].logRecords).Count | Should-Be 0
    }

    It 'writes the payload to the fallback file and rethrows when the collector is unreachable' {
        Mock Invoke-RestMethod { throw 'No connection could be made because the target machine actively refused it.' }
        { & $TestState.Telemetry -ConnectionString 'Server=sql01' } | Should-Throw -ExceptionMessage 'No connection could be made*'
        $output = Join-Path $script:RepoRoot 'output'
        Should-Invoke New-Item -Times 1 -Exactly -ParameterFilter { $ItemType -eq 'Directory' -and $Path -eq $output }
        Should-Invoke Add-Content -Times 1 -Exactly -ParameterFilter {
            $Path -eq (Join-Path $output 'telemetry-fallback.jsonl') -and ($Value | ConvertFrom-Json).resourceLogs.Count -eq 1
        }
    }
}
