# Copyright 2026 TrailHound contributors
# SPDX-License-Identifier: Apache-2.0

BeforeAll {
    $TestState = @{}
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    . (Join-Path $script:SourceRoot 'Common.ps1')
    $TestState.Site = Join-Path $script:SourceRoot 'Start-IdentityHealthSite.ps1'
}

Describe 'Start-IdentityHealthSite.ps1' {
    BeforeEach {
        $TestState.Listener = New-FakeHealthListener
        Mock New-IdentityHealthListener { $TestState.Listener }
        Mock Invoke-IdentitySql {
            New-TestDataTable -Rows @(
                [ordered]@{
                    Collector = 'User'; CronHint = 'daily 02:00'; GraceMinutes = 120
                    LastAttempt = [datetime]'2026-12-19T02:00:00'; LastSuccess = [datetime]'2026-12-19T02:00:00'; LastFailure = $null
                    LastObjectCount = 1842; LastExitCode = 0; Overdue = $false
                    PackageHash = 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
                }
            )
        }
    }

    It 'serves the heartbeat table as encoded HTML' {
        $output = & $TestState.Site -ConnectionString 'Server=sql01' -Prefix 'http://localhost:9099/'
        $output | Should-Be 'Health site listening on http://localhost:9099/'
        Should-Invoke New-IdentityHealthListener -Times 1 -Exactly -ParameterFilter { $Prefix -eq 'http://localhost:9099/' }
        $html = [System.Text.Encoding]::UTF8.GetString($TestState.Listener.Response.OutputStream.ToArray())
        $html | Should-MatchString '<td>User</td><td>daily 02:00</td>'
        $TestState.Listener.Response.ContentType | Should-Be 'text/html; charset=utf-8'
        $TestState.Listener.Response.Closed | Should-BeTrue
        $TestState.Listener.Stopped | Should-BeTrue
    }

    It 'joins the schedule to the heartbeat so never-run collectors appear' {
        & $TestState.Site -ConnectionString 'Server=sql01' | Out-Null
        Should-Invoke Invoke-IdentitySql -Times 1 -Exactly -ParameterFilter {
            $ConnectionString -eq 'Server=sql01' -and $Query -match 'FROM health\.Schedule s' -and $Query -match 'LEFT JOIN health\.Heartbeat h'
        }
    }

    It 'never reads collector exception text' {
        & $TestState.Site -ConnectionString 'Server=sql01' | Out-Null
        Should-Invoke Invoke-IdentitySql -Times 1 -Exactly -ParameterFilter { $Query -notmatch 'Detail' }
    }

    It 'accepts the loopback prefix <Prefix>' -ForEach @(
        @{ Prefix = 'http://localhost:8088/' }
        @{ Prefix = 'http://127.0.0.1:8088/' }
        @{ Prefix = 'http://[::1]:8088/' }
        @{ Prefix = 'https://localhost/' }
    ) {
        & $TestState.Site -ConnectionString 'Server=sql01' -Prefix $Prefix | Out-Null
        Should-Invoke New-IdentityHealthListener -Times 1 -Exactly
    }

    It 'refuses the non-loopback prefix <Prefix>' -ForEach @(
        @{ Prefix = 'http://+:8088/' }
        @{ Prefix = 'http://*:8088/' }
        @{ Prefix = 'http://0.0.0.0:8088/' }
        @{ Prefix = 'http://health01.contoso.local:8088/' }
        @{ Prefix = 'http://localhost.contoso.local:8088/' }
    ) {
        { & $TestState.Site -ConnectionString 'Server=sql01' -Prefix $Prefix } | Should-Throw -ExceptionMessage '*must bind to localhost*'
        Should-Invoke New-IdentityHealthListener -Times 0 -Exactly
    }

    It 'stops the listener when a request fails' {
        Mock Invoke-IdentitySql { throw 'Login failed for user.' }
        { & $TestState.Site -ConnectionString 'Server=sql01' } | Should-Throw -ExceptionMessage 'Login failed for user.'
        $TestState.Listener.Stopped | Should-BeTrue
    }
}
