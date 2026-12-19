# Copyright 2026 TrailHound contributors
# SPDX-License-Identifier: Apache-2.0

BeforeAll {
    $TestState = @{}
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    $TestState.Install = Join-Path $script:SourceRoot 'Install-IdentityDatabase.ps1'
    if (-not (Get-Command Invoke-Sqlcmd -ErrorAction SilentlyContinue)) {
        function Invoke-Sqlcmd { param([string]$ConnectionString, [string]$InputFile, [switch]$AbortOnError) }
    }
}

Describe 'Install-IdentityDatabase.ps1' {
    BeforeEach {
        $TestState.Applied = [System.Collections.Generic.List[string]]::new()
        Mock Invoke-Sqlcmd { $TestState.Applied.Add($InputFile) }
    }

    It 'applies the schema, report views, and model scripts in order, stopping on error' {
        $output = & $TestState.Install -ConnectionString 'Server=sql01;Database=TrailHound'
        $expected = 'sql\001_schemas.sql', 'sql\002_report_views.sql', 'sql\003_model.sql' | ForEach-Object { Join-Path $script:RepoRoot $_ }
        Should-BeCollection -Expected $expected -Actual $TestState.Applied.ToArray()
        $TestState.Applied | Should-All { Test-Path -LiteralPath $_ }
        Should-Invoke Invoke-Sqlcmd -Times 3 -Exactly -ParameterFilter { $ConnectionString -eq 'Server=sql01;Database=TrailHound' -and $AbortOnError }
        Should-BeCollection -Expected @('Applied sql\001_schemas.sql', 'Applied sql\002_report_views.sql', 'Applied sql\003_model.sql') -Actual @($output)
    }

    It 'imports SqlServer when Invoke-Sqlcmd is not available' {
        Mock Get-Command { } -ParameterFilter { $Name -eq 'Invoke-Sqlcmd' }
        Mock Import-Module { throw 'The specified module SqlServer was not loaded.' } -ParameterFilter { $Name -eq 'SqlServer' }
        { & $TestState.Install -ConnectionString 'Server=sql01' } | Should-Throw -ExceptionMessage 'The specified module SqlServer was not loaded.'
        Should-NotInvoke Invoke-Sqlcmd
    }

    It 'creates least-privilege collector and export roles in the model script' {
        $sql = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'sql\003_model.sql') -Raw
        foreach ($statement in @(
                'GRANT SELECT, INSERT, UPDATE ON SCHEMA::inventory TO TrailHoundCollector;'
                'GRANT SELECT, INSERT, UPDATE ON SCHEMA::health TO TrailHoundCollector;'
                'DENY DELETE ON SCHEMA::inventory TO TrailHoundCollector;'
                'DENY DELETE ON SCHEMA::health TO TrailHoundCollector;'
                'GRANT SELECT ON SCHEMA::inventory TO TrailHoundExport;'
                'GRANT SELECT, INSERT, UPDATE, DELETE ON SCHEMA::model TO TrailHoundExport;'
            )) {
            $sql.Contains($statement) | Should-BeTrue
        }
        $sql | Should-NotMatchString 'TO TrailHoundCollector[^;]*model|SCHEMA::model TO TrailHoundCollector'
    }

    It 'lets the export role past row-level security, dropping the bound policies before altering the predicate' {
        $sql = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'sql\003_model.sql') -Raw
        $sql | Should-MatchString "OR IS_ROLEMEMBER\(N'TrailHoundExport'\) = 1"
        $sql.IndexOf('DROP SECURITY POLICY') | Should-BeLessThan $sql.IndexOf('CREATE OR ALTER FUNCTION model.fn_scope')
        $sql.IndexOf('CREATE OR ALTER FUNCTION model.fn_scope') | Should-BeLessThan $sql.IndexOf('CREATE SECURITY POLICY')
    }

    It 'stops at the first script that fails' {
        Mock Invoke-Sqlcmd { $TestState.Applied.Add($InputFile)
            throw 'Incorrect syntax near GO.' }
        { & $TestState.Install -ConnectionString 'Server=sql01' } | Should-Throw -ExceptionMessage 'Incorrect syntax near GO.'
        $TestState.Applied.Count | Should-Be 1
    }
}
