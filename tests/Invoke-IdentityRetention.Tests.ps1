# Copyright 2026 TrailHound contributors
# SPDX-License-Identifier: Apache-2.0

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    . (Join-Path $script:SourceRoot 'Common.ps1')
    $script:Retention = Join-Path $script:SourceRoot 'Invoke-IdentityRetention.ps1'
}

Describe 'Invoke-IdentityRetention.ps1' {
    BeforeEach { Mock Invoke-IdentitySql { } }

    It 'keeps <Days> days by default or when asked' -ForEach @(
        @{ Arguments = @{}
            Days     = 400 
        }
        @{ Arguments = @{ RetentionDays = 30 }
            Days     = 30 
        }
    ) {
        $output = & $script:Retention -ConnectionString 'Server=sql01' @Arguments
        $output | Should-Be "Removed inventory rows older than $Days days, keeping the current snapshot."
        Should-Invoke Invoke-IdentitySql -Times 1 -Exactly -ParameterFilter { $Parameters['@Days'] -eq $Days -and $ConnectionString -eq 'Server=sql01' }
    }

    It 'connects with integrated authentication when given -SqlServer' {
        & $script:Retention -SqlServer 'sql01' -Database 'TrailHoundTest' | Out-Null
        Should-Invoke Invoke-IdentitySql -Times 1 -Exactly -ParameterFilter { $ConnectionString -eq 'Server=sql01;Database=TrailHoundTest;Integrated Security=true;Encrypt=true' }
    }

    It 'refuses -SqlServer together with -ConnectionString' {
        { & $script:Retention -ConnectionString 'Server=sql01' -SqlServer 'sql01' } | Should-Throw -ExceptionMessage '*Parameter set cannot be resolved*'
    }

    It 'never deletes documents or runs referenced by the current snapshot' {
        & $script:Retention -ConnectionString 'Server=sql01' | Out-Null
        Should-Invoke Invoke-IdentitySql -Times 1 -Exactly -ParameterFilter {
            $Query -match 'DELETE d\s+FROM inventory\.Document d' -and
            $Query -match 'DELETE r\s+FROM inventory\.Run r' -and
            ([regex]::Matches($Query, 'NOT EXISTS \(\s*SELECT 1 FROM inventory\.CurrentSnapshot c')).Count -eq 2 -and
            $Query -match 'DATEADD\(day, -@Days, SYSUTCDATETIME\(\)\)'
        }
    }
}
