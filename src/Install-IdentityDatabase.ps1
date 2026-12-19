# Copyright 2026 Identity Evidence contributors
# SPDX-License-Identifier: Apache-2.0
#Requires -Version 7.6

[CmdletBinding()]
param([Parameter(Mandatory)][string]$ConnectionString)

Set-StrictMode -Version 3.0
if (-not (Get-Command Invoke-Sqlcmd -ErrorAction SilentlyContinue)) {
    Import-Module SqlServer -ErrorAction Stop
}
$root = Split-Path $PSScriptRoot -Parent
foreach ($file in @('sql\001_schemas.sql', 'sql\002_report_views.sql', 'sql\003_model.sql')) {
    Invoke-Sqlcmd -ConnectionString $ConnectionString -InputFile (Join-Path $root $file) -AbortOnError
    Write-Output "Applied $file"
}
