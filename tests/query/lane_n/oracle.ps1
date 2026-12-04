# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
param([switch]$BuildFixtures, [string]$Output = 'F:\ownCloud_build\xxsymbols\agents\r2_api2\out')
$ErrorActionPreference = 'Stop'
$laneRoot = 'C:\xxfc_work\xxsymbols\r2api2'
$testDir = Join-Path $laneRoot '_mylibs\xxsymbols\tests\query\lane_n'
New-Item -ItemType Directory -Force -Path $Output | Out-Null
$env:TEMP = Join-Path $laneRoot 'tmp'
$env:TMP = $env:TEMP
$refs = @((Get-ChildItem -LiteralPath (Join-Path $PSHOME 'ref') -Filter *.dll).FullName)
$refs += @((Join-Path $PSHOME 'Microsoft.CodeAnalysis.dll'),(Join-Path $PSHOME 'Microsoft.CodeAnalysis.CSharp.dll'))
Add-Type -Path (Join-Path $testDir 'oracle.cs') -ReferencedAssemblies $refs -CompilerOptions '/nowarn:1701'
Add-Type -Path (Join-Path $testDir 'edge_oracle.cs') -ReferencedAssemblies $refs -CompilerOptions '/nowarn:1701'
if ($BuildFixtures) {
    [PortableOracle]::Build((Join-Path $testDir 'fixture.cs'),$testDir)
    [EdgeOracle]::Build((Join-Path $testDir 'edge_fixture.cs'),$testDir)
}
$paths = @(Get-ChildItem -LiteralPath $testDir -File | Where-Object Extension -In '.pdb','.dll' | Sort-Object Name | ForEach-Object FullName)
$paths += Get-Content -LiteralPath 'F:\ownCloud_build\CPDBRipper\tools\corpus.tsv' | Where-Object { $_ -match 'portable' } | ForEach-Object { ($_ -split "`t")[1] }
foreach ($path in $paths) {
    $name = [IO.Path]::GetFileName($path)
    [PortableOracle]::Dump($path,(Join-Path $output ($name+'.oracle.tsv')))
    if ([IO.Path]::GetExtension($path) -eq '.pdb') {
        [EdgeOracle]::Inspect($path,(Join-Path $output ($name+'.inspect.txt')))
    }
    Write-Output "ORACLE_WRITTEN: $name"
}
$paths | Set-Content -LiteralPath (Join-Path $output 'oracle-inputs.txt') -Encoding utf8
[EdgeOracle]::CheckInvalidSequence((Join-Path $testDir 'signature-only.invalid'), (Join-Path $output 'signature-only.srm-rejection.txt'))
