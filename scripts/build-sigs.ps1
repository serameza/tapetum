# Build tapetum signature databases from the libraries installed on this machine.
# tapetum names library functions by signature; no database is distributed with it,
# since one is derived from the code of the libraries it was built from.
# usage:
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build-sigs.ps1
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build-sigs.ps1 -Names kernel32,user32,ntdll -OutDir D:\sigs
param(
    [string]$Tapetum = (Join-Path $PSScriptRoot '..\target\release\tapetum.exe'),
    [string]$OutDir = (Join-Path $PSScriptRoot '..\sigs'),
    [string]$System32 = (Join-Path $env:SystemRoot 'System32'),
    [string[]]$Names = @(
        'kernel32', 'kernelbase', 'user32', 'ntdll', 'gdi32', 'advapi32', 'ws2_32', 'msvcrt', 'ucrtbase',
        'ole32', 'oleaut32', 'shell32', 'crypt32', 'wininet', 'dbghelp', 'psapi', 'combase', 'sechost',
        'rpcrt4', 'shlwapi', 'setupapi', 'bcrypt', 'bcryptprimitives'
    )
)

$ErrorActionPreference = 'Stop'
# (a comma-separated list given from another shell arrives as one string)
$Names = @($Names | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
if (-not (Test-Path $Tapetum)) { throw "tapetum not found at '$Tapetum' (build it: cargo build --release)" }
$Tapetum = (Resolve-Path $Tapetum).Path
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

# the C++ runtimes too, whichever versions are installed
$extra = @(Get-ChildItem -Path $System32 -File | Where-Object { $_.Name -match '^(vcruntime|msvcp|concrt|vccorlib)[0-9a-z_]*\.dll$' } |
    ForEach-Object { $_.BaseName })
$arch = if ([Environment]::Is64BitOperatingSystem) { 'x64' } else { 'x86' }

$built = 0
$signatures = 0
foreach ($name in (@($Names) + $extra | Select-Object -Unique)) {
    $dll = Join-Path $System32 "$name.dll"
    if (-not (Test-Path $dll)) { Write-Warning "not installed: $dll"; continue }
    $out = Join-Path $OutDir "$name-$arch.reasig"
    $line = & $Tapetum flirt-build $dll $name $out 2>&1
    if ($LASTEXITCODE -ne 0) { Write-Warning "${name}: $line"; continue }
    $built++
    $signatures += [int]([regex]::Match("$line", 'wrote (\d+) signatures').Groups[1].Value)
}
Write-Host "$built database(s), $signatures signatures -> $OutDir"
Write-Host "tapetum loads them from ./sigs (or $OutDir through REA_SIGS); check with: tapetum flirt-scan <binary> <db.reasig>"
