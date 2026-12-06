# Builds target\release\PoisAV-<version>-x64.msi from a release build.
# Needs WiX 6 (`dotnet tool install --global wix --version 6.0.2`) and its
# util extension (`wix extension add --global WixToolset.Util.wixext/6.0.2`).
# Run from anywhere; paths are relative to the repository root.

param(
    # Skip `cargo build --release` (CI builds first).
    [switch]$NoBuild
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$meta = cargo metadata --no-deps --format-version 1 | ConvertFrom-Json
$version = ($meta.packages | Where-Object { $_.name -eq 'poisav-cli' }).version
# MSI versions are three numbers; drop any pre-release part.
$msiVersion = ($version -split '-')[0]

if (-not $NoBuild) {
    cargo build --release -p poisav-cli -p poisav-service
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

$out = "target\release\PoisAV-$version-x64.msi"
wix build packaging\wix\PoisAV.wxs `
    -arch x64 `
    -ext WixToolset.Util.wixext `
    -d Version=$msiVersion `
    -d BinDir=target\release `
    -o $out
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Write-Host "Built $out"
