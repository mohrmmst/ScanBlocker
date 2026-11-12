#Requires -Version 5.1
# Run-Host.ps1 - builds (if needed) and runs ScanBlocker.Host elevated.
[CmdletBinding()]
param(
    [string]$Configuration = 'Release',
    [string]$PipeName = 'ScanBlockerPipe',
    [switch]$NoBuild
)

$ErrorActionPreference = 'Stop'
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$csproj = Join-Path $scriptDir 'Host' 'ScanBlocker.Host.csproj'
$exe = Join-Path $scriptDir 'Host' 'bin' $Configuration 'net10.0-windows' 'win-x64' 'ScanBlocker.Host.exe'
if (-not (Test-Path $exe)) {
    $exe = Join-Path $scriptDir 'Host' 'bin' $Configuration 'net10.0-windows' 'ScanBlocker.Host.exe'
}

if (-not $NoBuild -or -not (Test-Path $exe)) {
    Write-Host "Building $csproj "
    dotnet build $csproj -c $Configuration
    if ($LASTEXITCODE -ne 0) { throw 'Build failed.' }
}
if (-not (Test-Path $exe)) { throw "Host exe not found: $exe" }

Write-Host "Launching elevated: $exe --pipe-name $PipeName"
$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = $exe
$psi.Arguments = "--pipe-name $PipeName"
$psi.Verb = 'runas'
$psi.UseShellExecute = $true
try {
    [System.Diagnostics.Process]::Start($psi) | Out-Null
} catch {
    throw "Elevation was declined or failed: $_"
}
Write-Host 'Host launched. Stop it with Ctrl+C in its console window, or Uninstall-HostTask.ps1 if registered as a task.'
