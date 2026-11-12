# Run-Panel.ps1 - builds ScanBlocker.csproj then runs the WPF panel (no repair, no auto-restart).
# PowerShell 5.1 compatible. English-only output.

param(
    [ValidateSet('Debug', 'Release')]
    [string]$Config = 'Release'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Push-Location -Path $PSScriptRoot
try {
    $projectPath = Join-Path -Path $PSScriptRoot -ChildPath 'ScanBlocker.csproj'
    if (-not (Test-Path -LiteralPath $projectPath -PathType Leaf)) {
        throw "Project file not found: $projectPath"
    }

    if ($null -eq (Get-Command -Name 'dotnet' -CommandType Application -ErrorAction SilentlyContinue)) {
        throw "The 'dotnet' command was not found. Install the .NET SDK (major version 10 or newer)."
    }

    $sdkVersionText = ([string](& dotnet --version | Select-Object -First 1)).Trim()
    if ($LASTEXITCODE -ne 0) {
        throw "dotnet --version failed with exit code $LASTEXITCODE."
    }
    $sdkMajor = 0
    if (-not [int]::TryParse($sdkVersionText.Split('.')[0], [ref]$sdkMajor)) {
        throw "Unable to parse the selected .NET SDK version: '$sdkVersionText'."
    }
    if ($sdkMajor -lt 10) {
        throw "Selected .NET SDK '$sdkVersionText' is older than the required major version 10."
    }
    Write-Host "Using .NET SDK $sdkVersionText."

    Write-Host "Building: $projectPath (configuration: $Config)"
    & dotnet build $projectPath -c $Config --nologo
    $buildExitCode = $LASTEXITCODE
    if ($buildExitCode -ne 0) {
        Write-Host "Build failed with exit code $buildExitCode."
        exit $buildExitCode
    }

    Write-Host "Build succeeded. Starting the panel."
    & dotnet run --project $projectPath -c $Config --no-build --no-restore
    $runExitCode = $LASTEXITCODE
    exit $runExitCode
}
catch {
    Write-Error -Message $_.Exception.Message -ErrorAction Continue
    exit 1
}
finally {
    Pop-Location
}