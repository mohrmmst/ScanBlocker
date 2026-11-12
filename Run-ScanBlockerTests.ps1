[CmdletBinding()]
param (
    [Parameter(Mandatory = $true)]
    [string]$Root,

    [Parameter(Mandatory = $false)]
    [ValidateSet('Debug', 'Release')]
    [string]$Configuration = 'Debug',

    [Parameter(Mandatory = $false)]
    [switch]$TransportOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Resolve-NormalizedPath {
    param ([string]$Path)
    if ([System.IO.Path]::IsPathRooted($Path)) {
        return [System.IO.Path]::GetFullPath($Path)
    }
    return [System.IO.Path]::GetFullPath([System.IO.Path]::Combine((Get-Location).Path, $Path))
}

$resolvedRoot = Resolve-NormalizedPath -Path $Root
if (-not (Test-Path -LiteralPath $resolvedRoot -PathType Container)) {
    throw "Root directory does not exist: $resolvedRoot"
}

# 1. Locate test project file
$testProjCandidate1 = [System.IO.Path]::Combine($resolvedRoot, 'src', 'ScanBlocker.Tests', 'ScanBlocker.Tests.csproj')
$testProjCandidate2 = [System.IO.Path]::Combine($resolvedRoot, 'ScanBlocker.Tests', 'ScanBlocker.Tests.csproj')

$testProjectPath = $null
if (Test-Path -LiteralPath $testProjCandidate1 -PathType Leaf) {
    $testProjectPath = $testProjCandidate1
} elseif (Test-Path -LiteralPath $testProjCandidate2 -PathType Leaf) {
    $testProjectPath = $testProjCandidate2
} else {
    $foundProjects = @(Get-ChildItem -LiteralPath $resolvedRoot -Filter 'ScanBlocker.Tests.csproj' -Recurse -File -ErrorAction SilentlyContinue)
    if ($foundProjects.Count -gt 0) {
        $testProjectPath = $foundProjects[0].FullName
    } else {
        throw "Could not locate 'ScanBlocker.Tests.csproj' under root: $resolvedRoot"
    }
}

Write-Host "Test project found at: $testProjectPath" -ForegroundColor Cyan

# 2. Check for duplicate class declarations in test project directory (excluding bin/obj)
$testProjectDir = [System.IO.Path]::GetDirectoryName($testProjectPath)
$allCsFiles = @(Get-ChildItem -LiteralPath $testProjectDir -Filter '*.cs' -Recurse -File -ErrorAction SilentlyContinue)

$duplicateFiles = @()
$className = 'LengthPrefixedMessageTransportTests'
$classRegex = [regex]::new('class\s+' + [regex]::Escape($className) + '')

foreach ($file in $allCsFiles) {
    $relativePath = $file.FullName.Substring($testProjectDir.Length).TrimStart([System.IO.Path]::DirectorySeparatorChar, [System.IO.Path]::AltDirectorySeparatorChar)
    $pathSegments = $relativePath.Split([System.IO.Path]::DirectorySeparatorChar, [System.IO.Path]::AltDirectorySeparatorChar)
    if ($pathSegments -contains 'bin' -or $pathSegments -contains 'obj') {
        continue
    }

    $content = [System.IO.File]::ReadAllText($file.FullName)
    if ($classRegex.IsMatch($content)) {
        $duplicateFiles += $file.FullName
    }
}

if ($duplicateFiles.Count -gt 1) {
    $fileList = $duplicateFiles -join "`n - "
    throw "Duplicate definition of class '$className' found in multiple source files:`n - $fileList`nPlease remove or consolidate conflicting test files before running tests."
}

# 3. Validate dotnet CLI availability
$dotnetCmd = Get-Command 'dotnet' -ErrorAction SilentlyContinue
if (-not $dotnetCmd) {
    throw "'dotnet' CLI tool was not found in PATH. Please install .NET SDK or ensure it is available in system PATH."
}

# 4. Prepare test execution arguments
$resultsDir = [System.IO.Path]::Combine($testProjectDir, 'TestResults')
if (-not (Test-Path -LiteralPath $resultsDir -PathType Container)) {
    [System.IO.Directory]::CreateDirectory($resultsDir) | Out-Null
}

$dotnetArgs = @(
    'test',
    $testProjectPath,
    '-c', $Configuration,
    '--results-directory', $resultsDir,
    '--logger', 'trx;LogFileName=TestResults.trx'
)

if ($TransportOnly) {
    $dotnetArgs += @(
        '--filter',
        'FullyQualifiedName~ScanBlocker.Tests.LengthPrefixedMessageTransportTests'
    )
}

Write-Host "Executing: dotnet $($dotnetArgs -join ' ')" -ForegroundColor Cyan

# 5. Execute dotnet test with native argument array
& $dotnetCmd.Source $dotnetArgs
$exitCode = $LASTEXITCODE

if ($exitCode -ne 0) {
    throw "dotnet test execution failed with exit code: $exitCode"
}

Write-Host "All tests completed successfully." -ForegroundColor Green
