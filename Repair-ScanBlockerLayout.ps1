#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$ProjectRoot = 'C:\Users\Asus\Desktop\Scan Blocker'
)

$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $ProjectRoot -PathType Container)) {
    throw "Project root directory not found: $ProjectRoot"
}
$ProjectRoot = (Resolve-Path -LiteralPath $ProjectRoot).ProviderPath
$parentPath = Split-Path -Parent $ProjectRoot
if ([string]::IsNullOrWhiteSpace($parentPath)) {
    throw 'ProjectRoot must have a parent directory for the sibling backup.'
}
$srcPath = Join-Path $ProjectRoot 'src'
$contractsPath = Join-Path $srcPath 'ScanBlocker.Contracts'
$contractsProject = Join-Path $contractsPath 'ScanBlocker.Contracts.csproj'
$rootProps = Join-Path $ProjectRoot 'Directory.Build.props'
$solutionPath = Join-Path $ProjectRoot 'ScanBlocker.slnx'
$transportSource = Join-Path $contractsPath 'Transport'
$transportDestination = Join-Path $srcPath 'Transport'

foreach ($directory in @($srcPath, $contractsPath)) {
    if (-not (Test-Path -LiteralPath $directory -PathType Container)) {
        throw "Required directory not found: $directory"
    }
}
foreach ($file in @($contractsProject, $rootProps)) {
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) {
        throw "Required file not found: $file"
    }
}
if ((Test-Path -LiteralPath $solutionPath) -and -not (Test-Path -LiteralPath $solutionPath -PathType Leaf)) {
    throw "The root solution path is not a file: $solutionPath"
}
foreach ($directory in @($transportSource, $transportDestination)) {
    if ((Test-Path -LiteralPath $directory) -and -not (Test-Path -LiteralPath $directory -PathType Container)) {
        throw "Transport path exists but is not a directory: $directory"
    }
}
$sourceExists = Test-Path -LiteralPath $transportSource -PathType Container
$destinationExists = Test-Path -LiteralPath $transportDestination -PathType Container
if ($sourceExists -eq $destinationExists) {
    throw 'Exactly one Transport directory must exist: the Contracts child or src\Transport. No changes were made.'
}
$activeTransport = if ($sourceExists) { $transportSource } else { $transportDestination }
$transportProject = Join-Path $activeTransport 'ScanBlocker.Transport.csproj'
if (-not (Test-Path -LiteralPath $transportProject -PathType Leaf)) {
    throw "Required file not found: $transportProject"
}
$directSources = @(Get-ChildItem -LiteralPath $activeTransport -Filter '*.cs' -File -Force)
if ($directSources.Count -lt 1) {
    throw "Transport must contain at least one direct .cs file: $activeTransport"
}

# Validate the existing reference against the intended layout before any writes.
$projectXml = New-Object System.Xml.XmlDocument
$projectXml.XmlResolver = $null
$projectXml.Load($transportProject)
$expectedReference = '../ScanBlocker.Contracts/ScanBlocker.Contracts.csproj'
$references = @($projectXml.SelectNodes('//*[local-name()="ProjectReference"]'))
$matchingReferences = @($references | Where-Object {
    $_.GetAttribute('Include').Replace('\', '/') -ceq $expectedReference
})
if ($matchingReferences.Count -lt 1) {
    throw "Transport must already reference $expectedReference. The project will not be edited."
}
foreach ($reference in $matchingReferences) {
    $include = $reference.GetAttribute('Include').Replace('/', '\')
    $resolvedReference = [System.IO.Path]::GetFullPath((Join-Path $transportDestination $include))
    if (-not [string]::Equals($resolvedReference, [System.IO.Path]::GetFullPath($contractsProject), [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "Transport reference does not resolve to the required Contracts project: $resolvedReference"
    }
    if (-not (Test-Path -LiteralPath $resolvedReference -PathType Leaf)) {
        throw "Transport reference target does not exist: $resolvedReference"
    }
}

$dotnetCommand = Get-Command -Name 'dotnet' -CommandType Application -ErrorAction Stop | Select-Object -First 1
$dotnetPath = $dotnetCommand.Source
# Resolve the selected SDK from the project root, including any global.json.
Push-Location -LiteralPath $ProjectRoot
try {
    $sdkOutput = @(& $dotnetPath --version)
    if ($LASTEXITCODE -ne 0) {
        throw 'Unable to determine the selected dotnet SDK version.'
    }
    $sdkVersion = ($sdkOutput -join [Environment]::NewLine).Trim()
    if ($sdkVersion -notmatch '^(\d+)\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$') {
        throw "Unrecognized dotnet SDK version: $sdkVersion"
    }
    if ([int]$Matches[1] -lt 10) {
        throw "dotnet SDK major version 10 or newer is required; selected SDK: $sdkVersion"
    }
}
finally {
    Pop-Location
}
Write-Host "Selected dotnet SDK: $sdkVersion"

# All preflight checks have passed. Back up before changing the layout.
$backupName = 'ScanBlocker-layout-backup-{0}-{1}' -f (Get-Date -Format 'yyyyMMdd-HHmmss-fff'), ([guid]::NewGuid().ToString('N'))
$backupPath = Join-Path $parentPath $backupName
New-Item -ItemType Directory -Path $backupPath | Out-Null
Write-Host "Backup folder: $backupPath"
Copy-Item -LiteralPath $srcPath -Destination (Join-Path $backupPath 'src') -Recurse -Force
Copy-Item -LiteralPath $rootProps -Destination (Join-Path $backupPath 'Directory.Build.props') -Force
if (Test-Path -LiteralPath $solutionPath -PathType Leaf) {
    Copy-Item -LiteralPath $solutionPath -Destination (Join-Path $backupPath 'ScanBlocker.slnx') -Force
}
Write-Host "Backup completed: $backupPath"

if ($sourceExists) {
    Move-Item -LiteralPath $transportSource -Destination $transportDestination
}
$retiredPath = Join-Path $backupPath 'retired-build-files'
New-Item -ItemType Directory -Path $retiredPath | Out-Null
$redundantNames = @(
    'Directory.Build.props'
    'ScanBlocker.slnx'
    'ScanBlocker.BuildIntegration'
)
foreach ($name in $redundantNames) {
    $itemPath = Join-Path $contractsPath $name
    if (Test-Path -LiteralPath $itemPath) {
        Move-Item -LiteralPath $itemPath -Destination (Join-Path $retiredPath $name)
    }
}

$solutionLines = @(
    '<Solution>'
    '  <Project Path="src/ScanBlocker.Contracts/ScanBlocker.Contracts.csproj" />'
    '  <Project Path="src/Transport/ScanBlocker.Transport.csproj" />'
    '</Solution>'
)
$solutionXml = $solutionLines -join [Environment]::NewLine
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($solutionPath, $solutionXml, $utf8NoBom)

foreach ($file in @($contractsProject, (Join-Path $transportDestination 'ScanBlocker.Transport.csproj'))) {
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) {
        throw "Project missing after layout update: $file. Backup: $backupPath"
    }
}
Push-Location -LiteralPath $ProjectRoot
try {
    Write-Host 'Restoring packages.'
    & $dotnetPath restore $solutionPath
    if ($LASTEXITCODE -ne 0) {
        throw "Restore failed (exit code $LASTEXITCODE). Build was not started. Backup: $backupPath"
    }
    Write-Host 'Building Release.'
    & $dotnetPath build $solutionPath --configuration Release --no-restore
    if ($LASTEXITCODE -ne 0) {
        throw "Build failed (exit code $LASTEXITCODE). Backup: $backupPath"
    }
    Write-Host 'Release build succeeded.'
    Write-Host "Backup retained: $backupPath"
}
finally {
    Pop-Location
}
