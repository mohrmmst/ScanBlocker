[CmdletBinding()]
param(
    [switch]$SkipBuild,
    [switch]$NoBackup
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$scriptRoot = $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($scriptRoot)) {
    $scriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
}

$timestamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$backupRoot = Join-Path $scriptRoot ("backup-host-" + $timestamp)
$changedFiles = [System.Collections.Generic.List[string]]::new()

function Write-Info {
    param(
        [Parameter(Mandatory)]
        [string]$Message
    )

    Write-Host "[INFO] $Message" -ForegroundColor Cyan
}

function Write-Ok {
    param(
        [Parameter(Mandatory)]
        [string]$Message
    )

    Write-Host "[ OK ] $Message" -ForegroundColor Green
}

function Write-Warn {
    param(
        [Parameter(Mandatory)]
        [string]$Message
    )

    Write-Host "[WARN] $Message" -ForegroundColor Yellow
}

function Write-Fail {
    param(
        [Parameter(Mandatory)]
        [string]$Message
    )

    Write-Host "[FAIL] $Message" -ForegroundColor Red
}

function Backup-File {
    param(
        [Parameter(Mandatory)]
        [string]$Path
    )

    if ($NoBackup) {
        return
    }

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Cannot back up missing file: $Path"
    }

    if (-not (Test-Path -LiteralPath $backupRoot -PathType Container)) {
        New-Item -Path $backupRoot -ItemType Directory -Force | Out-Null
    }

    $relativePath = $Path.Substring($scriptRoot.Length).TrimStart('\')
    $destination = Join-Path $backupRoot $relativePath
    $destinationDirectory = Split-Path -Parent $destination

    if (-not (Test-Path -LiteralPath $destinationDirectory -PathType Container)) {
        New-Item -Path $destinationDirectory -ItemType Directory -Force | Out-Null
    }

    Copy-Item -LiteralPath $Path -Destination $destination -Force
}

function Save-TextFile {
    param(
        [Parameter(Mandatory)]
        [string]$Path,

        [Parameter(Mandatory)]
        [string]$Content
    )

    $existing = [System.IO.File]::ReadAllText($Path)

    if ($existing -ceq $Content) {
        Write-Info "No change required: $Path"
        return
    }

    Backup-File -Path $Path

    [System.IO.File]::WriteAllText(
        $Path,
        $Content,
        [System.Text.UTF8Encoding]::new($false)
    )

    $changedFiles.Add($Path)
    Write-Ok "Updated: $Path"
}

function Replace-Text {
    param(
        [Parameter(Mandatory)]
        [string]$Path,

        [Parameter(Mandatory)]
        [string]$Pattern,

        [Parameter(Mandatory)]
        [string]$Replacement,

        [Parameter(Mandatory)]
        [string]$Description
    )

    $content = [System.IO.File]::ReadAllText($Path)

    $regex = [System.Text.RegularExpressions.Regex]::new(
        $Pattern,
        [System.Text.RegularExpressions.RegexOptions]::Multiline
    )

    if (-not $regex.IsMatch($content)) {
        Write-Info "Pattern not found or already fixed: $Description"
        return
    }

    $updated = $regex.Replace($content, $Replacement, 1)

    if ($updated -ceq $content) {
        Write-Info "No change required: $Description"
        return
    }

    Backup-File -Path $Path

    [System.IO.File]::WriteAllText(
        $Path,
        $updated,
        [System.Text.UTF8Encoding]::new($false)
    )

    $changedFiles.Add($Path)
    Write-Ok "Fixed: $Description"
}

function Add-UsingIfMissing {
    param(
        [Parameter(Mandatory)]
        [string]$Path,

        [Parameter(Mandatory)]
        [string]$UsingDirective
    )

    $content = [System.IO.File]::ReadAllText($Path)
    $escapedUsing = [regex]::Escape($UsingDirective)

    if ($content -match "(?m)^\s*$escapedUsing\s*$") {
        Write-Info "Using already exists: $UsingDirective"
        return
    }

    $updated = "$UsingDirective`r`n$content"

    Backup-File -Path $Path

    [System.IO.File]::WriteAllText(
        $Path,
        $updated,
        [System.Text.UTF8Encoding]::new($false)
    )

    $changedFiles.Add($Path)
    Write-Ok "Added $UsingDirective to $Path"
}

function Convert-IdentityGroups {
    param(
        [Parameter(Mandatory)]
        [string]$Path
    )

    $content = [System.IO.File]::ReadAllText($Path)

    $pattern = '(?ms)^(?<indent>[ \t]*)var[ \t]+(?<name>[A-Za-z_][A-Za-z0-9_]*)[ \t]*=[ \t]*(?<identity>[A-Za-z_][A-Za-z0-9_]*)\.Groups[ \t]*\?\?[ \t]*Array\.Empty<IdentityReference>\(\)[ \t]*;'

    $match = [regex]::Match($content, $pattern)

    if (-not $match.Success) {
        if (
            $content -match 'IdentityReferenceCollection' -and
            $content -match '\?\?'
        ) {
            Write-Warn "IdentityReferenceCollection expression was found but did not match the automatic replacement pattern in $Path"
        }
        else {
            Write-Info "No IdentityReferenceCollection expression requiring replacement found in $Path"
        }

        return
    }

    $indent = $match.Groups['indent'].Value
    $name = $match.Groups['name'].Value
    $identity = $match.Groups['identity'].Value

    $replacement = @"
${indent}var $name = $identity.Groups is null
${indent}    ? Array.Empty<IdentityReference>()
${indent}    : $identity.Groups.Cast<IdentityReference>().ToArray();
"@

    Replace-Text `
        -Path $Path `
        -Pattern $pattern `
        -Replacement $replacement `
        -Description 'Convert IdentityReferenceCollection to IdentityReference array'
}

function Remove-RedundantPackageReference {
    param(
        [Parameter(Mandatory)]
        [string]$Path
    )

    $content = [System.IO.File]::ReadAllText($Path)

    $pattern = '(?ms)^[ \t]*<PackageReference[ \t]+Include="System\.IO\.Pipes\.AccessControl"[^>]*/>[ \t]*\r?\n?'

    if (-not [regex]::IsMatch($content, $pattern)) {
        Write-Info "No redundant System.IO.Pipes.AccessControl PackageReference found in $Path"
        return
    }

    Replace-Text `
        -Path $Path `
        -Pattern $pattern `
        -Replacement '' `
        -Description 'Remove redundant System.IO.Pipes.AccessControl PackageReference'
}

function Test-HostLayout {
    param(
        [Parameter(Mandatory)]
        [string]$Root
    )

    $hostRoot = Join-Path $Root 'Host'

    if (-not (Test-Path -LiteralPath $hostRoot -PathType Container)) {
        Write-Warn "Host directory not found, skipped: $Root"
        return $false
    }

    return $true
}

$pkgRoot = Join-Path $scriptRoot 'pkg'
$downloadRoot = Join-Path $scriptRoot 'ScanBlocker.Host-package'

$roots = [System.Collections.Generic.List[string]]::new()

if (Test-Path -LiteralPath $pkgRoot -PathType Container) {
    $roots.Add($pkgRoot)
}

if (Test-Path -LiteralPath $downloadRoot -PathType Container) {
    $roots.Add($downloadRoot)
}

if ($roots.Count -eq 0) {
    Write-Fail "Neither 'pkg' nor 'ScanBlocker.Host-package' exists beside this script."
    exit 1
}

if (-not $NoBackup) {
    New-Item -Path $backupRoot -ItemType Directory -Force | Out-Null
    Write-Info "Backup directory: $backupRoot"
}

foreach ($root in $roots) {
    if (-not (Test-HostLayout -Root $root)) {
        continue
    }

    $hostRoot = Join-Path $root 'Host'

    $namedPipePath = Join-Path $hostRoot 'NamedPipeProtocol.cs'
    $firewallPath = Join-Path $hostRoot 'WindowsFirewallBlockRemovalService.cs'
    $programPath = Join-Path $hostRoot 'Program.cs'
    $projectPath = Join-Path $hostRoot 'ScanBlocker.Host.csproj'

    Write-Info "Processing root: $root"

    if (Test-Path -LiteralPath $namedPipePath -PathType Leaf) {
        Add-UsingIfMissing `
            -Path $namedPipePath `
            -UsingDirective 'using System.Text.Json.Serialization;'
    }
    else {
        Write-Warn "File not found: $namedPipePath"
    }

    if (Test-Path -LiteralPath $firewallPath -PathType Leaf) {
        $firewallContent = [System.IO.File]::ReadAllText($firewallPath)

        $stderrMatches = [regex]::Matches(
            $firewallContent,
            '(?m)^\s*(?:var|string|ReadOnlySpan<char>|Task<string>)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*[^;]*StandardError'
        )

        if ($stderrMatches.Count -gt 0) {
            $stderrVariable = $stderrMatches[0].Groups[1].Value

            if ($stderrVariable -ne 'stderr') {
                $stderrReferenceCount = [regex]::Matches(
                    $firewallContent,
                    '\bstderr\b'
                ).Count

                if ($stderrReferenceCount -gt 0) {
                    Replace-Text `
                        -Path $firewallPath `
                        -Pattern '\bstderr\b' `
                        -Replacement $stderrVariable `
                        -Description "Align stale stderr references with variable '$stderrVariable'"
                }
                else {
                    Write-Info "No stale stderr references found in $firewallPath"
                }
            }
            else {
                Write-Info "stderr variable is already consistent in $firewallPath"
            }
        }
        else {
            Write-Info "Could not infer the StandardError variable in $firewallPath"
        }
    }
    else {
        Write-Warn "File not found: $firewallPath"
    }

    if (Test-Path -LiteralPath $programPath -PathType Leaf) {
        Add-UsingIfMissing `
            -Path $programPath `
            -UsingDirective 'using System.Linq;'

        Convert-IdentityGroups -Path $programPath
    }
    else {
        Write-Warn "File not found: $programPath"
    }

    if (Test-Path -LiteralPath $projectPath -PathType Leaf) {
        Remove-RedundantPackageReference -Path $projectPath
    }
    else {
        Write-Warn "File not found: $projectPath"
    }
}

$buildProject = $null
$pkgProject = Join-Path $pkgRoot 'Host\ScanBlocker.Host.csproj'
$downloadProject = Join-Path $downloadRoot 'Host\ScanBlocker.Host.csproj'

if (Test-Path -LiteralPath $pkgProject -PathType Leaf) {
    $buildProject = $pkgProject
}
elseif (Test-Path -LiteralPath $downloadProject -PathType Leaf) {
    $buildProject = $downloadProject
}

if ($changedFiles.Count -eq 0) {
    Write-Info 'No file required modification.'
}
else {
    Write-Ok ("Modified files: {0}" -f $changedFiles.Count)

    foreach ($changedFile in $changedFiles) {
        Write-Info $changedFile
    }
}

if ($SkipBuild) {
    Write-Info 'Build skipped because -SkipBuild was specified.'
    exit 0
}

if ($null -eq $buildProject) {
    Write-Warn 'No Host project was found. Changes were applied, but build was skipped.'
    exit 0
}

$dotnet = Get-Command dotnet -ErrorAction SilentlyContinue

if ($null -eq $dotnet) {
    Write-Fail 'dotnet was not found in PATH.'
    exit 1
}

Write-Info "Building: $buildProject"

& $dotnet.Source clean $buildProject -c Release --nologo

if ($LASTEXITCODE -ne 0) {
    Write-Fail "dotnet clean failed with exit code $LASTEXITCODE"
    exit $LASTEXITCODE
}

$hostDirectory = Split-Path -Parent $buildProject
$binDirectory = Join-Path $hostDirectory 'bin'
$objDirectory = Join-Path $hostDirectory 'obj'

if (Test-Path -LiteralPath $binDirectory) {
    Remove-Item `
        -LiteralPath $binDirectory `
        -Recurse `
        -Force `
        -ErrorAction SilentlyContinue
}

if (Test-Path -LiteralPath $objDirectory) {
    Remove-Item `
        -LiteralPath $objDirectory `
        -Recurse `
        -Force `
        -ErrorAction SilentlyContinue
}

& $dotnet.Source restore $buildProject --nologo

if ($LASTEXITCODE -ne 0) {
    Write-Fail "dotnet restore failed with exit code $LASTEXITCODE"
    exit $LASTEXITCODE
}

& $dotnet.Source build $buildProject -c Release --no-restore --nologo

if ($LASTEXITCODE -ne 0) {
    Write-Fail "dotnet build failed with exit code $LASTEXITCODE"
    exit $LASTEXITCODE
}

Write-Ok 'Build succeeded.'
Write-Host ''

Write-Host (
    'dotnet run --project "{0}" -c Release --no-restore' -f $buildProject
) -ForegroundColor White
