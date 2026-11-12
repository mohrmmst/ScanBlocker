<#
.SYNOPSIS
    Targeted repair for Harness/Program.cs: renames the local helper identifier
    "Assert(...)" calls to "Check(...)" so they do not collide with xUnit's
    Assert class, while preserving Assert.Throws and any Assert class usage.

.DESCRIPTION
    - Locates Harness/Program.cs under the given ProjectRoot (default: current dir).
    - Requires the helper declaration to be exactly one of:
        private static void Assert(bool ...
        private static void Check(bool ...
      Aborts if neither, or if a Check helper already exists together with Assert.
    - Replaces only identifier "Assert" immediately followed by optional
      whitespace and "(" using regex:  (?<![\w.])Assert(?=\s*\()
      This preserves Assert.Throws and qualified usages like Something.Assert(.
    - Backs up the original file with a UTC timestamp before any modification.
    - Writes the result as UTF-8 without BOM.
    - Optionally runs:  dotnet build ScanBlocker.sln   (if the file exists)
      and:              dotnet run --project Harness/ScanBlocker.Harness.csproj (if it exists)
      checking $LASTEXITCODE and stopping on failure.

.NOTES
    This is a targeted repair for the described source shape; it is NOT a
    verified correction of your project's sources.

.EXAMPLE
    .\Repair-HarnessAssert.ps1 -ProjectRoot C:\path\to\project
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$ProjectRoot = '.'
)

$ErrorActionPreference = 'Stop'

function Write-Info  { param([string]$m) Write-Host "[INFO ] $m" }
function Stop-Repair { param([string]$m) Write-Host "[ERROR] $m" -ForegroundColor Red; exit 1 }

# --- Resolve paths -----------------------------------------------------------
try {
    $resolvedRoot = (Resolve-Path -LiteralPath $ProjectRoot -ErrorAction Stop).Path
} catch {
    Stop-Repair "ProjectRoot '$ProjectRoot' does not exist or is not accessible."
}

$programPath = Join-Path $resolvedRoot 'Harness\Program.cs'
if (-not (Test-Path -LiteralPath $programPath -PathType Leaf)) {
    Stop-Repair "Harness/Program.cs not found under '$resolvedRoot'."
}
Write-Info "Source file: $programPath"

# --- Read original content (UTF-8 aware) ------------------------------------
try {
    $original = [System.IO.File]::ReadAllText($programPath, [System.Text.Encoding]::UTF8)
} catch {
    Stop-Repair "Failed to read '$programPath': $($_.Exception.Message)"
}

# --- Validate helper declaration state --------------------------------------
$hasAssertHelper = $original -match 'private\s+static\s+void\s+Assert\s*\(\s*bool\s'
$hasCheckHelper  = $original -match 'private\s+static\s+void\s+Check\s*\(\s*bool\s'

if (-not ($hasAssertHelper -or $hasCheckHelper)) {
    Stop-Repair "Required helper declaration 'private static void Assert(bool ...' (or already-renamed 'Check(bool ...)') was not found. Aborting; nothing modified."
}
if ($hasAssertHelper -and $hasCheckHelper) {
    Stop-Repair "Both 'Assert' and 'Check' helpers already exist. Aborting; nothing modified."
}
if ($hasCheckHelper) {
    Write-Info "Helper is already named 'Check'; only call-site normalization will be attempted."
}

# --- Perform targeted replacement -------------------------------------------
$pattern = '(?<![\w.])Assert(?=\s*\()'
$matchesCount = [regex]::Matches($original, $pattern).Count

if ($matchesCount -eq 0) {
    Write-Info 'No Assert( call sites matched the pattern; no text replacement needed.'
} else {
    Write-Info "Found $matchesCount Assert( call site(s) to rename to Check(."
}

$updated = [regex]::Replace($original, $pattern, 'Check')

if ($updated -eq $original) {
    Write-Info 'Content unchanged; skipping backup and rewrite.'
} else {
    # --- Backup with UTC timestamp before modification -----------------------
    $stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMdd-HHmmss')
    $backupPath = "$programPath.bak-$stamp"
    try {
        Copy-Item -LiteralPath $programPath -Destination $backupPath -ErrorAction Stop
        Write-Info "Backup created: $backupPath"
    } catch {
        Stop-Repair "Failed to create backup '$backupPath': $($_.Exception.Message)"
    }

    # --- Write UTF-8 without BOM --------------------------------------------
    try {
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        [System.IO.File]::WriteAllText($programPath, $updated, $utf8NoBom)
        Write-Info "Wrote updated file (UTF-8 without BOM): $programPath"
    } catch {
        Stop-Repair "Failed to write updated file: $($_.Exception.Message)"
    }
}

Write-Info "Replacements performed: $matchesCount"

# --- Optional build step -----------------------------------------------------
$slnPath = Join-Path $resolvedRoot 'ScanBlocker.sln'
if (Test-Path -LiteralPath $slnPath -PathType Leaf) {
    Write-Info "Running: dotnet build `"$slnPath`""
    & dotnet build $slnPath
    if ($LASTEXITCODE -ne 0) {
        Stop-Repair "dotnet build failed with exit code $LASTEXITCODE. Stopping."
    }
    Write-Info 'dotnet build succeeded.'
} else {
    Write-Info 'ScanBlocker.sln not found; skipping build step.'
}

# --- Optional run step -------------------------------------------------------
$harnessProj = Join-Path $resolvedRoot 'Harness\ScanBlocker.Harness.csproj'
if (Test-Path -LiteralPath $harnessProj -PathType Leaf) {
    Write-Info "Running: dotnet run --project `"$harnessProj`""
    & dotnet run --project $harnessProj
    if ($LASTEXITCODE -ne 0) {
        Stop-Repair "dotnet run failed with exit code $LASTEXITCODE. Stopping."
    }
    Write-Info 'dotnet run succeeded.'
} else {
    Write-Info 'Harness/ScanBlocker.Harness.csproj not found; skipping run step.'
}

Write-Info 'Repair script completed successfully.'
