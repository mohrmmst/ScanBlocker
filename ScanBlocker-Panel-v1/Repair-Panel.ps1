# Repair-Panel.ps1 - repairs the ScanBlocker panel sources and installs the corrected Run-Panel.ps1.
# Scope (no redesign of unknown code):
#   1) MainWindow.xaml.cs : fix ONLY the invalid literal  x:Name = "FwStatusText"  ->  Name = "FwStatusText"
#      (regex allows whitespace around '='). Idempotent: if a valid Name = "FwStatusText"
#      already exists, the file is accepted unchanged. Otherwise throw; no files edited.
#   2) ScanBlocker.csproj : with XmlDocument (PreserveWhitespace = $true), ensure
#      <UseWPF>true</UseWPF> is present FIRST, then remove every FrameworkReference node
#      whose Include or Update equals Microsoft.WindowsDesktop.App.WPF; save as UTF-8 via writer.
#   3) Run-Panel.ps1      : replaced ENTIRELY with the corrected runner embedded below.
# All three files are backed up in a unique timestamp+guid subdirectory before any write.
# PowerShell 5.1 compatible. English-only output. Does NOT build or run anything.

param(
    [string]$ProjectDirectory = $PSScriptRoot
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$projectDirectory = (Resolve-Path -LiteralPath $ProjectDirectory).Path
$mainWindowPath   = Join-Path -Path $projectDirectory -ChildPath 'MainWindow.xaml.cs'
$csprojPath       = Join-Path -Path $projectDirectory -ChildPath 'ScanBlocker.csproj'
$runnerPath       = Join-Path -Path $projectDirectory -ChildPath 'Run-Panel.ps1'

foreach ($requiredFile in @($mainWindowPath, $csprojPath, $runnerPath)) {
    if (-not (Test-Path -LiteralPath $requiredFile -PathType Leaf)) {
        throw "Required file not found: $requiredFile"
    }
}

function Get-FileHasBom {
    param([string]$Path)
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    return ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF)
}

# ================================================================
# Step 1: PREPARE the MainWindow.xaml.cs change (in memory only).
# ================================================================
$mainWindowText = [System.IO.File]::ReadAllText($mainWindowPath)
$invalidPattern = 'x:Name\s*=\s*"FwStatusText"'
$validPattern   = 'Name\s*=\s*"FwStatusText"'
$invalidMatches = [regex]::Matches($mainWindowText, $invalidPattern)
if ($invalidMatches.Count -gt 0) {
    $newMainWindowText = [regex]::Replace($mainWindowText, $invalidPattern, 'Name = "FwStatusText"')
    $mainWindowChanged = $true
    Write-Host ("MainWindow.xaml.cs: prepared fix for {0} invalid x:Name occurrence(s) for FwStatusText." -f $invalidMatches.Count)
}
elseif ([regex]::IsMatch($mainWindowText, $validPattern)) {
    $newMainWindowText = $mainWindowText
    $mainWindowChanged = $false
    Write-Host "MainWindow.xaml.csWindowChanged = $false
    Write-Host "MainWindow.xaml.cs}
else {
    throw 'MainWindow.xaml.cs: neither the invalid pattern x:Name = "FwStatusText" nor a valid Name = "FwStatusText" was found. No files were edited.'
}

# ================================================================
# Step 2: PREPARE the ScanBlocker.csproj change (in memory only).
# ================================================================
$csproj = New-Object System.Xml.XmlDocument
$csproj.PreserveWhitespace = $true
$csproj.Load($csprojPath)

# 2a) Ensure <UseWPF>true</UseWPF> exists in a PropertyGroup BEFORE removing references.
$useWpfNode = $null
foreach ($pg in $csproj.SelectNodes('//PropertyGroup')) {
    $n = $pg.SelectSingleNode('UseWPF')
    if ($null -ne $n) { $useWpfNode = $n; break }
}
if ($null -eq $useWpfNode) {
    $firstPropertyGroup = $csproj.SelectSingleNode('//PropertyGroup')
    if ($null -eq $firstPropertyGroup) {
        throw 'ScanBlocker.csproj: no PropertyGroup found; cannot add UseWPF. No files were edited.'
    }
    $useWpfNode = $csproj.CreateElement('UseWPF')
    [void]$useWpfNode.AppendChild($csproj.CreateTextNode('true'))
    [void]$firstPropertyGroup.AppendChild($useWpfNode)
    Write-Host 'ScanBlocker.csproj: prepared adding <UseWPF>true</UseWPF>.'
}
elseif ($useWpfNode.InnerText.Trim() -ieq 'true') {
    Write-Host 'ScanBlocker.csproj: <UseWPF>true</UseWPF> already present.'
}
else {
    $useWpfNode.InnerText = 'true'
    Write-Host 'ScanBlocker.csproj: prepared correcting existing UseWPF value to true.'
}

# 2b) Remove FrameworkReference nodes with Include or Update equal to Microsoft.WindowsDesktop.App.WPF.
$frameworkRefNodes = $csproj.SelectNodes("//FrameworkReference[translate(@Include,'ABCDEFGHIJKLMNOPQRSTUVWXYZ','abcdefghijklmnopqrstuvwxyz') = 'microsoft.windowsdesktop.app.wpf' or translate(@Update,'ABCDEFGHIJKLMNOPQRSTUVWXYZ','abcdefghijklmnopqrstuvwxyz') = 'microsoft.windowsdesktop.app.wpf']")
$removeCount = $frameworkRefNodes.Count
foreach ($node in $frameworkRefNodes) {
    [void]$node.ParentNode.RemoveChild($node)
}
Write-Host ("ScanBlocker.csproj: prepared removing {0} WPF FrameworkReference node(s)." -f $removeCount)

# Serialize to a UTF-8 (no BOM) declaration string via a memory stream + XmlWriter.
$memoryStream = New-Object System.IO.MemoryStream
try {
    $writerSettings = New-Object System.Xml.XmlWriterSettings
    $writerSettings.Encoding = New-Object System.Text.UTF8Encoding($false)
    $writerSettings.Indent = $false
    $xmlWriter = [System.Xml.XmlWriter]::Create($memoryStream, $writerSettings)
    $csproj.Save($xmlWriter)
    $xmlWriter.Flush()
    $xmlWriter.Close()
    $newCsprojText = [System.Text.Encoding]::UTF8.GetString($memoryStream.ToArray())
}
finally {
    $memoryStream.Dispose()
}

# ================================================================
# Step 3: BACKUP all three files, then WRITE.
# ================================================================
$stamp = (Get-Date).ToString('yyyyMMdd-HHmmss')
$guid  = [guid]::NewGuid().ToString('N')
$backupDir = Join-Path -Path $projectDirectory -ChildPath ('Repair-Backup-' + $stamp + '-' + $guid)
New-Item -ItemType Directory -Path $backupDir | Out-Null
foreach ($sourceFile in @($mainWindowPath, $csprojPath, $runnerPath)) {
    Copy-Item -LiteralPath $sourceFile -Destination (Join-Path -Path $backupDir -ChildPath (Split-Path -Path $sourceFile -Leaf)) -Force
}
Write-Host ("Backup of all 3 files created in: {0}" -f $backupDir)

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$utf8Bom   = New-Object System.Text.UTF8Encoding($true)

if ($mainWindowChanged) {
    [System.IO.File]::WriteAllText($mainWindowPath, $newMainWindowText, $utf8Bom)
    Write-Host 'MainWindow.xaml.cs written (UTF-8 with BOM).'
}
else {
    Write-Host 'MainWindow.xaml.cs left untouched (already valid).'
}

[System.IO.File]::WriteAllText($csprojPath, $newCsprojText, $utf8NoBom)
Write-Host 'ScanBlocker.csproj written (UTF-8, UseWPF ensured, WPF FrameworkReference removed).'

# ================================================================
# Step 4: Replace the runner ENTIRELY. The runner below is a single-quoted
# here-string ('@ ... '@), so PowerShell performs NO interpolation of the
# runner's $variables, $Config, $_, $LASTEXITCODE, etc. Nothing inside this
# block can corrupt the runner content.
# ================================================================
$newRunnerText = @'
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
'@

[System.IO.File]::WriteAllText($runnerPath, $newRunnerText, $utf8Bom)
Write-Host 'Run-Panel.ps1 replaced with the corrected runner (UTF-8 with BOM).'

Write-Host ''
Write-Host 'Repair complete. Next step (run manually when ready):'
Write-Host ("    powershell -NoProfile -ExecutionPolicy Bypass -File `"{0}`" [-Config Debug|Release]" -f $runnerPath)
