[CmdletBinding()]
param(
    [ValidateSet('x64', 'x86')]
    [string]$Arch = 'x64'
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$root = Split-Path $PSScriptRoot -Parent
$rid = "win-$Arch"
$platform = $Arch

# Version source of truth: Directory.Build.props <Version>.
$propsPath = Join-Path $root 'Directory.Build.props'
if (-not (Test-Path $propsPath)) { throw "Directory.Build.props not found: $propsPath" }
$propsContent = Get-Content $propsPath -Raw
if ($propsContent -match '<Version>\s*([^<]+?)\s*</Version>') {
    $version = $matches[1].Trim()
} else {
    throw "Could not read <Version> from $propsPath"
}

# Payload isolation: rebuild payload from scratch per architecture. The MSI
# project (ScanBlocker.Msi.wixproj) pins PayloadRoot to 'payload' and isn't
# editable in this task, so clean 'payload' at script start rather than use
# arch-specific payload dirs.
$payload = Join-Path $PSScriptRoot 'payload'
$zip = Join-Path $PSScriptRoot 'payload.zip'
$output = Join-Path $PSScriptRoot 'output'
$serviceProject = Join-Path $root 'src/ScanBlocker.Service/ScanBlocker.Service.csproj'
$panelProject = Join-Path $root 'ScanBlocker-Panel-v1/ScanBlocker.csproj'
Add-Type -AssemblyName System.IO.Compression.FileSystem

if (Test-Path $payload) { Remove-Item $payload -Recurse -Force }
New-Item -ItemType Directory -Path $payload -Force | Out-Null

& dotnet publish $serviceProject -c Release -r $rid --self-contained true `
    -p:PublishSingleFile=true -p:PublishTrimmed=false -o (Join-Path $payload 'service')
if ($LASTEXITCODE -ne 0) { throw 'Service publish failed.' }
Copy-Item (Join-Path $root 'tools/emergency-disarm.ps1') (Join-Path $payload 'service/emergency-disarm.ps1') -Force
Copy-Item (Join-Path $root 'tools/diagnose-health.ps1') (Join-Path $payload 'service/diagnose-health.ps1') -Force
& dotnet publish $panelProject -c Release -r $rid --self-contained true `
    -p:PublishSingleFile=true -p:PublishTrimmed=false -o (Join-Path $payload 'panel')
if ($LASTEXITCODE -ne 0) { throw 'Panel publish failed.' }

Copy-Item (Join-Path $root 'ScanBlocker-Panel-v1/Assets/Fonts/OFL.txt') (Join-Path $payload 'panel/Vazirmatn-OFL.txt') -Force

# The WPF native bridge must remain next to the executable. Incremental single-file
# publish can omit these files even though the application still loads them by name.
$panelRuntime = Join-Path $root "ScanBlocker-Panel-v1/bin/Release/net10.0-windows/$rid"
foreach ($nativeFile in @('D3DCompiler_47_cor3.dll', 'DirectWriteForwarder.dll',
    'PenImc_cor3.dll', 'PresentationNative_cor3.dll', 'vcruntime140_cor3.dll', 'wpfgfx_cor3.dll')) {
    $source = Join-Path $panelRuntime $nativeFile
    if (-not (Test-Path $source)) { throw "Missing WPF native dependency: $source" }
    Copy-Item $source (Join-Path $payload 'panel') -Force
}

Get-ChildItem $payload -Filter '*.pdb' -Recurse | Remove-Item -Force
if (Test-Path $zip) { Remove-Item $zip -Force }
[System.IO.Compression.ZipFile]::CreateFromDirectory($payload, $zip,
    [System.IO.Compression.CompressionLevel]::Optimal, $false)
New-Item -ItemType Directory -Path $output -Force | Out-Null

$setupName = "ScanBlocker-Setup-$Arch"
& dotnet publish (Join-Path $PSScriptRoot 'ScanBlocker.Setup.csproj') -c Release -r $rid `
    --self-contained true -p:PublishSingleFile=true -p:PublishTrimmed=false `
    -p:AssemblyName=$setupName -o $output
if ($LASTEXITCODE -ne 0) { throw 'Setup publish failed.' }
Write-Host "Installer ready: $(Join-Path $output "$setupName.exe")"

$msiName = "ScanBlocker-$version-$Arch"
& dotnet build (Join-Path $PSScriptRoot 'ScanBlocker.Msi.wixproj') -c Release -v:q `
    -p:Platform=$platform -p:Version=$version -p:OutputName=$msiName
if ($LASTEXITCODE -ne 0) { throw 'MSI build failed.' }
$msi = Join-Path $PSScriptRoot "bin/$Arch/Release/$msiName.msi"
if (-not (Test-Path $msi)) { throw "MSI output not found: $msi" }
Copy-Item $msi (Join-Path $output "$msiName.msi") -Force
Write-Host "MSI ready: $(Join-Path $output "$msiName.msi")"
