[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$payload = Join-Path $PSScriptRoot 'payload'
$zip = Join-Path $PSScriptRoot 'payload.zip'
$output = Join-Path $PSScriptRoot 'output'
$serviceProject = Join-Path $root 'src/ScanBlocker.Service/ScanBlocker.Service.csproj'
$panelProject = Join-Path $root 'ScanBlocker-Panel-v1/ScanBlocker.csproj'
Add-Type -AssemblyName System.IO.Compression.FileSystem

& dotnet publish $serviceProject -c Release -r win-x64 --self-contained true `
    -p:PublishSingleFile=true -p:PublishTrimmed=false -o (Join-Path $payload 'service')
if ($LASTEXITCODE -ne 0) { throw 'Service publish failed.' }
Copy-Item (Join-Path $root 'tools/emergency-disarm.ps1') (Join-Path $payload 'service/emergency-disarm.ps1') -Force
Copy-Item (Join-Path $root 'tools/diagnose-health.ps1') (Join-Path $payload 'service/diagnose-health.ps1') -Force
& dotnet publish $panelProject -c Release -r win-x64 --self-contained true `
    -p:PublishSingleFile=true -p:PublishTrimmed=false -o (Join-Path $payload 'panel')
if ($LASTEXITCODE -ne 0) { throw 'Panel publish failed.' }

Copy-Item (Join-Path $root 'ScanBlocker-Panel-v1/Assets/Fonts/OFL.txt') (Join-Path $payload 'panel/Vazirmatn-OFL.txt') -Force

# The WPF native bridge must remain next to the executable. Incremental single-file
# publish can omit these files even though the application still loads them by name.
$panelRuntime = Join-Path $root 'ScanBlocker-Panel-v1/bin/Release/net10.0-windows/win-x64'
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
& dotnet publish (Join-Path $PSScriptRoot 'ScanBlocker.Setup.csproj') -c Release -r win-x64 `
    --self-contained true -p:PublishSingleFile=true -p:PublishTrimmed=false -o $output
if ($LASTEXITCODE -ne 0) { throw 'Setup publish failed.' }
Write-Host "Installer ready: $(Join-Path $output 'ScanBlocker-Setup.exe')"

& dotnet build (Join-Path $PSScriptRoot 'ScanBlocker.Msi.wixproj') -c Release -v:q
if ($LASTEXITCODE -ne 0) { throw 'MSI build failed.' }
$msi = Join-Path $PSScriptRoot 'bin/x64/Release/ScanBlocker-1.1.3-x64.msi'
if (-not (Test-Path $msi)) { throw "MSI output not found: $msi" }
Copy-Item $msi (Join-Path $output 'ScanBlocker-1.1.3-x64.msi') -Force
Write-Host "MSI ready: $(Join-Path $output 'ScanBlocker-1.1.3-x64.msi')"
