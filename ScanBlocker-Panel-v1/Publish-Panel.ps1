param(
    [ValidateSet('win-x64', 'win-x86')]
    [string]$Runtime = 'win-x64'
)

$ErrorActionPreference = 'Stop'
dotnet publish -c Release -r $Runtime --no-self-contained -p:PublishTrimmed=false
Write-Host "Published to bin/Release/net10.0-windows/$Runtime/publish/"
