$ErrorActionPreference = 'Stop'
dotnet publish -c Release -r win-x64 --no-self-contained -p:PublishTrimmed=false
Write-Host "Published to bin/Release/net10.0-windows/win-x64/publish/"
