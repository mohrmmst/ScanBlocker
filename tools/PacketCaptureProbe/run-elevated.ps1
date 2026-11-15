$ErrorActionPreference = 'Stop'
$exe = Join-Path $PSScriptRoot 'bin\Debug\net10.0-windows\PacketCaptureProbe.exe'
$output = Join-Path $PSScriptRoot 'capture-probe-result.txt'
& $exe *> $output
