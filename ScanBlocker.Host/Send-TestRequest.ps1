#Requires -Version 5.1
# Send-TestRequest.ps1 - connects to ScanBlockerPipe and sends one length-prefixed JSON request.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$BlockId,
    [ValidateSet('OperatorRequested', 'PolicyChange', 'Maintenance')]
    [string]$Reason = 'OperatorRequested',
    [string]$Justification = 'Sent by Send-TestRequest.ps1',
    [string]$PipeName = 'ScanBlockerPipe',
    [int]$TimeoutSeconds = 30
)

$ErrorActionPreference = 'Stop'

$parsedBlockId = [guid]::Empty
if (-not [guid]::TryParse($BlockId, [ref]$parsedBlockId) -or $parsedBlockId -eq [guid]::Empty) {
    throw 'BlockId must be a nonempty GUID.'
}
$reasonValues = @{ OperatorRequested = 2; PolicyChange = 3; Maintenance = 4 }

$request = [ordered]@{
    schemaVersion  = 1
    requestId      = [guid]::NewGuid()
    blockId        = $parsedBlockId
    reason         = $reasonValues[$Reason]
    requestedAtUtc = [datetimeoffset]::UtcNow.ToString('o')
    justification  = $Justification
}
$json = $request | ConvertTo-Json -Compress
$payload = [System.Text.Encoding]::UTF8.GetBytes($json)
if ($payload.Length -gt 32768) { throw 'Request exceeds the 32 KiB (32768 bytes) limit.' }

$pipe = New-Object System.IO.Pipes.NamedPipeClientStream('.', $PipeName,
    [System.IO.Pipes.PipeDirection]::InOut,
    [System.IO.Pipes.PipeOptions]::None,
    [System.Security.Principal.TokenImpersonationLevel]::Impersonation)
Write-Host "Connecting to pipe '$PipeName' "
$pipe.Connect($TimeoutSeconds * 1000)

function Write-Frame([System.IO.Stream]$stream, [byte[]]$bytes) {
    $header = [BitConverter]::GetBytes([Int32]$bytes.Length)
    if (-not [BitConverter]::IsLittleEndian) { [Array]::Reverse($header) }
    $stream.Write($header, 0, 4)
    $stream.Write($bytes, 0, $bytes.Length)
    $stream.Flush()
}

function Read-Exact([System.IO.Stream]$stream, [int]$count) {
    $buffer = New-Object byte[] $count
    $offset = 0
    while ($offset -lt $count) {
        $read = $stream.Read($buffer, $offset, $count - $offset)
        if ($read -le 0) { throw 'Peer closed the pipe mid-frame.' }
        $offset += $read
    }
    return $buffer
}

try {
    Write-Host "Sending: $json"
    Write-Frame $pipe $payload

    $header = Read-Exact $pipe 4
    if (-not [BitConverter]::IsLittleEndian) { [Array]::Reverse($header) }
    $length = [BitConverter]::ToInt32($header, 0)
    if ($length -lt 0 -or $length -gt 32768) { throw "Invalid frame length: $length" }

    $body = Read-Exact $pipe $length
    $responseText = [System.Text.Encoding]::UTF8.GetString($body)
    Write-Host "Response: $responseText"
    return ($responseText | ConvertFrom-Json)
} finally {
    $pipe.Dispose()
}
