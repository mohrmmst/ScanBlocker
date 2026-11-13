$ErrorActionPreference = 'Stop'
$pipe = [System.IO.Pipes.NamedPipeClientStream]::new('.', 'ScanBlockerControl', [System.IO.Pipes.PipeDirection]::InOut, [System.IO.Pipes.PipeOptions]::None, [System.Security.Principal.TokenImpersonationLevel]::Impersonation)
try {
    $pipe.Connect(5000)
    $payload = [Text.Encoding]::UTF8.GetBytes('{"action":"status"}')
    $header = [BitConverter]::GetBytes([int]$payload.Length)
    $pipe.Write($header, 0, 4)
    $pipe.Write($payload, 0, $payload.Length)
    $pipe.Flush()
    function Read-Exact([System.IO.Stream]$stream, [int]$count) {
        $bytes = [byte[]]::new($count); $offset = 0
        while ($offset -lt $count) { $n = $stream.Read($bytes, $offset, $count - $offset); if ($n -le 0) { throw 'Unexpected pipe end' }; $offset += $n }
        return ,$bytes
    }
    $length = [BitConverter]::ToInt32((Read-Exact $pipe 4), 0)
    if ($length -lt 1 -or $length -gt 65536) { throw 'Invalid response size' }
    $response = [Text.Encoding]::UTF8.GetString((Read-Exact $pipe $length)) | ConvertFrom-Json
    if (-not $response.success) { throw $response.message }
    [PSCustomObject]@{ Success=$response.success; Health=$response.snapshot.health; LastPollUtc=$response.snapshot.lastPollUtc; Blocks=@($response.snapshot.blocks).Count; Alerts=@($response.snapshot.alerts).Count; AlertIps=@($response.snapshot.alerts | ForEach-Object { $_.ip }); LastError=$response.snapshot.lastError } | ConvertTo-Json | Set-Content -Encoding utf8 (Join-Path $PSScriptRoot 'status-probe-result.json')
} catch { $_ | Out-String | Set-Content -Encoding utf8 (Join-Path $PSScriptRoot 'status-probe-error.txt'); exit 1 } finally { $pipe.Dispose() }
