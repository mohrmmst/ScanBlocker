param([string]$OutputPath = '')
$ErrorActionPreference = 'Stop'
$pipe = [IO.Pipes.NamedPipeClientStream]::new('.', 'ScanBlockerControl', [IO.Pipes.PipeDirection]::InOut, [IO.Pipes.PipeOptions]::None, [Security.Principal.TokenImpersonationLevel]::Impersonation)
try {
    $pipe.Connect(10000)
    $bytes = [Text.Encoding]::UTF8.GetBytes('{"action":"status"}')
    $header = [BitConverter]::GetBytes([int]$bytes.Length)
    $pipe.Write($header,0,4); $pipe.Write($bytes,0,$bytes.Length); $pipe.Flush()
    $reader = [IO.BinaryReader]::new($pipe)
    $length = $reader.ReadInt32()
    if ($length -lt 1 -or $length -gt 262144) { throw 'Invalid response size' }
    $response = $reader.ReadBytes($length)
    if ($response.Length -ne $length) { throw 'Incomplete response' }
    $json = [Text.Encoding]::UTF8.GetString($response)
    if ($OutputPath) { Set-Content -LiteralPath $OutputPath -Value $json -Encoding UTF8 } else { $json }
} finally { $pipe.Dispose() }
