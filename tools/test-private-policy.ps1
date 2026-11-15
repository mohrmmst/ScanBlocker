$ErrorActionPreference = 'Stop'
$resultPath = Join-Path $PSScriptRoot 'private-policy-test-result.json'
function Invoke-Control([object]$request) {
    $pipe = [IO.Pipes.NamedPipeClientStream]::new('.', 'ScanBlockerControl', [IO.Pipes.PipeDirection]::InOut, [IO.Pipes.PipeOptions]::None, [Security.Principal.TokenImpersonationLevel]::Impersonation)
    try {
        $pipe.Connect(10000)
        $bytes = [Text.Encoding]::UTF8.GetBytes(($request | ConvertTo-Json -Depth 10 -Compress))
        $header = [BitConverter]::GetBytes([int]$bytes.Length)
        $pipe.Write($header,0,4); $pipe.Write($bytes,0,$bytes.Length); $pipe.Flush()
        $reader = [IO.BinaryReader]::new($pipe)
        $length = $reader.ReadInt32()
        if ($length -lt 1 -or $length -gt 262144) { throw 'Invalid response size' }
        $response = $reader.ReadBytes($length)
        if ($response.Length -ne $length) { throw 'Incomplete response' }
        $parsed = [Text.Encoding]::UTF8.GetString($response) | ConvertFrom-Json
        if (-not $parsed.success) { throw $parsed.message }
        return $parsed
    } finally { $pipe.Dispose() }
}
$result = [ordered]@{ status = 'started'; restore = 'not attempted'; error = '' }
$original = $null
try {
    $original = (Invoke-Control @{ action = 'status' }).snapshot.settings
    $settings = $original | ConvertTo-Json -Depth 10 | ConvertFrom-Json
    $settings.privateDistinctPorts = 21
    $settings.privateMinimumAttempts = 42
    $settings.privateMinimumDeniedPorts = 9
    $settings.privateSlowWindowSeconds = 1200
    $settings.privateBlockMinutes = 1
    $null = Invoke-Control @{ action = 'settings'; settings = $settings }
    $read = (Invoke-Control @{ action = 'status' }).snapshot.settings
    if ($read.privateDistinctPorts -ne 21 -or $read.privateMinimumAttempts -ne 42 -or
        $read.privateMinimumDeniedPorts -ne 9 -or $read.privateSlowWindowSeconds -ne 1200 -or $read.privateBlockMinutes -ne 1 -or
        $read.distinctPorts -ne $original.distinctPorts -or $read.blockMinutes -ne $original.blockMinutes) {
        throw 'Independent settings did not round-trip correctly.'
    }
    $result.status = 'passed'
} catch { $result.status = 'failed'; $result.error = $_.Exception.Message }
finally {
    if ($null -ne $original) {
        try {
            $null = Invoke-Control @{ action = 'settings'; settings = $original }
            $restored = (Invoke-Control @{ action = 'status' }).snapshot.settings
            if (($restored | ConvertTo-Json -Depth 10 -Compress) -ne ($original | ConvertTo-Json -Depth 10 -Compress)) { throw 'Restored settings do not match.' }
            $result.restore = 'passed'
        } catch { $result.restore = 'failed'; $result.error += ' restore: ' + $_.Exception.Message }
    }
    $result | ConvertTo-Json | Set-Content -LiteralPath $resultPath -Encoding UTF8
}
if ($result.status -ne 'passed' -or $result.restore -ne 'passed') { exit 1 }
