$ErrorActionPreference = 'Stop'
$resultPath = Join-Path $PSScriptRoot 'live-control-test.log'
function Invoke-Control([object] $request) {
    $pipe = [System.IO.Pipes.NamedPipeClientStream]::new('.', 'ScanBlockerControl',
        [System.IO.Pipes.PipeDirection]::InOut, [System.IO.Pipes.PipeOptions]::None,
        [System.Security.Principal.TokenImpersonationLevel]::Impersonation)
    try {
        $pipe.Connect(10000)
        $json = $request | ConvertTo-Json -Depth 10 -Compress
        $bytes = [Text.Encoding]::UTF8.GetBytes($json)
        $header = [BitConverter]::GetBytes([int]$bytes.Length)
        $pipe.Write($header, 0, $header.Length)
        $pipe.Write($bytes, 0, $bytes.Length)
        $pipe.Flush()
        $reader = [System.IO.BinaryReader]::new($pipe)
        $length = $reader.ReadInt32()
        if ($length -lt 1 -or $length -gt 65536) { throw 'Invalid response length.' }
        $response = $reader.ReadBytes($length)
        if ($response.Length -ne $length) { throw 'Incomplete response.' }
        return [Text.Encoding]::UTF8.GetString($response) | ConvertFrom-Json
    } finally { $pipe.Dispose() }
}
$results = [ordered]@{ started = (Get-Date).ToString('o'); status = 'started' }
$original = $null
try {
    $status = Invoke-Control @{ action = 'status' }
    if (-not $status.success) { throw "Initial status failed: $($status.message)" }
    $original = $status.snapshot.settings
    $results.initialHealth = $status.snapshot.health
    $results.initialLastPollUtc = $status.snapshot.lastPollUtc
    $results.initialBlockCount = @($status.snapshot.blocks).Count
    foreach ($minutes in @(1, 0)) {
        $settings = $original | ConvertTo-Json -Depth 10 | ConvertFrom-Json
        $settings.blockMinutes = $minutes
        $response = Invoke-Control @{ action = 'settings'; settings = $settings }
        if (-not $response.success -or $response.snapshot.settings.blockMinutes -ne $minutes) {
            throw "Setting duration $minutes failed: $($response.message)"
        }
        $verify = Invoke-Control @{ action = 'status' }
        if (-not $verify.success -or $verify.snapshot.settings.blockMinutes -ne $minutes) {
            throw "Reading duration $minutes failed."
        }
        $results["duration_$minutes"] = 'passed'
    }
    $results.status = 'passed'
} catch {
    $results.status = 'failed'
    $results.error = $_.Exception.ToString()
} finally {
    if ($null -ne $original) {
        try {
            $restore = Invoke-Control @{ action = 'settings'; settings = $original }
            if (-not $restore.success) { throw $restore.message }
            $check = Invoke-Control @{ action = 'status' }
            if (-not $check.success -or $check.snapshot.settings.blockMinutes -ne $original.blockMinutes) {
                throw 'Restored duration could not be verified.'
            }
            $results.restore = 'passed'
            $results.restoredMinutes = $check.snapshot.settings.blockMinutes
        } catch { $results.restore = 'failed'; $results.restoreError = $_.Exception.ToString() }
    }
    $results | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $resultPath -Encoding UTF8
}
if ($results.status -ne 'passed' -or $results.restore -ne 'passed') { exit 1 }
