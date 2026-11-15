param([string]$Label = 'before', [int]$Samples = 6, [int]$IntervalSeconds = 5)
$ErrorActionPreference = 'Stop'
$output = Join-Path $PSScriptRoot ("health-$Label.json")
$results = @()
try {
    for ($i = 0; $i -lt $Samples; $i++) {
        $status = & (Join-Path $PSScriptRoot 'check-service-status.ps1') | ConvertFrom-Json
        $processes = Get-CimInstance Win32_PerfFormattedData_PerfProc_Process |
            Where-Object { $_.Name -like 'ScanBlocker*' } |
            Select-Object Name,PercentProcessorTime,WorkingSetPrivate,ThreadCount,HandleCount
        $results += [pscustomobject]@{ Time = [DateTimeOffset]::Now; Status = $status; Processes = @($processes) }
        $results | ConvertTo-Json -Depth 15 | Set-Content -LiteralPath $output -Encoding UTF8
        if ($i -lt $Samples - 1) { Start-Sleep -Seconds $IntervalSeconds }
    }
} catch {
    $_ | Out-String | Set-Content -LiteralPath (Join-Path $PSScriptRoot "health-$Label.error.txt")
    exit 1
}
