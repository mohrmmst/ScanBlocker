$ErrorActionPreference = 'Stop'
$resultPath = Join-Path $PSScriptRoot 'verify-tray-result.json'
$result = [ordered]@{ taskFound = $false; taskStarted = $false; state = ''; error = '' }
try {
    $task = Get-ScheduledTask -TaskName 'ScanBlockerTray' -ErrorAction Stop
    $result.taskFound = $true
    $result.state = [string]$task.State
    if ($task.State -ne 'Running') { Start-ScheduledTask -TaskName 'ScanBlockerTray' -ErrorAction Stop; $result.taskStarted = $true }
} catch { $result.error = $_.Exception.Message }
$result | ConvertTo-Json | Set-Content -LiteralPath $resultPath -Encoding UTF8
if ($result.error) { exit 1 }
