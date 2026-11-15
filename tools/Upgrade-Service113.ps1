$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$output = Join-Path $root 'installer/output'
$report = Join-Path $PSScriptRoot 'upgrade-1.1.3-result.json'
$result = [ordered]@{ Started = [DateTimeOffset]::Now.ToString('o'); Success = $false }
function Save-Report { $result | ConvertTo-Json -Depth 15 | Set-Content -LiteralPath $report -Encoding UTF8 }
function Wait-Healthy {
    $deadline = [DateTime]::UtcNow.AddSeconds(90)
    do {
        try {
            $response = & (Join-Path $PSScriptRoot 'check-service-status.ps1') | ConvertFrom-Json
            if ($response.success -and $response.snapshot.health -eq 'Monitoring') { return $response.snapshot }
        } catch { }
        Start-Sleep -Seconds 2
    } while ([DateTime]::UtcNow -lt $deadline)
    throw 'Service did not reach Monitoring within 90 seconds.'
}
try {
    $backup = Join-Path $output ('backup-before-1.1.3-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
    New-Item -ItemType Directory -Path $backup | Out-Null
    foreach ($name in @('settings.json','service-state.json','private-alerts.json')) {
        $source = Join-Path 'C:\ProgramData\ScanBlocker' $name
        if (Test-Path -LiteralPath $source) { Copy-Item -LiteralPath $source -Destination $backup }
    }
    $result.Backup = $backup
    $settingsBefore = (Get-FileHash 'C:\ProgramData\ScanBlocker\settings.json').Hash
    $result.Before = & (Join-Path $PSScriptRoot 'check-service-status.ps1') | ConvertFrom-Json
    Save-Report
    Get-Process ScanBlocker -ErrorAction SilentlyContinue | Where-Object {
        $_.Path -eq 'C:\Program Files\ScanBlocker\panel\ScanBlocker.exe'
    } | Stop-Process -Force
    $msi = Join-Path $output 'ScanBlocker-1.1.3-x64.msi'
    $log = Join-Path $output 'install-1.1.3.log'
    $install = Start-Process msiexec.exe -ArgumentList "/i `"$msi`" /qn /norestart /L*v `"$log`"" -PassThru
    if (-not $install.WaitForExit(180000)) { throw 'Installer is still running; inspect its log before retrying.' }
    $result.InstallExitCode = $install.ExitCode
    if ($install.ExitCode -notin @(0,3010)) { throw "MSI failed: $($install.ExitCode)" }
    foreach ($part in @('service','panel')) {
        $exe = if ($part -eq 'service') { 'ScanBlocker.Service.exe' } else { 'ScanBlocker.exe' }
        $sourceHash = (Get-FileHash (Join-Path $root "installer/payload/$part/$exe")).Hash
        $installedHash = (Get-FileHash "C:\Program Files\ScanBlocker\$part\$exe").Hash
        if ($sourceHash -ne $installedHash) { throw "Installed $part does not match payload." }
        $result["${part}Hash"] = $installedHash
    }
    $result.AfterInstall = Wait-Healthy
    $result.RecoveryConfiguration = (& sc.exe qfailure ScanBlockerDefender | Out-String)
    Save-Report
    # Exercise SCM restart using only the installed service process.
    $service = Get-CimInstance Win32_Service -Filter "Name='ScanBlockerDefender'"
    $oldId = [int]$service.ProcessId
    $target = Get-Process -Id $oldId
    if ($target.Path -ne 'C:\Program Files\ScanBlocker\service\ScanBlocker.Service.exe') { throw 'Unexpected service executable.' }
    $watch = [Diagnostics.Stopwatch]::StartNew()
    Stop-Process -Id $oldId -Force
    $deadline = [DateTime]::UtcNow.AddSeconds(60)
    do {
        Start-Sleep -Seconds 1
        $service = Get-CimInstance Win32_Service -Filter "Name='ScanBlockerDefender'"
    } while (($service.State -ne 'Running' -or $service.ProcessId -eq $oldId) -and [DateTime]::UtcNow -lt $deadline)
    if ($service.State -ne 'Running' -or $service.ProcessId -eq $oldId) {
        Start-Service ScanBlockerDefender
        throw 'Automatic recovery failed; service was started manually.'
    }
    $result.RecoverySeconds = [Math]::Round($watch.Elapsed.TotalSeconds,2)
    $result.RecoveryOldPid = $oldId
    $result.RecoveryNewPid = $service.ProcessId
    $result.AfterRecovery = Wait-Healthy
    $result.SettingsUnchanged = $settingsBefore -eq (Get-FileHash 'C:\ProgramData\ScanBlocker\settings.json').Hash
    if (-not $result.SettingsUnchanged) { throw 'Settings changed during upgrade; inspect backup.' }
    Start-ScheduledTask -TaskName ScanBlockerTray
    $result.TrayTask = (Get-ScheduledTask -TaskName ScanBlockerTray).State.ToString()
    $result.Success = $true
    Save-Report
    & (Join-Path $PSScriptRoot 'Measure-ServiceHealth.ps1') -Label after-1.1.3 -Samples 190 -IntervalSeconds 5
} catch {
    $result.Error = $_.ToString()
    Save-Report
    exit 1
}
