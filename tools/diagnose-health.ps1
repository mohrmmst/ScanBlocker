[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
foreach ($name in @('ScanBlockerDefender', 'MpsSvc', 'EventLog')) {
    try { $service = Get-Service -Name $name -ErrorAction Stop; Write-Output ("{0}: {1}" -f $name, $service.Status) }
    catch { Write-Output ("{0}: check failed: {1}" -f $name, $_.Exception.Message) }
}
try {
    $log = Get-WinEvent -ListLog Security -ErrorAction Stop
    Write-Output ("Security log enabled: {0}" -f $log.IsEnabled)
} catch { Write-Output ("Security log check failed: {0}" -f $_.Exception.Message) }
foreach ($id in @('{0CCE9225-69AE-11D9-BED3-505054503030}', '{0CCE9226-69AE-11D9-BED3-505054503030}')) {
    Write-Output "Audit subcategory ${id}:"
    & auditpol.exe /get "/subcategory:$id"
    if ($LASTEXITCODE -ne 0) { Write-Output "Audit policy query failed: $LASTEXITCODE" }
}
