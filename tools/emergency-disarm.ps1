[CmdletBinding(SupportsShouldProcess = $true)]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run this script as administrator.' }
if (-not $PSCmdlet.ShouldProcess('ScanBlocker', 'Stop the service and remove verified managed firewall rules')) { return }
$service = Get-Service -Name 'ScanBlockerDefender' -ErrorAction Stop
if ($service.Status -ne 'Stopped') {
    Stop-Service -Name $service.Name -ErrorAction Stop
    $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
}
$statePath = Join-Path $env:ProgramData 'ScanBlocker\service-state.json'
if (-not (Test-Path -LiteralPath $statePath)) { Write-Host 'No saved blocks. Service remains stopped; restart it manually to resume.'; return }
$state = Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json
$entries = @($state.PSObject.Properties)
foreach ($entry in $entries) {
    $ip = $null; $guid = [guid]::Empty
    if (-not [System.Net.IPAddress]::TryParse($entry.Name, [ref]$ip) -or -not [guid]::TryParse([string]$entry.Value.id, [ref]$guid)) { throw 'Invalid saved block; no rules removed.' }
    $entry.Value | Add-Member -MemberType NoteProperty -Name pending -Value $true -Force
}
$temp = $statePath + '.disarm.tmp'
[IO.File]::WriteAllText($temp, ($state | ConvertTo-Json -Depth 20), [Text.UTF8Encoding]::new($false))
[IO.File]::Replace($temp, $statePath, $statePath + '.disarm.bak')
foreach ($entry in $entries) {
    $guid = [guid]$entry.Value.id
    $name = 'ScanBlocker.Block.' + $guid.ToString('N')
    $rule = Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue
    if ($rule) {
        if ($rule.Group -ne 'Inbound Port Scan Defender' -or $rule.DisplayName -ne ('IPSD - ' + $entry.Name) -or $rule.Action -ne 'Block') { throw "Rule mismatch: $name; no further rules removed." }
        Remove-NetFirewallRule -Name $name -ErrorAction Stop
        if (Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue) { throw "Rule remains: $name" }
    }
}
Write-Host 'Verified rules removed. Service remains stopped; restart it manually to resume protection. Pending state will be reconciled at startup.'
