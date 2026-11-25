$ErrorActionPreference = 'Stop'
$base = Join-Path ([IO.Path]::GetTempPath()) ('ScanBlockerEmergencyTest-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path (Join-Path $base 'ScanBlocker') | Out-Null
$env:ProgramData = $base
$source = Get-Content -Raw (Join-Path $PSScriptRoot 'emergency-disarm.ps1')
$source = $source -replace '(?m)^\$principal = .*\r?\n', '' -replace '(?m)^if \(-not \$principal\.IsInRole.*\r?\n', ''
$scriptPath = Join-Path $base 'testable.ps1'
[IO.File]::WriteAllText($scriptPath, $source)
function Get-Service { param($Name) return [pscustomobject]@{ Name=$Name; Status='Stopped' } }
function Get-NetFirewallRule { param($Name) if (-not $global:removed) { return [pscustomobject]@{Group=$global:group;DisplayName='IPSD - 8.8.8.8';Action='Block'} } }
function Remove-NetFirewallRule { param($Name) $global:removed = $true }
$statePath = Join-Path $base 'ScanBlocker/service-state.json'
[IO.File]::WriteAllText($statePath, '{"8.8.8.8":{"ip":"8.8.8.8","id":"11111111-1111-1111-1111-111111111111","pending":false}}')
$global:removed = $false
$global:group = 'Inbound Port Scan Defender'
& $scriptPath -Confirm:$false
if (-not $global:removed) { throw 'Rule was not removed' }
if (-not (Get-Content -Raw $statePath | ConvertFrom-Json).'8.8.8.8'.pending) { throw 'Pending state was not persisted' }
Write-Host 'Emergency cleanup persists pending state and removes matching rule: PASS'
$global:removed = $false
$global:group = 'Other product'
try { & $scriptPath -Confirm:$false; throw 'Mismatch was accepted' } catch { if ($_.Exception.Message -notmatch 'Rule mismatch') { throw } }
if ($global:removed) { throw 'Mismatched rule was removed' }
Write-Host 'Emergency cleanup refuses mismatched rules: PASS'
