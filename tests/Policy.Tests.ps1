# Runs the policy functions without opening the GUI or changing the real firewall.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$source = Join-Path (Split-Path $PSScriptRoot -Parent) 'ScanBlocker.ps1'
$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($source, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw "ScanBlocker.ps1 contains parser errors." }

$names = @('Get-FirewallRuleName', 'Get-ManagedRuleName', 'Read-State', 'Save-State',
    'Get-BlockRule', 'Add-TemporaryBlock', 'Add-PermanentBlock', 'Remove-ExpiredBlocks',
    'Register-Detection')
foreach ($name in $names) {
    $function = $ast.Find({ param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
        $node.Name -eq $name
    }, $true)
    if (-not $function) { throw "Missing function $name" }
    . ([scriptblock]::Create($function.Extent.Text))
}

function Assert($condition, $message) { if (-not $condition) { throw $message } }
function Write-DefenderLog { param($Message, $Level) }
function Test-ProtectedAddress { param($IP) return $false }

$AppName = 'Inbound Port Scan Defender'
$FirewallPrefix = 'IPSD - '
$DataDir = Join-Path $env:TEMP ('ScanBlockerPolicyTest-' + [guid]::NewGuid().ToString('N'))
[void](New-Item -ItemType Directory -Path $DataDir)
$StateFile = Join-Path $DataDir 'state.json'
$script:Rules = @{}
$script:Removed = @()

function New-NetFirewallRule {
    param($Name, $DisplayName, $Description, $Group, $RemoteAddress, $Direction, $Action,
        $Profile, $Protocol, $Enabled, $ErrorAction)
    $script:Rules[$Name] = [pscustomobject]@{
        Name = $Name; DisplayName = $DisplayName; Description = $Description
        Group = $Group; RemoteAddress = $RemoteAddress
    }
}
function Get-NetFirewallRule {
    param($Name, $DisplayName, $ErrorAction)
    if ($Name) { return $script:Rules[$Name] }
    return @($script:Rules.Values | Where-Object { $_.DisplayName -eq $DisplayName })
}
function Remove-NetFirewallRule {
    param($Name, $ErrorAction)
    if (-not $script:Rules.ContainsKey($Name)) { throw "Unknown rule $Name" }
    $script:Rules.Remove($Name) | Out-Null
    $script:Removed += $Name
}
function Set-NetFirewallRule {
    param($Name, $Description, $Enabled, $Action, $Direction, $Profile, $ErrorAction)
    $script:Rules[$Name].Description = $Description
}

try {
    # Existing numeric incident counts must not count as a recent incident.
    '{"Incidents":{"192.0.2.1":1},"Permanent":{}}' | Set-Content $StateFile
    $State = Read-State
    Assert (-not $State.Incidents.ContainsKey('192.0.2.1')) 'Legacy count escalated.'

    Assert (Add-TemporaryBlock '192.0.2.1' 60) 'Temporary rule was not created.'
    $ruleName = Get-ManagedRuleName ([guid]::Parse($State.Temporary['192.0.2.1'].BlockId))
    Assert ($script:Rules.ContainsKey($ruleName)) 'GUID rule name missing.'
    Assert ((Read-State).Temporary.ContainsKey('192.0.2.1')) 'Expiry was not persisted.'
    Remove-ExpiredBlocks
    Assert ($script:Rules.ContainsKey($ruleName)) 'Unexpired rule was removed.'

    $State.Temporary['192.0.2.1'].ExpiresAtUtc = [datetimeoffset]::UtcNow.AddMinutes(-1).ToString('o')
    Save-State
    Remove-ExpiredBlocks
    Assert (-not $script:Rules.ContainsKey($ruleName)) 'Expired rule was not removed.'
    Assert (-not (Read-State).Temporary.ContainsKey('192.0.2.1')) 'Expired state remains.'

    Assert (Add-TemporaryBlock '192.0.2.3' 60) 'Second temporary rule was not created.'
    $permanentName = Get-ManagedRuleName ([guid]::Parse($State.Temporary['192.0.2.3'].BlockId))
    Assert (Add-PermanentBlock '192.0.2.3') 'Permanent escalation failed.'
    Assert (-not $State.Temporary.ContainsKey('192.0.2.3')) 'Temporary metadata survived escalation.'
    Assert ($script:Rules[$permanentName].Description -like 'Permanent automatic*') 'Rule was not made permanent.'
    # Simulate a crash between changing the firewall rule and persisting state.
    $State.Temporary['192.0.2.3'] = [ordered]@{
        BlockId = ([guid]::Parse($permanentName.Substring('ScanBlocker.Block.'.Length))).ToString('D')
        ExpiresAtUtc = [datetimeoffset]::UtcNow.AddMinutes(-1).ToString('o')
    }
    Remove-ExpiredBlocks
    Assert ($script:Rules.ContainsKey($permanentName)) 'Reconciliation deleted a permanent rule.'
    Assert (-not $State.Temporary.ContainsKey('192.0.2.3')) 'Stale temporary metadata survived.'

    '{bad JSON' | Set-Content $StateFile
    $readFailed = $false
    try { $null = Read-State } catch { $readFailed = $true }
    Assert $readFailed 'Corrupt state was silently reset.'

    # Run decision logic with mocked effects and fresh WFP record IDs.
    function Add-TemporaryBlock { param($IP, $Minutes) $script:TemporaryCalls++; return $true }
    function Add-PermanentBlock { param($IP) $script:PermanentCalls++; return $true }
    function Remove-ExpiredBlocks { }
    function Save-State { }
    function Add-LiveEvent { param($IP, $Reason, $Ports, $Attempts, $Action) }
    $script:TemporaryCalls = 0
    $script:PermanentCalls = 0
    $script:LastEvidence = @{}
    $script:DetectionHistory = @{}
    $State = [ordered]@{ Incidents = @{}; Permanent = @{}; Temporary = @{} }
    $DefaultConfig = @{ RepeatWindowMinutes = 1440 }
    $windowInput = [pscustomobject]@{ Value = 10 }
    $tempInput = [pscustomobject]@{ Value = 60 }
    $evidence = [pscustomobject]@{ IP = '192.0.2.2'; RecordId = 1L; Ports = @(80); Attempts = 1; Reason = 'test' }
    Register-Detection $evidence
    Assert ($script:TemporaryCalls -eq 1) 'First incident was not temporary.'
    Register-Detection $evidence
    Assert ($script:PermanentCalls -eq 0) 'Replayed evidence escalated.'
    $script:DetectionHistory['192.0.2.2'] = (Get-Date).AddMinutes(-1)
    $evidence.RecordId = 2L
    Register-Detection $evidence
    Assert ($script:PermanentCalls -eq 1) 'Recent repeat did not escalate.'
    $State.Incidents['192.0.2.2'] = [datetimeoffset]::UtcNow.AddDays(-2).ToString('o')
    $script:DetectionHistory['192.0.2.2'] = (Get-Date).AddMinutes(-1)
    $evidence.RecordId = 3L
    Register-Detection $evidence
    Assert ($script:TemporaryCalls -eq 2) 'Old incident escalated.'
    'Policy tests passed.'
} finally {
    Remove-Item -LiteralPath $DataDir -Recurse -Force
}
