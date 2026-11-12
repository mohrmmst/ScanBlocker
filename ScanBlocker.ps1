#requires -version 5.1
<#
.SYNOPSIS
    Windows Inbound Port Scan Detector & Auto-Blocker
.DESCRIPTION
    Detects inbound port scanning using three signals:
      1) Port diversity: many destination ports from one remote IP in a short window.
      2) Connection rate: many inbound connection events from one remote IP.
      3) SYN behavior: repeated TCP connections observed in SYN_RECEIVED state.

    First incident -> temporary Windows Firewall block.
    A subsequent incident from the same IP -> permanent Windows Firewall block.

    Requires Administrator privileges.
    Windows 10/11 and Windows Server 2016+.
#>

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

# ----------------------------- Configuration -----------------------------
$AppName = 'Inbound Port Scan Defender'
$DataDir = Join-Path $env:ProgramData 'InboundPortScanDefender'
$StateFile = Join-Path $DataDir 'state.json'
$LogFile = Join-Path $DataDir 'defender.log'
$FirewallPrefix = 'IPSD - '

$DefaultConfig = [ordered]@{
    WindowSeconds       = 10
    PortThreshold       = 15
    AttemptThreshold    = 25
    SynThreshold        = 3
    TempBlockMinutes    = 60
    RepeatWindowMinutes = 1440
    Role                = 'Auto'
}

if (-not (Test-Path $DataDir)) {
    New-Item -ItemType Directory -Path $DataDir -Force | Out-Null
}

function Write-DefenderLog {
    param(
        [string]$Message,
        [ValidateSet('INFO','WARN','ALERT','ERROR')]
        [string]$Level = 'INFO'
    )
    $line = '{0} [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message
    try { Add-Content -Path $LogFile -Value $line -Encoding UTF8 } catch {}
}

function Get-Role {
    try {
        $os = Get-CimInstance Win32_OperatingSystem
        if ($os.ProductType -eq 1) { return 'Client' }
        return 'Server'
    } catch {
        return 'Client'
    }
}

function Get-LocalIPv4 {
    try {
        return @(
            Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop |
                Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -ne '0.0.0.0' } |
                Select-Object -ExpandProperty IPAddress
        )
    } catch {
        return @()
    }
}

function Test-IPv4 {
    param([string]$IP)
    $parsed = $null
    return [System.Net.IPAddress]::TryParse($IP, [ref]$parsed) -and
           $parsed.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork
}

function Test-ProtectedAddress {
    param([string]$IP)
    if (-not (Test-IPv4 $IP)) { return $true }
    if ($IP -eq '127.0.0.1' -or $IP -eq '0.0.0.0') { return $true }

    # Never create a remote block for multicast/broadcast.
    $b = [byte[]]$parsedBytes = [System.Net.IPAddress]::Parse($IP).GetAddressBytes()
    if ($b[0] -ge 224) { return $true }
    return $false
}

function Read-State {
    if (-not (Test-Path $StateFile)) {
        return [ordered]@{ Incidents = @{}; Permanent = @{}; Temporary = @{} }
    }
    try {
        $raw = Get-Content $StateFile -Raw -Encoding UTF8 | ConvertFrom-Json
        $state = [ordered]@{ Incidents = @{}; Permanent = @{}; Temporary = @{} }

        if ($null -ne $raw.PSObject.Properties['Incidents']) {
            foreach ($p in $raw.Incidents.PSObject.Properties) {
                # Older state files stored only a count. There is no reliable
                # timestamp for those entries, so they cannot trigger escalation.
                $date = [datetimeoffset]::MinValue
                if ([datetimeoffset]::TryParseExact([string]$p.Value, 'o',
                    [System.Globalization.CultureInfo]::InvariantCulture,
                    [System.Globalization.DateTimeStyles]::RoundtripKind, [ref]$date)) {
                    $state.Incidents[$p.Name] = $date.ToUniversalTime().ToString('o')
                }
            }
        }
        if ($null -ne $raw.PSObject.Properties['Permanent']) {
            foreach ($p in $raw.Permanent.PSObject.Properties) {
                $state.Permanent[$p.Name] = [string]$p.Value
            }
        }
        if ($null -ne $raw.PSObject.Properties['Temporary']) {
            foreach ($p in $raw.Temporary.PSObject.Properties) {
                $id = [guid]::Empty
                $expiry = [datetimeoffset]::MinValue
                if ([guid]::TryParse([string]$p.Value.BlockId, [ref]$id) -and
                    $id -ne [guid]::Empty -and
                    [datetimeoffset]::TryParse([string]$p.Value.ExpiresAtUtc, [ref]$expiry)) {
                    $state.Temporary[$p.Name] = [ordered]@{
                        BlockId = $id.ToString('D')
                        ExpiresAtUtc = $expiry.ToUniversalTime().ToString('o')
                    }
                }
            }
        }
        return $state
    } catch {
        Write-DefenderLog "State file could not be read: $($_.Exception.Message)" 'ERROR'
        throw "Cannot safely start with an unreadable state file: $($_.Exception.Message)"
    }
}

$State = Read-State

function Save-State {
    $temporaryPath = "$StateFile.tmp"
    try {
        $obj = [ordered]@{
            Incidents = $State.Incidents
            Permanent = $State.Permanent
            Temporary = $State.Temporary
        }
        $json = $obj | ConvertTo-Json -Depth 5
        [System.IO.File]::WriteAllText($temporaryPath, $json, [System.Text.UTF8Encoding]::new($false))
        if (Test-Path -LiteralPath $StateFile) {
            $backupPath = "$StateFile.bak"
            [System.IO.File]::Replace($temporaryPath, $StateFile, $backupPath)
            Remove-Item -LiteralPath $backupPath -ErrorAction SilentlyContinue
        } else {
            [System.IO.File]::Move($temporaryPath, $StateFile)
        }
    } catch {
        Write-DefenderLog "State save failed: $($_.Exception.Message)" 'ERROR'
        Remove-Item -LiteralPath $temporaryPath -ErrorAction SilentlyContinue
        throw
    }
}

function Get-FirewallRuleName {
    param([string]$IP)
    return "$FirewallPrefix$IP"
}

function Get-ManagedRuleName {
    param([guid]$BlockId)
    return 'ScanBlocker.Block.' + $BlockId.ToString('N')
}

function Get-BlockRule {
    param([string]$IP)
    $name = Get-FirewallRuleName $IP
    return @(Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue |
        Where-Object { $_.Group -eq $AppName })
}

function Add-TemporaryBlock {
    param([string]$IP,[int]$Minutes)

    if (Test-ProtectedAddress $IP) { return $false }

    $name = Get-FirewallRuleName $IP
    $existing = @(Get-BlockRule $IP)

    if ($existing.Count -gt 0) {
        # Do not overwrite an existing or legacy rule with an ambiguous owner.
        throw "A managed block already exists for $IP."
    } else {
        $blockId = [guid]::NewGuid()
        $expires = [datetimeoffset]::UtcNow.AddMinutes($Minutes)
        $ruleName = Get-ManagedRuleName $blockId
        New-NetFirewallRule `
            -Name $ruleName `
            -DisplayName $name `
            -Description "Temporary automatic inbound port-scan block. Expires after $Minutes minutes unless escalated." `
            -Direction Inbound `
            -Action Block `
            -RemoteAddress $IP `
            -Profile Any `
            -Protocol Any `
            -Enabled True `
            -Group $AppName -ErrorAction Stop | Out-Null
        $State.Temporary[$IP] = [ordered]@{
            BlockId = $blockId.ToString('D')
            ExpiresAtUtc = $expires.ToString('o')
        }
        try {
            Save-State
        } catch {
            $State.Temporary.Remove($IP) | Out-Null
            try { Remove-NetFirewallRule -Name $ruleName -ErrorAction Stop } catch {
                Write-DefenderLog "Rollback of unsaved temporary block failed: $ruleName" 'ERROR'
            }
            throw
        }
    }

    Write-DefenderLog "TEMPORARY BLOCK: $IP for $Minutes minute(s)" 'ALERT'
    return $true
}

function Add-PermanentBlock {
    param([string]$IP)

    if (Test-ProtectedAddress $IP) { return $false }

    $name = Get-FirewallRuleName $IP
    $existing = @(Get-BlockRule $IP)

    if ($existing.Count -gt 0) {
        if ($existing.Count -ne 1) { throw "Multiple managed rules exist for $IP." }
        Set-NetFirewallRule `
            -Name $existing[0].Name `
            -Enabled True `
            -Action Block `
            -Direction Inbound `
            -Profile Any `
            -Description "Permanent automatic inbound port-scan block. Repeated incident." `
            -ErrorAction Stop
    } else {
        $blockId = [guid]::NewGuid()
        New-NetFirewallRule `
            -Name (Get-ManagedRuleName $blockId) `
            -DisplayName $name `
            -Description "Permanent automatic inbound port-scan block. Repeated incident." `
            -Direction Inbound `
            -Action Block `
            -RemoteAddress $IP `
            -Profile Any `
            -Protocol Any `
            -Enabled True `
            -Group $AppName -ErrorAction Stop | Out-Null
    }

    $State.Permanent[$IP] = (Get-Date).ToString('o')
    $State.Temporary.Remove($IP) | Out-Null
    Save-State
    Write-DefenderLog "PERMANENT BLOCK: $IP after repeated scan incident" 'ALERT'
    return $true
}

function Remove-DefenderBlock {
    param([string]$IP)
    $rules = @(Get-BlockRule $IP)
    foreach ($rule in $rules) {
        Remove-NetFirewallRule -Name $rule.Name -ErrorAction Stop
    }
    if ($State.Permanent.Contains($IP)) {
        $State.Permanent.Remove($IP) | Out-Null
    }
    if ($State.Incidents.Contains($IP)) {
        $State.Incidents.Remove($IP) | Out-Null
    }
    $State.Temporary.Remove($IP) | Out-Null
    Save-State
    Write-DefenderLog "UNBLOCKED: $IP" 'WARN'
}

function Remove-ExpiredBlocks {
    $now = [datetimeoffset]::UtcNow
    foreach ($ip in @($State.Temporary.Keys)) {
        $entry = $State.Temporary[$ip]
        $expiry = [datetimeoffset]::Parse($entry.ExpiresAtUtc)
        if ($expiry -gt $now) { continue }
        $ruleName = Get-ManagedRuleName ([guid]::Parse($entry.BlockId))
        try {
            $rule = Get-NetFirewallRule -Name $ruleName -ErrorAction SilentlyContinue
            if ($rule) {
                if ($rule.Group -ne $AppName -or $rule.DisplayName -ne (Get-FirewallRuleName $ip)) {
                    throw "Rule ownership mismatch: $ruleName"
                }
                if ($rule.Description -like 'Permanent automatic inbound port-scan block*') {
                    $State.Permanent[$ip] = [datetimeoffset]::UtcNow.ToString('o')
                } elseif ($rule.Description -like 'Temporary automatic inbound port-scan block*') {
                    Remove-NetFirewallRule -Name $ruleName -ErrorAction Stop
                } else {
                    throw "Rule type mismatch: $ruleName"
                }
            }
            $State.Temporary.Remove($ip) | Out-Null
            Save-State
            Write-DefenderLog "Reconciled expired block: $ip" 'INFO'
        } catch {
            Write-DefenderLog "Could not expire $ip : $($_.Exception.Message)" 'ERROR'
        }
    }
}

function Get-DefenderRules {
    try {
        return @(Get-NetFirewallRule -Group $AppName -ErrorAction SilentlyContinue)
    } catch {
        return @()
    }
}

function Enable-RequiredAuditing {
    # Windows Filtering Platform connection auditing.
    # 5156 = allowed connection, 5157 = blocked connection.
    # 5152 = packet blocked.
    try {
        & auditpol.exe /set /subcategory:'Filtering Platform Connection' /success:enable /failure:enable | Out-Null
        & auditpol.exe /set /subcategory:'Filtering Platform Packet Drop' /success:enable /failure:enable | Out-Null
        Write-DefenderLog 'Windows Filtering Platform auditing enabled.'
        return $true
    } catch {
        Write-DefenderLog "Could not enable WFP auditing: $($_.Exception.Message)" 'WARN'
        return $false
    }
}

# ----------------------------- GUI -----------------------------
# Fixed-size dashboard. Security/detection logic below is unchanged.
$form = New-Object System.Windows.Forms.Form
$form.Text = $AppName
$form.ClientSize = New-Object System.Drawing.Size(1164, 722)
$form.StartPosition = 'CenterScreen'
$form.FormBorderStyle = 'FixedSingle'
$form.MaximizeBox = $false
$form.MinimizeBox = $true
$form.AutoScaleMode = [System.Windows.Forms.AutoScaleMode]::None
$form.Font = New-Object System.Drawing.Font('Segoe UI', 9)
$form.BackColor = [System.Drawing.Color]::FromArgb(244,247,251)

# Header
$header = New-Object System.Windows.Forms.Panel
$header.Location = New-Object System.Drawing.Point(0,0)
$header.Size = New-Object System.Drawing.Size(1164,92)
$header.BackColor = [System.Drawing.Color]::FromArgb(24,37,58)
$form.Controls.Add($header)

$title = New-Object System.Windows.Forms.Label
$title.Text = 'Inbound Port Scan Defender'
$title.ForeColor = [System.Drawing.Color]::White
$title.Font = New-Object System.Drawing.Font('Segoe UI Semibold', 19, [System.Drawing.FontStyle]::Bold)
$title.Location = New-Object System.Drawing.Point(24,16)
$title.AutoSize = $true
$header.Controls.Add($title)

$subtitle = New-Object System.Windows.Forms.Label
$subtitle.Text = 'Windows Firewall | WFP Events | SYN Detection'
$subtitle.ForeColor = [System.Drawing.Color]::FromArgb(190,205,224)
$subtitle.Font = New-Object System.Drawing.Font('Segoe UI', 9)
$subtitle.Location = New-Object System.Drawing.Point(26,55)
$subtitle.AutoSize = $true
$header.Controls.Add($subtitle)

$roleTop = New-Object System.Windows.Forms.Label
$roleTop.Text = 'SECURITY UTILITY'
$roleTop.ForeColor = [System.Drawing.Color]::FromArgb(125,211,252)
$roleTop.Font = New-Object System.Drawing.Font('Segoe UI Semibold', 9, [System.Drawing.FontStyle]::Bold)
$roleTop.Location = New-Object System.Drawing.Point(990,20)
$roleTop.AutoSize = $true
$header.Controls.Add($roleTop)

# Status card
$statusPanel = New-Object System.Windows.Forms.Panel
$statusPanel.Location = New-Object System.Drawing.Point(20,108)
$statusPanel.Size = New-Object System.Drawing.Size(1124,70)
$statusPanel.BackColor = [System.Drawing.Color]::White
$statusPanel.BorderStyle = 'FixedSingle'
$form.Controls.Add($statusPanel)

$statusLabel = New-Object System.Windows.Forms.Label
$statusLabel.Text = 'STOPPED'
$statusLabel.Font = New-Object System.Drawing.Font('Segoe UI Semibold', 16, [System.Drawing.FontStyle]::Bold)
$statusLabel.ForeColor = [System.Drawing.Color]::FromArgb(220,38,38)
$statusLabel.Location = New-Object System.Drawing.Point(18,12)
$statusLabel.AutoSize = $true
$statusPanel.Controls.Add($statusLabel)

$statsLabel = New-Object System.Windows.Forms.Label
$statsLabel.Text = 'Detections  0    |    Temporary  0    |    Permanent  0'
$statsLabel.Location = New-Object System.Drawing.Point(20,42)
$statsLabel.AutoSize = $true
$statsLabel.ForeColor = [System.Drawing.Color]::FromArgb(100,116,139)
$statusPanel.Controls.Add($statsLabel)

$startButton = New-Object System.Windows.Forms.Button
$startButton.Text = 'START PROTECTION'
$startButton.Size = New-Object System.Drawing.Size(150,36)
$startButton.Location = New-Object System.Drawing.Point(835,16)
$startButton.FlatStyle = 'Flat'
$startButton.FlatAppearance.BorderColor = [System.Drawing.Color]::FromArgb(37,99,235)
$startButton.BackColor = [System.Drawing.Color]::FromArgb(37,99,235)
$startButton.ForeColor = [System.Drawing.Color]::White
$startButton.Cursor = [System.Windows.Forms.Cursors]::Hand
$statusPanel.Controls.Add($startButton)

$stopButton = New-Object System.Windows.Forms.Button
$stopButton.Text = 'STOP'
$stopButton.Size = New-Object System.Drawing.Size(95,36)
$stopButton.Location = New-Object System.Drawing.Point(995,16)
$stopButton.Enabled = $false
$stopButton.FlatStyle = 'Flat'
$stopButton.FlatAppearance.BorderColor = [System.Drawing.Color]::FromArgb(203,213,225)
$stopButton.BackColor = [System.Drawing.Color]::FromArgb(248,250,252)
$stopButton.ForeColor = [System.Drawing.Color]::FromArgb(51,65,85)
$stopButton.Cursor = [System.Windows.Forms.Cursors]::Hand
$statusPanel.Controls.Add($stopButton)

# Settings card
$settings = New-Object System.Windows.Forms.GroupBox
$settings.Text = '  DETECTION SETTINGS  '
$settings.Font = New-Object System.Drawing.Font('Segoe UI Semibold', 9, [System.Drawing.FontStyle]::Bold)
$settings.ForeColor = [System.Drawing.Color]::FromArgb(51,65,85)
$settings.Location = New-Object System.Drawing.Point(20,192)
$settings.Size = New-Object System.Drawing.Size(360,220)
$settings.BackColor = [System.Drawing.Color]::White
$form.Controls.Add($settings)

function Add-SettingRow {
    param($parent,[string]$caption,[int]$y,[int]$value,[int]$min,[int]$max,[string]$suffix)

    $l = New-Object System.Windows.Forms.Label
    $l.Text = $caption
    $l.Font = New-Object System.Drawing.Font('Segoe UI', 9)
    $l.ForeColor = [System.Drawing.Color]::FromArgb(71,85,105)
    $l.Location = [System.Drawing.Point]::new(16, ($y + 4))
    $l.Size = New-Object System.Drawing.Size(180,22)
    $parent.Controls.Add($l)

    $n = New-Object System.Windows.Forms.NumericUpDown
    $n.Minimum = $min
    $n.Maximum = $max
    $n.Value = $value
    $n.Size = New-Object System.Drawing.Size(72,24)
    $n.Location = New-Object System.Drawing.Point(198,$y)
    $n.Font = New-Object System.Drawing.Font('Segoe UI',9)
    $n.Tag = $suffix
    $parent.Controls.Add($n)

    $u = New-Object System.Windows.Forms.Label
    $u.Text = $suffix
    $u.ForeColor = [System.Drawing.Color]::FromArgb(100,116,139)
    $u.Location = [System.Drawing.Point]::new(278, ($y + 4))
    $u.AutoSize = $true
    $parent.Controls.Add($u)
    return $n
}

$windowInput = Add-SettingRow $settings 'Detection window' 24 $DefaultConfig.WindowSeconds 2 120 'sec'
$portInput = Add-SettingRow $settings 'Distinct-port threshold' 57 $DefaultConfig.PortThreshold 3 500 'ports'
$attemptInput = Add-SettingRow $settings 'Connection threshold' 90 $DefaultConfig.AttemptThreshold 5 1000 'attempts'
$synInput = Add-SettingRow $settings 'SYN_RECEIVED threshold' 123 $DefaultConfig.SynThreshold 1 100 'SYNs'
$tempInput = Add-SettingRow $settings 'Temporary block' 156 $DefaultConfig.TempBlockMinutes 1 10080 'min'

$roleLabel = New-Object System.Windows.Forms.Label
$roleLabel.Text = 'Windows role'
$roleLabel.ForeColor = [System.Drawing.Color]::FromArgb(71,85,105)
$roleLabel.Location = New-Object System.Drawing.Point(16,190)
$roleLabel.AutoSize = $true
$settings.Controls.Add($roleLabel)

$roleCombo = New-Object System.Windows.Forms.ComboBox
$roleCombo.DropDownStyle = 'DropDownList'
[void]$roleCombo.Items.AddRange(@('Auto','Client','Server'))
$roleCombo.SelectedItem = $DefaultConfig.Role
$roleCombo.Location = New-Object System.Drawing.Point(198,187)
$roleCombo.Size = New-Object System.Drawing.Size(95,24)
$settings.Controls.Add($roleCombo)

# Detection engine card
$info = New-Object System.Windows.Forms.GroupBox
$info.Text = '  DETECTION ENGINE  '
$info.Font = New-Object System.Drawing.Font('Segoe UI Semibold', 9, [System.Drawing.FontStyle]::Bold)
$info.ForeColor = [System.Drawing.Color]::FromArgb(51,65,85)
$info.Location = New-Object System.Drawing.Point(395,192)
$info.Size = New-Object System.Drawing.Size(749,220)
$info.BackColor = [System.Drawing.Color]::White
$form.Controls.Add($info)

function Add-SignalCard {
    param($parent,[int]$x,[string]$name,[string]$desc)
    $p=New-Object System.Windows.Forms.Panel
    $p.Location=New-Object System.Drawing.Point($x,25)
    $p.Size=New-Object System.Drawing.Size(220,82)
    $p.BackColor=[System.Drawing.Color]::FromArgb(248,250,252)
    $p.BorderStyle='FixedSingle'
    $parent.Controls.Add($p)

    $n=New-Object System.Windows.Forms.Label
    $n.Text=$name
    $n.Font=New-Object System.Drawing.Font('Segoe UI Semibold',9,[System.Drawing.FontStyle]::Bold)
    $n.ForeColor=[System.Drawing.Color]::FromArgb(30,64,175)
    $n.Location=New-Object System.Drawing.Point(12,10)
    $n.AutoSize=$true
    $p.Controls.Add($n)

    $d=New-Object System.Windows.Forms.Label
    $d.Text=$desc
    $d.Font=New-Object System.Drawing.Font('Segoe UI',8)
    $d.ForeColor=[System.Drawing.Color]::FromArgb(100,116,139)
    $d.Location=New-Object System.Drawing.Point(12,34)
    $d.Size=New-Object System.Drawing.Size(195,38)
    $p.Controls.Add($d)
}

Add-SignalCard $info 18 'PORT DIVERSITY' 'Many different destination ports from one remote IP.'
Add-SignalCard $info 258 'CONNECTION RATE' 'Many inbound WFP connection events in one window.'
Add-SignalCard $info 498 'SYN ANALYSIS' 'Repeated TCP connections in SYN_RECEIVED state.'

$policyLabel=New-Object System.Windows.Forms.Label
$policyLabel.Text='RESPONSE POLICY'
$policyLabel.Font=New-Object System.Drawing.Font('Segoe UI Semibold',8,[System.Drawing.FontStyle]::Bold)
$policyLabel.ForeColor=[System.Drawing.Color]::FromArgb(100,116,139)
$policyLabel.Location=New-Object System.Drawing.Point(20,123)
$policyLabel.AutoSize=$true
$info.Controls.Add($policyLabel)

$policyText=New-Object System.Windows.Forms.Label
$policyText.Text='FIRST INCIDENT  ->  TEMPORARY BLOCK       REPEAT INCIDENT  ->  PERMANENT BLOCK'
$policyText.Font=New-Object System.Drawing.Font('Segoe UI Semibold',9,[System.Drawing.FontStyle]::Bold)
$policyText.ForeColor=[System.Drawing.Color]::FromArgb(51,65,85)
$policyText.Location=New-Object System.Drawing.Point(20,143)
$policyText.AutoSize=$true
$info.Controls.Add($policyText)

$auditState=New-Object System.Windows.Forms.Label
$auditState.Text='WFP auditing is enabled automatically when protection starts.'
$auditState.ForeColor=[System.Drawing.Color]::FromArgb(100,116,139)
$auditState.Location=New-Object System.Drawing.Point(20,174)
$auditState.AutoSize=$true
$info.Controls.Add($auditState)

# Live events card
$eventsBox = New-Object System.Windows.Forms.GroupBox
$eventsBox.Text = '  LIVE THREAT MONITOR  '
$eventsBox.Font = New-Object System.Drawing.Font('Segoe UI Semibold',9,[System.Drawing.FontStyle]::Bold)
$eventsBox.ForeColor = [System.Drawing.Color]::FromArgb(51,65,85)
$eventsBox.Location = New-Object System.Drawing.Point(20,428)
$eventsBox.Size = New-Object System.Drawing.Size(1124,205)
$eventsBox.BackColor = [System.Drawing.Color]::White
$form.Controls.Add($eventsBox)

$grid = New-Object System.Windows.Forms.DataGridView
$grid.Location = New-Object System.Drawing.Point(12,24)
$grid.Size = New-Object System.Drawing.Size(1100,168)
$grid.ReadOnly = $true
$grid.AllowUserToAddRows = $false
$grid.AllowUserToDeleteRows = $false
$grid.AllowUserToResizeRows = $false
$grid.AutoSizeColumnsMode = 'Fill'
$grid.SelectionMode = 'FullRowSelect'
$grid.RowHeadersVisible = $false
$grid.BorderStyle = 'None'
$grid.BackgroundColor = [System.Drawing.Color]::FromArgb(248,250,252)
$grid.GridColor = [System.Drawing.Color]::FromArgb(226,232,240)
$grid.EnableHeadersVisualStyles = $false
$grid.ColumnHeadersDefaultCellStyle.BackColor = [System.Drawing.Color]::FromArgb(30,41,59)
$grid.ColumnHeadersDefaultCellStyle.ForeColor = [System.Drawing.Color]::White
$grid.ColumnHeadersDefaultCellStyle.Font = New-Object System.Drawing.Font('Segoe UI Semibold',8)
$grid.DefaultCellStyle.Font = New-Object System.Drawing.Font('Segoe UI',8)
$grid.DefaultCellStyle.ForeColor = [System.Drawing.Color]::FromArgb(51,65,85)
$grid.DefaultCellStyle.SelectionBackColor = [System.Drawing.Color]::FromArgb(219,234,254)
$grid.DefaultCellStyle.SelectionForeColor = [System.Drawing.Color]::FromArgb(30,41,59)
$grid.RowTemplate.Height = 28
[void]$grid.Columns.Add('Time','TIME')
[void]$grid.Columns.Add('IP','REMOTE IP')
[void]$grid.Columns.Add('Reason','DETECTION')
[void]$grid.Columns.Add('Ports','PORTS')
[void]$grid.Columns.Add('Attempts','ATTEMPTS')
[void]$grid.Columns.Add('Action','ACTION')
$eventsBox.Controls.Add($grid)

$emptyEvents=New-Object System.Windows.Forms.Label
$emptyEvents.Text='No threats detected. Protection is ready to monitor inbound traffic.'
$emptyEvents.ForeColor=[System.Drawing.Color]::FromArgb(148,163,184)
$emptyEvents.Font=New-Object System.Drawing.Font('Segoe UI',9)
$emptyEvents.TextAlign='MiddleCenter'
$emptyEvents.Location=New-Object System.Drawing.Point(250,96)
$emptyEvents.Size=New-Object System.Drawing.Size(600,28)
$eventsBox.Controls.Add($emptyEvents)

# Action toolbar
$logButton = New-Object System.Windows.Forms.Button
$logButton.Text = 'OPEN LOG FOLDER'
$logButton.Location = New-Object System.Drawing.Point(20,648)
$logButton.Size = New-Object System.Drawing.Size(145,32)
$logButton.FlatStyle='Flat'
$logButton.FlatAppearance.BorderColor=[System.Drawing.Color]::FromArgb(203,213,225)
$logButton.BackColor=[System.Drawing.Color]::White
$logButton.ForeColor=[System.Drawing.Color]::FromArgb(51,65,85)
$form.Controls.Add($logButton)

$unblockButton = New-Object System.Windows.Forms.Button
$unblockButton.Text = 'REMOVE FIREWALL RULE'
$unblockButton.Location = New-Object System.Drawing.Point(173,648)
$unblockButton.Size = New-Object System.Drawing.Size(170,32)
$unblockButton.FlatStyle='Flat'
$unblockButton.FlatAppearance.BorderColor=[System.Drawing.Color]::FromArgb(203,213,225)
$unblockButton.BackColor=[System.Drawing.Color]::White
$unblockButton.ForeColor=[System.Drawing.Color]::FromArgb(51,65,85)
$form.Controls.Add($unblockButton)

$enableAuditButton = New-Object System.Windows.Forms.Button
$enableAuditButton.Text = 'ENABLE WFP AUDITING'
$enableAuditButton.Location = New-Object System.Drawing.Point(351,648)
$enableAuditButton.Size = New-Object System.Drawing.Size(165,32)
$enableAuditButton.FlatStyle='Flat'
$enableAuditButton.FlatAppearance.BorderColor=[System.Drawing.Color]::FromArgb(203,213,225)
$enableAuditButton.BackColor=[System.Drawing.Color]::White
$enableAuditButton.ForeColor=[System.Drawing.Color]::FromArgb(51,65,85)
$form.Controls.Add($enableAuditButton)

# Footer branding
$brandingPanel=New-Object System.Windows.Forms.Panel
$brandingPanel.Location=New-Object System.Drawing.Point(0,686)
$brandingPanel.Size=New-Object System.Drawing.Size(1164,36)
$brandingPanel.BackColor=[System.Drawing.Color]::FromArgb(232,237,244)
$form.Controls.Add($brandingPanel)

$copyrightLabel=New-Object System.Windows.Forms.Label
$copyrightLabel.Text='Copyright © Mohammad Nasiri'
$copyrightLabel.ForeColor=[System.Drawing.Color]::FromArgb(71,85,105)
$copyrightLabel.Font=New-Object System.Drawing.Font('Segoe UI',8)
$copyrightLabel.Location=New-Object System.Drawing.Point(20,10)
$copyrightLabel.AutoSize=$true
$brandingPanel.Controls.Add($copyrightLabel)

$instagramLabel=New-Object System.Windows.Forms.Label
$instagramLabel.Text='Instagram: @IranCySec  |  Follow for more security tools'
$instagramLabel.ForeColor=[System.Drawing.Color]::FromArgb(29,78,216)
$instagramLabel.Font=New-Object System.Drawing.Font('Segoe UI Semibold',8,[System.Drawing.FontStyle]::Bold)
$instagramLabel.Location=New-Object System.Drawing.Point(780,10)
$instagramLabel.AutoSize=$true
$brandingPanel.Controls.Add($instagramLabel)

# ----------------------------- Runtime State -----------------------------
$script:Running = $false
$script:DetectionCount = 0
$script:TemporaryCount = 0
$script:PermanentCount = 0
$script:LastEventRecordId = 0
$script:Events = @{}
$script:DetectionHistory = @{}
$script:LastEvidence = @{}

function Add-LiveEvent {
    param(
        [string]$IP,
        [string]$Reason,
        [string]$Ports,
        [int]$Attempts,
        [string]$Action
    )

    $row = $grid.Rows.Add(
        (Get-Date -Format 'HH:mm:ss'),
        $IP,
        $Reason,
        $Ports,
        $Attempts,
        $Action
    )

    if ($grid.Rows.Count -gt 300) {
        $grid.Rows.RemoveAt(0)
    }

    $script:DetectionCount++
    $statsLabel.Text = "Detections: $script:DetectionCount    Temporary: $script:TemporaryCount    Permanent: $script:PermanentCount"
}

function Get-InboundWfpEvents {
    param([int]$SinceMinutes = 2)

    $start = (Get-Date).AddMinutes(-$SinceMinutes)
    try {
        return @(
            Get-WinEvent -FilterHashtable @{
                LogName   = 'Security'
                Id        = 5156,5157,5152
                StartTime = $start
            } -ErrorAction SilentlyContinue |
            Sort-Object RecordId
        )
    } catch {
        return @()
    }
}

function Parse-WfpEvent {
    param($Event)

    try {
        $xml = [xml]$Event.ToXml()
        $data = @{}
        foreach ($d in $xml.Event.EventData.Data) {
            $data[$d.Name] = [string]$d.'#text'
        }

        # WFP event fields differ slightly by Windows version.
        $direction = $data['Direction']
        $sourceIP = $data['SourceAddress']
        $destIP = $data['DestAddress']
        $sourcePort = $data['SourcePort']
        $destPort = $data['DestPort']
        $protocol = $data['Protocol']

        if ($direction -and $direction -ne '%%14592' -and $direction -notmatch 'Inbound') {
            return $null
        }
        if (-not (Test-IPv4 $sourceIP)) { return $null }
        if ($sourceIP -eq $destIP) { return $null }

        # TCP is protocol 6.
        if ($protocol -and $protocol -notin @('6','TCP')) { return $null }

        [pscustomobject]@{
            RecordId   = [long]$Event.RecordId
            Time       = $Event.TimeCreated
            Id         = [int]$Event.Id
            SourceIP   = $sourceIP
            DestIP     = $destIP
            SourcePort = $sourcePort
            DestPort   = $destPort
        }
    } catch {
        return $null
    }
}

function Build-RecentEvidence {
    param([int]$WindowSeconds)

    $now = Get-Date
    $cut = $now.AddSeconds(-$WindowSeconds)

    $parsed = foreach ($e in (Get-InboundWfpEvents -SinceMinutes 3)) {
        $p = Parse-WfpEvent $e
        if ($null -ne $p -and $p.Time -ge $cut) { $p }
    }

    $byIP = @{}
    foreach ($p in $parsed) {
        if (-not $byIP.ContainsKey($p.SourceIP)) { $byIP[$p.SourceIP] = New-Object System.Collections.ArrayList }
        [void]$byIP[$p.SourceIP].Add($p)
    }

    $synByIP = @{}
    try {
        Get-NetTCPConnection -State SynReceived -ErrorAction SilentlyContinue |
            ForEach-Object {
                $rip = $_.RemoteAddress
                if (Test-IPv4 $rip -and -not $synByIP.ContainsKey($rip)) {
                    $synByIP[$rip] = 0
                }
                if (Test-IPv4 $rip) { $synByIP[$rip]++ }
            }
    } catch {}

    $evidence = @()
    foreach ($ip in $byIP.Keys) {
        $items = @($byIP[$ip])
        $ports = @($items | Where-Object { $_.DestPort } | Select-Object -ExpandProperty DestPort -Unique)
        $attempts = $items.Count
        $syns = if ($synByIP.ContainsKey($ip)) { [int]$synByIP[$ip] } else { 0 }

        $reasons = New-Object System.Collections.ArrayList
        if ($ports.Count -ge [int]$portInput.Value) { [void]$reasons.Add("Port diversity >= $($portInput.Value)") }
        if ($attempts -ge [int]$attemptInput.Value) { [void]$reasons.Add("Rate >= $($attemptInput.Value)") }
        if ($syns -ge [int]$synInput.Value) { [void]$reasons.Add("SYN_RECEIVED >= $($synInput.Value)") }

        if ($reasons.Count -gt 0) {
            $evidence += [pscustomobject]@{
                IP       = $ip
                Ports    = $ports
                Attempts = $attempts
                SYNs     = $syns
                RecordId = [long](($items | Measure-Object -Property RecordId -Maximum).Maximum)
                Reason   = ($reasons -join ' + ')
            }
        }
    }

    # SYN-only detections: a scanner can be visible in SYN_RECEIVED even if
    # Security auditing has not yet generated enough connection events.
    foreach ($ip in $synByIP.Keys) {
        if ($byIP.ContainsKey($ip)) { continue }
        if ($synByIP[$ip] -ge [int]$synInput.Value) {
            $evidence += [pscustomobject]@{
                IP       = $ip
                Ports    = @()
                Attempts = 0
                SYNs     = [int]$synByIP[$ip]
                RecordId = 0L
                Reason   = "SYN_RECEIVED >= $($synInput.Value)"
            }
        }
    }

    return $evidence
}

function Register-Detection {
    param($Evidence)

    $ip = $Evidence.IP
    if (Test-ProtectedAddress $ip) { return }
    if ($State.Permanent.Contains($ip)) { return }

    $now = Get-Date
    $key = $ip

    # Polling the same WFP records or persistent SYN sockets is not a new incident.
    $marker = if ($Evidence.RecordId -gt 0) { [string]$Evidence.RecordId } else { 'SYN-only' }
    if ($script:LastEvidence.ContainsKey($key) -and $script:LastEvidence[$key] -eq $marker) { return }
    $script:LastEvidence[$key] = $marker

    # Prevent the same condition from firing repeatedly every polling cycle.
    if ($script:DetectionHistory.ContainsKey($key)) {
        if (($now - $script:DetectionHistory[$key]).TotalSeconds -lt ([int]$windowInput.Value * 2)) {
            return
        }
    }
    $script:DetectionHistory[$key] = $now

    $previous = [datetimeoffset]::MinValue
    $isRepeat = $State.Incidents.Contains($ip) -and
        [datetimeoffset]::TryParseExact([string]$State.Incidents[$ip], 'o',
            [System.Globalization.CultureInfo]::InvariantCulture,
            [System.Globalization.DateTimeStyles]::RoundtripKind, [ref]$previous) -and
        ([datetimeoffset]::UtcNow - $previous).TotalMinutes -le $DefaultConfig.RepeatWindowMinutes

    if (-not $isRepeat) {
        try {
            # A stale temporary block may still exist if cleanup failed. Do not
            # overwrite its metadata or escalate it based on an old incident.
            Remove-ExpiredBlocks
            if (Add-TemporaryBlock $ip ([int]$tempInput.Value)) {
                $State.Incidents[$ip] = [datetimeoffset]::UtcNow.ToString('o')
                Save-State
                $script:TemporaryCount++
                Add-LiveEvent $ip $Evidence.Reason (($Evidence.Ports -join ', ')) $Evidence.Attempts "TEMP BLOCK"
            }
        } catch {
            Write-DefenderLog "Temporary block failed for $ip : $($_.Exception.Message)" 'ERROR'
            Add-LiveEvent $ip $Evidence.Reason (($Evidence.Ports -join ', ')) $Evidence.Attempts "BLOCK ERROR"
        }
    } else {
        try {
            if (Add-PermanentBlock $ip) {
                $script:PermanentCount++
                Add-LiveEvent $ip $Evidence.Reason (($Evidence.Ports -join ', ')) $Evidence.Attempts "PERMANENT BLOCK"
            }
        } catch {
            Write-DefenderLog "Permanent block failed for $ip : $($_.Exception.Message)" 'ERROR'
            Add-LiveEvent $ip $Evidence.Reason (($Evidence.Ports -join ', ')) $Evidence.Attempts "BLOCK ERROR"
        }
    }
}

$timer = New-Object System.Windows.Forms.Timer
$timer.Interval = 5000

$timer.Add_Tick({
    try {
        Remove-ExpiredBlocks
        if (-not $script:Running) { return }
        $evidence = Build-RecentEvidence ([int]$windowInput.Value)
        $currentIps = @($evidence | Select-Object -ExpandProperty IP)
        foreach ($ip in @($script:LastEvidence.Keys)) {
            if ($ip -notin $currentIps) { $script:LastEvidence.Remove($ip) }
        }
        foreach ($item in $evidence) {
            Register-Detection $item
        }

        # Clean stale detection suppression entries.
        foreach ($k in @($script:DetectionHistory.Keys)) {
            if (((Get-Date) - $script:DetectionHistory[$k]).TotalMinutes -gt 5) {
                $script:DetectionHistory.Remove($k)
            }
        }
    } catch {
        Write-DefenderLog "Detection cycle error: $($_.Exception.Message)" 'ERROR'
    }
})

$startButton.Add_Click({
    try {
        Enable-RequiredAuditing | Out-Null
        $script:Running = $true
        $timer.Start()
        $statusLabel.Text = '● PROTECTION ACTIVE'
        $statusLabel.ForeColor = [System.Drawing.Color]::FromArgb(22, 163, 74)
        $startButton.Enabled = $false
        $stopButton.Enabled = $true
        Write-DefenderLog "Protection started. Role=$($roleCombo.SelectedItem), Window=$($windowInput.Value)s, Ports=$($portInput.Value), Attempts=$($attemptInput.Value), SYN=$($synInput.Value)"
        [System.Windows.Forms.MessageBox]::Show(
            "Protection is active.`r`n`r`nFirst incident = temporary block.`r`nRepeated incident = permanent block.",
            $AppName,
            'OK',
            'Information'
        ) | Out-Null
    } catch {
        [System.Windows.Forms.MessageBox]::Show("Could not start protection:`r`n$($_.Exception.Message)", $AppName, 'OK', 'Error') | Out-Null
    }
})

$stopButton.Add_Click({
    $script:Running = $false
    $statusLabel.Text = '● STOPPED'
    $statusLabel.ForeColor = [System.Drawing.Color]::FromArgb(220, 38, 38)
    $startButton.Enabled = $true
    $stopButton.Enabled = $false
    Write-DefenderLog 'Protection stopped.'
})

$enableAuditButton.Add_Click({
    if (Enable-RequiredAuditing) {
        [System.Windows.Forms.MessageBox]::Show(
            "Windows Filtering Platform auditing was enabled.`r`n`r`nThe detector can now use Security events 5156/5157/5152.",
            $AppName, 'OK', 'Information'
        ) | Out-Null
    }
})

$logButton.Add_Click({
    try {
        Start-Process explorer.exe -ArgumentList "`"$DataDir`""
    } catch {}
})

$unblockButton.Add_Click({
    if ($grid.SelectedRows.Count -eq 0) {
        [System.Windows.Forms.MessageBox]::Show('Select an event row first.', $AppName, 'OK', 'Warning') | Out-Null
        return
    }

    $ip = [string]$grid.SelectedRows[0].Cells['IP'].Value
    if (-not (Test-IPv4 $ip)) { return }

    $answer = [System.Windows.Forms.MessageBox]::Show(
        "Remove the Defender firewall block for $ip ?",
        $AppName,
        'YesNo',
        'Question'
    )
    if ($answer -eq 'Yes') {
        try {
            Remove-DefenderBlock $ip
            [System.Windows.Forms.MessageBox]::Show("Unblocked: $ip", $AppName, 'OK', 'Information') | Out-Null
        } catch {
            [System.Windows.Forms.MessageBox]::Show("Unblock failed:`r`n$($_.Exception.Message)", $AppName, 'OK', 'Error') | Out-Null
        }
    }
})

$form.Add_FormClosing({
    $timer.Stop()
    $script:Running = $false
})

# ----------------------------- Startup -----------------------------
$roleCombo.SelectedItem = $DefaultConfig.Role
$detectedRole = Get-Role
Write-DefenderLog "Application launched. Detected Windows role: $detectedRole"
Write-DefenderLog "Data directory: $DataDir"

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)) {

    [System.Windows.Forms.MessageBox]::Show(
        "This tool must be run as Administrator.`r`n`r`nRight-click PowerShell and choose 'Run as administrator', then run the .ps1 file again.",
        $AppName,
        'OK',
        'Error'
    ) | Out-Null
    return
}

# Expiration continues while the panel is open, including when detection is stopped.
Remove-ExpiredBlocks
$timer.Start()

$form.Add_Shown({
    $roleCombo.SelectedItem = $DefaultConfig.Role
    $subtitle.Text = "Windows role detected: $detectedRole  •  Default profile: Auto"
})

[void]$form.ShowDialog()
