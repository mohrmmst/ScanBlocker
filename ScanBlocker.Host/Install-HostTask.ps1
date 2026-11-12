#Requires -Version 5.1
#Requires -RunAsAdministrator
# Install-HostTask.ps1 - registers ScanBlocker.Host as a Scheduled Task running as SYSTEM at startup.
[CmdletBinding()]
param(
    [string]$TaskName = 'ScanBlockerHost',
    [string]$PipeName = 'ScanBlockerPipe',
    [string]$Configuration = 'Release'
)

$ErrorActionPreference = 'Stop'

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'This script must be run from an elevated (Administrator) PowerShell session.'
}

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$csproj = Join-Path $scriptDir 'Host' 'ScanBlocker.Host.csproj'
if (-not (Test-Path $csproj)) { throw "Project not found: $csproj" }

Write-Host "Publishing $csproj "
dotnet publish $csproj -c $Configuration -r win-x64 --self-contained false
if ($LASTEXITCODE -ne 0) { throw 'Publish failed.' }

$exe = Join-Path $scriptDir 'Host' 'bin' $Configuration 'net10.0-windows' 'win-x64' 'publish' 'ScanBlocker.Host.exe'
if (-not (Test-Path $exe)) { throw "Published exe not found: $exe" }

$action = New-ScheduledTaskAction -Execute $exe -Argument "--pipe-name $PipeName"
$trigger = New-ScheduledTaskTrigger -AtStartup
$taskPrincipal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero)

$existing = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if ($existing) {
    Write-Host "Task '$TaskName' already exists; replacing it."
    Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
}

Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger `
    -Principal $taskPrincipal -Settings $settings `
    -Description 'ScanBlocker firewall-removal named-pipe host.' | Out-Null
Write-Host "Task '$TaskName' installed. Exe: $exe"
