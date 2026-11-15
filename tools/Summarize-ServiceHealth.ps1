param([string]$Label = 'after-1.1.3')
$ErrorActionPreference = 'Stop'
$samples = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot "health-$Label.json") | ConvertFrom-Json
$first = $samples[0].Status.snapshot
$last = $samples[-1].Status.snapshot
$seconds = ([DateTimeOffset]::Parse($last.lastPollUtc) - [DateTimeOffset]::Parse($first.lastPollUtc)).TotalSeconds
$processStats = @($samples | ForEach-Object { $_.Processes } | Group-Object Name | ForEach-Object {
    [pscustomobject]@{
        Name = $_.Name
        CpuCounterAverage = ($_.Group | Measure-Object PercentProcessorTime -Average).Average
        CpuCounterMaximum = ($_.Group | Measure-Object PercentProcessorTime -Maximum).Maximum
        CpuMachineAveragePercent = [Math]::Round(($_.Group | Measure-Object PercentProcessorTime -Average).Average / [Environment]::ProcessorCount, 3)
        CpuMachineMaximumPercent = [Math]::Round(($_.Group | Measure-Object PercentProcessorTime -Maximum).Maximum / [Environment]::ProcessorCount, 3)
        PrivateMemoryMinMiB = [Math]::Round(($_.Group | Measure-Object WorkingSetPrivate -Minimum).Minimum / 1MB, 2)
        PrivateMemoryMaxMiB = [Math]::Round(($_.Group | Measure-Object WorkingSetPrivate -Maximum).Maximum / 1MB, 2)
    }
})
[ordered]@{
    Samples = $samples.Count
    LogicalProcessors = [Environment]::ProcessorCount
    PollSpanSeconds = $seconds
    HealthCounts = @($samples | Group-Object { $_.Status.snapshot.health } | Select-Object Name,Count)
    Errors = @($samples.Status.snapshot.lastError | Where-Object { $_ } | Sort-Object -Unique)
    PacketsPerSecond = if ($seconds -gt 0) { [Math]::Round(($last.packetCaptureParsed - $first.packetCaptureParsed) / $seconds, 2) } else { $null }
    MatchedResponsesPerSecond = if ($seconds -gt 0) { [Math]::Round(($last.knownResponseEvents - $first.knownResponseEvents) / $seconds, 2) } else { $null }
    LastHealth = $last.health
    LastPollUtc = $last.lastPollUtc
    LastCapacity = $last.policyCapacity
    CaptureFailures = $last.packetCaptureFailures
    DroppedPacketSamples = $last.packetCaptureDropped
    OutboundFlowDrops = $last.outboundFlowDrops
    ActiveBlocks = @($last.blocks).Count
    Processes = $processStats
} | ConvertTo-Json -Depth 8
