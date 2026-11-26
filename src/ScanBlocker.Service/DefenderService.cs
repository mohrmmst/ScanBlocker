using System.Buffers.Binary;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.IO.Pipes;
using System.Net;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Xml.Linq;

namespace ScanBlocker.Service;

public sealed class ManagedBlock
{
    public required string Ip { get; set; }
    public required Guid Id { get; set; }
    public DateTimeOffset CreatedUtc { get; set; }
    public DateTimeOffset ExpiresUtc { get; set; }
    public string Reason { get; set; } = "";
    public bool Pending { get; set; }
}

public sealed class DefenderSnapshot
{
    public string Health { get; set; } = "Starting";
    public DateTimeOffset LastPollUtc { get; set; }
    public string LastError { get; set; } = "";
    public DefenderSettings Settings { get; set; } = new();
    public List<ManagedBlock> Blocks { get; set; } = [];
    public List<PrivateScanAlert> Alerts { get; set; } = [];
    public List<PrivateScanAlert> PublicObservations { get; set; } = [];
    public List<FailedLogonFinding> RdpAlerts { get; set; } = [];
    public List<FailedLogonFinding> SqlAlerts { get; set; } = [];
    public List<FailedLogonFinding> FtpAlerts { get; set; } = [];
    public List<string> Events { get; set; } = [];
    public int PacketCaptureInterfaces { get; set; }
    public int PacketCaptureFailures { get; set; }
    public long PacketCaptureParsed { get; set; }
    public long PacketCaptureDropped { get; set; }
    public long OutboundFlowRecords { get; set; }
    public long KnownResponseEvents { get; set; }
    public long AllowedSourceEvents { get; set; }
    public long SpecialSourceEvents { get; set; }
    public long OutboundFlowDrops { get; set; }
    public long LiveCaptureOverwritten { get; set; }
    public List<Ipv4PacketCapture.LivePacket> LivePackets { get; set; } = [];
    public List<PolicyCapacity> PolicyCapacity { get; set; } = [];
}

public sealed record PolicyCapacity(string Name, int Sources, int Events, int Buckets, long Drops, string LastReason);

public sealed record PrivateScanAlert(string Ip, DateTimeOffset DetectedUtc, int DistinctPorts, int Attempts, int DeniedPorts,
    DateTimeOffset? FirstObservedUtc = null, DateTimeOffset? LastObservedUtc = null,
    int? PacketDropEvents = null, int? DeniedConnectionEvents = null, int? AllowedConnectionEvents = null, int Protocol = 6,
    string DecisionReason = "");

public sealed class PanelRequest
{
    public string Action { get; set; } = "status";
    public string? Ip { get; set; }
    public DefenderSettings? Settings { get; set; }
}

public sealed class PanelResponse
{
    public bool Success { get; set; }
    public string Message { get; set; } = "";
    public DefenderSnapshot? Snapshot { get; set; }
    public List<string> History { get; set; } = [];
}

public sealed class DefenderService
{
    public const string Name = "ScanBlockerDefender";
    public const string Pipe = "ScanBlockerControl";
    private const string Group = "Inbound Port Scan Defender";
    private static readonly string DataDir = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ScanBlocker");
    private static readonly string SettingsPath = Path.Combine(DataDir, "settings.json");
    private static readonly string StatePath = Path.Combine(DataDir, "service-state.json");
    private static readonly string AlertsPath = Path.Combine(DataDir, "private-alerts.json");
    private static readonly string RepeatPath = Path.Combine(DataDir, "repeat-blocks.json");
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly List<string> _events = [];
    private readonly object _eventsLock = new();
    private static readonly object LogLock = new();
    private readonly Ipv4PacketCapture _packetCapture = new();
    private readonly OutboundFlowTracker _outboundFlows = new();
    private long _allowedSourceEvents, _specialSourceEvents;
    private readonly Dictionary<string, DateTimeOffset> _packetSampleTimes = new(StringComparer.Ordinal);
    private readonly Dictionary<string, PrivateScanAlert> _observedPublic = new(StringComparer.Ordinal);
    private readonly Dictionary<string, FailedLogonFinding> _rdpAlerts = new(StringComparer.Ordinal);
    private FailedLogonDetector _rdpDetector = new(5, 300);
    private DateTimeOffset _rdpEnabledFrom = DateTimeOffset.UtcNow;
    private readonly Dictionary<string, FailedLogonFinding> _sqlAlerts = new(StringComparer.Ordinal);
    private FailedLogonDetector _sqlDetector = new(5, 300);
    private DateTimeOffset _sqlEnabledFrom = DateTimeOffset.UtcNow;
    private long _lastSqlRecordId;
    private readonly Dictionary<string, FailedLogonFinding> _ftpAlerts = new(StringComparer.Ordinal);
    private FailedLogonDetector _ftpDetector = new(5, 300);
    private DateTimeOffset _ftpEnabledFrom = DateTimeOffset.UtcNow;
    private Dictionary<string, ManagedBlock> _blocks = new(StringComparer.Ordinal);
    private Dictionary<string, PrivateScanAlert> _alerts = new(StringComparer.Ordinal);
    private Dictionary<string, RepeatBlockState> _repeatBlocks = new(StringComparer.Ordinal);
    private DefenderSettings _settings = new();
    private ScanPolicy _policy = new(new DefenderSettings());
    private ScanPolicy _publicSlowPolicy = new(new DefenderSettings(), 900);
    private ScanPolicy _privateFastPolicy = new(new DefenderSettings());
    private ScanPolicy _privateSlowPolicy = new(new DefenderSettings(), 900);
    private long _lastRecordId;
    private DateTimeOffset _lastPoll;
    private string _error = "";
    private string _auditError = "";
    private bool _eventBatchLimitReached;
    private DateTimeOffset _nextAuditRetry;

    public async Task RunAsync(CancellationToken ct)
    {
        Directory.CreateDirectory(DataDir);
        RestoreRecentEvents();
        _settings = Load<DefenderSettings>(SettingsPath) ?? new DefenderSettings();
        _settings.Validate();
        _blocks = Load<Dictionary<string, ManagedBlock>>(StatePath) ?? new(StringComparer.Ordinal);
        _alerts = Load<Dictionary<string, PrivateScanAlert>>(AlertsPath) ?? new(StringComparer.Ordinal);
        try { _repeatBlocks = Load<Dictionary<string, RepeatBlockState>>(RepeatPath) ?? new(StringComparer.Ordinal); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        { AddEvent("Repeat-block history unavailable; starting empty: " + ex.Message); }
        ResetPolicies();
        try
        {
            await EnableAuditingAsync(ct);
            AddEvent("Service started with WFP Security auditing enabled.");
        }
        catch (Exception ex) { _auditError = "WFP auditing: " + ex.Message; SetError(_auditError); }
        try
        {
            _lastRecordId = GetLatestSecurityRecordId(_settings.RdpDetectionEnabled || _settings.FtpDetectionEnabled);
            _lastSqlRecordId = GetLatestApplicationRecordId();
            foreach (var item in ReadSecurityEvents(0, ct, include4625: false, recentOnly: true, recentSeconds: _settings.PrivateSlowWindowSeconds ?? 900).OrderBy(x => x.RecordId))
            {
                if (item.RecordId > _lastRecordId) continue;
                if (item.IsOutbound) { _outboundFlows.ObserveOutbound(item); continue; }
                if (_outboundFlows.IsKnownResponse(item)) continue;
                if (IPAddress.TryParse(item.Source, out var source) && ScanPolicy.IsPrivateAddress(source))
                {
                    var finding = _privateSlowPolicy.Observe(item);
                    if (finding is not null) RecordPrivateAlert(finding);
                }
            }
        }
        catch (Exception ex) { SetError("Event log startup: " + ex.Message); }
        await WorkerSupervisor.RunAsync([PollLoopAsync, PipeLoopAsync, _packetCapture.RunAsync], ct);
    }

    private async Task PollLoopAsync(CancellationToken ct)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(5));
        do
        {
            bool pollSucceeded = false;
            try
            {
                if (_auditError.Length != 0 && DateTimeOffset.UtcNow >= _nextAuditRetry)
                {
                    _nextAuditRetry = DateTimeOffset.UtcNow.AddMinutes(1);
                    try
                    {
                        await EnableAuditingAsync(ct);
                        _auditError = "";
                        AddEvent("WFP auditing recovered.");
                    }
                    catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
                    catch (Exception ex) { _auditError = "WFP auditing: " + ex.Message; }
                }
                // Event Log I/O must not prevent the panel from reading status.
                List<TrafficEvent> incoming = [];
                Exception? readError = null;
                try
                {
                    incoming = ReadSecurityEvents(_lastRecordId, ct, include4625: _settings.RdpDetectionEnabled || _settings.FtpDetectionEnabled);
                    if (_settings.SqlDetectionEnabled)
                        incoming.AddRange(ReadApplicationLogonEvents(_lastSqlRecordId, ct));
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
                catch (Exception ex) { readError = ex; }
                await _gate.WaitAsync(ct);
                try
                {
                    await ReconcilePendingAsync(ct);
                    await ExpireAsync(ct);
                    DrainPacketSamples();
                    // Firewall expiration still runs when the Security log is unavailable.
                    if (readError is not null) throw new IOException("Security event log: " + readError.Message, readError);
                    bool limitReached = EventBatchHealth.MayBeBacklogged(incoming.Count);
                    if (limitReached != _eventBatchLimitReached)
                        AddEvent(limitReached ? "WARNING Event log batch limit reached; monitoring may be delayed." : "Event log batch size returned below the limit.");
                    _eventBatchLimitReached = limitReached;
                    foreach (var item in incoming.OrderBy(x => x.RecordId))
                    {
                        if (item.EventId == 18456)
                        {
                            if (item.RecordId <= _lastSqlRecordId) continue;
                            _lastSqlRecordId = item.RecordId;
                            await HandleSqlFailureAsync(item, ct);
                            continue;
                        }
                        if (item.RecordId <= _lastRecordId) continue;
                        _lastRecordId = item.RecordId;
                        if (item.EventId == 4625)
                        {
                            if (IPAddress.TryParse(item.Source, out var logonIp) &&
                                !_settings.Whitelist.Any(x => IpRange.TryParse(x, out var range) && range.Contains(logonIp.IsIPv4MappedToIPv6 ? logonIp.MapToIPv4() : logonIp)))
                            {
                                if (_settings.RdpDetectionEnabled && item.Time >= _rdpEnabledFrom && item.LogonType == 10)
                                    await HandleAuthFailureAsync(item, _rdpDetector, _rdpAlerts, "RDP", "failed remote-interactive logons", _settings.RdpAutoBlockPublic, _settings.RdpBlockMinutes, ct);
                                if (_settings.FtpDetectionEnabled && item.Time >= _ftpEnabledFrom && item.LogonType == 8)
                                    await HandleAuthFailureAsync(item, _ftpDetector, _ftpAlerts, "FTP", "failed cleartext logons", _settings.FtpAutoBlockPublic, _settings.FtpBlockMinutes, ct);
                            }
                            continue;
                        }
                        if (item.IsOutbound) { _outboundFlows.ObserveOutbound(item); continue; }
                        if (_outboundFlows.IsKnownResponse(item)) continue;
                        bool parsedSource = IPAddress.TryParse(item.Source, out var source);
                        if (!parsedSource || !(ScanPolicy.IsPrivateAddress(source!) || ScanPolicy.IsPublicAddress(source!))) { _specialSourceEvents++; continue; }
                        if (_settings.Whitelist.Any(x => IpRange.TryParse(x, out var range) && range.Contains(source!))) { _allowedSourceEvents++; continue; }
                        if (parsedSource && _blocks.ContainsKey(source!.ToString())) continue;
                        bool privateSource = parsedSource && ScanPolicy.IsPrivateAddress(source!);
                        ScanFinding? slowPublicFinding = null;
                        ScanFinding? finding;
                        if (privateSource) finding = ScanPolicyWindows.ObservePrivate(_privateFastPolicy, _privateSlowPolicy, item);
                        else
                        {
                            finding = _policy.Observe(item);
                            slowPublicFinding = _publicSlowPolicy.Observe(item);
                        }
                        if (finding is not null)
                        {
                            if (IPAddress.TryParse(finding.Ip, out var address) && ScanPolicy.IsPrivateAddress(address))
                                RecordPrivateAlert(finding);
                            else if (TrustedServices.IsTrusted(finding)) RecordPublicObservation(finding, "udp-conservative");
                            else if (ScanEnforcement.PublicAction(_settings, finding) == PublicScanAction.Observe) RecordPublicObservation(finding, "policy-observe");
                            else await BlockAsync(finding, ct);
                        }
                        else if (slowPublicFinding is not null) RecordPublicObservation(slowPublicFinding, "slow-scan");
                    }
                    _policy.Sweep(DateTimeOffset.UtcNow);
                    _publicSlowPolicy.Sweep(DateTimeOffset.UtcNow);
                    _privateFastPolicy.Sweep(DateTimeOffset.UtcNow);
                    _privateSlowPolicy.Sweep(DateTimeOffset.UtcNow);
                    _outboundFlows.Sweep(DateTimeOffset.UtcNow);
                    _rdpDetector.Sweep(DateTimeOffset.UtcNow);
                    foreach (var ip in _observedPublic.Where(x => x.Value.DetectedUtc < DateTimeOffset.UtcNow.AddMinutes(-15)).Select(x => x.Key).ToArray())
                        _observedPublic.Remove(ip);
                    _lastPoll = DateTimeOffset.UtcNow;
                    _error = "";
                    pollSucceeded = true;
                }
                finally { _gate.Release(); }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
            catch (Exception ex) { SetError("Monitoring: " + ex.Message); }
            // Drain full batches promptly instead of waiting five seconds per batch.
            if (pollSucceeded && _eventBatchLimitReached)
            {
                try { await Task.Delay(100, ct); }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
                continue;
            }
            try { if (!await timer.WaitForNextTickAsync(ct)) break; }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
        } while (!ct.IsCancellationRequested);
    }

    private async Task ReconcilePendingAsync(CancellationToken ct)
    {
        foreach (var block in _blocks.Values.Where(x => x.Pending).ToArray())
        {
            await RemoveRuleAsync(block, ct);
            _blocks.Remove(block.Ip);
            try { Save(StatePath, _blocks); }
            catch { _blocks[block.Ip] = block; throw; }
            AddEvent("Recovered interrupted block operation for " + block.Ip);
        }
    }

    private void DrainPacketSamples()
    {
        var now = DateTimeOffset.UtcNow;
        while (_packetCapture.TryTake(out var sample))
        {
            string key = sample.Source + "/" + sample.Pattern;
            if (_packetSampleTimes.TryGetValue(key, out var previous) && (now - previous).TotalSeconds < 60) continue;
            if (_packetSampleTimes.Count >= 1000)
                _packetSampleTimes.Remove(_packetSampleTimes.MinBy(x => x.Value).Key);
            _packetSampleTimes[key] = now;
            AddEvent($"PACKET OBSERVATION {sample.Source} -> port {sample.DestinationPort}: TCP {sample.Pattern} flags 0x{sample.Flags:X2}; no automatic block");
        }
    }

    private async Task ExpireAsync(CancellationToken ct)
    {
        foreach (var block in _blocks.Values.Where(x => x.ExpiresUtc <= DateTimeOffset.UtcNow).ToArray())
            await UnblockAsync(block, ct);
    }

    private async Task HandleAuthFailureAsync(TrafficEvent item, FailedLogonDetector detector, Dictionary<string, FailedLogonFinding> alerts,
        string kind, string description, bool autoBlockPublic, int blockMinutes, CancellationToken ct)
    {
        var finding = detector.Observe(item.Source, item.Time);
        if (finding is null) return;
        alerts[finding.Ip] = finding;
        if (alerts.Count > 100) alerts.Remove(alerts.MinBy(x => x.Value.LastUtc).Key);
        bool auto = autoBlockPublic && IPAddress.TryParse(finding.Ip, out var ip) && ScanPolicy.IsPublicAddress(ip) && !_blocks.ContainsKey(finding.Ip);
        AddEvent($"{kind} OBSERVATION {finding.Ip}: {finding.Failures} {description}; " + (auto ? "automatic block requested" : "observe only"));
        if (auto)
            await BlockAsync(new ScanFinding(finding.Ip, 0, finding.Failures, 0), ct, durationOverride: blockMinutes,
                reasonOverride: $"{kind}: {finding.Failures} {description}; automatic public policy");
    }

    private async Task HandleSqlFailureAsync(TrafficEvent item, CancellationToken ct)
    {
        if (!_settings.SqlDetectionEnabled || item.Time < _sqlEnabledFrom) return;
        string source = NormalizeLogonSource(item.Source);
        if (source.Length == 0) return;
        if (_settings.Whitelist.Any(x => IpRange.TryParse(x, out var range) && IPAddress.TryParse(source, out var ip) && range.Contains(ip))) return;
        var finding = _sqlDetector.Observe(source, item.Time);
        if (finding is null) return;
        _sqlAlerts[finding.Ip] = finding;
        if (_sqlAlerts.Count > 100) _sqlAlerts.Remove(_sqlAlerts.MinBy(x => x.Value.LastUtc).Key);
        bool auto = _settings.SqlAutoBlockPublic && IPAddress.TryParse(finding.Ip, out var sqlIp) && ScanPolicy.IsPublicAddress(sqlIp) && !_blocks.ContainsKey(finding.Ip);
        AddEvent($"SQL OBSERVATION {finding.Ip}: {finding.Failures} failed SQL Server logons; " + (auto ? "automatic block requested" : "observe only"));
        if (auto)
            await BlockAsync(new ScanFinding(finding.Ip, 0, finding.Failures, 0), ct, durationOverride: _settings.SqlBlockMinutes,
                reasonOverride: $"SQL: {finding.Failures} failed SQL Server logons; automatic public policy");
    }

    private static string NormalizeLogonSource(string source)
    {
        source = source.Trim();
        if (source.Length == 0) return "";
        if (!IPAddress.TryParse(source, out var ip)) return "";
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        if (!(ScanPolicy.IsPrivateAddress(ip) || ScanPolicy.IsPublicAddress(ip))) return "";
        return ip.ToString();
    }

    private void RecordPrivateAlert(ScanFinding finding)
    {
        var now = DateTimeOffset.UtcNow;
        if (_alerts.TryGetValue(finding.Ip, out var previous) && (now - previous.DetectedUtc).TotalSeconds < 60) return;
        _alerts[finding.Ip] = ToAlert(finding, now, "private-needs-decision");
        if (_alerts.Count > 100) _alerts.Remove(_alerts.MinBy(x => x.Value.DetectedUtc).Key);
        Save(AlertsPath, _alerts);
        AddEvent($"PRIVATE SCAN ALERT {finding.Ip}: protocol {finding.Protocol}, {finding.DistinctPorts} ports, {finding.Attempts} events, {finding.DeniedPorts} denied ports");
    }

    private void RecordPublicObservation(ScanFinding finding, string reason)
    {
        var now = DateTimeOffset.UtcNow;
        if (_observedPublic.TryGetValue(finding.Ip, out var previous) && (now - previous.DetectedUtc).TotalSeconds < 60) return;
        _observedPublic[finding.Ip] = ToAlert(finding, now, reason);
        if (_observedPublic.Count > 2000) _observedPublic.Remove(_observedPublic.MinBy(x => x.Value.DetectedUtc).Key);
        AddEvent($"OBSERVE PUBLIC SCAN {finding.Ip}: protocol {finding.Protocol}, {finding.DistinctPorts} ports, {finding.Attempts} events, {finding.DeniedPorts} denied ports; no automatic block");
    }

    private static PrivateScanAlert ToAlert(ScanFinding finding, DateTimeOffset now, string reason) => new(
        finding.Ip, now, finding.DistinctPorts, finding.Attempts, finding.DeniedPorts,
        finding.FirstObservedUtc, finding.LastObservedUtc, finding.PacketDropEvents,
        finding.DeniedConnectionEvents, finding.AllowedConnectionEvents, finding.Protocol, reason);

    private async Task BlockAsync(ScanFinding finding, CancellationToken ct, bool manualPrivate = false, int? durationOverride = null, string? reasonOverride = null)
    {
        if (!IPAddress.TryParse(finding.Ip, out var ip) ||
            !(ScanPolicy.IsPublicAddress(ip) || manualPrivate && ScanPolicy.IsPrivateAddress(ip)) ||
            _settings.Whitelist.Any(x => IpRange.TryParse(x, out var range) && range.Contains(ip)))
            throw new InvalidOperationException("The address is not eligible for blocking.");
        var now = DateTimeOffset.UtcNow;
        int duration = durationOverride ?? (manualPrivate ? _settings.PrivateBlockMinutes ?? _settings.BlockMinutes : _settings.BlockMinutes);
        int previousCount = 0;
        if (!manualPrivate && _settings.EscalateRepeatBlocks)
        {
            _repeatBlocks.TryGetValue(ip.ToString(), out var previous);
            previousCount = RepeatBlockPolicy.RecentCount(previous, now, _settings.EscalationWindowHours);
            duration = RepeatBlockPolicy.DurationMinutes(duration, _settings.EscalationMaxMinutes, previousCount);
        }
        var block = new ManagedBlock
        {
            Ip = ip.ToString(), Id = Guid.NewGuid(), CreatedUtc = now,
            ExpiresUtc = BlockExpiry.FromMinutes(now, duration),
            Reason = reasonOverride ?? ($"{(finding.Protocol == 17 ? "UDP" : "TCP")}: {finding.DistinctPorts} ports, {finding.Attempts} events, {finding.DeniedPorts} denied ports; " +
                (finding.FirstObservedUtc is { } first && finding.LastObservedUtc is { } last ? $"window {first:u} to {last:u}; " : "") +
                (manualPrivate ? "private source, user confirmed" : "public source, automatic policy matched")),
            Pending = true
        };
        string rule = "ScanBlocker.Block." + block.Id.ToString("N");
        string command = "$ErrorActionPreference='Stop'; New-NetFirewallRule -Name '" + rule +
            "' -DisplayName 'IPSD - " + block.Ip + "' -Group '" + Group +
            "' -Direction Inbound -Action Block -RemoteAddress '" + block.Ip +
            "' -Profile Any -Protocol Any -Enabled True | Out-Null";
        // Persist the intended rule before touching the firewall, so interruption can be recovered.
        _blocks.Add(block.Ip, block);
        try { Save(StatePath, _blocks); }
        catch { _blocks.Remove(block.Ip); throw; }
        try
        {
            await RunPowerShellAsync(command, ct);
            block.Pending = false;
            Save(StatePath, _blocks);
        }
        catch (Exception failure)
        {
            block.Pending = true;
            try
            {
                // Do not use a cancelled request token for rollback.
                await RemoveRuleAsync(block, CancellationToken.None);
                _blocks.Remove(block.Ip);
                try { Save(StatePath, _blocks); }
                catch { _blocks[block.Ip] = block; throw; }
            }
            catch (Exception cleanup)
            {
                throw new AggregateException("Block operation failed; pending firewall cleanup will be retried.", failure, cleanup);
            }
            throw;
        }
        if (!manualPrivate && _settings.EscalateRepeatBlocks)
        {
            _repeatBlocks[block.Ip] = new RepeatBlockState(Math.Min(previousCount + 1, 30), now);
            if (_repeatBlocks.Count > 2000) _repeatBlocks.Remove(_repeatBlocks.MinBy(x => x.Value.LastBlockedUtc).Key);
            try { Save(RepeatPath, _repeatBlocks); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            { AddEvent("Repeat-block history could not be saved: " + ex.Message); }
        }
        AddEvent($"BLOCK {block.Ip}: {block.Reason}; " +
            (block.ExpiresUtc == DateTimeOffset.MaxValue ? "until manually removed" : $"expires {block.ExpiresUtc:u}"));
    }

    private async Task UnblockAsync(ManagedBlock block, CancellationToken ct)
    {
        await RemoveRuleAsync(block, ct);
        _blocks.Remove(block.Ip);
        Save(StatePath, _blocks);
        _policy.Forget(block.Ip);
        _publicSlowPolicy.Forget(block.Ip);
        _privateFastPolicy.Forget(block.Ip);
        _privateSlowPolicy.Forget(block.Ip);
        AddEvent("UNBLOCK " + block.Ip);
    }

    private static async Task RemoveRuleAsync(ManagedBlock block, CancellationToken ct)
    {
        string rule = "ScanBlocker.Block." + block.Id.ToString("N");
        string command = "$ErrorActionPreference='Stop'; $r=Get-NetFirewallRule -Name '" + rule +
            "' -ErrorAction SilentlyContinue; if ($r) { if ($r.Group -ne '" + Group +
            "' -or $r.DisplayName -ne 'IPSD - " + block.Ip +
            "' -or $r.Action -ne 'Block') { throw 'Rule mismatch' }; " +
            "Remove-NetFirewallRule -Name '" + rule + "' -ErrorAction Stop; " +
            "if (Get-NetFirewallRule -Name '" + rule +
            "' -ErrorAction SilentlyContinue) { throw 'Rule remains after removal' } }";
        await RunPowerShellAsync(command, ct);
    }

    // Called only after the installer has stopped the service. Preserve remaining
    // state on failure so the same cleanup can be retried safely.
    public static async Task CleanupForUninstallAsync()
    {
        await RunPowerShellAsync("$s=Get-Service -Name 'ScanBlockerDefender' -ErrorAction Stop; if($s.Status -ne 'Stopped'){throw 'Stop ScanBlockerDefender before cleanup.'}", CancellationToken.None);
        var blocks = Load<Dictionary<string, ManagedBlock>>(StatePath);
        if (blocks is null) return;
        foreach (var entry in blocks.ToArray())
        {
            if (!IPAddress.TryParse(entry.Key, out var key) || !IPAddress.TryParse(entry.Value.Ip, out var ip) ||
                !key.Equals(ip) || entry.Value.Id == Guid.Empty)
                throw new InvalidDataException("Invalid saved block; cleanup stopped.");
            await RemoveRuleAsync(entry.Value, CancellationToken.None);
            blocks.Remove(entry.Key);
            Save(StatePath, blocks);
        }
    }

    private static string EventFilter(bool include4625) => "EventID=5156 or EventID=5157 or EventID=5152" + (include4625 ? " or EventID=4625" : "");

    private static long GetLatestSecurityRecordId(bool include4625)
    {
        var query = new EventLogQuery("Security", PathType.LogName,
            "*[System[(" + EventFilter(include4625) + ")]]") { ReverseDirection = true };
        using var reader = new EventLogReader(query);
        using var last = reader.ReadEvent();
        return last?.RecordId ?? 0;
    }

    private static List<TrafficEvent> ReadSecurityEvents(long afterId, CancellationToken ct, bool include4625, bool recentOnly = false, int recentSeconds = 900)
    {
        string filter = "*[System[(" + EventFilter(include4625) + ") and EventRecordID > " +
            afterId.ToString(System.Globalization.CultureInfo.InvariantCulture) +
            (recentOnly ? " and TimeCreated[timediff(@SystemTime) <= " + (recentSeconds * 1000).ToString(System.Globalization.CultureInfo.InvariantCulture) + "]" : "") + "]]";
        var query = new EventLogQuery("Security", PathType.LogName, filter) { ReverseDirection = recentOnly };
        using var reader = new EventLogReader(query);
        var result = new List<TrafficEvent>();
        for (int count = 0; count < EventBatchHealth.BatchLimit; count++)
        {
            ct.ThrowIfCancellationRequested();
            using var record = reader.ReadEvent();
            if (record is null) break;
            long id = record.RecordId ?? 0;
            if (id <= afterId) continue;
            var fields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            try
            {
                var xml = XDocument.Parse(record.ToXml());
                foreach (var data in xml.Descendants().Where(x => x.Name.LocalName == "Data"))
                {
                    string? name = (string?)data.Attribute("Name");
                    if (name is not null) fields[name] = data.Value;
                }
            }
            catch (System.Xml.XmlException) { /* Record ID still advances. */ }
            if (record.Id == 4625)
            {
                int.TryParse(fields.GetValueOrDefault("LogonType"), out int logonType);
                result.Add(new TrafficEvent(id, new DateTimeOffset(record.TimeCreated ?? DateTime.UtcNow), fields.GetValueOrDefault("IpAddress") ?? "", 0, record.Id, LogonType: logonType));
                continue;
            }
            string source = fields.GetValueOrDefault("SourceAddress") ?? "";
            string destination = fields.GetValueOrDefault("DestAddress") ?? "";
            int sourcePort = int.TryParse(fields.GetValueOrDefault("SourcePort"), out int parsedSourcePort) ? parsedSourcePort : 0;
            int port = int.TryParse(fields.GetValueOrDefault("DestPort"), out int parsedPort) ? parsedPort : 0;
            string direction = fields.GetValueOrDefault("Direction") ?? "";
            string protocol = fields.GetValueOrDefault("Protocol") ?? "";
            int protocolNumber = protocol.Equals("TCP", StringComparison.OrdinalIgnoreCase) ? 6 :
                protocol.Equals("UDP", StringComparison.OrdinalIgnoreCase) ? 17 :
                int.TryParse(protocol, out int number) ? number : 0;
            bool inbound = direction == "%%14592" || direction.Equals("Inbound", StringComparison.OrdinalIgnoreCase);
            bool outbound = direction == "%%14593" || direction.Equals("Outbound", StringComparison.OrdinalIgnoreCase);
            if ((!inbound && !outbound) || protocolNumber is not (6 or 17))
                port = 0;
            result.Add(new TrafficEvent(id, new DateTimeOffset(record.TimeCreated ?? DateTime.UtcNow),
                source, port, record.Id, protocolNumber, sourcePort, destination, outbound));
        }
        return result;
    }

    private static long GetLatestApplicationRecordId()
    {
        var query = new EventLogQuery("Application", PathType.LogName,
            "*[System[EventID=18456]]") { ReverseDirection = true };
        using var reader = new EventLogReader(query);
        using var last = reader.ReadEvent();
        return last?.RecordId ?? 0;
    }

    private static List<TrafficEvent> ReadApplicationLogonEvents(long afterId, CancellationToken ct)
    {
        string filter = "*[System[EventID=18456 and EventRecordID > " +
            afterId.ToString(System.Globalization.CultureInfo.InvariantCulture) + "]]";
        var query = new EventLogQuery("Application", PathType.LogName, filter);
        using var reader = new EventLogReader(query);
        var result = new List<TrafficEvent>();
        for (int count = 0; count < EventBatchHealth.BatchLimit; count++)
        {
            ct.ThrowIfCancellationRequested();
            using var record = reader.ReadEvent();
            if (record is null) break;
            long id = record.RecordId ?? 0;
            if (id <= afterId) continue;
            string source = ExtractSqlClientIp(record);
            if (source.Length == 0) continue;
            result.Add(new TrafficEvent(id, new DateTimeOffset(record.TimeCreated ?? DateTime.UtcNow), source, 0, 18456));
        }
        return result;
    }

    private static string ExtractSqlClientIp(EventRecord record)
    {
        try
        {
            string xml = record.ToXml();
            const string marker = "CLIENT:";
            int index = xml.IndexOf(marker, StringComparison.OrdinalIgnoreCase);
            if (index < 0) return "";
            index += marker.Length;
            while (index < xml.Length && char.IsWhiteSpace(xml[index])) index++;
            int start = index;
            while (index < xml.Length && (char.IsLetterOrDigit(xml[index]) || xml[index] is '.' or ':' or '[' or ']')) index++;
            string candidate = xml[start..index].Trim('[', ']', ' ', '\r', '\n', '\t', '<', '"', '\'');
            return IPAddress.TryParse(candidate, out _) ? candidate : "";
        }
        catch (System.Xml.XmlException) { return ""; }
        catch (EventLogException) { return ""; }
    }

    private static async Task<string> RunPowerShellAsync(string command, CancellationToken ct)
    {
        var psi = new ProcessStartInfo("powershell.exe")
        {
            UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardOutput = true, RedirectStandardError = true
        };
        psi.ArgumentList.Add("-NoProfile");
        psi.ArgumentList.Add("-NonInteractive");
        psi.ArgumentList.Add("-EncodedCommand");
        psi.ArgumentList.Add(Convert.ToBase64String(Encoding.Unicode.GetBytes(command)));
        using var process = Process.Start(psi) ?? throw new IOException("PowerShell could not start.");
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(90));
        Task<string> stdout = process.StandardOutput.ReadToEndAsync(timeout.Token);
        Task<string> stderr = process.StandardError.ReadToEndAsync(timeout.Token);
        try { await process.WaitForExitAsync(timeout.Token); }
        catch (OperationCanceledException)
        {
            try { process.Kill(entireProcessTree: true); } catch { }
            throw;
        }
        string result = await stdout;
        string error = await stderr;
        if (process.ExitCode != 0) throw new IOException("PowerShell: " + error.Trim()[..Math.Min(300, error.Trim().Length)]);
        return result.Trim();
    }

    private static async Task EnableAuditingAsync(CancellationToken ct)
    {
        // GUIDs are stable across localized Windows installations.
        foreach (string id in new[]
        {
            "{0CCE9225-69AE-11D9-BED3-505054503030}",
            "{0CCE9226-69AE-11D9-BED3-505054503030}"
        })
        {
            var psi = new ProcessStartInfo("auditpol.exe")
            {
                UseShellExecute = false, CreateNoWindow = true,
                RedirectStandardOutput = true, RedirectStandardError = true
            };
            psi.ArgumentList.Add("/set");
            psi.ArgumentList.Add("/subcategory:" + id);
            psi.ArgumentList.Add("/success:enable");
            psi.ArgumentList.Add("/failure:enable");
            using var process = Process.Start(psi) ?? throw new IOException("auditpol could not start.");
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(10));
            Task<string> output = process.StandardOutput.ReadToEndAsync(timeout.Token);
            Task<string> error = process.StandardError.ReadToEndAsync(timeout.Token);
            try { await process.WaitForExitAsync(timeout.Token); }
            catch (OperationCanceledException)
            {
                try { process.Kill(entireProcessTree: true); } catch { }
                throw;
            }
            if (process.ExitCode != 0) throw new IOException((await error) + " " + (await output));
        }
    }

    private async Task PipeLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                using var server = CreatePipe();
                await server.WaitForConnectionAsync(ct);
                await ServeClientAsync(server, ct);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
            catch (Exception ex)
            {
                SetError("Control pipe: " + ex.Message);
                try { await Task.Delay(TimeSpan.FromSeconds(5), ct); }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
            }
        }
    }

    private static NamedPipeServerStream CreatePipe()
    {
        var security = new PipeSecurity();
        security.SetAccessRuleProtection(true, false);
        foreach (var sid in new[] { WellKnownSidType.BuiltinAdministratorsSid, WellKnownSidType.LocalSystemSid })
            security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(sid, null),
                PipeAccessRights.ReadWrite, AccessControlType.Allow));
        return NamedPipeServerStreamAcl.Create(Pipe, PipeDirection.InOut, 1,
            PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 0, 0, security);
    }

    private async Task ServeClientAsync(NamedPipeServerStream stream, CancellationToken ct)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(180));
        byte[] header = new byte[4];
        await stream.ReadExactlyAsync(header, timeout.Token);
        int length = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (length is < 1 or > 65536) return;
        byte[] payload = new byte[length];
        await stream.ReadExactlyAsync(payload, timeout.Token);
        // A pipe client cannot be impersonated reliably before it has sent data.
        bool authorized = false;
        stream.RunAsClient(() =>
        {
            using var identity = WindowsIdentity.GetCurrent();
            authorized = new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator) || identity.IsSystem;
        });
        if (!authorized) return;
        PanelRequest? request = JsonSerializer.Deserialize<PanelRequest>(payload, Json);
        PanelResponse response = await HandleAsync(request, timeout.Token);
        byte[] serialized = JsonSerializer.SerializeToUtf8Bytes(response, Json);
        if (serialized.Length > 262144) throw new IOException("Response exceeds pipe limit.");
        BinaryPrimitives.WriteInt32LittleEndian(header, serialized.Length);
        await stream.WriteAsync(header, timeout.Token);
        await stream.WriteAsync(serialized, timeout.Token);
        await stream.FlushAsync(timeout.Token);
    }

    private async Task<PanelResponse> HandleAsync(PanelRequest? request, CancellationToken ct)
    {
        await _gate.WaitAsync(ct);
        try
        {
            switch (request?.Action)
            {
                case "status": return new PanelResponse { Success = true, Snapshot = Snapshot() };
                case "history":
                    return new PanelResponse { Success = true, History = ReadHistory() };
                case "capture":
                    _packetCapture.RenewLiveCapture();
                    return new PanelResponse { Success = true, Snapshot = Snapshot(includeLive: true) };
                case "settings" when request.Settings is not null:
                    request.Settings.Validate();
                    bool rdpChanged = _settings.RdpDetectionEnabled != request.Settings.RdpDetectionEnabled ||
                        _settings.RdpFailureThreshold != request.Settings.RdpFailureThreshold || _settings.RdpWindowSeconds != request.Settings.RdpWindowSeconds;
                    bool sqlChanged = _settings.SqlDetectionEnabled != request.Settings.SqlDetectionEnabled ||
                        _settings.SqlFailureThreshold != request.Settings.SqlFailureThreshold || _settings.SqlWindowSeconds != request.Settings.SqlWindowSeconds;
                    bool ftpChanged = _settings.FtpDetectionEnabled != request.Settings.FtpDetectionEnabled ||
                        _settings.FtpFailureThreshold != request.Settings.FtpFailureThreshold || _settings.FtpWindowSeconds != request.Settings.FtpWindowSeconds;
                    Save(SettingsPath, request.Settings);
                    _settings = request.Settings;
                    ResetPolicies();
                    if (rdpChanged) _rdpEnabledFrom = DateTimeOffset.UtcNow;
                    if (sqlChanged) _sqlEnabledFrom = DateTimeOffset.UtcNow;
                    if (ftpChanged) _ftpEnabledFrom = DateTimeOffset.UtcNow;
                    AddEvent("Detection settings updated.");
                    return new PanelResponse { Success = true, Snapshot = Snapshot() };
                case "unblock" when request.Ip is not null && _blocks.TryGetValue(request.Ip, out var block):
                    await UnblockAsync(block, ct);
                    return new PanelResponse { Success = true, Snapshot = Snapshot() };
                case "blockRdp" when request.Ip is not null && _rdpAlerts.TryGetValue(request.Ip, out var rdpAlert):
                    if (_blocks.ContainsKey(rdpAlert.Ip)) return new PanelResponse { Message = "Address is already blocked." };
                    await BlockAsync(new ScanFinding(rdpAlert.Ip, 0, rdpAlert.Failures, 0), ct, manualPrivate: true, durationOverride: _settings.RdpBlockMinutes,
                        reasonOverride: $"RDP: {rdpAlert.Failures} failed remote-interactive logons; user confirmed");
                    _rdpAlerts.Remove(rdpAlert.Ip);
                    return new PanelResponse { Success = true, Snapshot = Snapshot() };
                case "blockSql" when request.Ip is not null && _sqlAlerts.TryGetValue(request.Ip, out var sqlAlert):
                    if (_blocks.ContainsKey(sqlAlert.Ip)) return new PanelResponse { Message = "Address is already blocked." };
                    await BlockAsync(new ScanFinding(sqlAlert.Ip, 0, sqlAlert.Failures, 0), ct, manualPrivate: true, durationOverride: _settings.SqlBlockMinutes,
                        reasonOverride: $"SQL: {sqlAlert.Failures} failed SQL Server logons; user confirmed");
                    _sqlAlerts.Remove(sqlAlert.Ip);
                    return new PanelResponse { Success = true, Snapshot = Snapshot() };
                case "blockFtp" when request.Ip is not null && _ftpAlerts.TryGetValue(request.Ip, out var ftpAlert):
                    if (_blocks.ContainsKey(ftpAlert.Ip)) return new PanelResponse { Message = "Address is already blocked." };
                    await BlockAsync(new ScanFinding(ftpAlert.Ip, 0, ftpAlert.Failures, 0), ct, manualPrivate: true, durationOverride: _settings.FtpBlockMinutes,
                        reasonOverride: $"FTP: {ftpAlert.Failures} failed cleartext logons; user confirmed");
                    _ftpAlerts.Remove(ftpAlert.Ip);
                    return new PanelResponse { Success = true, Snapshot = Snapshot() };
                case "allowPrivate" when request.Ip is not null && _alerts.TryGetValue(request.Ip, out var allowedAlert):
                    var updatedSettings = PrivateAllowlist.Add(_settings, allowedAlert.Ip);
                    Save(SettingsPath, updatedSettings);
                    _settings = updatedSettings;
                    ResetPolicies();
                    _alerts.Remove(allowedAlert.Ip);
                    Save(AlertsPath, _alerts);
                    AddEvent("WHITELIST " + allowedAlert.Ip);
                    return new PanelResponse { Success = true, Snapshot = Snapshot() };
                case "blockPrivate" when request.Ip is not null && _alerts.TryGetValue(request.Ip, out var alert):
                    if (_blocks.ContainsKey(alert.Ip)) return new PanelResponse { Message = "Address is already blocked." };
                    await BlockAsync(new ScanFinding(alert.Ip, alert.DistinctPorts, alert.Attempts, alert.DeniedPorts, Protocol: alert.Protocol), ct, manualPrivate: true);
                    _alerts.Remove(alert.Ip);
                    Save(AlertsPath, _alerts);
                    return new PanelResponse { Success = true, Snapshot = Snapshot() };
                default: return new PanelResponse { Message = "Invalid action or block not found." };
            }
        }
        catch (Exception ex) { return new PanelResponse { Message = ex.Message }; }
        finally { _gate.Release(); }
    }

    private void ResetPolicies()
    {
        _policy = new ScanPolicy(_settings);
        _publicSlowPolicy = new ScanPolicy(_settings, 900);
        var privateSettings = _settings.ForPrivate();
        _privateFastPolicy = new ScanPolicy(privateSettings);
        _privateSlowPolicy = new ScanPolicy(privateSettings, _settings.PrivateSlowWindowSeconds ?? 900);
        _rdpDetector = new FailedLogonDetector(_settings.RdpFailureThreshold, _settings.RdpWindowSeconds);
        _sqlDetector = new FailedLogonDetector(_settings.SqlFailureThreshold, _settings.SqlWindowSeconds);
        _ftpDetector = new FailedLogonDetector(_settings.FtpFailureThreshold, _settings.FtpWindowSeconds);
    }

    private DefenderSnapshot Snapshot(bool includeLive = false) => new()
    {
        Health = EffectiveError().Length == 0 ? "Monitoring" : "Degraded",
        LastError = EffectiveError(), LastPollUtc = _lastPoll, Settings = _settings,
        PacketCaptureInterfaces = _packetCapture.ActiveInterfaces, PacketCaptureFailures = _packetCapture.FailedInterfaces,
        PacketCaptureParsed = _packetCapture.ParsedPackets, PacketCaptureDropped = _packetCapture.DroppedSamples,
        OutboundFlowRecords = _outboundFlows.OutboundRecords, KnownResponseEvents = _outboundFlows.MatchedResponses,
        AllowedSourceEvents = _allowedSourceEvents, SpecialSourceEvents = _specialSourceEvents,
        OutboundFlowDrops = _outboundFlows.CapacityDrops,
        LiveCaptureOverwritten = _packetCapture.LiveDropped,
        LivePackets = includeLive ? _packetCapture.SnapshotLive() : [],
        PolicyCapacity = new[] { ("public fast", _policy), ("public slow", _publicSlowPolicy),
            ("private fast", _privateFastPolicy), ("private slow", _privateSlowPolicy) }
            .Select(x => new PolicyCapacity(x.Item1, x.Item2.TrackedSources, x.Item2.TrackedEvents,
                x.Item2.TrackedBuckets, x.Item2.CapacityDrops, x.Item2.LastCapacityReason)).ToList(),
        Blocks = _blocks.Values.OrderByDescending(x => x.CreatedUtc).Take(100).ToList(),
        Alerts = _alerts.Values.OrderByDescending(x => x.DetectedUtc).Take(100).ToList(),
        PublicObservations = _observedPublic.Values.OrderByDescending(x => x.DetectedUtc).Take(100).ToList(),
        RdpAlerts = _rdpAlerts.Values.OrderByDescending(x => x.LastUtc).Take(100).ToList(),
        SqlAlerts = _sqlAlerts.Values.OrderByDescending(x => x.LastUtc).Take(100).ToList(),
        FtpAlerts = _ftpAlerts.Values.OrderByDescending(x => x.LastUtc).Take(100).ToList(),
        Events = SnapshotEvents()
    };

    private List<string> SnapshotEvents()
    {
        lock (_eventsLock)
            return _events.TakeLast(100).Reverse().Select(x => x.Length > 300 ? x[..300] : x).ToList();
    }

    private static List<string> ReadHistory()
    {
        var path = Path.Combine(DataDir, "service.log");
        var result = new List<string>();
        int bytes = 0;
        foreach (string line in RecentEventLog.Read(path + ".1", maxBytes: 262144, maxLines: 400)
            .Concat(RecentEventLog.Read(path, maxBytes: 262144, maxLines: 400))
            .TakeLast(400).Reverse())
        {
            int size = JsonSerializer.SerializeToUtf8Bytes(line, Json).Length + 1;
            if (bytes + size > 200000) break;
            result.Add(line); bytes += size;
        }
        return result;
    }

    private string EffectiveError()
    {
        var error = MonitoringHealth.Error(_auditError, _error, _eventBatchLimitReached);
        if (error.Length != 0) return error;
        var cutoff = DateTimeOffset.UtcNow.AddMinutes(-2);
        if (_outboundFlows.LastCapacityDropUtc >= cutoff)
            return "Outbound flow capacity limit reached; some responses may not be identified.";
        return new[] { _policy, _publicSlowPolicy, _privateFastPolicy, _privateSlowPolicy }.Any(x => x.LastCapacityDropUtc >= cutoff)
            ? "Detection capacity limit reached; some events may be missed." : "";
    }

    private void RestoreRecentEvents()
    {
        try
        {
            var path = Path.Combine(DataDir, "service.log");
            _events.AddRange(RecentEventLog.Read(path));
        }
        catch (IOException) { /* History is optional; monitoring must still start. */ }
        catch (UnauthorizedAccessException) { }
    }

    private void AddEvent(string message)
    {
        string line = $"{DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss}  {message}";
        lock (_eventsLock)
        {
            _events.Add(line);
            if (_events.Count > 200) _events.RemoveAt(0);
        }
        Log(line);
    }

    private void SetError(string message)
    {
        _error = message;
        AddEvent("ERROR " + message);
    }

    public static void Log(string message)
    {
        try
        {
            Directory.CreateDirectory(DataDir);
            lock (LogLock)
            {
                var path = Path.Combine(DataDir, "service.log");
                if (File.Exists(path) && new FileInfo(path).Length >= 10 * 1024 * 1024)
                    File.Move(path, path + ".1", overwrite: true);
                File.AppendAllText(path, message + Environment.NewLine);
            }
        }
        catch { /* Logging must not stop firewall cleanup. */ }
    }

    private static T? Load<T>(string path) => File.Exists(path)
        ? JsonSerializer.Deserialize<T>(File.ReadAllText(path), Json) : default;

    private static void Save<T>(string path, T value)
    {
        string temp = path + ".tmp";
        File.WriteAllText(temp, JsonSerializer.Serialize(value, Json));
        if (File.Exists(path)) File.Replace(temp, path, null);
        else File.Move(temp, path);
    }
}
