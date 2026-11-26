using System.Net;

namespace ScanBlocker.Service;

public sealed class DefenderSettings
{
    public int DistinctPorts { get; set; } = 20;
    public int MinimumAttempts { get; set; } = 40;
    public int MinimumDeniedPorts { get; set; } = 8;
    public int WindowSeconds { get; set; } = 30;
    public int BlockMinutes { get; set; } = 30;
    public bool ObserveOnly { get; set; }
    public bool AutoBlockUdp { get; set; }
    public bool AutoBlockIpv6 { get; set; }
    public bool EscalateRepeatBlocks { get; set; }
    public int EscalationMaxMinutes { get; set; } = 1440;
    public int EscalationWindowHours { get; set; } = 168;
    public bool RdpDetectionEnabled { get; set; }
    public int RdpFailureThreshold { get; set; } = 5;
    public int RdpWindowSeconds { get; set; } = 300;
    public bool RdpAutoBlockPublic { get; set; }
    public int RdpBlockMinutes { get; set; } = 30;
    public bool SqlDetectionEnabled { get; set; }
    public int SqlFailureThreshold { get; set; } = 5;
    public int SqlWindowSeconds { get; set; } = 300;
    public bool SqlAutoBlockPublic { get; set; }
    public int SqlBlockMinutes { get; set; } = 30;
    public bool FtpDetectionEnabled { get; set; }
    public int FtpFailureThreshold { get; set; } = 5;
    public int FtpWindowSeconds { get; set; } = 300;
    public bool FtpAutoBlockPublic { get; set; }
    public int FtpBlockMinutes { get; set; } = 30;
    public int? PrivateDistinctPorts { get; set; }
    public int? PrivateMinimumAttempts { get; set; }
    public int? PrivateMinimumDeniedPorts { get; set; }
    public int? PrivateSlowWindowSeconds { get; set; }
    public int? PrivateBlockMinutes { get; set; }
    public List<string> Whitelist { get; set; } = [];

    public void Validate()
    {
        if (DistinctPorts is < 10 or > 500 || MinimumAttempts is < 20 or > 10000 ||
            MinimumDeniedPorts is < 3 or > 500 || MinimumDeniedPorts > DistinctPorts ||
            WindowSeconds is < 10 or > 120 || BlockMinutes < 0 ||
            Whitelist is null || Whitelist.Count > 200 || EscalationMaxMinutes is < 1 or > 525600 ||
            EscalationWindowHours is < 1 or > 8760 || EscalateRepeatBlocks && BlockMinutes > EscalationMaxMinutes ||
            RdpFailureThreshold is < 2 or > 1000 || RdpWindowSeconds is < 30 or > 3600 || RdpBlockMinutes is < 1 or > 10080 ||
            SqlFailureThreshold is < 2 or > 1000 || SqlWindowSeconds is < 30 or > 3600 || SqlBlockMinutes is < 1 or > 10080 ||
            FtpFailureThreshold is < 2 or > 1000 || FtpWindowSeconds is < 30 or > 3600 || FtpBlockMinutes is < 1 or > 10080 ||
            EscalateRepeatBlocks && RdpAutoBlockPublic && RdpBlockMinutes > EscalationMaxMinutes ||
            EscalateRepeatBlocks && SqlAutoBlockPublic && SqlBlockMinutes > EscalationMaxMinutes ||
            EscalateRepeatBlocks && FtpAutoBlockPublic && FtpBlockMinutes > EscalationMaxMinutes)
            throw new ArgumentException("Settings are outside the safe supported range.");
        if (PrivateDistinctPorts is < 10 or > 500 || PrivateMinimumAttempts is < 20 or > 10000 ||
            PrivateMinimumDeniedPorts is < 3 or > 500 ||
            (PrivateMinimumDeniedPorts ?? MinimumDeniedPorts) > (PrivateDistinctPorts ?? DistinctPorts) ||
            PrivateSlowWindowSeconds is < 120 or > 3600 || PrivateBlockMinutes is < 0)
            throw new ArgumentException("Private network settings are outside the safe supported range.");
        foreach (var network in Whitelist)
            if (!IpRange.TryParse(network, out _)) throw new ArgumentException("Invalid whitelist CIDR: " + network);
    }

    public DefenderSettings ForPrivate() => new()
    {
        DistinctPorts = PrivateDistinctPorts ?? DistinctPorts,
        MinimumAttempts = PrivateMinimumAttempts ?? MinimumAttempts,
        MinimumDeniedPorts = PrivateMinimumDeniedPorts ?? MinimumDeniedPorts,
        WindowSeconds = WindowSeconds, BlockMinutes = PrivateBlockMinutes ?? BlockMinutes,
        ObserveOnly = ObserveOnly, AutoBlockUdp = AutoBlockUdp, AutoBlockIpv6 = AutoBlockIpv6,
        EscalateRepeatBlocks = EscalateRepeatBlocks, EscalationMaxMinutes = EscalationMaxMinutes, EscalationWindowHours = EscalationWindowHours,
        RdpDetectionEnabled = RdpDetectionEnabled, RdpFailureThreshold = RdpFailureThreshold, RdpWindowSeconds = RdpWindowSeconds,
        RdpAutoBlockPublic = RdpAutoBlockPublic, RdpBlockMinutes = RdpBlockMinutes,
        SqlDetectionEnabled = SqlDetectionEnabled, SqlFailureThreshold = SqlFailureThreshold, SqlWindowSeconds = SqlWindowSeconds,
        SqlAutoBlockPublic = SqlAutoBlockPublic, SqlBlockMinutes = SqlBlockMinutes,
        FtpDetectionEnabled = FtpDetectionEnabled, FtpFailureThreshold = FtpFailureThreshold, FtpWindowSeconds = FtpWindowSeconds,
        FtpAutoBlockPublic = FtpAutoBlockPublic, FtpBlockMinutes = FtpBlockMinutes, Whitelist = new List<string>(Whitelist)
    };
}

public static class PrivateAllowlist
{
    public static DefenderSettings Add(DefenderSettings settings, string address)
    {
        if (!IPAddress.TryParse(address, out var ip) || !ScanPolicy.IsPrivateAddress(ip))
            throw new ArgumentException("The address is not an eligible private address.");
        settings.Validate();
        var updated = new DefenderSettings
        {
            DistinctPorts = settings.DistinctPorts, MinimumAttempts = settings.MinimumAttempts,
            MinimumDeniedPorts = settings.MinimumDeniedPorts, WindowSeconds = settings.WindowSeconds,
            BlockMinutes = settings.BlockMinutes, ObserveOnly = settings.ObserveOnly, AutoBlockUdp = settings.AutoBlockUdp, AutoBlockIpv6 = settings.AutoBlockIpv6,
            EscalateRepeatBlocks = settings.EscalateRepeatBlocks, EscalationMaxMinutes = settings.EscalationMaxMinutes, EscalationWindowHours = settings.EscalationWindowHours,
            RdpDetectionEnabled = settings.RdpDetectionEnabled, RdpFailureThreshold = settings.RdpFailureThreshold, RdpWindowSeconds = settings.RdpWindowSeconds,
            RdpAutoBlockPublic = settings.RdpAutoBlockPublic, RdpBlockMinutes = settings.RdpBlockMinutes,
            SqlDetectionEnabled = settings.SqlDetectionEnabled, SqlFailureThreshold = settings.SqlFailureThreshold, SqlWindowSeconds = settings.SqlWindowSeconds,
            SqlAutoBlockPublic = settings.SqlAutoBlockPublic, SqlBlockMinutes = settings.SqlBlockMinutes,
            FtpDetectionEnabled = settings.FtpDetectionEnabled, FtpFailureThreshold = settings.FtpFailureThreshold, FtpWindowSeconds = settings.FtpWindowSeconds,
            FtpAutoBlockPublic = settings.FtpAutoBlockPublic, FtpBlockMinutes = settings.FtpBlockMinutes,
            PrivateDistinctPorts = settings.PrivateDistinctPorts, PrivateMinimumAttempts = settings.PrivateMinimumAttempts,
            PrivateMinimumDeniedPorts = settings.PrivateMinimumDeniedPorts, PrivateSlowWindowSeconds = settings.PrivateSlowWindowSeconds,
            PrivateBlockMinutes = settings.PrivateBlockMinutes, Whitelist = new List<string>(settings.Whitelist)
        };
        if (!updated.Whitelist.Any(x => IpRange.TryParse(x, out var range) && range.Contains(ip)))
        {
            if (updated.Whitelist.Count >= 200) throw new InvalidOperationException("Whitelist is full.");
            updated.Whitelist.Add(ip.ToString());
        }
        updated.Validate();
        return updated;
    }
}

public sealed record TrafficEvent(long RecordId, DateTimeOffset Time, string Source, int Port, int EventId, int Protocol = 6,
    int SourcePort = 0, string Destination = "", bool IsOutbound = false, int LogonType = 0);
public sealed record ScanFinding(string Ip, int DistinctPorts, int Attempts, int DeniedPorts,
    DateTimeOffset? FirstObservedUtc = null, DateTimeOffset? LastObservedUtc = null,
    int? PacketDropEvents = null, int? DeniedConnectionEvents = null, int? AllowedConnectionEvents = null, int Protocol = 6);

public enum PublicScanAction { Observe, Block }

public static class EventBatchHealth
{
    public const int BatchLimit = 5000;
    public static bool MayBeBacklogged(int count) => count >= BatchLimit;
}

public static class MonitoringHealth
{
    public static string Error(string auditError, string monitoringError, bool batchLimitReached) =>
        !string.IsNullOrEmpty(auditError) ? auditError :
        !string.IsNullOrEmpty(monitoringError) ? monitoringError :
        batchLimitReached ? "Event log batch limit reached; monitoring may be delayed." : "";
}

public static class ScanEnforcement
{
    public static PublicScanAction PublicAction(DefenderSettings settings) =>
        settings.ObserveOnly ? PublicScanAction.Observe : PublicScanAction.Block;

    public static PublicScanAction PublicAction(DefenderSettings settings, ScanFinding finding) =>
        settings.ObserveOnly || finding.Protocol == 17 && !settings.AutoBlockUdp ||
        IPAddress.TryParse(finding.Ip, out var ip) && ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 && !settings.AutoBlockIpv6
            ? PublicScanAction.Observe : PublicScanAction.Block;
}

public static class ScanPolicyWindows
{
    // Both windows must observe every event, even after the fast policy matches.
    public static ScanFinding? ObservePrivate(ScanPolicy fast, ScanPolicy slow, TrafficEvent item)
    {
        var fastFinding = fast.Observe(item);
        var slowFinding = slow.Observe(item);
        return fastFinding ?? slowFinding;
    }
}

public static class BlockExpiry
{
    public static DateTimeOffset FromMinutes(DateTimeOffset now, int minutes)
    {
        if (minutes < 0) throw new ArgumentOutOfRangeException(nameof(minutes));
        if (minutes == 0 || minutes >= (DateTimeOffset.MaxValue - now).TotalMinutes)
            return DateTimeOffset.MaxValue;
        return now.AddMinutes(minutes);
    }
}

public sealed class ScanPolicy(DefenderSettings settings, int? windowSeconds = null, int maxSources = 2048, int maxEventsPerSource = 10000, int maxTotalEvents = 100000)
{
    private sealed class Bucket
    {
        public int Count;
        public DateTimeOffset First;
        public DateTimeOffset Last;
    }
    private sealed class SourceWindow
    {
        public readonly SortedDictionary<long, Dictionary<(int Port, int EventId), Bucket>> Seconds = new();
        public readonly Dictionary<int, int> Ports = new();
        public readonly Dictionary<int, int> DeniedPorts = new();
        public int Attempts, Buckets, Drops, DeniedConnections, AllowedConnections;
    }
    private readonly Dictionary<string, SourceWindow> _traffic = new(StringComparer.Ordinal);
    private int _totalEvents;
    private int _totalBuckets;
    private long _lastPressureSweepSecond = long.MinValue;
    public DateTimeOffset? LastCapacityDropUtc { get; private set; }
    public string LastCapacityReason { get; private set; } = "";
    public long CapacityDrops { get; private set; }
    public int TrackedSources => _traffic.Count;
    public int TrackedEvents => _totalEvents;
    public int TrackedBuckets => _totalBuckets;

    public void Forget(string ip)
    {
        if (!IPAddress.TryParse(ip, out var address)) return;
        foreach (var protocol in new[] { 6, 17 })
            if (_traffic.Remove(address + "|" + protocol, out var events))
            {
                _totalEvents -= events.Attempts;
                _totalBuckets -= events.Buckets;
            }
    }

    public ScanFinding? Observe(TrafficEvent item)
    {
        if (item.Port is < 1 or > 65535 || item.EventId is not (5156 or 5157 or 5152) || item.Protocol is not (6 or 17) ||
            !IPAddress.TryParse(item.Source, out var address) || !(IsPublicAddress(address) || IsPrivateAddress(address)) ||
            settings.Whitelist.Any(x => IpRange.TryParse(x, out var range) && range.Contains(address)))
            return null;
        var ip = address.ToString();
        var key = ip + "|" + item.Protocol;
        // Reclaim expired sources before rejecting new traffic. Rate-limit the
        // global sweep so a flood at capacity cannot force a full scan per event.
        long eventSecond = item.Time.ToUnixTimeSeconds();
        if ((_traffic.Count >= maxSources || _totalBuckets >= maxTotalEvents) &&
            eventSecond > _lastPressureSweepSecond)
        {
            _lastPressureSweepSecond = eventSecond;
            Sweep(item.Time);
        }
        if (!_traffic.TryGetValue(key, out var events))
        {
            if (_traffic.Count >= maxSources || _totalBuckets >= maxTotalEvents)
            {
                Drop(_traffic.Count >= maxSources ? "source limit" : "total bucket limit");
                return null;
            }
            _traffic[key] = events = new SourceWindow();
        }
        var cutoff = item.Time - TimeSpan.FromSeconds(windowSeconds ?? settings.WindowSeconds);
        Prune(events, cutoff);
        long second = item.Time.ToUnixTimeSeconds();
        var bucketKey = (item.Port, item.EventId);
        events.Seconds.TryGetValue(second, out var groups);
        Bucket? bucket = null;
        bool exists = groups is not null && groups.TryGetValue(bucketKey, out bucket);
        if (!exists && (events.Buckets >= maxEventsPerSource || _totalBuckets >= maxTotalEvents) ||
            events.Attempts == int.MaxValue || _totalEvents == int.MaxValue || bucket?.Count == int.MaxValue)
        {
            Drop(events.Buckets >= maxEventsPerSource ? "per-source bucket limit" :
                _totalBuckets >= maxTotalEvents ? "total bucket limit" : "counter limit");
            if (events.Attempts == 0) _traffic.Remove(key);
            return null;
        }
        if (!exists)
        {
            if (groups is null) events.Seconds[second] = groups = new();
            groups[bucketKey] = bucket = new Bucket { First = item.Time, Last = item.Time };
            events.Buckets++;
            _totalBuckets++;
        }
        bucket!.Count++;
        if (item.Time < bucket.First) bucket.First = item.Time;
        if (item.Time > bucket.Last) bucket.Last = item.Time;
        Add(events.Ports, item.Port, 1);
        if (item.EventId is 5157 or 5152) Add(events.DeniedPorts, item.Port, 1);
        if (item.EventId == 5152) events.Drops++;
        if (item.EventId == 5157) events.DeniedConnections++;
        if (item.EventId == 5156) events.AllowedConnections++;
        events.Attempts++;
        _totalEvents++;
        if (events.Attempts < settings.MinimumAttempts || events.Ports.Count < settings.DistinctPorts ||
            events.DeniedPorts.Count < settings.MinimumDeniedPorts)
            return null;
        var first = events.Seconds.First().Value.Values.Min(x => x.First);
        var last = events.Seconds.Last().Value.Values.Max(x => x.Last);
        if ((last - first).TotalSeconds < 2) return null;
        return new ScanFinding(ip, events.Ports.Count, events.Attempts, events.DeniedPorts.Count, first, last,
            events.Drops, events.DeniedConnections, events.AllowedConnections, item.Protocol);
    }

    public void Sweep(DateTimeOffset now)
    {
        var cutoff = now - TimeSpan.FromSeconds(windowSeconds ?? settings.WindowSeconds);
        foreach (var key in _traffic.Keys.ToArray())
        {
            var source = _traffic[key];
            Prune(source, cutoff);
            if (source.Attempts == 0) _traffic.Remove(key);
        }
    }

    // One-second buckets bound repeated identical events. A bucket that intersects
    // the cutoff is retained until the next second to avoid silently dropping data.
    private void Prune(SourceWindow source, DateTimeOffset cutoff)
    {
        long cutoffSecond = cutoff.ToUnixTimeSeconds();
        while (source.Seconds.Count > 0 && source.Seconds.First().Key < cutoffSecond)
        {
            var second = source.Seconds.First();
            foreach (var entry in second.Value)
            {
                int count = entry.Value.Count;
                Add(source.Ports, entry.Key.Port, -count);
                if (entry.Key.EventId is 5152 or 5157) Add(source.DeniedPorts, entry.Key.Port, -count);
                if (entry.Key.EventId == 5152) source.Drops -= count;
                if (entry.Key.EventId == 5157) source.DeniedConnections -= count;
                if (entry.Key.EventId == 5156) source.AllowedConnections -= count;
                source.Attempts -= count;
                source.Buckets--;
                _totalEvents -= count;
                _totalBuckets--;
            }
            source.Seconds.Remove(second.Key);
        }
    }

    private static void Add(Dictionary<int, int> counts, int port, int delta)
    {
        int value = counts.GetValueOrDefault(port) + delta;
        if (value == 0) counts.Remove(port); else counts[port] = value;
    }

    private void Drop(string reason)
    {
        LastCapacityDropUtc = DateTimeOffset.UtcNow;
        LastCapacityReason = reason;
        CapacityDrops++;
    }

    // Local infrastructure, private networks, documentation ranges, and special-use
    // addresses are excluded by default. Operators can add public trusted ranges.
    public static bool IsPublicIpv4(IPAddress address)
    {
        if (address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork) return false;
        byte[] b = address.GetAddressBytes();
        return b[0] is >= 1 and <= 223 && b[0] is not (10 or 127) &&
            !(b[0] == 100 && b[1] is >= 64 and <= 127) &&
            !(b[0] == 169 && b[1] == 254) &&
            !(b[0] == 172 && b[1] is >= 16 and <= 31) &&
            !(b[0] == 192 && (b[1] == 168 || b[1] == 0 && b[2] is 0 or 2 ||
                b[1] == 88 && b[2] == 99)) &&
            !(b[0] == 198 && (b[1] == 18 || b[1] == 19 || b[1] == 51 && b[2] == 100)) &&
            !(b[0] == 203 && b[1] == 0 && b[2] == 113) &&
            b[0] != 0;
    }

    public static bool IsPrivateIpv4(IPAddress address)
    {
        if (address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork) return false;
        byte[] b = address.GetAddressBytes();
        return b[0] == 10 || b[0] == 172 && b[1] is >= 16 and <= 31 ||
               b[0] == 192 && b[1] == 168;
    }

    public static bool IsPrivateAddress(IPAddress address) => IsPrivateIpv4(address) ||
        address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 && address.ScopeId == 0 && (address.GetAddressBytes()[0] & 0xfe) == 0xfc;

    public static bool IsPublicAddress(IPAddress address)
    {
        if (IsPublicIpv4(address)) return true;
        if (address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetworkV6 || address.IsIPv4MappedToIPv6 || address.ScopeId != 0) return false;
        byte[] b = address.GetAddressBytes();
        if ((b[0] & 0xe0) != 0x20) return false;
        // Exclude documentation, protocol-assignment and transition ranges.
        if (b[0] == 0x20 && b[1] == 0x01 && ((b[2] == 0x0d && b[3] == 0xb8) || b[2] is 0x00 or 0x01)) return false;
        return !(b[0] == 0x20 && b[1] == 0x02);
    }

}

public readonly record struct IpRange(IPAddress Network, int Prefix)
{
    public static bool TryParse(string text, out IpRange range)
    {
        range = default;
        var parts = (text ?? "").Split('/');
        if (parts.Length is < 1 or > 2 || !IPAddress.TryParse(parts[0], out var ip)) return false;
        int bits = ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? 32 : 128;
        int prefix = bits;
        if (parts.Length == 2 && !int.TryParse(parts[1], out prefix)) return false;
        if (prefix < 0 || prefix > bits) return false;
        range = new IpRange(ip, prefix);
        return true;
    }

    public bool Contains(IPAddress address)
    {
        var a = address.GetAddressBytes();
        var b = Network.GetAddressBytes();
        if (a.Length != b.Length) return false;
        for (int i = 0; i < Prefix; i++)
            if ((a[i / 8] & (128 >> (i % 8))) != (b[i / 8] & (128 >> (i % 8)))) return false;
        return true;
    }
}
