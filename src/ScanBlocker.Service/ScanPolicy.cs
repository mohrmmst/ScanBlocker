using System.Net;

namespace ScanBlocker.Service;

public sealed class DefenderSettings
{
    public int DistinctPorts { get; set; } = 20;
    public int MinimumAttempts { get; set; } = 40;
    public int MinimumDeniedPorts { get; set; } = 8;
    public int WindowSeconds { get; set; } = 30;
    public int BlockMinutes { get; set; } = 30;
    public List<string> Whitelist { get; set; } = [];

    public void Validate()
    {
        if (DistinctPorts is < 10 or > 500 || MinimumAttempts is < 20 or > 10000 ||
            MinimumDeniedPorts is < 3 or > 500 || MinimumDeniedPorts > DistinctPorts ||
            WindowSeconds is < 10 or > 120 || BlockMinutes < 0 ||
            Whitelist is null || Whitelist.Count > 200)
            throw new ArgumentException("Settings are outside the safe supported range.");
        foreach (var network in Whitelist)
            if (!IpRange.TryParse(network, out _)) throw new ArgumentException("Invalid whitelist CIDR: " + network);
    }
}

public static class PrivateAllowlist
{
    public static DefenderSettings Add(DefenderSettings settings, string address)
    {
        if (!IPAddress.TryParse(address, out var ip) || !ScanPolicy.IsPrivateIpv4(ip))
            throw new ArgumentException("The address is not a private IPv4 address.");
        settings.Validate();
        var updated = new DefenderSettings
        {
            DistinctPorts = settings.DistinctPorts, MinimumAttempts = settings.MinimumAttempts,
            MinimumDeniedPorts = settings.MinimumDeniedPorts, WindowSeconds = settings.WindowSeconds,
            BlockMinutes = settings.BlockMinutes, Whitelist = new List<string>(settings.Whitelist)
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

public sealed record TrafficEvent(long RecordId, DateTimeOffset Time, string Source, int Port, int EventId);
public sealed record ScanFinding(string Ip, int DistinctPorts, int Attempts, int DeniedPorts);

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

public sealed class ScanPolicy(DefenderSettings settings, int? windowSeconds = null)
{
    private readonly Dictionary<string, List<TrafficEvent>> _traffic = new(StringComparer.Ordinal);

    public ScanFinding? Observe(TrafficEvent item)
    {
        if (item.Port is < 1 or > 65535 || item.EventId is not (5156 or 5157 or 5152) ||
            !IPAddress.TryParse(item.Source, out var address) || !(IsPublicIpv4(address) || IsPrivateIpv4(address)) ||
            settings.Whitelist.Any(x => IpRange.TryParse(x, out var range) && range.Contains(address)))
            return null;
        var ip = address.ToString();
        if (!_traffic.TryGetValue(ip, out var events)) _traffic[ip] = events = [];
        events.Add(item);
        var cutoff = item.Time - TimeSpan.FromSeconds(windowSeconds ?? settings.WindowSeconds);
        events.RemoveAll(e => e.Time <= cutoff);
        int distinct = events.Select(e => e.Port).Distinct().Count();
        int denied = events.Where(e => e.EventId is 5157 or 5152).Select(e => e.Port).Distinct().Count();
        if (distinct < settings.DistinctPorts || events.Count < settings.MinimumAttempts ||
            denied < settings.MinimumDeniedPorts ||
            (events[^1].Time - events[0].Time).TotalSeconds < 2)
            return null;
        return new ScanFinding(ip, distinct, events.Count, denied);
    }

    public void Sweep(DateTimeOffset now)
    {
        var cutoff = now - TimeSpan.FromSeconds(windowSeconds ?? settings.WindowSeconds);
        foreach (var key in _traffic.Keys.ToArray())
        {
            _traffic[key].RemoveAll(e => e.Time <= cutoff);
            if (_traffic[key].Count == 0) _traffic.Remove(key);
        }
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
