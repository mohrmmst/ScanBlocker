using System.Net;

namespace ScanBlocker.Service;

public sealed record RdpFailureFinding(string Ip, int Failures, DateTimeOffset FirstUtc, DateTimeOffset LastUtc);

// Security event 4625, remote-interactive logon type 10 only. This is evidence of
// failed interactive logons; it is not a complete detector for NLA or every RDP failure.
public sealed class RdpFailureDetector(int threshold, int windowSeconds, int maxSources = 2048)
{
    private sealed class Source { public readonly Queue<DateTimeOffset> Times = new(); public DateTimeOffset? LastAlert; public DateTimeOffset LastSeen; }
    private readonly Dictionary<string, Source> _sources = new(StringComparer.Ordinal);

    public RdpFailureFinding? Observe(string address, int logonType, DateTimeOffset time)
    {
        if (logonType != 10 || !IPAddress.TryParse(address, out var ip)) return null;
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        if (!(ScanPolicy.IsPrivateAddress(ip) || ScanPolicy.IsPublicAddress(ip))) return null;
        string key = ip.ToString();
        if (!_sources.TryGetValue(key, out var source))
        {
            if (_sources.Count >= maxSources) Sweep(time);
            if (_sources.Count >= maxSources) return null;
            _sources[key] = source = new Source();
        }
        var cutoff = time.AddSeconds(-windowSeconds);
        while (source.Times.TryPeek(out var old) && old < cutoff) source.Times.Dequeue();
        if (source.Times.Count != 0 && time < source.LastSeen) return null;
        source.LastSeen = time;
        source.Times.Enqueue(time);
        while (source.Times.Count > threshold) source.Times.Dequeue();
        if (source.Times.Count < threshold || source.LastAlert is { } last && time - last < TimeSpan.FromSeconds(windowSeconds)) return null;
        source.LastAlert = time;
        return new(key, source.Times.Count, source.Times.Peek(), time);
    }

    public void Sweep(DateTimeOffset now)
    {
        var cutoff = now.AddSeconds(-windowSeconds);
        foreach (string key in _sources.Where(x => x.Value.Times.Count == 0 || x.Value.LastSeen < cutoff).Select(x => x.Key).ToArray())
            _sources.Remove(key);
    }
}
