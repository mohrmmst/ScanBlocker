using System.Net;

namespace ScanBlocker.Service;

public sealed record FailedLogonFinding(string Ip, int Failures, DateTimeOffset FirstUtc, DateTimeOffset LastUtc);

// Counts failed logon events per source IP in a sliding window. The caller decides
// which events qualify (for example Security 4625 logon type 10 for RDP, or
// Application 18456 for SQL Server). This is evidence of failed logons, not a
// complete detector for every authentication failure.
public sealed class FailedLogonDetector(int threshold, int windowSeconds, int maxSources = 2048)
{
    private sealed class Source { public readonly Queue<DateTimeOffset> Times = new(); public DateTimeOffset? LastAlert; public DateTimeOffset LastSeen; }
    private readonly Dictionary<string, Source> _sources = new(StringComparer.Ordinal);

    public FailedLogonFinding? Observe(string address, DateTimeOffset time)
    {
        if (!IPAddress.TryParse(address, out var ip)) return null;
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
        return new FailedLogonFinding(key, source.Times.Count, source.Times.Peek(), time);
    }

    public void Sweep(DateTimeOffset now)
    {
        var cutoff = now.AddSeconds(-windowSeconds);
        foreach (string key in _sources.Where(x => x.Value.Times.Count == 0 || x.Value.LastSeen < cutoff).Select(x => x.Key).ToArray())
            _sources.Remove(key);
    }
}
