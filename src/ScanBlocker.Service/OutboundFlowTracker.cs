using System.Net;

namespace ScanBlocker.Service;

// Suppress only a reverse tuple observed from an allowed outbound connection.
// Missing, expired, or ambiguous evidence is never treated as a confirmed reply.
public sealed class OutboundFlowTracker(int capacity = 50000)
{
    private readonly Dictionary<Flow, DateTimeOffset> _flows = new();
    public long OutboundRecords { get; private set; }
    public long MatchedResponses { get; private set; }
    public long CapacityDrops { get; private set; }
    public DateTimeOffset? LastCapacityDropUtc { get; private set; }
    private readonly record struct Flow(IPAddress Local, int LocalPort, IPAddress Remote, int RemotePort, int Protocol);
    private static TimeSpan Lifetime(int protocol) => protocol == 6 ? TimeSpan.FromHours(1) : TimeSpan.FromMinutes(2);

    public void ObserveOutbound(TrafficEvent item)
    {
        if (!item.IsOutbound || item.EventId != 5156 || !TryKey(item, true, out var key)) return;
        OutboundRecords++;
        if (!_flows.ContainsKey(key) && _flows.Count >= capacity)
        {
            Sweep(item.Time);
            if (_flows.Count >= capacity)
            {
                CapacityDrops++;
                LastCapacityDropUtc = DateTimeOffset.UtcNow;
                return;
            }
        }
        _flows[key] = item.Time;
    }

    public bool IsKnownResponse(TrafficEvent item)
    {
        if (item.IsOutbound || !TryKey(item, false, out var key) || !_flows.TryGetValue(key, out var seen)) return false;
        var age = item.Time - seen;
        if (age < TimeSpan.Zero || age > Lifetime(item.Protocol)) return false;
        _flows[key] = item.Time;
        MatchedResponses++;
        return true;
    }

    public void Sweep(DateTimeOffset now)
    {
        foreach (var pair in _flows.Where(x => now - x.Value > Lifetime(x.Key.Protocol)).ToArray()) _flows.Remove(pair.Key);
    }

    private static bool TryKey(TrafficEvent e, bool outbound, out Flow key)
    {
        key = default;
        if (e.Protocol is not (6 or 17) || e.SourcePort is < 1 or > 65535 || e.Port is < 1 or > 65535 ||
            !IPAddress.TryParse(e.Source, out var source) || !IPAddress.TryParse(e.Destination, out var destination) ||
            source.AddressFamily != destination.AddressFamily) return false;
        key = outbound ? new(source, e.SourcePort, destination, e.Port, e.Protocol) :
            new(destination, e.Port, source, e.SourcePort, e.Protocol);
        return true;
    }
}
