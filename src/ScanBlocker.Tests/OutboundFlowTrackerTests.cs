using ScanBlocker.Service;

namespace ScanBlocker.Tests;

public class OutboundFlowTrackerTests
{
    private readonly DateTimeOffset _now = DateTimeOffset.UtcNow;

    [Fact]
    public void FullFlowTrackerReportsLossAndKeepsExistingEntries()
    {
        var tracker = new OutboundFlowTracker(1);
        var first = new TrafficEvent(1, _now, "10.9.0.1", 443, 5156, 6, 51000, "185.143.234.133", true);
        tracker.ObserveOutbound(first);
        tracker.ObserveOutbound(first with { SourcePort = 51001 });
        Assert.Equal(1, tracker.CapacityDrops);
        Assert.NotNull(tracker.LastCapacityDropUtc);
        Assert.True(tracker.IsKnownResponse(new TrafficEvent(2, _now.AddSeconds(1), "185.143.234.133", 51000, 5152, 6, 443, "10.9.0.1")));
        Assert.False(tracker.IsKnownResponse(new TrafficEvent(3, _now.AddSeconds(1), "185.143.234.133", 51001, 5152, 6, 443, "10.9.0.1")));
    }

    [Theory]
    [InlineData(6)]
    [InlineData(17)]
    public void ReverseOfAllowedOutboundIsNotConsideredScanEvidence(int protocol)
    {
        var tracker = new OutboundFlowTracker();
        tracker.ObserveOutbound(new(1, _now, "10.9.0.1", 443, 5156, protocol, 51000, "185.143.234.133", true));
        Assert.True(tracker.IsKnownResponse(new(2, _now.AddSeconds(1), "185.143.234.133", 51000, 5152, protocol, 443, "10.9.0.1")));
        Assert.False(tracker.IsKnownResponse(new(3, _now.AddSeconds(1), "185.143.234.133", 51001, 5152, protocol, 443, "10.9.0.1")));
        Assert.False(tracker.IsKnownResponse(new(4, _now.AddSeconds(1), "185.143.234.133", 51000, 5152, protocol, 444, "10.9.0.1")));
    }

    [Fact]
    public void DeniedOutboundAndExpiredFlowsDoNotSuppressEvidence()
    {
        var tracker = new OutboundFlowTracker();
        var outbound = new TrafficEvent(1, _now, "10.9.0.1", 53, 5157, 17, 51000, "10.9.0.2", true);
        var inbound = new TrafficEvent(2, _now.AddSeconds(1), "10.9.0.2", 51000, 5152, 17, 53, "10.9.0.1");
        tracker.ObserveOutbound(outbound);
        Assert.False(tracker.IsKnownResponse(inbound));
        tracker.ObserveOutbound(outbound with { EventId = 5156 });
        Assert.False(tracker.IsKnownResponse(inbound with { Time = _now.AddMinutes(3) }));
    }

    [Fact]
    public void UnsolicitedScanAndIncompleteTuplesAreStillEligibleForDetection()
    {
        var tracker = new OutboundFlowTracker();
        var policy = new ScanPolicy(new DefenderSettings());
        ScanFinding? finding = null;
        for (int i = 0; i < 40; i++)
        {
            var item = new TrafficEvent(i + 1, _now.AddMilliseconds(i * 100), "10.9.0.151", 49001 + i % 20, 5152, 6, 55555, "10.9.0.1");
            Assert.False(tracker.IsKnownResponse(item));
            finding = policy.Observe(item) ?? finding;
        }
        Assert.NotNull(finding);
        Assert.False(tracker.IsKnownResponse(new TrafficEvent(42, _now, "10.9.0.151", 49001, 5152)));
    }

    [Fact]
    public void ManySeparateOutboundConnectionsDoNotBecomeAPortScan()
    {
        var tracker = new OutboundFlowTracker();
        var policy = new ScanPolicy(new DefenderSettings());
        for (int i = 0; i < 40; i++)
        {
            var time = _now.AddMilliseconds(i * 100);
            var localPort = 50000 + i;
            tracker.ObserveOutbound(new(i * 2, time, "10.9.0.1", 443, 5156, 6, localPort, "185.143.234.133", true));
            var reply = new TrafficEvent(i * 2 + 1, time.AddMilliseconds(1), "185.143.234.133", localPort, 5152, 6, 443, "10.9.0.1");
            if (!tracker.IsKnownResponse(reply)) policy.Observe(reply);
        }
        Assert.Equal(0, policy.TrackedEvents);
    }
}
