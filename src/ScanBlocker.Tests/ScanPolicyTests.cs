using System.Net;
using ScanBlocker.Service;

namespace ScanBlocker.Tests;

public sealed class ScanPolicyTests
{
    [Fact]
    public void InfiniteBlockNeverReachesExpirationAndOneMinuteDoes()
    {
        var now = DateTimeOffset.UtcNow;
        var settings = new DefenderSettings { BlockMinutes = 0 };
        settings.Validate();
        Assert.Equal(DateTimeOffset.MaxValue, BlockExpiry.FromMinutes(now, settings.BlockMinutes));
        Assert.Equal(now.AddMinutes(1), BlockExpiry.FromMinutes(now, 1));
        Assert.True(BlockExpiry.FromMinutes(now, 1) <= now.AddMinutes(2));
        Assert.Equal(DateTimeOffset.MaxValue,
            BlockExpiry.FromMinutes(DateTimeOffset.MaxValue.AddMinutes(-1), 2));
    }
    [Fact]
    public void RoutineRepeatedConnectionsToFewPortsDoNotBlock()
    {
        var policy = new ScanPolicy(new DefenderSettings());
        var start = DateTimeOffset.UtcNow.AddSeconds(-20);
        for (int i = 0; i < 100; i++)
            Assert.Null(policy.Observe(new TrafficEvent(i + 1, start.AddMilliseconds(i * 100),
                "8.8.8.8", 443 + i % 4, 5156)));
    }

    [Fact]
    public void BroadAllowedTrafficWithoutDeniedPortsDoesNotBlock()
    {
        var policy = new ScanPolicy(new DefenderSettings());
        var start = DateTimeOffset.UtcNow.AddSeconds(-20);
        for (int i = 0; i < 80; i++)
            Assert.Null(policy.Observe(new TrafficEvent(i + 1, start.AddMilliseconds(i * 100),
                "8.8.8.8", 2000 + i % 30, 5156)));
    }

    [Fact]
    public void BroadRepeatedDeniedProbeTriggersTemporaryBlockFinding()
    {
        var policy = new ScanPolicy(new DefenderSettings());
        var start = DateTimeOffset.UtcNow.AddSeconds(-20);
        ScanFinding? finding = null;
        for (int i = 0; i < 60; i++)
            finding = policy.Observe(new TrafficEvent(i + 1, start.AddMilliseconds(i * 100),
                "8.8.8.8", 3000 + i % 24, i % 2 == 0 ? 5157 : 5156)) ?? finding;
        Assert.NotNull(finding);
        Assert.True(finding.DistinctPorts >= 20);
        Assert.True(finding.DeniedPorts >= 8);
    }

    [Theory]
    [InlineData("10.2.3.4")]
    [InlineData("192.168.1.20")]
    [InlineData("127.0.0.1")]
    [InlineData("169.254.1.2")]
    [InlineData("203.0.113.10")]
    public void ProtectedAddressesNeverTrigger(string ip)
    {
        var policy = new ScanPolicy(new DefenderSettings());
        var start = DateTimeOffset.UtcNow.AddSeconds(-20);
        for (int i = 0; i < 80; i++)
            Assert.Null(policy.Observe(new TrafficEvent(i + 1, start.AddMilliseconds(i * 100),
                ip, 4000 + i % 25, 5157)));
    }

    [Fact]
    public void TrustedPublicRangeNeverTriggers()
    {
        var settings = new DefenderSettings { Whitelist = ["8.8.8.0/24"] };
        settings.Validate();
        var policy = new ScanPolicy(settings);
        for (int i = 0; i < 60; i++)
            Assert.Null(policy.Observe(new TrafficEvent(i + 1, DateTimeOffset.UtcNow,
                "8.8.8.8", 4000 + i, 5157)));
    }
}
