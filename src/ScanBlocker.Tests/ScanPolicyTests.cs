using System.Net;
using ScanBlocker.Service;

namespace ScanBlocker.Tests;

public sealed class ScanPolicyTests
{
    [Fact]
    public void SlowPrivateScanAcrossTwentyPortsIsDetectedWithoutFlaggingRoutineTraffic()
    {
        var policy = new ScanPolicy(new DefenderSettings(), 900);
        var start = DateTimeOffset.UtcNow.AddMinutes(-10);
        ScanFinding? finding = null;
        for (int port = 0; port < 20; port++)
            for (int attempt = 0; attempt < 5; attempt++)
                finding = policy.Observe(new TrafficEvent(port * 5 + attempt, start.AddSeconds(port * 21 + attempt), "10.9.0.138", 49001 + port, 5152)) ?? finding;
        Assert.NotNull(finding);
        var routine = new ScanPolicy(new DefenderSettings(), 900);
        for (int attempt = 0; attempt < 100; attempt++)
            Assert.Null(routine.Observe(new TrafficEvent(attempt, start.AddSeconds(attempt * 5), "10.9.0.138", 443, 5152)));
    }
    [Fact]
    public void PrivateScanIsDetectedAndWhitelistStillWins()
    {
        var settings = new DefenderSettings();
        settings.Validate();
        var policy = new ScanPolicy(settings);
        var start = DateTimeOffset.UtcNow.AddSeconds(-10);
        ScanFinding? found = null;
        for (int i = 0; i < 60; i++)
        {
            var time = start.AddMilliseconds(i * 100);
            found = policy.Observe(new TrafficEvent(i + 1, time, "10.9.0.138", 49001 + i % 20, 5152)) ?? found;
        }
        Assert.NotNull(found);
        settings.Whitelist.Add("10.9.0.138");
        var allowed = new ScanPolicy(settings);
        for (int i = 0; i < 60; i++)
            Assert.Null(allowed.Observe(new TrafficEvent(i + 1, start.AddMilliseconds(i * 100), "10.9.0.138", 49001 + i % 20, 5152)));
    }

    [Theory]
    [InlineData("10.9.0.138")]
    [InlineData("172.16.5.2")]
    [InlineData("192.168.1.2")]
    public void PrivateAllowlistAddsOnlyTheRequestedAddressWithoutMutatingExistingSettings(string address)
    {
        var original = new DefenderSettings { Whitelist = ["10.10.0.0/16"] };
        var updated = PrivateAllowlist.Add(original, address);
        Assert.Equal(new[] { "10.10.0.0/16" }, original.Whitelist);
        Assert.Contains(address, updated.Whitelist);
        Assert.Equal(original.BlockMinutes, updated.BlockMinutes);
    }

    [Theory]
    [InlineData("8.8.8.8")]
    [InlineData("127.0.0.1")]
    [InlineData("::1")]
    [InlineData("garbage")]
    public void PrivateAllowlistRejectsNonPrivateAddresses(string address)
    {
        var settings = new DefenderSettings();
        Assert.Throws<ArgumentException>(() => PrivateAllowlist.Add(settings, address));
        Assert.Empty(settings.Whitelist);
    }

    [Fact]
    public void PrivateAllowlistDoesNotDuplicateCoveredAddressAndRejectsOverflow()
    {
        var covered = new DefenderSettings { Whitelist = ["10.9.0.0/16"] };
        Assert.Single(PrivateAllowlist.Add(covered, "10.9.0.138").Whitelist);
        var full = new DefenderSettings { Whitelist = Enumerable.Range(0, 200).Select(i => $"10.10.0.{i}").ToList() };
        Assert.Throws<InvalidOperationException>(() => PrivateAllowlist.Add(full, "10.9.0.138"));
        Assert.Equal(200, full.Whitelist.Count);
    }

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
