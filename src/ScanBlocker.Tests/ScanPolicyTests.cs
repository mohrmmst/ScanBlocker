using System.Net;
using ScanBlocker.Service;

namespace ScanBlocker.Tests;

public sealed class ScanPolicyTests
{
    [Theory]
    [InlineData(1, 100)]
    [InlineData(100, 1)]
    public void ExpiredSourcesAreReclaimedBeforeCapacityRejectsNewTraffic(int sources, int buckets)
    {
        var policy = new ScanPolicy(new DefenderSettings(), maxSources: sources, maxTotalEvents: buckets);
        var start = DateTimeOffset.FromUnixTimeSeconds(1_700_000_000);
        policy.Observe(new TrafficEvent(1, start, "8.8.8.8", 443, 5152));
        policy.Observe(new TrafficEvent(2, start.AddSeconds(31), "1.1.1.1", 443, 5152));
        Assert.Equal(0, policy.CapacityDrops);
        Assert.Equal(1, policy.TrackedSources);
        Assert.Equal(1, policy.TrackedEvents);
        policy.Forget("1.1.1.1");
        Assert.Equal(0, policy.TrackedEvents);
    }

    [Fact]
    public void ActiveEvidenceIsNotEvictedToHideRealCapacityPressure()
    {
        var policy = new ScanPolicy(new DefenderSettings(), maxSources: 1);
        var now = DateTimeOffset.UtcNow;
        policy.Observe(new TrafficEvent(1, now, "8.8.8.8", 443, 5152));
        policy.Observe(new TrafficEvent(2, now.AddSeconds(1), "1.1.1.1", 443, 5152));
        Assert.Equal(1, policy.CapacityDrops);
        policy.Forget("8.8.8.8");
        Assert.Equal(0, policy.TrackedEvents);
    }
    [Fact]
    public void HeavyRepeatedEventsAreAggregatedWithoutLosingCounts()
    {
        var policy = new ScanPolicy(new DefenderSettings(), 900);
        var start = DateTimeOffset.FromUnixTimeSeconds(1_700_000_000);
        ScanFinding? finding = null;
        for (int i = 0; i < 200000; i++)
        {
            var item = new TrafficEvent(i, start.AddMilliseconds(i), "10.9.0.151", 49001 + i % 20, 5152);
            finding = policy.Observe(item) ?? finding;
        }
        Assert.NotNull(finding);
        Assert.Equal(200000, finding.Attempts);
        Assert.Equal(20, finding.DistinctPorts);
        Assert.Equal(200000, policy.TrackedEvents);
        Assert.Equal(4000, policy.TrackedBuckets);
        Assert.Null(policy.LastCapacityDropUtc);
        policy.Sweep(start.AddSeconds(1101));
        Assert.Equal(0, policy.TrackedEvents);
        Assert.Equal(0, policy.TrackedBuckets);
    }
    [Theory]
    [InlineData("fc00::1234", true, false)]
    [InlineData("fd12:3456::1", true, false)]
    [InlineData("2606:4700:4700::1111", false, true)]
    [InlineData("2001:db8::1", false, false)]
    [InlineData("fe80::1", false, false)]
    [InlineData("::1", false, false)]
    [InlineData("::ffff:8.8.8.8", false, false)]
    public void Ipv6ClassificationIsConservative(string text, bool isPrivate, bool isPublic)
    {
        var address = IPAddress.Parse(text);
        Assert.Equal(isPrivate, ScanPolicy.IsPrivateAddress(address));
        Assert.Equal(isPublic, ScanPolicy.IsPublicAddress(address));
    }

    [Theory]
    [InlineData("10.9.0.138", 6)]
    [InlineData("10.9.0.138", 17)]
    [InlineData("fd12:3456::1", 6)]
    [InlineData("fd12:3456::1", 17)]
    [InlineData("2606:4700:4700::1111", 17)]
    public void Ipv4AndIpv6TcpAndUdpCanBeDetected(string ip, int protocol)
    {
        var policy = new ScanPolicy(new DefenderSettings());
        var start = DateTimeOffset.UtcNow;
        ScanFinding? finding = null;
        for (int i = 0; i < 40; i++)
            finding = policy.Observe(new TrafficEvent(i, start.AddMilliseconds(i * 100), ip, 49001 + i % 20, 5152, protocol)) ?? finding;
        Assert.NotNull(finding);
        Assert.Equal(protocol, finding.Protocol);
    }

    [Fact]
    public void ProtocolEvidenceIsNotCombinedAndNewAutomaticBlockingRequiresExplicitOptIn()
    {
        var settings = new DefenderSettings();
        var policy = new ScanPolicy(settings);
        var start = DateTimeOffset.UtcNow;
        for (int i = 0; i < 40; i++)
            Assert.Null(policy.Observe(new TrafficEvent(i, start.AddMilliseconds(i * 100), "8.8.8.8", 49001 + i % 20, 5152, i % 2 == 0 ? 6 : 17)));
        var udp = new ScanFinding("8.8.8.8", 20, 40, 8, Protocol: 17);
        var ipv6 = new ScanFinding("2606:4700:4700::1111", 20, 40, 8);
        Assert.Equal(PublicScanAction.Observe, ScanEnforcement.PublicAction(settings, udp));
        Assert.Equal(PublicScanAction.Observe, ScanEnforcement.PublicAction(settings, ipv6));
        settings.AutoBlockUdp = true; settings.AutoBlockIpv6 = true;
        Assert.Equal(PublicScanAction.Block, ScanEnforcement.PublicAction(settings, udp));
        Assert.Equal(PublicScanAction.Block, ScanEnforcement.PublicAction(settings, ipv6));
        settings.ObserveOnly = true;
        Assert.Equal(PublicScanAction.Observe, ScanEnforcement.PublicAction(settings, udp));
    }

    [Fact]
    public void Ipv6PrivateAddressCanBeAllowlistedWithoutLosingProtocolSettings()
    {
        var settings = new DefenderSettings { AutoBlockUdp = true, AutoBlockIpv6 = true };
        var updated = PrivateAllowlist.Add(settings, "fd12:3456::1");
        Assert.Contains("fd12:3456::1", updated.Whitelist);
        Assert.True(updated.AutoBlockUdp);
        Assert.True(updated.AutoBlockIpv6);
        Assert.Throws<ArgumentException>(() => PrivateAllowlist.Add(settings, "fe80::1"));
    }
    [Fact]
    public void FindingReportsActualEventCategoriesAndEvidenceWindow()
    {
        var policy = new ScanPolicy(new DefenderSettings());
        var start = DateTimeOffset.UtcNow.AddMinutes(-1);
        ScanFinding? finding = null;
        for (int i = 0; i < 40; i++)
            finding = policy.Observe(new TrafficEvent(i, start.AddMilliseconds(i * 100), "10.9.0.138", 49001 + i % 20,
                i < 20 ? 5152 : i < 30 ? 5157 : 5156)) ?? finding;
        Assert.NotNull(finding);
        Assert.Equal(20, finding.PacketDropEvents);
        Assert.Equal(10, finding.DeniedConnectionEvents);
        Assert.Equal(10, finding.AllowedConnectionEvents);
        Assert.Equal(start, finding.FirstObservedUtc);
        Assert.Equal(start.AddMilliseconds(3900), finding.LastObservedUtc);
    }
    [Fact]
    public void DetectionMemoryIsBoundedAndCapacityDropsAreReported()
    {
        var policy = new ScanPolicy(new DefenderSettings(), maxSources: 2, maxEventsPerSource: 2, maxTotalEvents: 3);
        var now = DateTimeOffset.UtcNow;
        policy.Observe(new TrafficEvent(1, now, "8.8.8.8", 443, 5152));
        policy.Observe(new TrafficEvent(2, now, "8.8.8.8", 444, 5152));
        policy.Observe(new TrafficEvent(3, now, "8.8.8.8", 445, 5152));
        Assert.Equal(2, policy.TrackedEvents);
        Assert.NotNull(policy.LastCapacityDropUtc);
        policy.Observe(new TrafficEvent(4, now, "1.1.1.1", 443, 5152));
        policy.Observe(new TrafficEvent(5, now, "9.9.9.9", 443, 5152));
        Assert.Equal(2, policy.TrackedSources);
        Assert.Equal(3, policy.TrackedEvents);
        policy.Forget("8.8.8.8");
        Assert.Equal(1, policy.TrackedEvents);
        policy.Sweep(now.AddMinutes(2));
        Assert.Equal(0, policy.TrackedEvents);
        Assert.Equal(0, policy.TrackedSources);
    }

    [Fact]
    public void SlowPublicPatternIsVisibleOutsideFastWindowAndRoutineTrafficIsNotDetected()
    {
        var settings = new DefenderSettings();
        var fast = new ScanPolicy(settings);
        var slow = new ScanPolicy(settings, 900);
        var start = DateTimeOffset.UtcNow.AddMinutes(-12);
        ScanFinding? slowFinding = null;
        for (int i = 0; i < 40; i++)
        {
            var item = new TrafficEvent(i, start.AddSeconds(i * 15), "8.8.8.8", 49001 + i % 20, 5152);
            Assert.Null(fast.Observe(item));
            slowFinding = slow.Observe(item) ?? slowFinding;
        }
        Assert.NotNull(slowFinding);
        var routine = new ScanPolicy(settings, 900);
        for (int i = 0; i < 100; i++)
            Assert.Null(routine.Observe(new TrafficEvent(i, start.AddSeconds(i * 5), "8.8.8.8", 443, 5152)));
    }
    [Fact]
    public void AuditErrorRemainsVisibleAfterMonitoringRecovers()
    {
        Assert.Equal("WFP auditing: failed", MonitoringHealth.Error("WFP auditing: failed", "Monitoring: failed", true));
        Assert.Equal("WFP auditing: failed", MonitoringHealth.Error("WFP auditing: failed", "", false));
        Assert.Equal("", MonitoringHealth.Error("", "", false));
        Assert.NotEmpty(MonitoringHealth.Error("", "", true));
    }
    [Fact]
    public void PrivatePolicyDefaultsToLegacyValuesAndCanUseIndependentThresholdsAndDuration()
    {
        var settings = new DefenderSettings { DistinctPorts = 20, MinimumAttempts = 40, MinimumDeniedPorts = 8, BlockMinutes = 30 };
        settings.Validate();
        var legacy = settings.ForPrivate();
        Assert.Equal(20, legacy.DistinctPorts);
        Assert.Equal(30, legacy.BlockMinutes);
        settings.PrivateDistinctPorts = 30; settings.PrivateMinimumAttempts = 60;
        settings.PrivateMinimumDeniedPorts = 12; settings.PrivateSlowWindowSeconds = 1800; settings.PrivateBlockMinutes = 0;
        settings.Validate();
        var privateSettings = settings.ForPrivate();
        Assert.Equal(30, privateSettings.DistinctPorts);
        Assert.Equal(60, privateSettings.MinimumAttempts);
        Assert.Equal(12, privateSettings.MinimumDeniedPorts);
        Assert.Equal(0, privateSettings.BlockMinutes);
        Assert.Equal(20, settings.DistinctPorts);
        var allow = PrivateAllowlist.Add(settings, "10.9.0.138");
        Assert.Equal(1800, allow.PrivateSlowWindowSeconds);
        Assert.Equal(0, allow.PrivateBlockMinutes);
        Assert.Equal(30, allow.PrivateDistinctPorts);
    }

    [Fact]
    public void InvalidPrivateThresholdCombinationIsRejected()
    {
        var settings = new DefenderSettings { PrivateDistinctPorts = 10, PrivateMinimumDeniedPorts = 11 };
        Assert.Throws<ArgumentException>(settings.Validate);
        settings.PrivateMinimumDeniedPorts = 3; settings.PrivateSlowWindowSeconds = 3601;
        Assert.Throws<ArgumentException>(settings.Validate);
    }
    [Fact]
    public void ForgetClearsOnlyTheSelectedAddressAndAllowsNewEvidence()
    {
        var policy = new ScanPolicy(new DefenderSettings());
        var start = DateTimeOffset.UtcNow;
        for (int i = 0; i < 40; i++)
            foreach (var ip in new[] { "10.9.0.138", "10.9.0.139" })
                policy.Observe(new TrafficEvent(i, start.AddMilliseconds(i * 100), ip, 49001 + i % 20, 5152));
        policy.Forget("10.9.0.138");
        Assert.Null(policy.Observe(new TrafficEvent(41, start.AddSeconds(5), "10.9.0.138", 49001, 5152)));
        Assert.NotNull(policy.Observe(new TrafficEvent(42, start.AddSeconds(5), "10.9.0.139", 49001, 5152)));
        ScanFinding? fresh = null;
        for (int i = 0; i < 40; i++)
            fresh = policy.Observe(new TrafficEvent(43 + i, start.AddSeconds(6).AddMilliseconds(i * 100), "10.9.0.138", 49001 + i % 20, 5152)) ?? fresh;
        Assert.NotNull(fresh);
    }
    [Theory]
    [InlineData(0, false)]
    [InlineData(4999, false)]
    [InlineData(5000, true)]
    public void FullEventBatchSignalsPossibleDelay(int count, bool expected) =>
        Assert.Equal(expected, EventBatchHealth.MayBeBacklogged(count));
    [Fact]
    public void ObservationModeChangesPublicActionAndLegacySettingsRemainBlocking()
    {
        var legacy = System.Text.Json.JsonSerializer.Deserialize<DefenderSettings>("{}")!;
        Assert.Equal(PublicScanAction.Block, ScanEnforcement.PublicAction(legacy));
        legacy.ObserveOnly = true;
        Assert.Equal(PublicScanAction.Observe, ScanEnforcement.PublicAction(legacy));
    }
    [Fact]
    public void SlowWindowReceivesEventsEvenWhenFastWindowAlreadyMatches()
    {
        var settings = new DefenderSettings();
        var fast = new ScanPolicy(settings);
        var slow = new ScanPolicy(settings, 900);
        var start = DateTimeOffset.UtcNow;
        for (int i = 0; i < 60; i++)
            ScanPolicyWindows.ObservePrivate(fast, slow, new TrafficEvent(i + 1, start.AddMilliseconds(i * 100), "10.9.0.138", 49001 + i % 20, 5152));

        // The burst has left the fast window, but remains in the slow window.
        var result = ScanPolicyWindows.ObservePrivate(fast, slow,
            new TrafficEvent(61, start.AddSeconds(40), "10.9.0.138", 49021, 5152));
        Assert.NotNull(result);
        Assert.Equal(61, result.Attempts);
        Assert.Equal(21, result.DistinctPorts);
    }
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
        var original = new DefenderSettings { ObserveOnly = true, Whitelist = ["10.10.0.0/16"] };
        var updated = PrivateAllowlist.Add(original, address);
        Assert.Equal(new[] { "10.10.0.0/16" }, original.Whitelist);
        Assert.Contains(address, updated.Whitelist);
        Assert.Equal(original.BlockMinutes, updated.BlockMinutes);
        Assert.True(updated.ObserveOnly);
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
