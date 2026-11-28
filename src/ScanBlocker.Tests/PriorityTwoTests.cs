using ScanBlocker.Service;

namespace ScanBlocker.Tests;

public sealed class PriorityTwoTests
{
    [Theory]
    [InlineData(30, 0, 30)]
    [InlineData(30, 1, 60)]
    [InlineData(30, 2, 120)]
    [InlineData(30, 30, 180)]
    [InlineData(0, 4, 0)]
    public void RepeatDurationDoublesUpToCapAndPreservesIndefinite(int baseMinutes, int count, int expected) =>
        Assert.Equal(expected, RepeatBlockPolicy.DurationMinutes(baseMinutes, 180, count));

    [Fact]
    public void RepeatWindowExpiresAndIgnoresFutureRecords()
    {
        var now = DateTimeOffset.UtcNow;
        Assert.Equal(2, RepeatBlockPolicy.RecentCount(new(2, now.AddHours(-1)), now, 24));
        Assert.Equal(0, RepeatBlockPolicy.RecentCount(new(2, now.AddHours(-25)), now, 24));
        Assert.Equal(0, RepeatBlockPolicy.RecentCount(new(2, now.AddMinutes(1)), now, 24));
    }

    [Fact]
    public void FailedLogonDetectorCountsValidIpAndThrottles()
    {
        var now = DateTimeOffset.UtcNow;
        var detector = new FailedLogonDetector(3, 300);
        Assert.Null(detector.Observe("127.0.0.1", now)); // non-public/private special excluded by policy? 127 is loopback, not private/public per ScanPolicy
        Assert.Null(detector.Observe("8.8.8.8", now));
        Assert.Null(detector.Observe("8.8.8.8", now.AddSeconds(1)));
        var hit = detector.Observe("::ffff:8.8.8.8", now.AddSeconds(2));
        Assert.NotNull(hit); Assert.Equal("8.8.8.8", hit!.Ip); Assert.Equal(3, hit.Failures);
        Assert.Null(detector.Observe("8.8.8.8", now.AddSeconds(3)));
        Assert.Null(detector.Observe("8.8.8.8", now.AddSeconds(400)));
    }

    [Fact]
    public void NewProtectionFeaturesDefaultOffAndAllowlistUpdatePreservesSettings()
    {
        var settings = new DefenderSettings();
        Assert.False(settings.RdpDetectionEnabled); Assert.False(settings.RdpAutoBlockPublic); Assert.False(settings.EscalateRepeatBlocks);
        Assert.False(settings.SqlDetectionEnabled); Assert.False(settings.SqlAutoBlockPublic);
        Assert.False(settings.FtpDetectionEnabled); Assert.False(settings.FtpAutoBlockPublic);
        settings.RdpDetectionEnabled = true; settings.RdpAutoBlockPublic = true;
        settings.SqlDetectionEnabled = true; settings.SqlAutoBlockPublic = true; settings.SqlBlockMinutes = 45;
        settings.FtpDetectionEnabled = true; settings.FtpAutoBlockPublic = true; settings.FtpBlockMinutes = 60;
        settings.EscalateRepeatBlocks = true; settings.EscalationMaxMinutes = 120;
        var updated = PrivateAllowlist.Add(settings, "10.9.0.151");
        Assert.True(updated.RdpDetectionEnabled); Assert.True(updated.RdpAutoBlockPublic);
        Assert.True(updated.SqlDetectionEnabled); Assert.True(updated.SqlAutoBlockPublic); Assert.Equal(45, updated.SqlBlockMinutes);
        Assert.True(updated.FtpDetectionEnabled); Assert.True(updated.FtpAutoBlockPublic); Assert.Equal(60, updated.FtpBlockMinutes);
        Assert.True(updated.EscalateRepeatBlocks); Assert.Equal(120, updated.EscalationMaxMinutes);
    }
}
