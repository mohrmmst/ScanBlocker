using ScanBlocker;
namespace ScanBlocker.Tests;

public sealed class NotificationTrackerTests
{
    private static readonly DateTimeOffset When = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

    [Fact]
    public void ExistingPrivateAlertsAreQueuedInOrderAndNotRepeated()
    {
        var tracker = new NotificationTracker();
        var alerts = new[] { ("10.0.0.1", When), ("10.0.0.2", When) };
        tracker.Observe(alerts, [], "");
        tracker.Observe(alerts, [], "");
        Assert.True(tracker.TryTake(out var first));
        Assert.True(tracker.TryTake(out var second));
        Assert.Equal("10.0.0.1", first!.Value);
        Assert.Equal("10.0.0.2", second!.Value);
        Assert.False(tracker.TryTake(out _));
    }

    [Fact]
    public void ExistingBlocksDoNotAlertButNewBlocksDo()
    {
        var tracker = new NotificationTracker();
        var old = Guid.NewGuid(); var fresh = Guid.NewGuid();
        tracker.Observe([], [(old, "8.8.8.8")], "");
        Assert.False(tracker.TryTake(out _));
        tracker.Observe([], [(old, "8.8.8.8"), (fresh, "1.1.1.1")], "");
        Assert.True(tracker.TryTake(out var item));
        Assert.Equal(NoticeType.Blocked, item!.Type);
        Assert.Equal("1.1.1.1", item.Value);
        Assert.False(tracker.TryTake(out _));
    }

    [Fact]
    public void ErrorIsReportedOnceAndCanBeReportedAgainAfterRecovery()
    {
        var tracker = new NotificationTracker();
        tracker.Observe([], [], "failure");
        tracker.Observe([], [], "failure");
        Assert.True(tracker.TryTake(out var item));
        Assert.Equal(NoticeType.ServiceError, item!.Type);
        Assert.False(tracker.TryTake(out _));
        tracker.Observe([], [], "");
        tracker.Observe([], [], "failure");
        Assert.True(tracker.TryTake(out _));
    }

    [Fact]
    public void FreshDetectionFromSameIpIsReportedAgain()
    {
        var tracker = new NotificationTracker();
        tracker.Observe([("10.0.0.1", When)], [], "");
        tracker.Observe([("10.0.0.1", When.AddMinutes(1))], [], "");
        Assert.True(tracker.TryTake(out _));
        Assert.True(tracker.TryTake(out _));
        Assert.False(tracker.TryTake(out _));
    }
}
