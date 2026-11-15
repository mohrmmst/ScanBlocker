using ScanBlocker;
namespace ScanBlocker.Tests;

public sealed class NotificationTrackerTests
{
    [Fact]
    public void PublicObservationsAreNotDuplicatedAndNewObservationsAreReported()
    {
        var tracker = new NotificationTracker();
        tracker.Observe([], [], "", [("8.8.8.8", When)]);
        tracker.Observe([], [], "", [("8.8.8.8", When)]);
        Assert.True(tracker.TryTake(out var first));
        Assert.Equal(NoticeType.PublicScan, first!.Type);
        Assert.False(tracker.TryTake(out _));
        tracker.Observe([], [], "", [("8.8.8.8", When.AddMinutes(1))]);
        Assert.True(tracker.TryTake(out var next));
        Assert.Equal(NoticeType.PublicScan, next!.Type);
        Assert.False(tracker.TryTake(out _));
    }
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
        var now = When;
        var tracker = new NotificationTracker(() => now);
        tracker.Observe([], [], "failure");
        tracker.Observe([], [], "failure");
        Assert.True(tracker.TryTake(out var item));
        Assert.Equal(NoticeType.ServiceError, item!.Type);
        Assert.False(tracker.TryTake(out _));
        tracker.Observe([], [], "");
        now = now.AddMinutes(11);
        tracker.Observe([], [], "failure");
        Assert.True(tracker.TryTake(out _));
    }

    [Fact]
    public void AlternatingOverloadErrorsDoNotSpamNotifications()
    {
        var now = When;
        var tracker = new NotificationTracker(() => now);
        tracker.Observe([], [], "Detection capacity limit reached; some events may be missed.");
        tracker.Observe([], [], "Event log batch limit reached; monitoring may be delayed.");
        Assert.True(tracker.TryTake(out _));
        Assert.False(tracker.TryTake(out _));
        now = now.AddMinutes(11);
        tracker.Observe([], [], "");
        tracker.Observe([], [], "Detection capacity limit reached; some events may be missed.");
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
