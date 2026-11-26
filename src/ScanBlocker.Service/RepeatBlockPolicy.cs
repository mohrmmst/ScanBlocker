namespace ScanBlocker.Service;

public sealed record RepeatBlockState(int Count, DateTimeOffset LastBlockedUtc);

public static class RepeatBlockPolicy
{
    public static int DurationMinutes(int baseMinutes, int capMinutes, int previousCount)
    {
        if (baseMinutes < 0 || capMinutes < 1 || previousCount < 0) throw new ArgumentOutOfRangeException();
        if (baseMinutes == 0) return 0;
        long value = baseMinutes;
        for (int i = 0; i < Math.Min(previousCount, 30) && value < capMinutes; i++)
            value = Math.Min((long)capMinutes, value * 2);
        return (int)Math.Max(baseMinutes, value);
    }

    public static int RecentCount(RepeatBlockState? previous, DateTimeOffset now, int windowHours) =>
        previous is not null && previous.LastBlockedUtc <= now && now - previous.LastBlockedUtc <= TimeSpan.FromHours(windowHours)
            ? Math.Clamp(previous.Count, 0, 30) : 0;
}
