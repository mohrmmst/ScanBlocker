using System;
using System.Collections.Generic;
using System.Linq;

namespace ScanBlocker;

internal enum NoticeType { PrivateScan, Blocked, ServiceError }
internal sealed record Notice(NoticeType Type, string Value, DateTimeOffset DetectedUtc = default);

internal sealed class NotificationTracker
{
    private readonly HashSet<string> _seenAlerts = new();
    private readonly HashSet<Guid> _seenBlocks = new();
    private readonly Queue<Notice> _pending = new();
    private string _lastError = "";
    private bool _initialized;

    public void Observe(IEnumerable<(string Ip, DateTimeOffset DetectedUtc)> alerts,
        IEnumerable<(Guid Id, string Ip)> blocks, string? error)
    {
        var currentAlerts = alerts.ToArray();
        var currentBlocks = blocks.ToArray();
        foreach (var (ip, detected) in currentAlerts)
            if (_seenAlerts.Add(Key(ip, detected))) _pending.Enqueue(new Notice(NoticeType.PrivateScan, ip, detected));
        foreach (var (id, ip) in currentBlocks)
            if (_seenBlocks.Add(id) && _initialized) _pending.Enqueue(new Notice(NoticeType.Blocked, ip));
        if (!string.IsNullOrWhiteSpace(error) && !StringComparer.Ordinal.Equals(error, _lastError))
            _pending.Enqueue(new Notice(NoticeType.ServiceError, error));
        _lastError = error ?? "";
        _seenAlerts.IntersectWith(currentAlerts.Select(x => Key(x.Ip, x.DetectedUtc)));
        _seenBlocks.IntersectWith(currentBlocks.Select(x => x.Id));
        _initialized = true;
    }

    public bool TryTake(out Notice? notice) => _pending.TryDequeue(out notice);
    private static string Key(string ip, DateTimeOffset detected) => ip + "|" + detected.ToUniversalTime().ToString("O");
}
