using System;
using System.Collections.Generic;
using System.Linq;

namespace ScanBlocker;

internal enum NoticeType { PrivateScan, PublicScan, Blocked, ServiceError }
internal sealed record Notice(NoticeType Type, string Value, DateTimeOffset DetectedUtc = default);

internal sealed class NotificationTracker(Func<DateTimeOffset>? clock = null)
{
    private readonly HashSet<string> _seenAlerts = new();
    private readonly HashSet<string> _seenPublic = new();
    private readonly HashSet<Guid> _seenBlocks = new();
    private readonly Queue<Notice> _pending = new();
    private readonly Dictionary<string, DateTimeOffset> _errorNotices = new(StringComparer.Ordinal);
    private string _lastError = "";
    private bool _initialized;

    public void Observe(IEnumerable<(string Ip, DateTimeOffset DetectedUtc)> alerts,
        IEnumerable<(Guid Id, string Ip)> blocks, string? error,
        IEnumerable<(string Ip, DateTimeOffset DetectedUtc)>? publicObservations = null)
    {
        var currentAlerts = alerts.ToArray();
        var currentBlocks = blocks.ToArray();
        var currentPublic = publicObservations?.ToArray() ?? [];
        foreach (var (ip, detected) in currentAlerts)
            if (_seenAlerts.Add(Key(ip, detected))) _pending.Enqueue(new Notice(NoticeType.PrivateScan, ip, detected));
        foreach (var (ip, detected) in currentPublic)
            if (_seenPublic.Add(Key(ip, detected))) _pending.Enqueue(new Notice(NoticeType.PublicScan, ip, detected));
        foreach (var (id, ip) in currentBlocks)
            if (_seenBlocks.Add(id) && _initialized) _pending.Enqueue(new Notice(NoticeType.Blocked, ip));
        if (!string.IsNullOrWhiteSpace(error) && !StringComparer.Ordinal.Equals(error, _lastError))
        {
            var category = error.Contains("capacity limit", StringComparison.OrdinalIgnoreCase) ||
                error.Contains("batch limit", StringComparison.OrdinalIgnoreCase) ? "monitoring-overload" : error;
            var now = clock?.Invoke() ?? DateTimeOffset.UtcNow;
            if (!_errorNotices.TryGetValue(category, out var last) || now - last >= TimeSpan.FromMinutes(10))
            {
                if (_errorNotices.Count >= 100 && !_errorNotices.ContainsKey(category))
                    _errorNotices.Remove(_errorNotices.MinBy(x => x.Value).Key);
                _errorNotices[category] = now;
                _pending.Enqueue(new Notice(NoticeType.ServiceError, error));
            }
        }
        _lastError = error ?? "";
        _seenAlerts.IntersectWith(currentAlerts.Select(x => Key(x.Ip, x.DetectedUtc)));
        _seenPublic.IntersectWith(currentPublic.Select(x => Key(x.Ip, x.DetectedUtc)));
        _seenBlocks.IntersectWith(currentBlocks.Select(x => x.Id));
        _initialized = true;
    }

    public bool TryTake(out Notice? notice) => _pending.TryDequeue(out notice);
    private static string Key(string ip, DateTimeOffset detected) => ip + "|" + detected.ToUniversalTime().ToString("O");
}
