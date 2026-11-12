// ScanBlocker.Engine v1 - compact complete engine, no external packages.
// NO network capture and NO firewall enforcement: caller feeds observations, engine only analyzes.
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;

namespace ScanBlocker.Engine
{
    public enum DetectionResult
    {
        Ignored,    // whitelisted, unparseable, or backwards timestamp
        Tracked,    // recorded, below threshold
        Detected,   // threshold reached
        Cooldown,   // key already in cooldown window
        Capacity    // max keys or max distinct ports reached
    }

    public sealed record EngineOptions
    {
        public int Threshold { get; init; }
        public TimeSpan Window { get; init; }
        public TimeSpan Cooldown { get; init; }
        public int MaxKeys { get; init; }
        public int MaxDistinctPorts { get; init; }
        public IReadOnlyList<string> WhitelistCidrs { get; init; } = Array.Empty<string>();

        public static EngineOptions Create(int threshold, TimeSpan window, TimeSpan cooldown,
            int maxKeys, int maxDistinctPorts, IEnumerable<string>? whitelistCidrs = null)
        {
            if (threshold < 2) throw new ArgumentOutOfRangeException(nameof(threshold), "Threshold must be >= 2.");
            if (window <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(window), "Window must be positive.");
            if (cooldown <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(cooldown), "Cooldown must be positive.");
            if (maxKeys <= 0) throw new ArgumentOutOfRangeException(nameof(maxKeys), "MaxKeys must be positive.");
            if (maxDistinctPorts <= 0) throw new ArgumentOutOfRangeException(nameof(maxDistinctPorts), "MaxDistinctPorts must be positive.");
            if (maxDistinctPorts < threshold) throw new ArgumentException("MaxDistinctPorts must be >= threshold.", nameof(maxDistinctPorts));
            return new EngineOptions
            {
                Threshold = threshold,
                Window = window,
                Cooldown = cooldown,
                MaxKeys = maxKeys,
                MaxDistinctPorts = maxDistinctPorts,
                WhitelistCidrs = whitelistCidrs?.ToArray() ?? Array.Empty<string>()
            };
        }
    }

    public sealed record Observation(string Ip, string Protocol, int Port)
    {
        public static Observation Create(string ip, string protocol, int port)
        {
            if (port < 1 || port > 65535) throw new ArgumentOutOfRangeException(nameof(port), "Port must be 1..65535.");
            var p = (protocol ?? string.Empty).Trim().ToLowerInvariant();
            if (p != "tcp" && p != "udp") throw new ArgumentException("Protocol must be tcp or udp.", nameof(protocol));
            var normalizedIp = (ip ?? string.Empty).Trim();

            if (normalizedIp.Length == 0 || !IPAddress.TryParse(normalizedIp, out var parsed))
                throw new ArgumentException("Invalid IP address.", nameof(ip));

            return new Observation(parsed.ToString(), p, port);
        }
    }

    public sealed record SweepResult(int RemovedPorts, int RemovedKeys, int CooldownsLifted);

    public sealed class ScanDetector : IDisposable
    {
        private sealed class KeyState
        {
            public DateTimeOffset LastSeen;
            public bool InCooldown;
            public readonly Dictionary<int, DateTimeOffset> Ports = new();
        }

        private readonly EngineOptions _options;
        private readonly List<(IPAddress Network, int Prefix)> _whitelist = new();
        private readonly object _sync = new();
        private readonly Dictionary<(string Ip, string Protocol), KeyState> _states = new();

        public ScanDetector(EngineOptions options)
        {
            _options = options ?? throw new ArgumentNullException(nameof(options));
            foreach (var cidr in options.WhitelistCidrs)
            {
                var range = ParseCidr(cidr);
                if (range.HasValue) _whitelist.Add(range.Value);
            }
        }

        private static (IPAddress, int)? ParseCidr(string cidr)
        {
            if (string.IsNullOrWhiteSpace(cidr)) return null;
            var parts = cidr.Trim().Split('/');
            if (parts.Length > 2) return null;
            if (!IPAddress.TryParse(parts[0], out var addr)) return null;
            int prefix;
            if (parts.Length == 1)
                prefix = addr.AddressFamily == AddressFamily.InterNetworkV6 ? 128 : 32;
            else if (!int.TryParse(parts[1], out prefix))
                return null;
            int max = addr.AddressFamily == AddressFamily.InterNetworkV6 ? 128 : 32;
            if (prefix < 0 || prefix > max) return null;
            if (addr.IsIPv4MappedToIPv6) addr = addr.MapToIPv4(); // mapped IPv6 handled as IPv4
            return (addr, prefix);
        }

        private static byte[] AddressBytes(IPAddress a)
        {
            if (a.IsIPv4MappedToIPv6) a = a.MapToIPv4();
            return a.GetAddressBytes();
        }

        private static bool PrefixMatch(byte[] a, byte[] b, int prefix)
        {
            if (a.Length != b.Length) return false;
            int full = prefix / 8, rem = prefix % 8;
            for (int i = 0; i < full; i++)
                if (a[i] != b[i]) return false;
            if (rem > 0)
            {
                int mask = (0xFF << (8 - rem)) & 0xFF;
                if ((a[full] & mask) != (b[full] & mask)) return false;
            }
            return true;
        }

        public bool IsWhitelisted(string ip)
        {
            if (string.IsNullOrWhiteSpace(ip) || !IPAddress.TryParse(ip, out var addr)) return false;
            bool v6 = addr.AddressFamily == AddressFamily.InterNetworkV6 && !addr.IsIPv4MappedToIPv6;
            var bytes = AddressBytes(addr);
            lock (_sync)
            {
                foreach (var (network, prefix) in _whitelist)
                {
                    bool netV6 = network.AddressFamily == AddressFamily.InterNetworkV6;
                    if (netV6 != v6) continue;
                    if (PrefixMatch(bytes, AddressBytes(network), prefix)) return true;
                }
            }
            return false;
        }

        /// <summary>Records one observation at the supplied timestamp. Timestamp must not be in the future.</summary>
        public DetectionResult Report(Observation observation, DateTimeOffset timestamp, out string reason)
        {
            if (observation is null) throw new ArgumentNullException(nameof(observation));
            if (timestamp > DateTimeOffset.UtcNow) throw new ArgumentException("Timestamp cannot be in the future.", nameof(timestamp));
            reason = string.Empty;
            if (IsWhitelisted(observation.Ip)) { reason = "whitelisted"; return DetectionResult.Ignored; }

            var key = (observation.Ip, observation.Protocol);
            lock (_sync)
            {
                if (_states.TryGetValue(key, out var state))
                {
                    if (timestamp < state.LastSeen) { reason = "backwards-timestamp"; return DetectionResult.Ignored; }
                    if (state.InCooldown) { reason = "cooldown-active"; return DetectionResult.Cooldown; }
                    state.Ports[observation.Port] = timestamp; // latest timestamp per distinct port
                    state.LastSeen = timestamp;
                    var cutoff = timestamp - _options.Window;             // lower boundary excluded
                    int distinct = state.Ports.Count(kv => kv.Value > cutoff);
                    if (distinct > _options.MaxDistinctPorts) { reason = "max-distinct-ports"; return DetectionResult.Capacity; }
                    if (distinct >= _options.Threshold)
                    {
                        state.InCooldown = true;                           // cooldown stored per key
                        reason = $"threshold:{distinct}";
                        return DetectionResult.Detected;
                    }
                    reason = "tracked";
                    return DetectionResult.Tracked;
                }

                if (_states.Count >= _options.MaxKeys) { reason = "max-keys"; return DetectionResult.Capacity; }
                state = new KeyState { LastSeen = timestamp };
                state.Ports[observation.Port] = timestamp;
                _states[key] = state;
                reason = "tracked-new";
                return DetectionResult.Tracked;
            }
        }

        public int DistinctPorts(string ip, string protocol, DateTimeOffset now)
        {
            lock (_sync)
            {
                if (!_states.TryGetValue((ip, (protocol ?? string.Empty).Trim().ToLowerInvariant()), out var state)) return 0;
                var cutoff = now - _options.Window;
                return state.Ports.Count(kv => kv.Value > cutoff);
            }
        }

        public SweepResult Sweep(DateTimeOffset now)
        {
            lock (_sync)
            {
                int removedPorts = 0, removedKeys = 0, lifted = 0;
                foreach (var key in _states.Keys.ToList())
                {
                    var state = _states[key];
                    var expired = state.Ports.Where(kv => kv.Value <= now - _options.Window).Select(kv => kv.Key).ToList();
                    foreach (var port in expired) { state.Ports.Remove(port); removedPorts++; }
                    if (state.InCooldown && now - state.LastSeen >= _options.Cooldown)
                    {
                        state.InCooldown = false; lifted++;
                    }
                    if (state.Ports.Count == 0 && !state.InCooldown)
                    {
                        _states.Remove(key); removedKeys++;
                    }
                }
                return new SweepResult(removedPorts, removedKeys, lifted);
            }
        }

        public void Dispose()
        {
            lock (_sync) _states.Clear();
        }
    }
}
