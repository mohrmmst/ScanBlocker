// Console harness with real assertions (no network usage, no external packages).
using System;
using ScanBlocker.Engine;

internal static class Program
{
    internal static void Pass(string name) { _passed++; Console.WriteLine($"PASS  {name}"); }
    internal static void Fail(string name) { _failed++; Console.WriteLine($"FAIL  {name}"); }

    private static int _passed, _failed;

    private static void Check(bool condition, string name)
    {
        if (condition) { _passed++; Console.WriteLine($"PASS  {name}"); }
        else { _failed++; Console.WriteLine($"FAIL  {name}"); }
    }

    private static int Main()
    {
        var t0 = new DateTimeOffset(2024, 1, 1, 0, 0, 0, TimeSpan.Zero);

        // --- options validation ---
        Assert.Throws<ArgumentOutOfRangeException>(() => EngineOptions.Create(1, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(1), 10, 10), "opt-threshold<2");
        Assert.Throws<ArgumentOutOfRangeException>(() => EngineOptions.Create(2, TimeSpan.Zero, TimeSpan.FromSeconds(1), 10, 10), "opt-window<=0");
        Assert.Throws<ArgumentOutOfRangeException>(() => EngineOptions.Create(2, TimeSpan.FromSeconds(1), TimeSpan.Zero, 10, 10), "opt-cooldown<=0");
        Assert.Throws<ArgumentOutOfRangeException>(() => EngineOptions.Create(2, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(1), 0, 10), "opt-maxkeys<=0");
        Assert.Throws<ArgumentOutOfRangeException>(() => EngineOptions.Create(2, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(1), 10, 0), "opt-maxports<=0");
        Assert.Throws<ArgumentException>(() => EngineOptions.Create(3, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(1), 10, 2), "opt-maxports<threshold");
        var opts = EngineOptions.Create(3, TimeSpan.FromSeconds(10), TimeSpan.FromSeconds(30), 100, 50);
        Check(opts.Threshold == 3 && opts.MaxDistinctPorts == 50, "opt-valid");

        // --- observation validation ---
        Assert.Throws<ArgumentOutOfRangeException>(() => Observation.Create("1.2.3.4", "tcp", 0), "obs-port-0");
        Assert.Throws<ArgumentOutOfRangeException>(() => Observation.Create("1.2.3.4", "tcp", 65536), "obs-port-65536");
        Assert.Throws<ArgumentException>(() => Observation.Create("1.2.3.4", "icmp", 80), "obs-bad-protocol");
        Assert.Throws<ArgumentException>(() => Observation.Create("not-an-ip", "tcp", 80), "obs-bad-ip");
        var obs = Observation.Create(" 10.0.0.9 ", "TCP", 8080);
        Check(obs.Ip == "10.0.0.9" && obs.Protocol == "tcp" && obs.Port == 8080, "obs-normalized");

        // --- threshold detection, cooldown per key ---
        using (var d = new ScanDetector(opts))
        {
            Check(d.Report(Observation.Create("5.5.5.5", "tcp", 11), t0, out var r1) == DetectionResult.Tracked && r1 == "tracked-new", "detect-first-tracked");
            Check(d.Report(Observation.Create("5.5.5.5", "tcp", 22), t0.AddSeconds(1), out _) == DetectionResult.Tracked, "detect-second");
            Check(d.Report(Observation.Create("5.5.5.5", "tcp", 33), t0.AddSeconds(2), out var r3) == DetectionResult.Detected && r3.StartsWith("threshold:"), "detect-threshold");
            Check(d.Report(Observation.Create("5.5.5.5", "tcp", 44), t0.AddSeconds(3), out var r4) == DetectionResult.Cooldown && r4 == "cooldown-active", "detect-cooldown");
            Check(d.DistinctPorts("5.5.5.5", "tcp", t0.AddSeconds(2)) == 3, "distinct-ports-4");
        }

        // --- duplicate port does not raise count (latest timestamp per port) ---
        using (var d = new ScanDetector(opts))
        {
            Check(d.Report(Observation.Create("6.6.6.6", "udp", 53), t0, out _) == DetectionResult.Tracked, "dup-1");
            Check(d.Report(Observation.Create("6.6.6.6", "udp", 53), t0.AddSeconds(1), out _) == DetectionResult.Tracked, "dup-2");
            Check(d.Report(Observation.Create("6.6.6.6", "udp", 53), t0.AddSeconds(2), out _) == DetectionResult.Tracked, "dup-3-no-threshold");
            Check(d.DistinctPorts("6.6.6.6", "udp", t0.AddSeconds(2)) == 1, "dup-distinct-1");
        }

        // --- whitelist first: v4, CIDR, v6, mapped ---
        var wlOpts = EngineOptions.Create(2, TimeSpan.FromSeconds(10), TimeSpan.FromSeconds(30), 100, 50,
            new[] { "192.168.0.0/16", "10.0.0.5", "2001:db8::/32" });
        using (var d = new ScanDetector(wlOpts))
        {
            Check(d.IsWhitelisted("192.168.7.9"), "wl-cidr-in");
            Check(!d.IsWhitelisted("192.169.7.9"), "wl-cidr-out");
            Check(d.IsWhitelisted("10.0.0.5"), "wl-host-32");
            Check(d.IsWhitelisted("2001:db8:abcd::1"), "wl-ipv6-in");
            Check(!d.IsWhitelisted("2001:db9::1"), "wl-ipv6-out");
            Check(d.Report(Observation.Create("192.168.1.1", "tcp", 1000), t0, out var r) == DetectionResult.Ignored && r == "whitelisted", "wl-report-ignored");
            Check(d.Report(Observation.Create("::ffff:192.168.1.1", "tcp", 1000), t0, out _) == DetectionResult.Ignored, "wl-mapped-ignored");
            Check(!d.IsWhitelisted("garbage"), "wl-invalid-ip-false");
        }

        // --- capacity: max keys ---
        using (var d = new ScanDetector(EngineOptions.Create(2, TimeSpan.FromSeconds(10), TimeSpan.FromSeconds(30), 2, 50)))
        {
            Check(d.Report(Observation.Create("7.0.0.1", "tcp", 1), t0, out _) == DetectionResult.Tracked, "cap-1");
            Check(d.Report(Observation.Create("7.0.0.2", "tcp", 1), t0, out _) == DetectionResult.Tracked, "cap-2");
            Check(d.Report(Observation.Create("7.0.0.3", "tcp", 1), t0, out var r) == DetectionResult.Capacity && r == "max-keys", "cap-maxkeys-full");
        }

        // --- capacity: max distinct ports ---
        using (var d = new ScanDetector(EngineOptions.Create(2, TimeSpan.FromSeconds(10), TimeSpan.FromSeconds(30), 100, 2)))
        {
            Check(d.Report(Observation.Create("7.1.0.1", "tcp", 1), t0, out _) == DetectionResult.Tracked, "mports-1");
            Check(d.Report(Observation.Create("7.1.0.1", "tcp", 2), t0, out _) == DetectionResult.Detected, "mports-2-threshold");
        }

        // --- backwards / future timestamps ---
        using (var d = new ScanDetector(opts))
        {
            Check(d.Report(Observation.Create("8.8.8.8", "tcp", 1), t0.AddSeconds(5), out _) == DetectionResult.Tracked, "bw-first");
            Check(d.Report(Observation.Create("8.8.8.8", "tcp", 2), t0.AddSeconds(3), out var r) == DetectionResult.Ignored && r == "backwards-timestamp", "bw-backwards-ignored");
            Assert.Throws<ArgumentException>(() => d.Report(Observation.Create("8.8.8.8", "tcp", 3), DateTimeOffset.UtcNow.AddMinutes(5), out _), "bw-future-throws");
        }

        // --- sweep expiry ---
        using (var d = new ScanDetector(opts))
        {
            d.Report(Observation.Create("9.9.9.9", "tcp", 1), t0, out _);
            d.Report(Observation.Create("9.9.9.9", "tcp", 2), t0, out _);
            Check(d.Report(Observation.Create("9.9.9.9", "tcp", 3), t0, out _) == DetectionResult.Detected, "sweep-threshold-hit");
            var s0 = d.Sweep(t0.AddSeconds(5));
            Check(s0.RemovedPorts == 0 && s0.RemovedKeys == 0, "sweep-keeps-live");
            var s1 = d.Sweep(t0.AddSeconds(31));
            Check(d.DistinctPorts("9.9.9.9", "tcp", t0.AddSeconds(31)) == 0, "sweep-expired-ports");
            Check(d.Report(Observation.Create("9.9.9.9", "tcp", 1), t0.AddSeconds(32), out _) == DetectionResult.Tracked, "sweep-fresh-again");
        }

        Console.WriteLine();
        Console.WriteLine($"{_passed} passed, {_failed} failed");
        return _failed == 0 ? 0 : 1;
    }
}

internal static class AssertExtensions
{
    public static void Throws<TException>(Action action, string name) where TException : Exception
    {
        try { action(); Program.Fail(name); }
        catch (TException) { Program.Pass(name); }
        catch (Exception ex) { Console.WriteLine($"FAIL  {name} (wrong exception: {ex.GetType().Name})"); Program.Fail(name); }
    }
}


