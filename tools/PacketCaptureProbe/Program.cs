using ScanBlocker.Service;

// Standalone diagnostic; does not alter service settings or firewall rules.
var capture = new Ipv4PacketCapture();
using var stop = new CancellationTokenSource(TimeSpan.FromMinutes(5));
var task = capture.RunAsync(stop.Token);
while (!stop.IsCancellationRequested)
{
    try { await Task.Delay(1000, stop.Token); }
    catch (OperationCanceledException) { break; }
    Console.WriteLine($"active={capture.ActiveInterfaces} failed={capture.FailedInterfaces} parsed={capture.ParsedPackets} dropped={capture.DroppedSamples}");
    while (capture.TryTake(out var packet))
        Console.WriteLine($"{packet.Source} -> {packet.Destination}:{packet.DestinationPort} {packet.Pattern}");
}
await task;
