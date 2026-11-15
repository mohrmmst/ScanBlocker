using System.Collections.Concurrent;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace ScanBlocker.Service;

// IP-level observation only. It does not change the firewall or put adapters in promiscuous mode.
public sealed class Ipv4PacketCapture
{
    private const int QueueLimit = 256;
    private readonly ConcurrentQueue<TcpPacketObservation> _samples = new();
    private int _queued, _active, _failed;
    private long _dropped, _packets;

    public int ActiveInterfaces => Volatile.Read(ref _active);
    public int FailedInterfaces => Volatile.Read(ref _failed);
    public long DroppedSamples => Interlocked.Read(ref _dropped);
    public long ParsedPackets => Interlocked.Read(ref _packets);

    public bool TryTake(out TcpPacketObservation packet)
    {
        if (!_samples.TryDequeue(out packet)) return false;
        Interlocked.Decrement(ref _queued);
        return true;
    }

    public async Task RunAsync(CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            using var refresh = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            Task[] workers = [];
            try
            {
                var addresses = NetworkInterface.GetAllNetworkInterfaces()
                    .Where(n => n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType != NetworkInterfaceType.Loopback)
                    .SelectMany(n => n.GetIPProperties().UnicastAddresses)
                    .Select(a => a.Address)
                    .Where(a => a.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(a))
                    .Distinct().ToArray();
                var local = addresses.ToHashSet();
                Interlocked.Exchange(ref _failed, 0);
                workers = addresses.Select(address => Task.Run(() => Receive(address, local, refresh.Token), CancellationToken.None)).ToArray();
                await Task.Delay(TimeSpan.FromMinutes(1), cancellationToken);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { }
            catch (Exception) when (!cancellationToken.IsCancellationRequested) { Interlocked.Increment(ref _failed); }
            finally
            {
                refresh.Cancel();
                await Task.WhenAll(workers);
            }
            if (!cancellationToken.IsCancellationRequested && workers.Length == 0)
                await Task.Delay(TimeSpan.FromSeconds(10), cancellationToken).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }
    }

    private void Receive(IPAddress address, HashSet<IPAddress> local, CancellationToken ct)
    {
        bool active = false;
        try
        {
            using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Raw, ProtocolType.IP);
            socket.Bind(new IPEndPoint(address, 0));
            // RCVALL_IPLEVEL: receive at IP level without enabling adapter promiscuous mode.
            socket.IOControl(IOControlCode.ReceiveAll, BitConverter.GetBytes(3), null);
            socket.ReceiveTimeout = 1000;
            Interlocked.Increment(ref _active);
            active = true;
            var buffer = new byte[65535];
            while (!ct.IsCancellationRequested)
            {
                int length;
                try { length = socket.Receive(buffer); }
                catch (SocketException ex) when (ex.SocketErrorCode == SocketError.TimedOut) { continue; }
                if (!PacketInspector.TryParseIpv4(buffer.AsSpan(0, length), out var packet)) continue;
                Interlocked.Increment(ref _packets);
                if (local.Contains(packet.Source) || !local.Contains(packet.Destination)) continue;
                if (packet.Pattern is not (TcpFlagPattern.Null or TcpFlagPattern.Fin or TcpFlagPattern.Xmas or TcpFlagPattern.Maimon)) continue;
                if (Interlocked.Increment(ref _queued) > QueueLimit)
                {
                    Interlocked.Decrement(ref _queued);
                    Interlocked.Increment(ref _dropped);
                    continue;
                }
                _samples.Enqueue(packet);
            }
        }
        catch (Exception) when (ct.IsCancellationRequested) { }
        catch (Exception) { Interlocked.Increment(ref _failed); }
        finally { if (active) Interlocked.Decrement(ref _active); }
    }
}
