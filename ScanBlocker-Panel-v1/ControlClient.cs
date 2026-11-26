using System.Buffers.Binary;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;

namespace ScanBlocker;

public sealed class ControlSettings
{
    public int DistinctPorts { get; set; }
    public int MinimumAttempts { get; set; }
    public int MinimumDeniedPorts { get; set; }
    public int WindowSeconds { get; set; }
    public int BlockMinutes { get; set; }
    public bool ObserveOnly { get; set; }
    public bool AutoBlockUdp { get; set; }
    public bool AutoBlockIpv6 { get; set; }
    public bool EscalateRepeatBlocks { get; set; }
    public int EscalationMaxMinutes { get; set; } = 1440;
    public int EscalationWindowHours { get; set; } = 168;
    public bool RdpDetectionEnabled { get; set; }
    public int RdpFailureThreshold { get; set; } = 5;
    public int RdpWindowSeconds { get; set; } = 300;
    public bool RdpAutoBlockPublic { get; set; }
    public int RdpBlockMinutes { get; set; } = 30;
    public bool SqlDetectionEnabled { get; set; }
    public int SqlFailureThreshold { get; set; } = 5;
    public int SqlWindowSeconds { get; set; } = 300;
    public bool SqlAutoBlockPublic { get; set; }
    public int SqlBlockMinutes { get; set; } = 30;
    public bool FtpDetectionEnabled { get; set; }
    public int FtpFailureThreshold { get; set; } = 5;
    public int FtpWindowSeconds { get; set; } = 300;
    public bool FtpAutoBlockPublic { get; set; }
    public int FtpBlockMinutes { get; set; } = 30;
    public int? PrivateDistinctPorts { get; set; }
    public int? PrivateMinimumAttempts { get; set; }
    public int? PrivateMinimumDeniedPorts { get; set; }
    public int? PrivateSlowWindowSeconds { get; set; }
    public int? PrivateBlockMinutes { get; set; }
    public List<string> Whitelist { get; set; } = [];
}

public sealed class ControlAlert
{
    public string Ip { get; set; } = "";
    public DateTimeOffset DetectedUtc { get; set; }
    public int DistinctPorts { get; set; }
    public int Attempts { get; set; }
    public int DeniedPorts { get; set; }
    public DateTimeOffset? FirstObservedUtc { get; set; }
    public DateTimeOffset? LastObservedUtc { get; set; }
    public int? PacketDropEvents { get; set; }
    public int? DeniedConnectionEvents { get; set; }
    public int? AllowedConnectionEvents { get; set; }
    public int Protocol { get; set; } = 6;
    public string DecisionReason { get; set; } = "";
}

public sealed class ControlBlock
{
    public string Ip { get; set; } = "";
    public Guid Id { get; set; }
    public DateTimeOffset CreatedUtc { get; set; }
    public DateTimeOffset ExpiresUtc { get; set; }
    public string ExpiresLabel => ExpiresUtc == DateTimeOffset.MaxValue
        ? LanguageManager.T("تا رفع دستی", "Until manually unblocked") : ExpiresUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm");
    public string Reason { get; set; } = "";
    public bool Pending { get; set; }
    public string StatusLabel => Pending ? LanguageManager.T("در انتظار پاک‌سازی", "Cleanup pending") : LanguageManager.T("فعال", "Active");
}

public sealed record ControlPolicyCapacity(string Name, int Sources, int Events, int Buckets, long Drops, string LastReason);
public sealed record ControlRdpAlert(string Ip, int Failures, DateTimeOffset FirstUtc, DateTimeOffset LastUtc);

public sealed class ControlLivePacket
{
    public DateTimeOffset Time { get; set; }
    public string Source { get; set; } = "";
    public int SourcePort { get; set; }
    public string Destination { get; set; } = "";
    public int DestinationPort { get; set; }
    public string Protocol { get; set; } = "";
    public string Flags { get; set; } = "";
    public string TimeLabel => Time.ToLocalTime().ToString("HH:mm:ss.fff");
}

public sealed class ControlSnapshot
{
    public string Health { get; set; } = "";
    public DateTimeOffset LastPollUtc { get; set; }
    public string LastError { get; set; } = "";
    public int? PacketCaptureInterfaces { get; set; }
    public int? PacketCaptureFailures { get; set; }
    public long? PacketCaptureParsed { get; set; }
    public long? PacketCaptureDropped { get; set; }
    public long? OutboundFlowRecords { get; set; }
    public long? KnownResponseEvents { get; set; }
    public long AllowedSourceEvents { get; set; }
    public long SpecialSourceEvents { get; set; }
    public long OutboundFlowDrops { get; set; }
    public long LiveCaptureOverwritten { get; set; }
    public List<ControlLivePacket> LivePackets { get; set; } = [];
    public List<ControlPolicyCapacity> PolicyCapacity { get; set; } = [];
    public ControlSettings Settings { get; set; } = new();
    public List<ControlBlock> Blocks { get; set; } = [];
    public List<ControlAlert> Alerts { get; set; } = [];
    public List<ControlAlert> PublicObservations { get; set; } = [];
    public List<ControlRdpAlert> RdpAlerts { get; set; } = [];
    public List<ControlRdpAlert> SqlAlerts { get; set; } = [];
    public List<ControlRdpAlert> FtpAlerts { get; set; } = [];
    public List<string> Events { get; set; } = [];
}

public sealed class ControlRequest
{
    public string Action { get; set; } = "status";
    public string? Ip { get; set; }
    public ControlSettings? Settings { get; set; }
}

public sealed class ControlResponse
{
    public bool Success { get; set; }
    public string Message { get; set; } = "";
    public ControlSnapshot? Snapshot { get; set; }
    public List<string> History { get; set; } = [];
}

internal static class ControlClient
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private static readonly string TrustedExecutable = Path.GetFullPath(Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
        "ScanBlocker", "service", "ScanBlocker.Service.exe"));

    public static async Task<ControlResponse> SendAsync(ControlRequest request)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(request.Action is "status" or "capture" or "history" ? 10 : 180));
        using var pipe = new NamedPipeClientStream(".", "ScanBlockerControl", PipeDirection.InOut,
            PipeOptions.Asynchronous, TokenImpersonationLevel.Impersonation);
        await pipe.ConnectAsync(timeout.Token);
        VerifyServer(pipe.SafePipeHandle);
        byte[] requestBytes = JsonSerializer.SerializeToUtf8Bytes(request, Json);
        byte[] header = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(header, requestBytes.Length);
        await pipe.WriteAsync(header, timeout.Token);
        await pipe.WriteAsync(requestBytes, timeout.Token);
        await pipe.FlushAsync(timeout.Token);
        await pipe.ReadExactlyAsync(header, timeout.Token);
        int length = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (length is < 1 or > 262144) throw new InvalidDataException("Invalid service response length.");
        byte[] response = new byte[length];
        await pipe.ReadExactlyAsync(response, timeout.Token);
        return JsonSerializer.Deserialize<ControlResponse>(response, Json)
            ?? throw new InvalidDataException("Empty service response.");
    }

    private static void VerifyServer(SafePipeHandle pipe)
    {
        if (!GetNamedPipeServerProcessId(pipe, out uint pid) || pid == 0)
            throw new IOException("The service identity could not be checked.");
        IntPtr process = OpenProcess(0x1000, false, pid);
        if (process == IntPtr.Zero) throw new IOException("The service process cannot be inspected.");
        try
        {
            var path = new StringBuilder(32768);
            uint length = (uint)path.Capacity;
            if (!QueryFullProcessImageName(process, 0, path, ref length) ||
                !string.Equals(Path.GetFullPath(path.ToString()), TrustedExecutable, StringComparison.OrdinalIgnoreCase))
                throw new IOException("The pipe is not owned by the installed ScanBlocker service.");
        }
        finally { CloseHandle(process); }
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint processId);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, uint processId);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryFullProcessImageName(IntPtr process, uint flags, StringBuilder path, ref uint length);
    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr handle);
}
