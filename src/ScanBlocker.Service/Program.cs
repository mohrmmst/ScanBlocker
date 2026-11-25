using System.Runtime.InteropServices;

namespace ScanBlocker.Service;

internal static class Program
{
    private const string ServiceName = "ScanBlockerDefender";
    private const uint StartPending = 2, Running = 4, StopPending = 3, Stopped = 1;
    private const uint StopControl = 1, ShutdownControl = 5;
    private static readonly CancellationTokenSource Shutdown = new();
    private static readonly ServiceMainDelegate MainCallback = ServiceMain;
    private static readonly ServiceControlDelegate ControlCallback = HandleControl;
    private static IntPtr _handle;
    private static uint _checkpoint;

    public static int Main(string[] args)
    {
        if (!OperatingSystem.IsWindows()) return 2;
        if (args.Contains("--cleanup-uninstall", StringComparer.OrdinalIgnoreCase))
        {
            try { DefenderService.CleanupForUninstallAsync().GetAwaiter().GetResult(); return 0; }
            catch (Exception ex) { DefenderService.Log("Uninstall cleanup failed: " + ex); return 1; }
        }
        if (args.Contains("--console", StringComparer.OrdinalIgnoreCase))
        {
            Console.CancelKeyPress += (_, e) => { e.Cancel = true; Shutdown.Cancel(); };
            new DefenderService().RunAsync(Shutdown.Token).GetAwaiter().GetResult();
            return 0;
        }

        var table = new[]
        {
            new ServiceTableEntry { Name = ServiceName, Callback = MainCallback },
            new ServiceTableEntry()
        };
        return StartServiceCtrlDispatcher(table) ? 0 : Marshal.GetLastWin32Error();
    }

    private static void ServiceMain(uint count, IntPtr args)
    {
        _handle = RegisterServiceCtrlHandler(ServiceName, ControlCallback);
        if (_handle == IntPtr.Zero) return;
        Report(StartPending, 0);
        uint exitCode = 0;
        try
        {
            var service = new DefenderService();
            Report(Running, 0);
            service.RunAsync(Shutdown.Token).GetAwaiter().GetResult();
            if (!Shutdown.IsCancellationRequested) exitCode = 1067;
        }
        catch (OperationCanceledException) when (Shutdown.IsCancellationRequested) { }
        catch (Exception ex)
        {
            exitCode = 1067;
            DefenderService.Log("Service stopped after error: " + ex);
        }
        finally
        {
            // A fatal worker failure is not a successful service stop. Let SCM
            // apply its configured recovery actions, including repeated failures.
            if (exitCode != 0) Environment.Exit((int)exitCode);
            Report(Stopped, 0);
        }
    }

    private static void HandleControl(uint control)
    {
        if (control is StopControl or ShutdownControl)
        {
            Report(StopPending, 0);
            Shutdown.Cancel();
        }
    }

    private static void Report(uint state, uint exitCode)
    {
        if (_handle == IntPtr.Zero) return;
        var status = new ServiceStatus
        {
            ServiceType = 0x10,
            CurrentState = state,
            ControlsAccepted = state == Running ? StopControl | ShutdownControl : 0,
            Win32ExitCode = exitCode,
            WaitHint = state is StartPending or StopPending ? 15000u : 0,
            CheckPoint = state is StartPending or StopPending ? ++_checkpoint : 0
        };
        SetServiceStatus(_handle, ref status);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceTableEntry
    {
        [MarshalAs(UnmanagedType.LPWStr)] public string? Name;
        public ServiceMainDelegate? Callback;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatus
    {
        public uint ServiceType, CurrentState, ControlsAccepted, Win32ExitCode;
        public uint ServiceSpecificExitCode, CheckPoint, WaitHint;
    }

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate void ServiceMainDelegate(uint count, IntPtr args);
    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate void ServiceControlDelegate(uint control);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool StartServiceCtrlDispatcher([In] ServiceTableEntry[] table);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr RegisterServiceCtrlHandler(string name, ServiceControlDelegate handler);
    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetServiceStatus(IntPtr handle, ref ServiceStatus status);
}
