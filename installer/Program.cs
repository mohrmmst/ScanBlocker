using System.Diagnostics;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;

internal static class Program
{
    private const string ServiceName = "ScanBlockerDefender";
    private static readonly string InstallDir = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "ScanBlocker");
    private static readonly string DataDir = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ScanBlocker");

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int MessageBox(IntPtr window, string text, string title, uint flags);

    [STAThread]
    private static int Main(string[] args)
    {
        if (!OperatingSystem.IsWindows()) return 2;
        bool uninstall = args.Contains("--uninstall", StringComparer.OrdinalIgnoreCase);
        int answer = MessageBox(IntPtr.Zero,
            uninstall ? "Remove ScanBlocker service, application files and its managed firewall blocks? Settings and logs will be kept."
                : "Install ScanBlocker and start its Windows service? This enables Windows Filtering Platform security auditing.",
            uninstall ? "Uninstall ScanBlocker" : "Install ScanBlocker", 0x24);
        if (answer != 6) return 1;
        try
        {
            if (uninstall) Uninstall();
            else Install();
            MessageBox(IntPtr.Zero, uninstall ? "ScanBlocker was removed." :
                "ScanBlocker is installed. The ScanBlockerDefender service is running. Open ScanBlocker from the Start menu.",
                "ScanBlocker", 0x40);
            return 0;
        }
        catch (Exception ex)
        {
            MessageBox(IntPtr.Zero, ex.ToString(), "ScanBlocker setup failed", 0x10);
            return 2;
        }
    }

    [SupportedOSPlatform("windows")]
    private static void Install()
    {
        Directory.CreateDirectory(DataDir);
        string stage = Path.Combine(Path.GetTempPath(), "ScanBlocker-stage-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(stage);
        try
        {
            using Stream embedded = typeof(Program).Assembly.GetManifestResourceStream("ScanBlocker.Payload")
                ?? throw new InvalidDataException("Installer payload is missing.");
            using var zip = new ZipArchive(embedded);
            foreach (var entry in zip.Entries)
            {
                string full = Path.GetFullPath(Path.Combine(stage, entry.FullName));
                if (!full.StartsWith(stage + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidDataException("Invalid payload entry.");
                if (string.IsNullOrEmpty(entry.Name)) Directory.CreateDirectory(full);
                else
                {
                    Directory.CreateDirectory(Path.GetDirectoryName(full)!);
                    entry.ExtractToFile(full);
                }
            }
            string service = Path.Combine(stage, "service", "ScanBlocker.Service.exe");
            string panel = Path.Combine(stage, "panel", "ScanBlocker.exe");
            if (!File.Exists(service) || !File.Exists(panel)) throw new InvalidDataException("Payload is incomplete.");

            bool upgrading = ServiceExists();
            if (upgrading)
            {
                Run("sc.exe", "stop", ServiceName, allowedFailure: true);
                WaitForStop();
            }
            Directory.CreateDirectory(InstallDir);
            CopyDirectory(stage, InstallDir);
            string installedService = Path.Combine(InstallDir, "service", "ScanBlocker.Service.exe");
            if (upgrading)
                Run("sc.exe", "config", ServiceName, "binPath=", installedService,
                    "start=", "auto", "obj=", "LocalSystem", "DisplayName=", "ScanBlocker Defender");
            else
                Run("sc.exe", "create", ServiceName, "binPath=", installedService,
                    "start=", "auto", "obj=", "LocalSystem", "DisplayName=", "ScanBlocker Defender");
            Run("sc.exe", "description", ServiceName, "Detects aggressive inbound port scans and manages temporary firewall blocks.");
            Run("sc.exe", "failure", ServiceName, "reset=", "86400", "actions=", "restart/60000/restart/60000/restart/60000");
            Run("auditpol.exe", "/set", "/subcategory:Filtering Platform Connection", "/success:enable", "/failure:enable");
            Run("auditpol.exe", "/set", "/subcategory:Filtering Platform Packet Drop", "/success:enable", "/failure:enable");
            Run("sc.exe", "start", ServiceName);
            WaitForRunning();
            Run(Path.Combine(InstallDir, "panel", "ScanBlocker.exe"), "--register-startup");
            CreateShortcut();
        }
        finally { try { Directory.Delete(stage, true); } catch { } }
    }

    private static void Uninstall()
    {
        string panel = Path.Combine(InstallDir, "panel", "ScanBlocker.exe");
        if (File.Exists(panel)) Run(panel, "--remove-startup");
        if (ServiceExists())
        {
            Run("sc.exe", "stop", ServiceName, allowedFailure: true);
            WaitForStop();
        }
        RemoveOwnedRules();
        if (ServiceExists()) Run("sc.exe", "delete", ServiceName);
        string shortcut = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms),
            "ScanBlocker.lnk");
        if (File.Exists(shortcut)) File.Delete(shortcut);
        string desktopShortcut = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory), "ScanBlocker.lnk");
        if (File.Exists(desktopShortcut)) File.Delete(desktopShortcut);
        if (Directory.Exists(InstallDir)) Directory.Delete(InstallDir, true);
        // Operator settings and logs are preserved for later inspection or reinstall.
    }

    private static void WaitForStop()
    {
        for (int i = 0; i < 30; i++)
        {
            string status = Run("sc.exe", "query", ServiceName, allowedFailure: true);
            if (!status.Contains("RUNNING", StringComparison.OrdinalIgnoreCase) &&
                !status.Contains("STOP_PENDING", StringComparison.OrdinalIgnoreCase)) return;
            Thread.Sleep(1000);
        }
        throw new TimeoutException("The old service did not stop.");
    }

    private static void WaitForRunning()
    {
        for (int i = 0; i < 30; i++)
        {
            if (Run("sc.exe", "query", ServiceName).Contains("RUNNING", StringComparison.OrdinalIgnoreCase)) return;
            Thread.Sleep(1000);
        }
        throw new TimeoutException("ScanBlocker service did not enter the running state.");
    }

    private static void RemoveOwnedRules()
    {
        string state = Path.Combine(DataDir, "service-state.json");
        if (!File.Exists(state)) return;
        using var document = System.Text.Json.JsonDocument.Parse(File.ReadAllText(state));
        foreach (var property in document.RootElement.EnumerateObject())
        {
            string ip = property.Name;
            string id = property.Value.GetProperty("id").GetString() ?? "";
            if (!System.Net.IPAddress.TryParse(ip, out _) || !Guid.TryParse(id, out Guid guid))
                throw new InvalidDataException("Cannot verify a saved firewall block; uninstall stopped.");
            string rule = "ScanBlocker.Block." + guid.ToString("N");
            string script = "$ErrorActionPreference='Stop'; $r=Get-NetFirewallRule -Name '" + rule +
                "' -ErrorAction SilentlyContinue; if($r) { if($r.Group -ne 'Inbound Port Scan Defender' " +
                "-or $r.DisplayName -ne 'IPSD - " + ip +
                "') { throw 'Rule mismatch' }; Remove-NetFirewallRule -Name '" + rule + "' -ErrorAction Stop }";
            Run("powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand",
                Convert.ToBase64String(Encoding.Unicode.GetBytes(script)));
        }
        File.Delete(state);
    }

    private static bool ServiceExists() => Run("sc.exe", "query", ServiceName, allowedFailure: true)
        .Contains("SERVICE_NAME:", StringComparison.OrdinalIgnoreCase);

    private static string Run(string executable, params string[] args) => Run(executable, args, false);
    private static string Run(string executable, string a, string b, bool allowedFailure) =>
        Run(executable, [a, b], allowedFailure);
    private static string Run(string executable, string a, bool allowedFailure) =>
        Run(executable, [a], allowedFailure);
    private static string Run(string executable, string[] args, bool allowedFailure)
    {
        var psi = new ProcessStartInfo(executable)
        {
            UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardOutput = true, RedirectStandardError = true
        };
        foreach (string arg in args) psi.ArgumentList.Add(arg);
        using var process = Process.Start(psi) ?? throw new IOException(executable + " could not start.");
        string output = process.StandardOutput.ReadToEnd();
        string error = process.StandardError.ReadToEnd();
        if (!process.WaitForExit(30000))
        {
            process.Kill(entireProcessTree: true);
            throw new TimeoutException(executable + " timed out.");
        }
        if (process.ExitCode != 0 && !allowedFailure)
            throw new IOException(executable + " failed: " + output + " " + error);
        return output + error;
    }

    private static void CopyDirectory(string source, string target)
    {
        foreach (string directory in Directory.GetDirectories(source, "*", SearchOption.AllDirectories))
            Directory.CreateDirectory(Path.Combine(target, Path.GetRelativePath(source, directory)));
        foreach (string file in Directory.GetFiles(source, "*", SearchOption.AllDirectories))
        {
            string destination = Path.Combine(target, Path.GetRelativePath(source, file));
            File.Copy(file, destination, true);
        }
    }

    [SupportedOSPlatform("windows")]
    private static void CreateShortcut()
    {
        string shortcut = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms),
            "ScanBlocker.lnk");
        string panel = Path.Combine(InstallDir, "panel", "ScanBlocker.exe");
        Type shellType = Type.GetTypeFromProgID("WScript.Shell") ?? throw new IOException("Shell shortcuts are unavailable.");
        dynamic shell = Activator.CreateInstance(shellType)!;
        string desktop = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory), "ScanBlocker.lnk");
        foreach (string path in new[] { shortcut, desktop })
        {
            dynamic link = shell.CreateShortcut(path);
            link.TargetPath = panel;
            link.WorkingDirectory = Path.GetDirectoryName(panel);
            link.Description = "ScanBlocker Security Console";
            link.Save();
        }
    }
}
