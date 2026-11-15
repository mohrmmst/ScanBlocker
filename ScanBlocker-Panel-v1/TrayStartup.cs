using System.Diagnostics;
using System.IO;
using System.Text;

namespace ScanBlocker;

internal static class TrayStartup
{
    public static int Configure(bool remove)
    {
        // Only the installed, protected executable may register an elevated logon task.
        string expected = Path.GetFullPath(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            "ScanBlocker", "panel", "ScanBlocker.exe"));
        if (!string.Equals(Path.GetFullPath(Environment.ProcessPath ?? ""), expected, StringComparison.OrdinalIgnoreCase)) return 2;
        string script = remove
            ? "$ErrorActionPreference='Stop'; $t=Get-ScheduledTask -TaskName 'ScanBlockerTray' -ErrorAction SilentlyContinue; if($t){Unregister-ScheduledTask -TaskName 'ScanBlockerTray' -Confirm:$false}"
            : "$ErrorActionPreference='Stop'; $exe=Join-Path $env:ProgramFiles 'ScanBlocker\\panel\\ScanBlocker.exe'; " +
              "if(-not (Test-Path -LiteralPath $exe)){throw 'Installed panel not found'}; " +
              "$action=New-ScheduledTaskAction -Execute $exe -Argument '--tray'; " +
              "$trigger=New-ScheduledTaskTrigger -AtLogOn; " +
              "$principal=New-ScheduledTaskPrincipal -GroupId 'S-1-5-32-544' -RunLevel Highest; " +
              "$settings=New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero); " +
              "Register-ScheduledTask -TaskName 'ScanBlockerTray' -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null; " +
              "Start-ScheduledTask -TaskName 'ScanBlockerTray' -ErrorAction SilentlyContinue";
        try
        {
            var start = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe"))
            { UseShellExecute = false, CreateNoWindow = true };
            start.ArgumentList.Add("-NoProfile"); start.ArgumentList.Add("-NonInteractive"); start.ArgumentList.Add("-EncodedCommand");
            start.ArgumentList.Add(Convert.ToBase64String(Encoding.Unicode.GetBytes(script)));
            using var process = Process.Start(start);
            if (process is null) return 3;
            if (!process.WaitForExit(30000)) { process.Kill(true); return 4; }
            return process.ExitCode;
        }
        catch (Exception) { return 5; }
    }
}
