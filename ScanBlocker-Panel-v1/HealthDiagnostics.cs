using System.Diagnostics;
using System.Text;

namespace ScanBlocker;

internal static class HealthDiagnostics
{
    public static async Task<string> ReadAsync()
    {
        const string script = """
            $ErrorActionPreference='Stop'
            foreach($name in @('ScanBlockerDefender','MpsSvc','EventLog')) {
              try { $s=Get-Service -Name $name -ErrorAction Stop; Write-Output ($name+': '+$s.Status) }
              catch { Write-Output ($name+': check failed: '+$_.Exception.Message) }
            }
            try { $l=Get-WinEvent -ListLog Security -ErrorAction Stop; Write-Output ('Security log enabled: '+$l.IsEnabled) }
            catch { Write-Output ('Security log check failed: '+$_.Exception.Message) }
            foreach($id in @('{0CCE9225-69AE-11D9-BED3-505054503030}','{0CCE9226-69AE-11D9-BED3-505054503030}')) {
              Write-Output ('Audit '+$id+':'); & auditpol.exe /get ('/subcategory:'+$id)
              if($LASTEXITCODE -ne 0) { Write-Output ('Audit query failed: '+$LASTEXITCODE) }
            }
            """;
        var start = new ProcessStartInfo("powershell.exe") { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
        start.ArgumentList.Add("-NoProfile"); start.ArgumentList.Add("-NonInteractive"); start.ArgumentList.Add("-EncodedCommand");
        start.ArgumentList.Add(Convert.ToBase64String(Encoding.Unicode.GetBytes(script)));
        using var process = Process.Start(start) ?? throw new InvalidOperationException("PowerShell could not start.");
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var stdout = process.StandardOutput.ReadToEndAsync(timeout.Token);
        var stderr = process.StandardError.ReadToEndAsync(timeout.Token);
        try { await process.WaitForExitAsync(timeout.Token); }
        catch (OperationCanceledException) { try { process.Kill(true); } catch { } throw new TimeoutException("Health check timed out."); }
        string output = await stdout, error = await stderr;
        if (process.ExitCode != 0) throw new InvalidOperationException(error);
        return output.Trim();
    }
}
