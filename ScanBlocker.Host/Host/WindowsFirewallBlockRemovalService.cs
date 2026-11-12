#nullable enable
using System;
using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace ScanBlocker.Host
{
    /// <summary>
    /// Removes the Windows Firewall block rule for a validated BlockId by invoking
    /// powershell.exe with ProcessStartInfo.ArgumentList. The rule name is derived
    /// exclusively from a parsed Guid in "N" format, so the script string contains
    /// only characters from [0-9a-f] plus a constant prefix; no untrusted input is
    /// ever interpolated into a command string and no shell interpreter is used,
    /// because every argument is passed as a separate argv element.
    /// </summary>
    public sealed class WindowsFirewallBlockRemovalService
    {
        public const string RulePrefix = "ScanBlocker.Block.";

        public static string RuleNameFor(Guid blockId)
        {
            return RulePrefix + blockId.ToString("N", CultureInfo.InvariantCulture);
        }

        public static bool TryParseBlockId(string? candidate, out Guid blockId)
        {
            blockId = Guid.Empty;
            return Guid.TryParse(candidate, out blockId);
        }

        public async Task<RemovalResponseDto> RemoveBlockAsync(string blockIdText, CancellationToken ct)
        {
            var response = new RemovalResponseDto { BlockId = blockIdText };
            if (!TryParseBlockId(blockIdText, out Guid blockId))
            {

        response.Success = false;
                response.Status = "InvalidRequest";
                response.Outcome = BlockRemovalOutcome.Failed;
                response.Reason = "InvalidBlockId";
                response.Message = "BlockId must be a valid GUID.";
                return response;
            }

            response.BlockId = blockId.ToString("D", CultureInfo.InvariantCulture);
            string ruleName = RuleNameFor(blockId);

            // The embedded name can only contain [0-9a-f]; it is never raw user input.
            string script =
                "$ErrorActionPreference = 'Stop'; " +
                "$rule = Get-NetFirewallRule -Name '" + ruleName + "' -ErrorAction SilentlyContinue; " +
                "if ($null -eq $rule) { Write-Output 'NOTFOUND' } " +
                "elseif ($rule.Group -ne 'Inbound Port Scan Defender' -or $rule.Direction -ne 'Inbound' -or $rule.Action -ne 'Block') " +
                "{ throw 'Rule ownership or policy mismatch.' } " +
                "else { Remove-NetFirewallRule -Name '" + ruleName + "' -ErrorAction Stop; " +
                "if (Get-NetFirewallRule -Name '" + ruleName + "' -ErrorAction SilentlyContinue) " +
                "{ throw 'Rule still exists after removal.' }; Write-Output 'REMOVED' }";

            var psi = new ProcessStartInfo
            {
                FileName = "powershell.exe",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8
            };
            psi.ArgumentList.Add("-NoProfile");
            psi.ArgumentList.Add("-NonInteractive");
            psi.ArgumentList.Add("-NoLogo");
            psi.ArgumentList.Add("-ExecutionPolicy");
            psi.ArgumentList.Add("Bypass");
            psi.ArgumentList.Add("-Command");
            psi.ArgumentList.Add(script);

            using var process = new Process { StartInfo = psi };
            try
            {
                if (!process.Start())
                {
                    throw new InvalidOperationException("powershell.exe could not be started.");
                }
            }
            catch (OperationCanceledException) { throw; }
            catch (Exception ex)
            {

        response.Success = false;
                response.Status = "Error";
                response.Outcome = BlockRemovalOutcome.Indeterminate;
                response.Reason = "PowerShellStartFailed";
                response.Message = "Failed to start powershell.exe: " + ex.GetType().Name;
                return response;
            }

            Task<string> stdoutTask = process.StandardOutput.ReadToEndAsync(ct);
            Task<string> stderrTask = process.StandardError.ReadToEndAsync(ct);

            try
            {
                await process.WaitForExitAsync(ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                try { process.Kill(entireProcessTree: true); } catch { /* best effort */ }
                throw;
            }

            string stdout = (await stdoutTask.ConfigureAwait(false)).Trim();
            string stderr = (await stderrTask.ConfigureAwait(false)).Trim();

            if (process.ExitCode == 0 && stdout.EndsWith("NOTFOUND", StringComparison.Ordinal))
            {
                response.Success = true;
                response.Status = "Ok";
                response.Outcome = BlockRemovalOutcome.NotFound;
                response.Reason = "NotFound";
                response.Message = "No rule named " + ruleName + " exists; nothing to remove.";
                return response;
            }
            if (stdout.EndsWith("REMOVED", StringComparison.Ordinal) && process.ExitCode == 0)
            {
                response.Success = true;
                response.Status = "Ok";
                response.Outcome = BlockRemovalOutcome.Removed;
                response.Reason = "Removed";
                response.Message = "Firewall rule " + ruleName + " removed.";
                return response;
            }


        response.Success = false;
            response.Status = "Error";
            response.Outcome = process.ExitCode == 0
                ? BlockRemovalOutcome.Indeterminate
                : BlockRemovalOutcome.Failed;
            response.Reason = "PowerShellFailed";
            response.Message = "ExitCode=" + process.ExitCode.ToString(CultureInfo.InvariantCulture) +
                (stderr.Trim().Length == 0 ? string.Empty : " Detail=" + Truncate(stderr.Trim(), 400));
            return response;
        }

        private static string Truncate(string value, int maxLength)
        {
            return value.Length <= maxLength ? value : value.Substring(0, maxLength);
        }
    }
}


