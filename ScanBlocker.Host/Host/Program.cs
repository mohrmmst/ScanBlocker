#nullable enable
using System;
using System.IO;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using ScanBlocker.Contracts;
using ScanBlocker.Contracts.Transport;

namespace ScanBlocker.Host
{
    public static class Program
    {
        public const string DefaultPipeName = "ScanBlockerPipe";
        public const string AdministratorsSid = "S-1-5-32-544";
        public const string LocalSystemName = "NT AUTHORITY\\SYSTEM";

        public static async Task<int> Main(string[] args)
        {
            if (!OperatingSystem.IsWindows())
            {
                Console.Error.WriteLine("ScanBlocker.Host requires Windows.");
                return 2;
            }

            string pipeName = DefaultPipeName;
            for (int i = 0; i < args.Length - 1; i++)
            {
                if (string.Equals(args[i], "--pipe-name", StringComparison.OrdinalIgnoreCase))
                {
                    pipeName = args[i + 1];
                }
            }
            if (string.IsNullOrWhiteSpace(pipeName) || pipeName.Length > 200)
            {
                Console.Error.WriteLine("Invalid pipe name.");
                return 2;
            }

            using var cts = new CancellationTokenSource();
            Console.CancelKeyPress += (_, e) =>
            {
                e.Cancel = true;
                cts.Cancel();
            };
            Console.WriteLine("ScanBlocker.Host listening on pipe: " + pipeName);

            var service = new WindowsFirewallBlockRemovalService();
            try
            {
                await AcceptLoopAsync(pipeName, service, cts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                Console.WriteLine("Shutdown requested (Ctrl+C).");
            }
            return 0;
        }

        private static NamedPipeServerStream CreateSecureServer(string pipeName)
        {
            var security = new PipeSecurity();
            var admins = new SecurityIdentifier(AdministratorsSid);
            var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            // A deny rule for Everyone would also deny Administrators and SYSTEM.
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            security.AddAccessRule(new PipeAccessRule(
                admins, PipeAccessRights.ReadWrite, AccessControlType.Allow));
            security.AddAccessRule(new PipeAccessRule(
                system, PipeAccessRights.ReadWrite, AccessControlType.Allow));
            return NamedPipeServerStreamAcl.Create(
                pipeName,
                PipeDirection.InOut,
                NamedPipeServerStream.MaxAllowedServerInstances,
                PipeTransmissionMode.Byte,
                PipeOptions.Asynchronous,
                inBufferSize: 0,
                outBufferSize: 0,
                pipeSecurity: security);
        }

        private static async Task AcceptLoopAsync(
            string pipeName, WindowsFirewallBlockRemovalService service, CancellationToken ct)
        {
            while (!ct.IsCancellationRequested)
            {
                NamedPipeServerStream? server = null;
                try
                {
                    server = CreateSecureServer(pipeName);
                    Console.WriteLine("Waiting for a client connection.");
                    await server.WaitForConnectionAsync(ct).ConfigureAwait(false);
                    Console.WriteLine("Client connected. Handling one request.");
                    await HandleClientAsync(server, service, ct).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    throw;
                }
                catch (Exception ex)
                {
                    Console.Error.WriteLine("Connection-level error: " + ex.GetType().Name + " " + ex.Message);
                }
                finally
                {
                    server?.Dispose();
                }
                if (!ct.IsCancellationRequested)
                {
                    Console.WriteLine("Reconnect loop: listening again.");
                    await Task.Delay(TimeSpan.FromMilliseconds(200), ct).ConfigureAwait(false);
                }
            }
        }

        private static async Task HandleClientAsync(
            NamedPipeServerStream server, WindowsFirewallBlockRemovalService service, CancellationToken ct)
        {
            string clientDisplay;
            if (!IsClientAuthorized(server, out clientDisplay))
            {
                Console.WriteLine("Rejected unauthorized client: " + clientDisplay);
                return;
            }

            Console.WriteLine("Authorized client: " + clientDisplay);
            using var connection = new FirewallBlockRemovalServerConnection(server,
                async (request, token) =>
                {
                    // Expiration must be checked against trusted persisted state.
                    // This host does not own that state; the detector handles expiry.
                    if (request.Reason == BlockRemovalReason.Expired)
                    {
                        return FirewallBlockRemovalResult.Create(request.RequestId, request.BlockId,
                            ScanBlocker.Contracts.BlockRemovalOutcome.Rejected, DateTimeOffset.UtcNow,
                            "Expiration requests require verified persisted block state.");
                    }

                    RemovalResponseDto response = await service.RemoveBlockAsync(
                        request.BlockId.ToString("D"), token).ConfigureAwait(false);
                    ScanBlocker.Contracts.BlockRemovalOutcome outcome = response.Outcome switch
                    {
                        ScanBlocker.Host.BlockRemovalOutcome.Removed => ScanBlocker.Contracts.BlockRemovalOutcome.Removed,
                        ScanBlocker.Host.BlockRemovalOutcome.NotFound => ScanBlocker.Contracts.BlockRemovalOutcome.AlreadyAbsent,
                        ScanBlocker.Host.BlockRemovalOutcome.Failed => ScanBlocker.Contracts.BlockRemovalOutcome.Failed,
                        _ => ScanBlocker.Contracts.BlockRemovalOutcome.Indeterminate
                    };
                    Console.WriteLine("BlockId=" + request.BlockId + " Outcome=" + outcome);
                    return FirewallBlockRemovalResult.Create(request.RequestId, request.BlockId,
                        outcome, DateTimeOffset.UtcNow, response.Message);
                });
            await connection.RunAsync(ct).ConfigureAwait(false);
        }

        private static bool IsClientAuthorized(NamedPipeServerStream server, out string identityDisplay)
        {
            identityDisplay = "unknown";
            WindowsIdentity? client = null;
            Exception? failure = null;
            try
            {
                server.RunAsClient(() => { client = WindowsIdentity.GetCurrent(); });
            }
            catch (Exception ex)
            {
                failure = ex;
            }
            if (client is null)
            {
                identityDisplay = "impersonation-failed: " + (failure is null ? "no-identity" : failure.GetType().Name);
                return false;
            }
            using (client)
            {
                identityDisplay = client.Name ?? "unnamed";
                if (string.Equals(identityDisplay, LocalSystemName, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
                var groups = client.Groups;
                if (groups is null)
                {
                    return false;
                }

                foreach (IdentityReference group in groups)
                {
                    if (string.Equals(group.Value, AdministratorsSid, StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }
                }
                return false;
            }
        }
    }
}

