#nullable enable

using System;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Threading;
using System.Threading.Tasks;

namespace ScanBlocker.Contracts.Transport
{
    /// <summary>Connects to a local Windows named pipe and requires caller-supplied server authentication.</summary>
    /// <remarks>
    /// This connector supplies no trust policy, listener, or retry. Identification permits
    /// the server to identify the caller; it does not authenticate the server to the caller.
    /// </remarks>
    public static class FirewallBlockRemovalNamedPipeConnector
    {
        /// <summary>Connects, awaits server authentication, then transfers exclusive stream ownership.</summary>
        /// <param name="pipeName">One to 128 ASCII letters, digits, dots, underscores, or hyphens.</param>
        /// <param name="timeoutMilliseconds">A positive finite timeout covering connection and authentication.</param>
        /// <param name="authenticateServerAsync">
        /// Required verifier of the trusted server. It must throw on failure, return a non-null
        /// task, and observe cancellation. It must not own, dispose, retain, or independently use
        /// the stream after returning. Only a server-supported authentication protocol may be
        /// exchanged here, never application removal frames. A no-op callback is not authentication.
        /// </param>
        /// <param name="cancellationToken">Cancels setup only; use RemoveAsync's token after handoff.</param>
        /// <returns>A client exclusively owning the connected, caller-authenticated stream.</returns>
        /// <remarks>
        /// Cancellation closes the pipe best effort. A noncooperative callback can outlive the
        /// deadline; this method awaits it rather than abandoning work that still uses the pipe.
        /// The cancellation registration is disposed before the final token check and construction,
        /// preventing a setup callback from closing a successfully transferred stream.
        /// Cancellation racing with the final handoff can lose to successful completion.
        /// </remarks>
        public static async Task<FirewallBlockRemovalClient> ConnectAsync(
            string pipeName,
            int timeoutMilliseconds,
            Func<NamedPipeClientStream, CancellationToken, Task> authenticateServerAsync,
            CancellationToken cancellationToken = default)
        {
            if (pipeName is null)
                throw new ArgumentNullException(nameof(pipeName));
            if (pipeName.Length == 0 || pipeName.Length > 128)
                throw new ArgumentException("Pipe name must contain 1 to 128 allowed ASCII characters.", nameof(pipeName));
            foreach (char character in pipeName)
            {
                bool allowed = (character >= 'A' && character <= 'Z') ||
                    (character >= 'a' && character <= 'z') ||
                    (character >= '0' && character <= '9') ||
                    character == '.' || character == '_' || character == '-';
                if (!allowed)
                    throw new ArgumentException("Pipe name contains a disallowed character.", nameof(pipeName));
            }
            if (timeoutMilliseconds <= 0)
                throw new ArgumentOutOfRangeException(nameof(timeoutMilliseconds), "Timeout must be positive and finite.");
            if (authenticateServerAsync is null)
                throw new ArgumentNullException(nameof(authenticateServerAsync));
            if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
                throw new PlatformNotSupportedException("This connector requires Windows and a local named pipe.");

            using (CancellationTokenSource linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
            {
                NamedPipeClientStream? pipe = null;
                try
                {
                    linked.CancelAfter(timeoutMilliseconds);
                    linked.Token.ThrowIfCancellationRequested();
                    pipe = new NamedPipeClientStream(
                        ".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous,
                        TokenImpersonationLevel.Identification);

                    using (CancellationTokenRegistration registration = linked.Token.Register(
                        state => DisposeIgnoringErrors((NamedPipeClientStream)state!), pipe))
                    {
                        linked.Token.ThrowIfCancellationRequested();
                        await pipe.ConnectAsync(timeoutMilliseconds, linked.Token).ConfigureAwait(false);
                        linked.Token.ThrowIfCancellationRequested();
                        Task authentication = authenticateServerAsync(pipe, linked.Token);
                        if (authentication is null)
                            throw new InvalidOperationException("The server authentication callback returned a null task.");
                        await authentication.ConfigureAwait(false);
                        linked.Token.ThrowIfCancellationRequested();
                    }

                    // Dispose above waits for an in-flight cancellation callback. No setup
                    // callback can close the pipe after this point, even if cancellation races.
                    linked.Token.ThrowIfCancellationRequested();
                    // The supplied client's constructor takes ownership only on success.
                    // Do not add potentially throwing work after this successful construction.
                    return new FirewallBlockRemovalClient(pipe);
                }
                catch (Exception exception)
                {
                    if (pipe != null)
                        DisposeIgnoringErrors(pipe);
                    if (cancellationToken.IsCancellationRequested)
                        throw new OperationCanceledException("Named-pipe setup was canceled.", exception, cancellationToken);
                    if (linked.IsCancellationRequested)
                        throw new TimeoutException("Named-pipe connection and server authentication exceeded the timeout.", exception);
                    throw;
                }
            }
        }

        private static void DisposeIgnoringErrors(NamedPipeClientStream pipe)
        {
            try
            {
                pipe.Dispose();
            }
            catch (Exception)
            {
                // Neither failure cleanup nor cancellation may replace the original error.
            }
        }
    }
}
