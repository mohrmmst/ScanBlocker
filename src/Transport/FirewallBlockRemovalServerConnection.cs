#nullable enable

using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using ScanBlocker.Contracts;

namespace ScanBlocker.Contracts.Transport
{
    /// <summary>
    /// Processes length-prefixed firewall-block-removal requests sequentially on one
    /// exclusively owned, already authenticated and authorized duplex stream.
    /// </summary>
    /// <remarks>
    /// This class provides no listener, authentication, authorization, firewall execution,
    /// retry, or deduplication. Every accepted run permanently disposes the connection on
    /// exit, including clean EOF. Cleanup suppresses stream-disposal exceptions so that
    /// they cannot mask processing failures. Cancellation does not roll back the handler.
    /// </remarks>
    public sealed class FirewallBlockRemovalServerConnection : IDisposable
    {
        private const int MaximumPayloadLength = 32768;
        private readonly Stream _stream;
        private readonly Func<FirewallBlockRemovalRequest, CancellationToken,
            Task<FirewallBlockRemovalResult>> _handler;
        private int _runStarted;
        private int _disposed;

        /// <summary>
        /// Creates a connection and takes exclusive ownership of the supplied stream
        /// after successful validation.
        /// </summary>
        /// <param name="stream">
        /// An already authenticated and authorized readable, writable stream. The caller
        /// must not use or dispose it independently after ownership transfers.
        /// </param>
        /// <param name="handler">
        /// The authorized operation handler, called sequentially with the run token.
        /// It must return a non-null task yielding a non-null, correlated result.
        /// </param>
        /// <exception cref="ArgumentNullException">An argument is null.</exception>
        /// <exception cref="ArgumentException">The stream is not readable and writable.</exception>
        /// <remarks>
        /// If construction fails, the caller retains ownership of the stream. Capability
        /// checks do not authenticate or authorize the peer.
        /// </remarks>
        public FirewallBlockRemovalServerConnection(
            Stream stream,
            Func<FirewallBlockRemovalRequest, CancellationToken,
                Task<FirewallBlockRemovalResult>> handler)
        {
            if (stream is null)
                throw new ArgumentNullException(nameof(stream));
            if (handler is null)
                throw new ArgumentNullException(nameof(handler));
            if (!stream.CanRead || !stream.CanWrite)
                throw new ArgumentException("The stream must be readable and writable.", nameof(stream));

            _stream = stream;
            _handler = handler;
        }

        /// <summary>
        /// Runs the sequential request loop once. Clean EOF completes successfully;
        /// every accepted run disposes this connection on exit.
        /// </summary>
        /// <param name="cancellationToken">
        /// Cancels transport work and is passed to the handler. Cancellation also closes
        /// the stream to interrupt I/O that ignores its token. Handler cancellation is
        /// cooperative; handler side effects are not rolled back.
        /// </param>
        /// <returns>A task representing the complete lifetime of this run.</returns>
        /// <exception cref="ObjectDisposedException">The connection has been disposed.</exception>
        /// <exception cref="InvalidOperationException">
        /// A run has already started, or the handler returns a null task or result.
        /// </exception>
        /// <exception cref="InvalidDataException">
        /// A payload exceeds the limit, request identifiers are empty, or result
        /// identifiers do not match the snapshotted request identifiers.
        /// </exception>
        /// <exception cref="OperationCanceledException">The run is canceled.</exception>
        /// <remarks>
        /// Decode, handler, serialization, and transport failures propagate without a
        /// fabricated response or retry. Cancellation-related I/O or disposal failures
        /// are wrapped in OperationCanceledException with the original inner exception.
        /// Duplicate frames can execute the handler again. A missing response does not
        /// prove the operation did not execute. Caller-defined deadlines are required.
        /// </remarks>
        public async Task RunAsync(CancellationToken cancellationToken = default)
        {
            ThrowIfDisposed();
            if (Interlocked.CompareExchange(ref _runStarted, 1, 0) != 0)
                throw new InvalidOperationException("This connection can only be run once.");

            try
            {
                // Register can invoke synchronously if cancellation already occurred.
                // The post-registration check also covers concurrent external disposal.
                using (cancellationToken.Register(
                    state => ((FirewallBlockRemovalServerConnection)state!).Dispose(), this))
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    ThrowIfDisposed();

                    while (true)
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                        byte[]? payload = await LengthPrefixedMessageTransport
                            .ReadAsync(_stream, cancellationToken).ConfigureAwait(false);
                        cancellationToken.ThrowIfCancellationRequested();
                        if (payload is null)
                            return;
                        if (payload.Length > MaximumPayloadLength)
                            throw new InvalidDataException("Request payload exceeds the protocol limit.");

                        FirewallBlockRemovalRequest request =
                            FirewallBlockRemovalJsonSerializer.DeserializeRequest(payload);
                        if (request is null)
                            throw new InvalidDataException("The request must not be null.");

                        var requestDto = FirewallBlockRemovalRequestDto.FromContract(request);
                        // Snapshot before invoking user code; do not read mutable request
                        // identifiers again when correlating the result.
                        Guid requestId = requestDto.RequestId;
                        Guid blockId = requestDto.BlockId;
                        if (requestId == Guid.Empty || blockId == Guid.Empty)
                            throw new InvalidDataException("Request identifiers must not be empty.");

                        cancellationToken.ThrowIfCancellationRequested();
                        Task<FirewallBlockRemovalResult> pending = _handler(request, cancellationToken);
                        if (pending is null)
                            throw new InvalidOperationException("The handler returned a null task.");

                        FirewallBlockRemovalResult result = await pending.ConfigureAwait(false);
                        cancellationToken.ThrowIfCancellationRequested();
                        if (result is null)
                            throw new InvalidOperationException("The handler returned a null result.");

                        var resultDto = FirewallBlockRemovalResultDto.FromContract(result);
                        if (resultDto.RequestId != requestId || resultDto.BlockId != blockId)
                            throw new InvalidDataException("Result identifiers do not match the request.");

                        byte[] response = FirewallBlockRemovalJsonSerializer.SerializeResult(result);
                        if (response is null)
                            throw new InvalidDataException("The serialized result must not be null.");
                        if (response.Length > MaximumPayloadLength)
                            throw new InvalidDataException("Result payload exceeds the protocol limit.");

                        cancellationToken.ThrowIfCancellationRequested();
                        await LengthPrefixedMessageTransport
                            .WriteAsync(_stream, response, cancellationToken).ConfigureAwait(false);
                        cancellationToken.ThrowIfCancellationRequested();
                        // The transport deliberately does not flush automatically.
                        await _stream.FlushAsync(cancellationToken).ConfigureAwait(false);
                        cancellationToken.ThrowIfCancellationRequested();
                    }
                }
            }
            catch (Exception exception) when (
                cancellationToken.IsCancellationRequested &&
                (exception is IOException || exception is ObjectDisposedException))
            {
                throw new OperationCanceledException(
                    "Connection I/O was interrupted while cancellation was requested.",
                    exception, cancellationToken);
            }
            finally
            {
                Dispose();
            }
        }

        /// <summary>
        /// Permanently marks the connection disposed and makes one best-effort attempt
        /// to close its owned stream. Safe to call concurrently and repeatedly.
        /// </summary>
        /// <remarks>
        /// Stream-disposal exceptions are intentionally suppressed, including on explicit
        /// disposal, so cleanup cannot mask the original failure or escape a cancellation
        /// callback. Disposal does not wait for or roll back the handler. A broken stream
        /// implementation that throws on disposal may fail to release its own resources.
        /// </remarks>
        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
                return;

            try
            {
                _stream.Dispose();
            }
            catch (Exception)
            {
                // Best-effort cleanup: preserve the processing exception, if any.
            }
        }

        private void ThrowIfDisposed()
        {
            if (Volatile.Read(ref _disposed) != 0)
                throw new ObjectDisposedException(nameof(FirewallBlockRemovalServerConnection));
        }
    }
}
