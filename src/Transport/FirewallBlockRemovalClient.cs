#nullable enable
using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using ScanBlocker.Contracts;

namespace ScanBlocker.Contracts.Transport
{
    /// <summary>Performs serialized firewall block removal exchanges over an owned duplex stream.</summary>
    /// <remarks>
    /// The stream must already be connected and authenticated and must not be used elsewhere.
    /// There is no connection establishment, authentication, built-in timeout, or automatic retry.
    /// A failure after entering the I/O phase permanently disposes this client and its stream.
    /// Cancellation during that phase closes the stream, but a custom stream may not unblock on disposal.
    /// A failed or canceled exchange may already have changed server state.
    /// </remarks>
    public sealed class FirewallBlockRemovalClient : IDisposable
    {
        private readonly Stream _stream;
        private readonly SemaphoreSlim _exchangeGate = new SemaphoreSlim(1, 1);
        private int _disposed;

        /// <summary>Creates a client taking exclusive ownership of an existing authenticated duplex stream.</summary>
        /// <param name="stream">An already connected, authenticated, readable and writable stream.</param>
        /// <exception cref="ArgumentNullException">The stream is null.</exception>
        /// <exception cref="ArgumentException">The stream is not readable and writable.</exception>
        /// <remarks>
        /// Ownership transfers only when construction succeeds. Authentication is a caller precondition,
        /// not something this constructor verifies. Do not subsequently use or dispose the stream directly.
        /// </remarks>
        public FirewallBlockRemovalClient(Stream stream)
        {
            if (stream is null) throw new ArgumentNullException(nameof(stream));
            if (!stream.CanRead || !stream.CanWrite)
                throw new ArgumentException("Stream must be readable and writable.", nameof(stream));
            _stream = stream;
        }

        /// <summary>Sends one removal request and returns its correlated response.</summary>
        /// <param name="request">The request; do not mutate it while this operation is pending.</param>
        /// <param name="cancellationToken">Cancellation for both the queue wait and the entire exchange.</param>
        /// <returns>The decoded result whose request and block identifiers match the request snapshot.</returns>
        /// <exception cref="ArgumentNullException">The request is null.</exception>
        /// <exception cref="ArgumentException">A request identifier is empty or serialization rejects the request.</exception>
        /// <exception cref="ObjectDisposedException">The client has been disposed or an exchange has poisoned it.</exception>
        /// <exception cref="OperationCanceledException">Cancellation was requested.</exception>
        /// <exception cref="EndOfStreamException">The peer closes before returning a complete response.</exception>
        /// <exception cref="InvalidDataException">Response identifiers do not match, or framing is invalid.</exception>
        /// <exception cref="IOException">An underlying I/O operation fails.</exception>
        /// <remarks>
        /// Serialization and DTO conversion exceptions are propagated. Local failures and cancellation
        /// observed before entering the I/O phase leave the connection usable. At the I/O boundary,
        /// cancellation is registered to close the stream; from that point all failures are fatal,
        /// even if no bytes were actually written. The entire write, flush, read and correlation check
        /// is serialized. Use a caller-owned linked cancellation source with CancelAfter for a deadline.
        /// There are no retries: once sending starts, failure does not prove the server did nothing.
        /// </remarks>
        public async Task<FirewallBlockRemovalResult> RemoveAsync(
            FirewallBlockRemovalRequest request, CancellationToken cancellationToken = default)
        {
            ThrowIfDisposed();
            if (request is null) throw new ArgumentNullException(nameof(request));

            // A canceled queue wait neither owns the gate nor touches the stream.
            await _exchangeGate.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                ThrowIfDisposed();
                cancellationToken.ThrowIfCancellationRequested();

                // All local validation happens before the fatal I/O phase.
                var requestDto = FirewallBlockRemovalRequestDto.FromContract(request);
                Guid expectedRequestId = requestDto.RequestId;
                Guid expectedBlockId = requestDto.BlockId;
                if (expectedRequestId == Guid.Empty || expectedBlockId == Guid.Empty)
                    throw new ArgumentException("RequestId and BlockId must be nonempty.", nameof(request));
                byte[] payload = FirewallBlockRemovalJsonSerializer.SerializeRequest(request);

                ThrowIfDisposed();
                cancellationToken.ThrowIfCancellationRequested();

                // Conservative I/O boundary. Registration also handles cancellation racing
                // with the preceding check by immediately closing the stream.
                try
                {
                    using (CancellationTokenRegistration registration = cancellationToken.Register(
                        state => ((FirewallBlockRemovalClient)state!).CloseIgnoringErrors(), this))
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                        ThrowIfDisposed();
                        await LengthPrefixedMessageTransport.WriteAsync(
                            _stream, payload, cancellationToken).ConfigureAwait(false);
                        cancellationToken.ThrowIfCancellationRequested();
                        await _stream.FlushAsync(cancellationToken).ConfigureAwait(false);
                        cancellationToken.ThrowIfCancellationRequested();
                        byte[]? response = await LengthPrefixedMessageTransport.ReadAsync(
                            _stream, cancellationToken).ConfigureAwait(false);
                        cancellationToken.ThrowIfCancellationRequested();
                        if (response is null)
                            throw new EndOfStreamException("The peer closed before returning a removal response.");

                        FirewallBlockRemovalResult result =
                            FirewallBlockRemovalJsonSerializer.DeserializeResult(response);
                        var resultDto = FirewallBlockRemovalResultDto.FromContract(result);
                        if (resultDto.RequestId != expectedRequestId || resultDto.BlockId != expectedBlockId)
                            throw new InvalidDataException("Removal response identifiers do not match the request.");

                        ThrowIfDisposed();
                        cancellationToken.ThrowIfCancellationRequested();
                        return result;
                    }
                }
                catch (Exception exception)
                {
                    // Closing must not replace the exchange's original failure.
                    CloseIgnoringErrors();
                    if (cancellationToken.IsCancellationRequested &&
                        !(exception is OperationCanceledException))
                    {
                        throw new OperationCanceledException(
                            "The removal exchange was canceled; its connection is closed.",
                            exception, cancellationToken);
                    }
                    throw;
                }
            }
            finally
            {
                // Dispose intentionally does not dispose this semaphore: waiters and
                // an active operation may still need to acquire or release it.
                _exchangeGate.Release();
            }
        }

        /// <summary>Permanently marks this client disposed and disposes its owned stream once.</summary>
        /// <remarks>
        /// Thread-safe and idempotent. Future operations fail; an active exchange is interrupted
        /// only to the extent supported by the stream. Custom streams may ignore disposal or block
        /// inside it. Waiting callers are not forcibly awakened; they observe disposal when admitted
        /// or their own cancellation while queued. A stream disposal exception propagates from the
        /// first explicit call, but the client remains disposed. Internal error cleanup suppresses
        /// disposal exceptions. The semaphore is deliberately retained to avoid release races.
        /// </remarks>
        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
                _stream.Dispose();
        }

        private void ThrowIfDisposed()
        {
            if (Volatile.Read(ref _disposed) != 0)
                throw new ObjectDisposedException(nameof(FirewallBlockRemovalClient));
        }

        private void CloseIgnoringErrors()
        {
            try
            {
                Dispose();
            }
            catch (Exception)
            {
                // Cancellation callbacks and failure cleanup must not mask the original error.
            }
        }
    }
}
