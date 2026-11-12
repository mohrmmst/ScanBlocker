#nullable enable
using System;
using System.Buffers.Binary;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

namespace ScanBlocker.Contracts.Transport
{
    /// <summary>Transfers bounded messages with a four-byte signed little-endian length prefix.</summary>
    /// <remarks>
    /// The caller must serialize entire write operations and permit only one reader per stream.
    /// Streams are never disposed or automatically flushed; flushing buffered streams is the caller's responsibility.
    /// No deadline or authentication is built in; supply a timeout cancellation token and authenticate separately.
    /// Discard the connection on framing errors, or cancellation or I/O failure after a frame begins.
    /// No resynchronization is attempted.
    /// </remarks>
    public static class LengthPrefixedMessageTransport
    {
        private const int HeaderSize = 4;

        /// <summary>Writes one nonempty length-prefixed message without flushing the stream.</summary>
        /// <param name="stream">A writable stream retained by the caller.</param>
        /// <param name="payload">Payload memory that must remain unchanged until this task completes.</param>
        /// <param name="cancellationToken">Cancellation token; use a timeout token for a deadline.</param>
        /// <exception cref="ArgumentNullException">The stream is null.</exception>
        /// <exception cref="ArgumentException">The stream is not writable or the payload length is invalid.</exception>
        /// <exception cref="OperationCanceledException">Cancellation was requested.</exception>
        /// <exception cref="IOException">An underlying write fails.</exception>
        public static async Task WriteAsync(
            Stream stream, ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default)
        {
            if (stream is null) throw new ArgumentNullException(nameof(stream));
            if (!stream.CanWrite) throw new ArgumentException("Stream must be writable.", nameof(stream));
            if (payload.Length < 1 || payload.Length > FirewallBlockRemovalJsonSerializer.MaximumPayloadBytes)
                throw new ArgumentException(
                    $"Payload size must be between 1 and {FirewallBlockRemovalJsonSerializer.MaximumPayloadBytes} bytes.",
                    nameof(payload));

            cancellationToken.ThrowIfCancellationRequested();
            byte[] header = new byte[HeaderSize];
            BinaryPrimitives.WriteInt32LittleEndian(header, payload.Length);
            await stream.WriteAsync(header.AsMemory(), cancellationToken).ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
            await stream.WriteAsync(payload, cancellationToken).ConfigureAwait(false);
        }

        /// <summary>Reads one message, or returns null on clean EOF before any header byte.</summary>
        /// <param name="stream">A readable stream retained by the caller.</param>
        /// <param name="cancellationToken">Cancellation token; use a timeout token for a deadline.</param>
        /// <returns>A nonempty payload, or null only at clean EOF between frames.</returns>
        /// <exception cref="ArgumentNullException">The stream is null.</exception>
        /// <exception cref="ArgumentException">The stream is not readable.</exception>
        /// <exception cref="EndOfStreamException">EOF interrupts a header or payload.</exception>
        /// <exception cref="InvalidDataException">The declared length is outside the permitted range.</exception>
        /// <exception cref="OperationCanceledException">Cancellation was requested.</exception>
        /// <exception cref="IOException">An underlying read fails.</exception>
        public static async Task<byte[]?> ReadAsync(
            Stream stream, CancellationToken cancellationToken = default)
        {
            if (stream is null) throw new ArgumentNullException(nameof(stream));
            if (!stream.CanRead) throw new ArgumentException("Stream must be readable.", nameof(stream));

            cancellationToken.ThrowIfCancellationRequested();
            byte[] header = new byte[HeaderSize];
            if (!await ReadExactlyAsync(stream, header.AsMemory(), true, cancellationToken).ConfigureAwait(false))
                return null;

            int length = BinaryPrimitives.ReadInt32LittleEndian(header);
            if (length < 1 || length > FirewallBlockRemovalJsonSerializer.MaximumPayloadBytes)
                throw new InvalidDataException(
                    $"Frame length must be between 1 and {FirewallBlockRemovalJsonSerializer.MaximumPayloadBytes} bytes.");

            byte[] payload = new byte[length];
            await ReadExactlyAsync(stream, payload.AsMemory(), false, cancellationToken).ConfigureAwait(false);
            return payload;
        }

        private static async Task<bool> ReadExactlyAsync(
            Stream stream, Memory<byte> buffer, bool allowCleanEof, CancellationToken cancellationToken)
        {
            int offset = 0;
            while (offset < buffer.Length)
            {
                cancellationToken.ThrowIfCancellationRequested();
                int count = await stream.ReadAsync(buffer.Slice(offset), cancellationToken).ConfigureAwait(false);
                if (count == 0)
                {
                    if (offset == 0 && allowCleanEof) return false;
                    throw new EndOfStreamException("The stream ended before the frame was complete.");
                }
                offset += count;
            }
            return true;
        }
    }
}
