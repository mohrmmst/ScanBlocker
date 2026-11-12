#nullable enable
using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using ScanBlocker.Contracts.Transport;
using Xunit;

namespace ScanBlocker.Tests
{
    /// <summary>
    /// Complete robust unit tests for <see cref="LengthPrefixedMessageTransport"/> framing behavior.
    /// Framing specification: 4-byte little-endian signed 32-bit length prefix, valid payload length 1..32768.
    /// </summary>
    public sealed class LengthPrefixedMessageTransportTests
    {
        private const int MaximumPayloadBytes = 32768;

        // ---------------------------------------------------------------------
        // ProbeStream Implementation
        // ---------------------------------------------------------------------

        /// <summary>
        /// Deterministic stream probe wrapping dynamic MemoryStream behavior.
        /// Overrides ValueTask ReadAsync/WriteAsync and Stream legacy methods.
        /// Supports fragmented chunked reads, synchronous and asynchronous callback-driven
        /// cancellation, and per-call-index injected exception factories.
        /// </summary>
        public sealed class ProbeStream : Stream
        {
            private readonly MemoryStream _underlying;
            private readonly bool _canRead;
            private readonly bool _canWrite;
            private readonly int? _maxReadChunkSize;
            private readonly Func<int, CancellationToken, Exception?>? _readExceptionFactory;
            private readonly Func<int, CancellationToken, Exception?>? _writeExceptionFactory;
            private readonly Action<int, CancellationToken>? _onReadStarted;
            private readonly Action<int, CancellationToken>? _onWriteStarted;
            private readonly Action<int, CancellationToken>? _onWriteCompleted;
            private bool _disposed;

            public ProbeStream(
                byte[]? initialData = null,
                bool canRead = true,
                bool canWrite = true,
                int? maxReadChunkSize = null,
                Func<int, CancellationToken, Exception?>? readExceptionFactory = null,
                Func<int, CancellationToken, Exception?>? writeExceptionFactory = null,
                Action<int, CancellationToken>? onReadStarted = null,
                Action<int, CancellationToken>? onWriteStarted = null,
                Action<int, CancellationToken>? onWriteCompleted = null)
            {
                _underlying = initialData != null ? new MemoryStream(initialData, true) : new MemoryStream();
                _canRead = canRead;
                _canWrite = canWrite;
                _maxReadChunkSize = maxReadChunkSize;
                _readExceptionFactory = readExceptionFactory;
                _writeExceptionFactory = writeExceptionFactory;
                _onReadStarted = onReadStarted;
                _onWriteStarted = onWriteStarted;
                _onWriteCompleted = onWriteCompleted;
            }

            public int ReadCount { get; private set; }
            public int WriteCount { get; private set; }
            public int FlushCount { get; private set; }
            public int DisposeCount { get; private set; }

            public override bool CanRead => !_disposed && _canRead;
            public override bool CanSeek => false;
            public override bool CanWrite => !_disposed && _canWrite;
            public override long Length => _underlying.Length;

            public override long Position
            {
                get => _underlying.Position;
                set => throw new NotSupportedException();
            }

            public bool Disposed => _disposed;

            public byte[] ToArray()
            {
                return _underlying.ToArray();
            }

            public override void Flush()
            {
                ThrowIfDisposed();
                FlushCount++;
            }

            public override Task FlushAsync(CancellationToken cancellationToken)
            {
                ThrowIfDisposed();
                cancellationToken.ThrowIfCancellationRequested();
                FlushCount++;
                return Task.CompletedTask;
            }

            public override int Read(byte[] buffer, int offset, int count)
            {
                ValidateBufferArgs(buffer, offset, count);
                ThrowIfDisposed();
                if (!CanRead)
                    throw new ArgumentException("Stream does not support reading.");

                ReadCount++;
                _onReadStarted?.Invoke(ReadCount, CancellationToken.None);

                Exception? ex = _readExceptionFactory?.Invoke(ReadCount, CancellationToken.None);
                if (ex != null)
                    throw ex;

                int requested = _maxReadChunkSize.HasValue ? Math.Min(count, _maxReadChunkSize.Value) : count;
                return _underlying.Read(buffer, offset, requested);
            }

            public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
            {
                if (cancellationToken.IsCancellationRequested)
                    return ValueTask.FromCanceled<int>(cancellationToken);

                try
                {
                    ThrowIfDisposed();
                    if (!CanRead)
                        throw new ArgumentException("Stream does not support reading.");

                    ReadCount++;
                    _onReadStarted?.Invoke(ReadCount, cancellationToken);

                    if (cancellationToken.IsCancellationRequested)
                        return ValueTask.FromCanceled<int>(cancellationToken);

                    Exception? ex = _readExceptionFactory?.Invoke(ReadCount, cancellationToken);
                    if (ex != null)
                        return ValueTask.FromException<int>(ex);

                    int requested = _maxReadChunkSize.HasValue ? Math.Min(buffer.Length, _maxReadChunkSize.Value) : buffer.Length;
                    int bytesRead = _underlying.Read(buffer.Span.Slice(0, requested));
                    return ValueTask.FromResult(bytesRead);
                }
                catch (Exception ex)
                {
                    return ValueTask.FromException<int>(ex);
                }
            }

            public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
            {
                ValidateBufferArgs(buffer, offset, count);
                return ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
            }

            public override void Write(byte[] buffer, int offset, int count)
            {
                ValidateBufferArgs(buffer, offset, count);
                ThrowIfDisposed();
                if (!CanWrite)
                    throw new ArgumentException("Stream does not support writing.");

                WriteCount++;
                _onWriteStarted?.Invoke(WriteCount, CancellationToken.None);

                Exception? ex = _writeExceptionFactory?.Invoke(WriteCount, CancellationToken.None);
                if (ex != null)
                    throw ex;

                _underlying.Write(buffer, offset, count);
                _onWriteCompleted?.Invoke(WriteCount, CancellationToken.None);
            }

            public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
            {
                if (cancellationToken.IsCancellationRequested)
                    return ValueTask.FromCanceled(cancellationToken);

                try
                {
                    ThrowIfDisposed();
                    if (!CanWrite)
                        throw new ArgumentException("Stream does not support writing.");

                    WriteCount++;
                    _onWriteStarted?.Invoke(WriteCount, cancellationToken);

                    if (cancellationToken.IsCancellationRequested)
                        return ValueTask.FromCanceled(cancellationToken);

                    Exception? ex = _writeExceptionFactory?.Invoke(WriteCount, cancellationToken);
                    if (ex != null)
                        return ValueTask.FromException(ex);

                    _underlying.Write(buffer.Span);
                    _onWriteCompleted?.Invoke(WriteCount, cancellationToken);
                    return ValueTask.CompletedTask;
                }
                catch (Exception ex)
                {
                    return ValueTask.FromException(ex);
                }
            }

            public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
            {
                ValidateBufferArgs(buffer, offset, count);
                return WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
            }

            public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
            public override void SetLength(long value) => throw new NotSupportedException();

            protected override void Dispose(bool disposing)
            {
                if (disposing)
                {
                    DisposeCount++;
                    _disposed = true;
                    _underlying.Dispose();
                }
                base.Dispose(disposing);
            }

            private void ThrowIfDisposed()
            {
                if (_disposed)
                    throw new ObjectDisposedException(nameof(ProbeStream));
            }

            private static void ValidateBufferArgs(byte[] buffer, int offset, int count)
            {
                if (buffer == null) throw new ArgumentNullException(nameof(buffer));
                if (offset < 0 || count < 0 || offset + count > buffer.Length)
                    throw new ArgumentOutOfRangeException();
            }
        }

        // ---------------------------------------------------------------------
        // Test Helpers
        // ---------------------------------------------------------------------

        private static byte[] BuildLittleEndianHeader(int length)
        {
            return new byte[4]
            {
                (byte)(length & 0xFF),
                (byte)((length >> 8) & 0xFF),
                (byte)((length >> 16) & 0xFF),
                (byte)((length >> 24) & 0xFF)
            };
        }

        private static byte[] BuildFrame(int payloadLength, byte patternSeed = 1)
        {
            var header = BuildLittleEndianHeader(payloadLength);
            var payload = new byte[payloadLength];
            for (int i = 0; i < payloadLength; i++)
            {
                payload[i] = (byte)(patternSeed + i);
            }

            var frame = new byte[4 + payloadLength];
            Buffer.BlockCopy(header, 0, frame, 0, 4);
            Buffer.BlockCopy(payload, 0, frame, 4, payloadLength);
            return frame;
        }

        // ---------------------------------------------------------------------
        // WriteAsync - Happy Paths & Roundtrips
        // ---------------------------------------------------------------------

        [Theory]
        [InlineData(1)]
        [InlineData(256)]
        [InlineData(MaximumPayloadBytes)]
        public async Task WriteAsync_ValidPayloadLengths_WritesHeaderAndPayloadCorrectly(int payloadLength)
        {
            using var probe = new ProbeStream();
            var payload = new byte[payloadLength];
            for (int i = 0; i < payloadLength; i++)
            {
                payload[i] = (byte)(i % 251);
            }

            await LengthPrefixedMessageTransport.WriteAsync(probe, payload);

            Assert.Equal(2, probe.WriteCount);
            byte[] written = probe.ToArray();
            Assert.Equal(4 + payloadLength, written.Length);

            byte[] expectedHeader = BuildLittleEndianHeader(payloadLength);
            Assert.Equal(expectedHeader, written.Take(4).ToArray());
            Assert.Equal(payload, written.Skip(4).ToArray());
        }

        [Fact]
        public async Task WriteAsync_IndependentHeaderVerification_MatchesLittleEndianFormat()
        {
            using var probe = new ProbeStream();
            byte[] payload = Encoding.UTF8.GetBytes("ScanBlocker payload test");
            await LengthPrefixedMessageTransport.WriteAsync(probe, payload);

            byte[] written = probe.ToArray();
            int headerValue = written[0] | (written[1] << 8) | (written[2] << 16) | (written[3] << 24);
            Assert.Equal(payload.Length, headerValue);
            Assert.Equal(payload, written.Skip(4).ToArray());
        }

        // ---------------------------------------------------------------------
        // WriteAsync - Invalid Arguments & Streams
        // ---------------------------------------------------------------------

        [Fact]
        public async Task WriteAsync_NullStream_ThrowsArgumentNullException()
        {
            Stream? stream = null;
            await Assert.ThrowsAsync<ArgumentNullException>(
                () => LengthPrefixedMessageTransport.WriteAsync(stream!, new byte[] { 0x01 }));
        }

        [Fact]
        public async Task WriteAsync_UnwritableStream_ThrowsArgumentException()
        {
            using var probe = new ProbeStream(canRead: true, canWrite: false);
            await Assert.ThrowsAsync<ArgumentException>(
                () => LengthPrefixedMessageTransport.WriteAsync(probe, new byte[] { 0x01 }));
            Assert.Equal(0, probe.WriteCount);
        }

        [Fact]
        public async Task WriteAsync_DisposedStream_ThrowsArgumentException()
        {
            var probe = new ProbeStream();
            probe.Dispose();

            await Assert.ThrowsAsync<ArgumentException>(
                () => LengthPrefixedMessageTransport.WriteAsync(probe, new byte[] { 0x01 }));
            Assert.Equal(0, probe.WriteCount);
        }

        [Theory]
        [InlineData(0)]
        [InlineData(32769)]
        public async Task WriteAsync_InvalidPayloadBoundary_ThrowsArgumentException(int payloadLength)
        {
            using var probe = new ProbeStream();
            byte[] payload = new byte[payloadLength];

            await Assert.ThrowsAsync<ArgumentException>(
                () => LengthPrefixedMessageTransport.WriteAsync(probe, payload));
            Assert.Equal(0, probe.WriteCount);
            Assert.Empty(probe.ToArray());
        }

        // ---------------------------------------------------------------------
        // WriteAsync - Cancellation & Injected Failures
        // ---------------------------------------------------------------------

        [Fact]
        public async Task WriteAsync_PreCancelledToken_ThrowsOperationCanceledExceptionWithoutInvokingStream()
        {
            using var probe = new ProbeStream();
            using var cts = new CancellationTokenSource();
            cts.Cancel();

            await Assert.ThrowsAnyAsync<OperationCanceledException>(
                () => LengthPrefixedMessageTransport.WriteAsync(probe, new byte[] { 0xAA }, cts.Token));

            Assert.Equal(0, probe.WriteCount);
            Assert.Empty(probe.ToArray());
        }

        [Fact]
        public async Task WriteAsync_CancellationInsideFirstWrite_AbortsPromptly()
        {
            using var cts = new CancellationTokenSource();
            using var probe = new ProbeStream(
                onWriteStarted: (callCount, token) =>
                {
                    if (callCount == 1)
                    {
                        cts.Cancel();
                    }
                });

            await Assert.ThrowsAnyAsync<OperationCanceledException>(
                () => LengthPrefixedMessageTransport.WriteAsync(probe, new byte[] { 0x11, 0x22 }, cts.Token));

            Assert.Equal(1, probe.WriteCount);
            Assert.Empty(probe.ToArray());
        }

        [Fact]
        public async Task WriteAsync_CancellationBetweenHeaderAndPayload_BlocksPayloadWrite()
        {
            using var cts = new CancellationTokenSource();
            using var probe = new ProbeStream(
                onWriteCompleted: (callCount, token) =>
                {
                    if (callCount == 1)
                    {
                        cts.Cancel();
                    }
                });

            await Assert.ThrowsAnyAsync<OperationCanceledException>(
                () => LengthPrefixedMessageTransport.WriteAsync(probe, new byte[] { 0x11, 0x22, 0x33 }, cts.Token));

            Assert.Equal(1, probe.WriteCount);
            byte[] written = probe.ToArray();
            Assert.Equal(4, written.Length);
            Assert.Equal(BuildLittleEndianHeader(3), written);
        }

        [Fact]
        public async Task WriteAsync_HeaderWriteThrowsIOException_PropagatesIdenticalException()
        {
            var expectedException = new IOException("Injected header write failure");
            using var probe = new ProbeStream(
                writeExceptionFactory: (callCount, token) => callCount == 1 ? expectedException : null);

            var thrown = await Assert.ThrowsAsync<IOException>(
                () => LengthPrefixedMessageTransport.WriteAsync(probe, new byte[] { 0x01, 0x02 }));

            Assert.Same(expectedException, thrown);
            Assert.Equal(1, probe.WriteCount);
            Assert.Empty(probe.ToArray());
        }

        [Fact]
        public async Task WriteAsync_PayloadWriteThrowsIOException_PropagatesIdenticalException()
        {
            var expectedException = new IOException("Injected payload write failure");
            using var probe = new ProbeStream(
                writeExceptionFactory: (callCount, token) => callCount == 2 ? expectedException : null);

            var thrown = await Assert.ThrowsAsync<IOException>(
                () => LengthPrefixedMessageTransport.WriteAsync(probe, new byte[] { 0x01, 0x02, 0x03 }));

            Assert.Same(expectedException, thrown);
            Assert.Equal(2, probe.WriteCount);
            Assert.Equal(4, probe.ToArray().Length);
        }

        [Fact]
        public async Task WriteAsync_DoesNotFlushOrDisposeStream()
        {
            using var probe = new ProbeStream();
            await LengthPrefixedMessageTransport.WriteAsync(probe, new byte[] { 0x01, 0x02 });

            Assert.Equal(0, probe.FlushCount);
            Assert.Equal(0, probe.DisposeCount);
            Assert.False(probe.Disposed);
        }

        // ---------------------------------------------------------------------
        // ReadAsync - Happy Paths, Boundaries & Sequential Frames
        // ---------------------------------------------------------------------

        [Theory]
        [InlineData(1)]
        [InlineData(256)]
        [InlineData(MaximumPayloadBytes)]
        public async Task ReadAsync_ValidPayloadLengths_ReturnsExactPayload(int payloadLength)
        {
            byte[] frame = BuildFrame(payloadLength, patternSeed: 42);
            using var probe = new ProbeStream(frame);

            byte[]? result = await LengthPrefixedMessageTransport.ReadAsync(probe);

            Assert.NotNull(result);
            Assert.Equal(payloadLength, result!.Length);
            Assert.Equal(frame.Skip(4).ToArray(), result);
        }

        [Theory]
        [InlineData(1)]
        [InlineData(3)]
        [InlineData(7)]
        public async Task ReadAsync_FragmentedReads_AssemblesFullFrameCorrectly(int maxChunkSize)
        {
            const int payloadSize = 64;
            byte[] frame = BuildFrame(payloadSize, patternSeed: 7);
            using var probe = new ProbeStream(frame, maxReadChunkSize: maxChunkSize);

            byte[]? result = await LengthPrefixedMessageTransport.ReadAsync(probe);

            Assert.NotNull(result);
            Assert.Equal(payloadSize, result!.Length);
            Assert.Equal(frame.Skip(4).ToArray(), result);
            Assert.True(probe.ReadCount > 1);
        }

        [Fact]
        public async Task ReadAsync_SequentialFramesFollowedByNull_DecodesAllThenReturnsNull()
        {
            byte[] frame1 = BuildFrame(10, patternSeed: 1);
            byte[] frame2 = BuildFrame(20, patternSeed: 2);
            byte[] frame3 = BuildFrame(30, patternSeed: 3);

            byte[] combined = frame1.Concat(frame2).Concat(frame3).ToArray();
            using var probe = new ProbeStream(combined);

            byte[]? res1 = await LengthPrefixedMessageTransport.ReadAsync(probe);
            byte[]? res2 = await LengthPrefixedMessageTransport.ReadAsync(probe);
            byte[]? res3 = await LengthPrefixedMessageTransport.ReadAsync(probe);
            byte[]? resEof = await LengthPrefixedMessageTransport.ReadAsync(probe);

            Assert.NotNull(res1);
            Assert.Equal(10, res1!.Length);
            Assert.Equal(frame1.Skip(4).ToArray(), res1);

            Assert.NotNull(res2);
            Assert.Equal(20, res2!.Length);
            Assert.Equal(frame2.Skip(4).ToArray(), res2);

            Assert.NotNull(res3);
            Assert.Equal(30, res3!.Length);
            Assert.Equal(frame3.Skip(4).ToArray(), res3);

            Assert.Null(resEof);
        }

        // ---------------------------------------------------------------------
        // ReadAsync - Clean EOF vs Partial/Truncated Streams
        // ---------------------------------------------------------------------

        [Fact]
        public async Task ReadAsync_CleanEofOnEmptyStream_ReturnsNull()
        {
            using var probe = new ProbeStream(Array.Empty<byte>());
            byte[]? result = await LengthPrefixedMessageTransport.ReadAsync(probe);
            Assert.Null(result);
        }

        [Theory]
        [InlineData(1)]
        [InlineData(2)]
        [InlineData(3)]
        public async Task ReadAsync_PartialHeaderBeforeEof_ThrowsEndOfStreamException(int headerBytesPresent)
        {
            byte[] fullHeader = BuildLittleEndianHeader(100);
            byte[] partial = fullHeader.Take(headerBytesPresent).ToArray();
            using var probe = new ProbeStream(partial);

            await Assert.ThrowsAsync<EndOfStreamException>(
                () => LengthPrefixedMessageTransport.ReadAsync(probe));
        }

        [Theory]
        [InlineData(0)]
        [InlineData(1)]
        [InlineData(7)]
        public async Task ReadAsync_PartialPayloadForLength8_ThrowsEndOfStreamException(int payloadBytesPresent)
        {
            byte[] fullFrame = BuildFrame(8, patternSeed: 10);
            byte[] truncated = fullFrame.Take(4 + payloadBytesPresent).ToArray();
            using var probe = new ProbeStream(truncated);

            await Assert.ThrowsAsync<EndOfStreamException>(
                () => LengthPrefixedMessageTransport.ReadAsync(probe));
        }

        // ---------------------------------------------------------------------
        // ReadAsync - Invalid Arguments & Streams
        // ---------------------------------------------------------------------

        [Fact]
        public async Task ReadAsync_NullStream_ThrowsArgumentNullException()
        {
            Stream? stream = null;
            await Assert.ThrowsAsync<ArgumentNullException>(
                () => LengthPrefixedMessageTransport.ReadAsync(stream!));
        }

        [Fact]
        public async Task ReadAsync_UnreadableStream_ThrowsArgumentException()
        {
            using var probe = new ProbeStream(Array.Empty<byte>(), canRead: false, canWrite: true);
            await Assert.ThrowsAsync<ArgumentException>(
                () => LengthPrefixedMessageTransport.ReadAsync(probe));
            Assert.Equal(0, probe.ReadCount);
        }

        [Fact]
        public async Task ReadAsync_DisposedStream_ThrowsArgumentException()
        {
            var probe = new ProbeStream(Array.Empty<byte>());
            probe.Dispose();

            await Assert.ThrowsAsync<ArgumentException>(
                () => LengthPrefixedMessageTransport.ReadAsync(probe));
            Assert.Equal(0, probe.ReadCount);
        }

        // ---------------------------------------------------------------------
        // ReadAsync - Invalid Frame Lengths
        // ---------------------------------------------------------------------

        [Theory]
        [InlineData(0)]
        [InlineData(-1)]
        [InlineData(int.MinValue)]
        [InlineData(32769)]
        [InlineData(int.MaxValue)]
        public async Task ReadAsync_InvalidDeclaredLengths_ThrowsInvalidDataException(int declaredLength)
        {
            byte[] header = BuildLittleEndianHeader(declaredLength);
            using var probe = new ProbeStream(header);

            await Assert.ThrowsAsync<InvalidDataException>(
                () => LengthPrefixedMessageTransport.ReadAsync(probe));
        }

        // ---------------------------------------------------------------------
        // ReadAsync - Cancellation & Injected Failures
        // ---------------------------------------------------------------------

        [Fact]
        public async Task ReadAsync_PreCancelledToken_ThrowsOperationCanceledExceptionWithoutInvokingStream()
        {
            byte[] frame = BuildFrame(16);
            using var probe = new ProbeStream(frame);
            using var cts = new CancellationTokenSource();
            cts.Cancel();

            await Assert.ThrowsAnyAsync<OperationCanceledException>(
                () => LengthPrefixedMessageTransport.ReadAsync(probe, cts.Token));

            Assert.Equal(0, probe.ReadCount);
        }

        [Fact]
        public async Task ReadAsync_CancellationInsideHeaderRead_AbortsPromptly()
        {
            byte[] frame = BuildFrame(16);
            using var cts = new CancellationTokenSource();
            using var probe = new ProbeStream(
                frame,
                onReadStarted: (callCount, token) =>
                {
                    if (callCount == 1)
                    {
                        cts.Cancel();
                    }
                });

            await Assert.ThrowsAnyAsync<OperationCanceledException>(
                () => LengthPrefixedMessageTransport.ReadAsync(probe, cts.Token));

            Assert.Equal(1, probe.ReadCount);
        }

        [Fact]
        public async Task ReadAsync_CancellationInsideBodyRead_AbortsPromptly()
        {
            byte[] frame = BuildFrame(16);
            using var cts = new CancellationTokenSource();
            using var probe = new ProbeStream(
                frame,
                maxReadChunkSize: 4, // Call 1 reads 4 bytes header, Call 2 reads payload chunk
                onReadStarted: (callCount, token) =>
                {
                    if (callCount == 2)
                    {
                        cts.Cancel();
                    }
                });

            await Assert.ThrowsAnyAsync<OperationCanceledException>(
                () => LengthPrefixedMessageTransport.ReadAsync(probe, cts.Token));

            Assert.Equal(2, probe.ReadCount);
        }

        [Fact]
        public async Task ReadAsync_HeaderReadThrowsIOException_PropagatesIdenticalException()
        {
            byte[] frame = BuildFrame(16);
            var expectedException = new IOException("Injected header read failure");
            using var probe = new ProbeStream(
                frame,
                readExceptionFactory: (callCount, token) => callCount == 1 ? expectedException : null);

            var thrown = await Assert.ThrowsAsync<IOException>(
                () => LengthPrefixedMessageTransport.ReadAsync(probe));

            Assert.Same(expectedException, thrown);
            Assert.Equal(1, probe.ReadCount);
        }

        [Fact]
        public async Task ReadAsync_BodyReadThrowsIOException_PropagatesIdenticalException()
        {
            byte[] frame = BuildFrame(16);
            var expectedException = new IOException("Injected body read failure");
            using var probe = new ProbeStream(
                frame,
                maxReadChunkSize: 4, // Call 1 reads header, Call 2 reads body
                readExceptionFactory: (callCount, token) => callCount == 2 ? expectedException : null);

            var thrown = await Assert.ThrowsAsync<IOException>(
                () => LengthPrefixedMessageTransport.ReadAsync(probe));

            Assert.Same(expectedException, thrown);
            Assert.Equal(2, probe.ReadCount);
        }

        [Fact]
        public async Task ReadAsync_DoesNotFlushOrDisposeStream()
        {
            byte[] frame = BuildFrame(16);
            using var probe = new ProbeStream(frame);

            await LengthPrefixedMessageTransport.ReadAsync(probe);

            Assert.Equal(0, probe.FlushCount);
            Assert.Equal(0, probe.DisposeCount);
            Assert.False(probe.Disposed);
        }

        // ---------------------------------------------------------------------
        // End-to-End Framing Roundtrip
        // ---------------------------------------------------------------------

        [Theory]
        [InlineData(1)]
        [InlineData(256)]
        [InlineData(MaximumPayloadBytes)]
        public async Task EndToEnd_WriteThenRead_MatchesOriginalPayload(int payloadLength)
        {
            using var stream = new ProbeStream();
            var payload = new byte[payloadLength];
            for (int i = 0; i < payloadLength; i++)
            {
                payload[i] = (byte)((i * 3) % 256);
            }

            await LengthPrefixedMessageTransport.WriteAsync(stream, payload);

            byte[] fullData = stream.ToArray();
            using var readProbe = new ProbeStream(fullData);

            byte[]? result = await LengthPrefixedMessageTransport.ReadAsync(readProbe);

            Assert.NotNull(result);
            Assert.Equal(payload, result);
        }
    }
}
