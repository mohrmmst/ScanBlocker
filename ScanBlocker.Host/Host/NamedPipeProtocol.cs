#nullable enable
using System;
using System.Buffers.Binary;
using System.IO;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;

namespace ScanBlocker.Host
{
    /// <summary>
    /// Four-byte little-endian signed Int32 length framing with bounded UTF-8 JSON payloads.
    /// The prefix holds the exact byte length of the JSON payload that follows.
    /// </summary>
    public static class NamedPipeProtocol
    {
        public const int MaximumPayloadBytes = 32768; // 32 KiB
        private const int HeaderSize = 4;

        public static readonly JsonSerializerOptions JsonOptions = new JsonSerializerOptions
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            PropertyNameCaseInsensitive = true,
            AllowTrailingCommas = false,
            ReadCommentHandling = JsonCommentHandling.Disallow,
            NumberHandling = JsonNumberHandling.Strict,
            MaxDepth = 16
        };

        public static async Task WriteFrameAsync(Stream stream, ReadOnlyMemory<byte> payload, CancellationToken ct)
        {
            if (payload.Length > MaximumPayloadBytes)
            {
                throw new InvalidOperationException("Payload exceeds the 32768-byte limit.");
            }
            byte[] header = new byte[HeaderSize];
            BinaryPrimitives.WriteInt32LittleEndian(header, payload.Length);
            await stream.WriteAsync(header, ct).ConfigureAwait(false);
            await stream.WriteAsync(payload, ct).ConfigureAwait(false);
            await stream.FlushAsync(ct).ConfigureAwait(false);
        }

        public static async Task WriteJsonAsync<T>(Stream stream, T value, CancellationToken ct)
        {
            byte[] payload = JsonSerializer.SerializeToUtf8Bytes(value, JsonOptions);
            await WriteFrameAsync(stream, payload, ct).ConfigureAwait(false);
        }

        public static async Task<T> ReadJsonAsync<T>(Stream stream, CancellationToken ct)
        {
            byte[] header = await ReadExactlyAsync(stream, HeaderSize, ct).ConfigureAwait(false);
            int length = BinaryPrimitives.ReadInt32LittleEndian(header);
            if (length < 0 || length > MaximumPayloadBytes)
            {
                throw new InvalidDataException("Frame length is negative or exceeds the 1 MiB limit.");
            }
            byte[] payload = await ReadExactlyAsync(stream, length, ct).ConfigureAwait(false);
            T value = JsonSerializer.Deserialize<T>(payload, JsonOptions)
                ?? throw new InvalidDataException("Frame contained a null JSON document.");
            return value;
        }

        private static async Task<byte[]> ReadExactlyAsync(Stream stream, int count, CancellationToken ct)
        {
            byte[] buffer = new byte[count];
            int offset = 0;
            while (offset < count)
            {
                int read = await stream.ReadAsync(buffer.AsMemory(offset, count - offset), ct).ConfigureAwait(false);
                if (read <= 0)
                {
                    throw new EndOfStreamException("Peer closed the pipe mid-frame.");
                }
                offset += read;
            }
            return buffer;
        }
    }
}

