#nullable enable
using System;
using System.Text.Json;
using System.Text.Json.Serialization;
using ScanBlocker.Contracts;

namespace ScanBlocker.Contracts.Transport
{
    /// <summary>Converts firewall removal contracts to and from bounded UTF-8 JSON.</summary>
    /// <remarks>
    /// Property names are camelCase and case-sensitive; enums use numeric JSON values.
    /// Unknown and duplicate fields are not explicitly rejected. This codec provides no authentication.
    /// </remarks>
    public static class FirewallBlockRemovalJsonSerializer
    {
        /// <summary>Maximum permitted UTF-8 JSON payload size, in bytes.</summary>
        public const int MaximumPayloadBytes = 32 * 1024;

        private static readonly JsonSerializerOptions Options = new JsonSerializerOptions
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            PropertyNameCaseInsensitive = false,
            AllowTrailingCommas = false,
            ReadCommentHandling = JsonCommentHandling.Disallow,
            NumberHandling = JsonNumberHandling.Strict,
            DefaultIgnoreCondition = JsonIgnoreCondition.Never,
            MaxDepth = 8
        };

        /// <summary>Serializes a non-null request to a bounded UTF-8 JSON payload.</summary>
        /// <exception cref="ArgumentNullException">The request is null.</exception>
        /// <exception cref="ArgumentException">The serialized payload exceeds the size limit.</exception>
        /// <exception cref="JsonException">JSON serialization fails.</exception>
        public static byte[] SerializeRequest(FirewallBlockRemovalRequest request)
        {
            if (request is null) throw new ArgumentNullException(nameof(request));
            byte[] payload = JsonSerializer.SerializeToUtf8Bytes(
                FirewallBlockRemovalRequestDto.FromContract(request), Options);
            ValidatePayloadLength(payload.Length, nameof(request));
            return payload;
        }

        /// <summary>Serializes a non-null result to a bounded UTF-8 JSON payload.</summary>
        /// <exception cref="ArgumentNullException">The result is null.</exception>
        /// <exception cref="ArgumentException">The serialized payload exceeds the size limit.</exception>
        /// <exception cref="JsonException">JSON serialization fails.</exception>
        public static byte[] SerializeResult(FirewallBlockRemovalResult result)
        {
            if (result is null) throw new ArgumentNullException(nameof(result));
            byte[] payload = JsonSerializer.SerializeToUtf8Bytes(
                FirewallBlockRemovalResultDto.FromContract(result), Options);
            ValidatePayloadLength(payload.Length, nameof(result));
            return payload;
        }

        /// <summary>Deserializes bounded UTF-8 JSON and converts its DTO to a request contract.</summary>
        /// <exception cref="ArgumentException">The payload is empty or exceeds the size limit.</exception>
        /// <exception cref="JsonException">The JSON is invalid, incompatible, too deep, or JSON null.</exception>
        /// <remarks>Contract conversion and its validation exceptions are propagated to the caller.</remarks>
        public static FirewallBlockRemovalRequest DeserializeRequest(ReadOnlySpan<byte> payload)
        {
            ValidatePayloadLength(payload.Length, nameof(payload));
            FirewallBlockRemovalRequestDto? dto =
                JsonSerializer.Deserialize<FirewallBlockRemovalRequestDto>(payload, Options);
            if (dto is null) throw new JsonException("A request payload must not be JSON null.");
            return dto.ToContract();
        }

        /// <summary>Deserializes bounded UTF-8 JSON and converts its DTO to a result contract.</summary>
        /// <exception cref="ArgumentException">The payload is empty or exceeds the size limit.</exception>
        /// <exception cref="JsonException">The JSON is invalid, incompatible, too deep, or JSON null.</exception>
        /// <remarks>Contract conversion and its validation exceptions are propagated to the caller.</remarks>
        public static FirewallBlockRemovalResult DeserializeResult(ReadOnlySpan<byte> payload)
        {
            ValidatePayloadLength(payload.Length, nameof(payload));
            FirewallBlockRemovalResultDto? dto =
                JsonSerializer.Deserialize<FirewallBlockRemovalResultDto>(payload, Options);
            if (dto is null) throw new JsonException("A result payload must not be JSON null.");
            return dto.ToContract();
        }

        private static void ValidatePayloadLength(int length, string parameterName)
        {
            if (length < 1 || length > MaximumPayloadBytes)
                throw new ArgumentException(
                    $"Payload size must be between 1 and {MaximumPayloadBytes} bytes.", parameterName);
        }
    }
}
