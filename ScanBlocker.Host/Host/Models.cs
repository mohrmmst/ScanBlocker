#nullable enable
using System;
using System.Text.Json.Serialization;

namespace ScanBlocker.Host
{
    /// <summary>Wire outcome values. Numeric values are part of the contract.</summary>
    public enum BlockRemovalOutcome
    {
        /// <summary>Rule was found and removed.</summary>
        Removed = 0,
        /// <summary>No matching rule existed; treated as already removed.</summary>
        NotFound = 1,
        /// <summary>Removal failed; see Message.</summary>
        Failed = 2,
        /// <summary>Removal could not be confirmed; see Message.</summary>
        Indeterminate = 3
    }

    /// <summary>Request DTO. JSON property matching is case-insensitive.</summary>
    public sealed class RemovalRequestDto
    {
        [JsonPropertyName("blockId")]
        public string BlockId { get; set; } = string.Empty;

        [JsonPropertyName("reason")]
        public string Reason { get; set; } = string.Empty;

        [JsonPropertyName("justification")]
        public string Justification { get; set; } = string.Empty;
    }

    /// <summary>Response DTO. Status is a short machine-readable token.</summary>
    public sealed class RemovalResponseDto
    {
        [JsonPropertyName("success")]
        public bool Success { get; set; }

        [JsonPropertyName("status")]
        public string Status { get; set; } = "Error";

        [JsonPropertyName("outcome")]
        public BlockRemovalOutcome Outcome { get; set; }

        [JsonPropertyName("reason")]
        public string Reason { get; set; } = string.Empty;

        [JsonPropertyName("message")]
        public string Message { get; set; } = string.Empty;

        [JsonPropertyName("blockId")]
        public string BlockId { get; set; } = string.Empty;
    }
}
