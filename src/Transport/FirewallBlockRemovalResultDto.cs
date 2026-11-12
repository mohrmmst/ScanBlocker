using System;
using ScanBlocker.Contracts;

namespace ScanBlocker.Contracts.Transport;

/// <summary>
/// Carries a reported removal outcome across the transport boundary.
///
/// Structural validation does not authenticate the sender or prove
/// that a firewall operation actually occurred.
/// </summary>
public sealed class FirewallBlockRemovalResultDto
{
    public const int SupportedSchemaVersion = 1;

    /// <summary>
    /// An omitted version defaults to zero and is rejected.
    /// </summary>
    public int SchemaVersion { get; init; }

    public Guid RequestId { get; init; }

    public Guid BlockId { get; init; }

    /// <summary>
    /// Nullable to distinguish a missing outcome from an explicitly
    /// reported Indeterminate outcome.
    /// </summary>
    public BlockRemovalOutcome? Outcome { get; init; }

    public DateTimeOffset? ReportedAtUtc { get; init; }

    public string? Detail { get; init; }

    /// <summary>
    /// Validates structure and creates an internal result.
    ///
    /// The receiver must independently authenticate the sender
    /// and correlate this result with the expected request.
    /// </summary>
    public FirewallBlockRemovalResult ToContract()
    {
        if (SchemaVersion != SupportedSchemaVersion)
        {
            throw new ArgumentOutOfRangeException(
                nameof(SchemaVersion),
                SchemaVersion,
                "The removal result schema version is unsupported.");
        }

        if (!Outcome.HasValue)
        {
            throw new ArgumentException(
                "The removal outcome is required.",
                nameof(Outcome));
        }

        if (!ReportedAtUtc.HasValue)
        {
            throw new ArgumentException(
                "The reporting timestamp is required.",
                nameof(ReportedAtUtc));
        }

        if (Detail is null)
        {
            throw new ArgumentException(
                "The outcome explanation is required.",
                nameof(Detail));
        }

        return FirewallBlockRemovalResult.Create(
            RequestId,
            BlockId,
            Outcome.Value,
            ReportedAtUtc.Value,
            Detail);
    }

    /// <summary>
    /// Creates an outgoing payload from an internal result.
    /// </summary>
    public static FirewallBlockRemovalResultDto FromContract(
        FirewallBlockRemovalResult result)
    {
        if (result is null)
        {
            throw new ArgumentNullException(nameof(result));
        }

        return new FirewallBlockRemovalResultDto
        {
            SchemaVersion = SupportedSchemaVersion,
            RequestId = result.RequestId,
            BlockId = result.BlockId,
            Outcome = result.Outcome,
            ReportedAtUtc = result.ReportedAtUtc,
            Detail = result.Detail
        };
    }
}
