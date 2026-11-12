using System;
using ScanBlocker.Contracts;

namespace ScanBlocker.Contracts.Transport;

/// <summary>
/// Carries an untrusted removal request across the transport boundary.
/// </summary>
public sealed class FirewallBlockRemovalRequestDto
{
    public const int SupportedSchemaVersion = 1;

    public int SchemaVersion { get; init; }

    public Guid RequestId { get; init; }

    public Guid BlockId { get; init; }

    public BlockRemovalReason Reason { get; init; }

    public DateTimeOffset? RequestedAtUtc { get; init; }

    public string? Justification { get; init; }

    /// <summary>
    /// Validates structure and creates an internal request.
    /// Does not authenticate or authorize the caller.
    /// </summary>
    public FirewallBlockRemovalRequest ToContract()
    {
        if (SchemaVersion != SupportedSchemaVersion)
        {
            throw new ArgumentOutOfRangeException(
                nameof(SchemaVersion),
                SchemaVersion,
                "The removal request schema version is unsupported.");
        }

        if (!RequestedAtUtc.HasValue)
        {
            throw new ArgumentException(
                "The request timestamp is required.",
                nameof(RequestedAtUtc));
        }

        if (Justification is null)
        {
            throw new ArgumentException(
                "The removal justification is required.",
                nameof(Justification));
        }

        return FirewallBlockRemovalRequest.Create(
            RequestId,
            BlockId,
            Reason,
            RequestedAtUtc.Value,
            Justification);
    }

    /// <summary>
    /// Creates an outgoing payload from an internal request.
    /// </summary>
    public static FirewallBlockRemovalRequestDto FromContract(
        FirewallBlockRemovalRequest request)
    {
        if (request is null)
        {
            throw new ArgumentNullException(nameof(request));
        }

        return new FirewallBlockRemovalRequestDto
        {
            SchemaVersion = SupportedSchemaVersion,
            RequestId = request.RequestId,
            BlockId = request.BlockId,
            Reason = request.Reason,
            RequestedAtUtc = request.RequestedAtUtc,
            Justification = request.Justification
        };
    }
}
