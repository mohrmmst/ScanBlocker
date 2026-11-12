using System;

namespace ScanBlocker.Contracts;

/// <summary>
/// Represents a structurally validated request to remove a managed block.
///
/// This contract does not authenticate callers, authorize removal,
/// verify persisted block state, or execute firewall operations.
/// </summary>
public sealed class FirewallBlockRemovalRequest
{
    private FirewallBlockRemovalRequest(
        Guid requestId,
        Guid blockId,
        BlockRemovalReason reason,
        DateTimeOffset requestedAtUtc,
        string justification)
    {
        RequestId = requestId;
        BlockId = blockId;
        Reason = reason;
        RequestedAtUtc = requestedAtUtc;
        Justification = justification;
    }

    /// <summary>
    /// Gets the maximum accepted justification length in UTF-16 code units.
    /// </summary>
    public const int MaximumJustificationLength = 2048;

    /// <summary>
    /// Gets the non-empty identifier used to correlate this operation.
    ///
    /// Retries of the same logical operation should retain this value.
    /// Deduplication requires separate persistent enforcement logic.
    /// </summary>
    public Guid RequestId { get; }

    /// <summary>
    /// Gets the non-empty identifier of the persisted block.
    /// </summary>
    public Guid BlockId { get; }

    /// <summary>
    /// Gets the declared reason for requesting removal.
    /// This value does not grant permission to remove the block.
    /// </summary>
    public BlockRemovalReason Reason { get; }

    /// <summary>
    /// Gets the declared request timestamp with a zero UTC offset.
    ///
    /// This timestamp does not prove freshness or prevent replay.
    /// The receiving service must record its own receipt timestamp.
    /// </summary>
    public DateTimeOffset RequestedAtUtc { get; }

    /// <summary>
    /// Gets the normalized, non-empty explanation for the request.
    ///
    /// Treat this value as untrusted text when logging or displaying it.
    /// Do not include credentials or other secrets.
    /// </summary>
    public string Justification { get; }

    /// <summary>
    /// Creates a structurally valid removal request.
    /// Authorization and state-dependent checks remain mandatory.
    /// </summary>
    public static FirewallBlockRemovalRequest Create(
        Guid requestId,
        Guid blockId,
        BlockRemovalReason reason,
        DateTimeOffset requestedAtUtc,
        string justification)
    {
        if (requestId == Guid.Empty)
        {
            throw new ArgumentException(
                "The request identifier must not be empty.",
                nameof(requestId));
        }

        if (blockId == Guid.Empty)
        {
            throw new ArgumentException(
                "The block identifier must not be empty.",
                nameof(blockId));
        }

        bool isSupportedReason = reason switch
        {
            BlockRemovalReason.Expired => true,
            BlockRemovalReason.OperatorRequested => true,
            BlockRemovalReason.PolicyChange => true,
            BlockRemovalReason.Maintenance => true,
            _ => false
        };

        if (!isSupportedReason)
        {
            throw new ArgumentOutOfRangeException(
                nameof(reason),
                reason,
                "A supported, explicit removal reason is required.");
        }

        if (requestedAtUtc.Offset != TimeSpan.Zero)
        {
            throw new ArgumentException(
                "The request timestamp must have a zero UTC offset.",
                nameof(requestedAtUtc));
        }

        if (string.IsNullOrWhiteSpace(justification))
        {
            throw new ArgumentException(
                "A non-empty removal justification is required.",
                nameof(justification));
        }

        if (justification.Length > MaximumJustificationLength)
        {
            throw new ArgumentOutOfRangeException(
                nameof(justification),
                "The removal justification exceeds the allowed length.");
        }

        return new FirewallBlockRemovalRequest(
            requestId,
            blockId,
            reason,
            requestedAtUtc,
            justification.Trim());
    }
}
