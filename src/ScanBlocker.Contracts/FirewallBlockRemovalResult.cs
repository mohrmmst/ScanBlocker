using System;

namespace ScanBlocker.Contracts;

/// <summary>
/// Represents the reported outcome of a managed block removal request.
///
/// Structural validation does not prove that firewall verification,
/// authorization, persistence, or auditing actually occurred.
/// The Enforcer is responsible for those operations.
/// </summary>
public sealed class FirewallBlockRemovalResult
{
    public const int MaximumDetailLength = 2048;

    private FirewallBlockRemovalResult(
        Guid requestId,
        Guid blockId,
        BlockRemovalOutcome outcome,
        DateTimeOffset reportedAtUtc,
        string detail)
    {
        RequestId = requestId;
        BlockId = blockId;
        Outcome = outcome;
        ReportedAtUtc = reportedAtUtc;
        Detail = detail;
    }

    /// <summary>
    /// Gets the identifier of the request that produced this result.
    /// </summary>
    public Guid RequestId { get; }

    /// <summary>
    /// Gets the identifier of the managed block.
    /// </summary>
    public Guid BlockId { get; }

    /// <summary>
    /// Gets the reported removal outcome.
    /// </summary>
    public BlockRemovalOutcome Outcome { get; }

    /// <summary>
    /// Gets the result reporting timestamp with a zero UTC offset.
    ///
    /// This is not necessarily the removal completion time or the
    /// time at which firewall state was last verified.
    /// </summary>
    public DateTimeOffset ReportedAtUtc { get; }

    /// <summary>
    /// Gets a normalized explanation of the outcome.
    ///
    /// Treat this value as untrusted text when displaying or logging.
    /// Do not include credentials, secrets, or raw exception dumps.
    /// </summary>
    public string Detail { get; }

    /// <summary>
    /// Gets whether the outcome reports verified absence of the
    /// managed rule at the time of the associated verification.
    ///
    /// This is derived from Outcome, not from a live firewall query.
    /// It does not prove database consistency, audit durability,
    /// continued absence, or network reachability.
    /// </summary>
    public bool ReportsVerifiedRuleAbsence =>
        Outcome == BlockRemovalOutcome.Removed ||
        Outcome == BlockRemovalOutcome.AlreadyAbsent;

    /// <summary>
    /// Creates a structurally validated removal result.
    ///
    /// Indeterminate is accepted because an uncertain operation
    /// must be representable without implying success.
    /// </summary>
    public static FirewallBlockRemovalResult Create(
        Guid requestId,
        Guid blockId,
        BlockRemovalOutcome outcome,
        DateTimeOffset reportedAtUtc,
        string detail)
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

        bool isSupportedOutcome = outcome switch
        {
            BlockRemovalOutcome.Indeterminate => true,
            BlockRemovalOutcome.Removed => true,
            BlockRemovalOutcome.AlreadyAbsent => true,
            BlockRemovalOutcome.Rejected => true,
            BlockRemovalOutcome.Failed => true,
            _ => false
        };

        if (!isSupportedOutcome)
        {
            throw new ArgumentOutOfRangeException(
                nameof(outcome),
                outcome,
                "A defined removal outcome is required.");
        }

        if (reportedAtUtc.Offset != TimeSpan.Zero)
        {
            throw new ArgumentException(
                "The reporting timestamp must have a zero UTC offset.",
                nameof(reportedAtUtc));
        }

        if (string.IsNullOrWhiteSpace(detail))
        {
            throw new ArgumentException(
                "A non-empty outcome explanation is required.",
                nameof(detail));
        }

        if (detail.Length > MaximumDetailLength)
        {
            throw new ArgumentOutOfRangeException(
                nameof(detail),
                "The outcome explanation exceeds the allowed length.");
        }

        return new FirewallBlockRemovalResult(
            requestId,
            blockId,
            outcome,
            reportedAtUtc,
            detail.Trim());
    }
}
