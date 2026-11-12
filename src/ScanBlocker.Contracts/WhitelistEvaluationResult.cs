using System;

namespace ScanBlocker.Contracts;

/// <summary>
/// Represents an immutable whitelist evaluation outcome.
/// This type does not perform I/O operations.
/// </summary>
public sealed class WhitelistEvaluationResult
{
    private WhitelistEvaluationResult(
        WhitelistEvaluationStatus status,
        Guid? matchedEntryId,
        string? failureReason)
    {
        Status = status;
        MatchedEntryId = matchedEntryId;
        FailureReason = failureReason;
    }

    /// <summary>
    /// Gets the evaluation outcome.
    /// </summary>
    public WhitelistEvaluationStatus Status { get; }

    /// <summary>
    /// Gets the matching entry identifier for a Matched result.
    /// </summary>
    public Guid? MatchedEntryId { get; }

    /// <summary>
    /// Gets a diagnostic explanation for an Indeterminate result.
    /// This value is not a machine-readable decision code.
    /// </summary>
    public string? FailureReason { get; }

    /// <summary>
    /// Gets whether this result prevents creating a new block.
    /// This property alone does not authorize a firewall operation.
    /// </summary>
    public bool PreventsNewBlock =>
        Status != WhitelistEvaluationStatus.NotMatched;

    /// <summary>
    /// Creates a result identifying an applicable whitelist match.
    /// </summary>
    public static WhitelistEvaluationResult Matched(Guid entryId)
    {
        if (entryId == Guid.Empty)
        {
            throw new ArgumentException(
                "The matched entry identifier must not be empty.",
                nameof(entryId));
        }

        return new WhitelistEvaluationResult(
            WhitelistEvaluationStatus.Matched,
            entryId,
            null);
    }

    /// <summary>
    /// Creates a result for a successfully completed evaluation
    /// in which no applicable whitelist entry matched.
    /// </summary>
    public static WhitelistEvaluationResult NotMatched()
    {
        return new WhitelistEvaluationResult(
            WhitelistEvaluationStatus.NotMatched,
            null,
            null);
    }

    /// <summary>
    /// Creates a result for an evaluation that could not be completed.
    /// </summary>
    public static WhitelistEvaluationResult Indeterminate(
        string failureReason)
    {
        if (string.IsNullOrWhiteSpace(failureReason))
        {
            throw new ArgumentException(
                "A non-empty failure reason is required.",
                nameof(failureReason));
        }

        return new WhitelistEvaluationResult(
            WhitelistEvaluationStatus.Indeterminate,
            null,
            failureReason.Trim());
    }
}
