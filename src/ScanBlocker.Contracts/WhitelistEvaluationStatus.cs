namespace ScanBlocker.Contracts;

/// <summary>
/// Describes the outcome of evaluating a source IP address
/// against a whitelist policy snapshot.
/// </summary>
public enum WhitelistEvaluationStatus
{
    /// <summary>
    /// Evaluation has not completed successfully.
    ///
    /// This includes an uninitialized result, invalid input,
    /// unavailable policy data, or an evaluation failure.
    ///
    /// The enforcer must not create a new block based on this result.
    /// Existing firewall rules are not affected.
    /// </summary>
    Indeterminate = 0,

    /// <summary>
    /// Evaluation completed successfully and no applicable,
    /// enabled, unexpired whitelist entry matched the source IP.
    ///
    /// This outcome alone does not authorize a firewall block.
    /// All other enforcement checks must still succeed.
    /// </summary>
    NotMatched = 1,

    /// <summary>
    /// Evaluation established that an applicable, enabled,
    /// unexpired whitelist entry matched the source IP.
    ///
    /// The enforcer must not create a new block for this evaluation.
    /// Detection continues and existing firewall rules are not removed.
    /// </summary>
    Matched = 2
}
