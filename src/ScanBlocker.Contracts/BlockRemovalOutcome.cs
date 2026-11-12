namespace ScanBlocker.Contracts;

/// <summary>
/// Describes the outcome of removing a managed firewall block.
/// This value does not independently authorize any operation.
/// </summary>
public enum BlockRemovalOutcome
{
    /// <summary>
    /// No definitive outcome is available.
    ///
    /// Includes uninitialized results and operations whose final
    /// state could not be confirmed.
    /// Must not be interpreted as success or confirmed absence.
    /// </summary>
    Indeterminate = 0,

    /// <summary>
    /// The managed rule existed, removal completed, and its absence
    /// was verified against the authoritative local firewall state.
    ///
    /// This does not imply that other firewall rules permit traffic.
    /// </summary>
    Removed = 1,

    /// <summary>
    /// The managed rule was verified as absent before any deletion
    /// was needed.
    ///
    /// This is an idempotent no-op outcome. It does not imply that
    /// other firewall rules permit traffic.
    /// </summary>
    AlreadyAbsent = 2,

    /// <summary>
    /// The request was refused because validation, authorization,
    /// ownership verification, or policy requirements were not met.
    ///
    /// No firewall mutation was attempted for this request.
    /// </summary>
    Rejected = 3,

    /// <summary>
    /// Processing encountered a known failure.
    ///
    /// This outcome alone makes no assertion about rule presence
    /// or absence. Reconciliation may still be required.
    /// </summary>
    Failed = 4
}
