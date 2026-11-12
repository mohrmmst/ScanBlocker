namespace ScanBlocker.Contracts;

/// <summary>
/// Identifies why removal of a managed firewall block was requested.
///
/// A reason does not authorize removal and does not indicate
/// that a firewall operation completed successfully.
/// Numeric values are persistent contract values and must not
/// be renumbered or reused.
/// </summary>
public enum BlockRemovalReason
{
    /// <summary>
    /// No valid removal reason was supplied.
    ///
    /// Removal requests containing this value must be rejected.
    /// </summary>
    Unspecified = 0,

    /// <summary>
    /// The temporary block reached its expiration timestamp.
    ///
    /// The enforcer must verify expiration against trusted,
    /// persisted block state before removing the rule.
    /// </summary>
    Expired = 1,

    /// <summary>
    /// An authenticated and authorized operator explicitly
    /// requested removal of the block.
    ///
    /// The operator identity and justification must be recorded
    /// separately in the audit record.
    /// </summary>
    OperatorRequested = 2,

    /// <summary>
    /// An explicitly authorized policy change requires removal
    /// of an existing block.
    ///
    /// Adding a whitelist entry or switching enforcement mode
    /// does not automatically establish this removal reason.
    /// </summary>
    PolicyChange = 3,

    /// <summary>
    /// An explicitly authorized maintenance operation requested
    /// removal of a managed block.
    ///
    /// Service shutdown, restart, or an unavailable state store
    /// must not implicitly trigger this reason.
    /// </summary>
    Maintenance = 4
}
