namespace ScanBlocker.Contracts;

/// <summary>
/// Immutable decision for a scan detection: what action must be taken.
/// </summary>
public sealed record ScanDecision
{
    /// <summary>
    /// Gets the detection this decision is for.
    /// </summary>
    public required ScanDetection Detection { get; init; }

    /// <summary>
    /// Gets the resolved source scope (internal or external) of the scan.
    /// </summary>
    public required ScanSourceScope SourceScope { get; init; }

    /// <summary>
    /// Gets the required action.
    /// </summary>
    public ScanDecisionAction Action { get; init; }

    /// <summary>
    /// Gets whether the detection's protocol is a trusted protocol
    /// (see <see cref="TrustedProtocols"/>).
    /// </summary>
    public bool IsTrusted =>
        Detection.TrustedProtocol is not null &&
        TrustedProtocols.IsTrusted(Detection.TrustedProtocol.Value);

    /// <summary>
    /// Gets whether an alert must be delivered to the user:
    /// true for internal scans (user decides), trusted protocols,
    /// and public scans that are blocked immediately.
    /// </summary>
    public bool IsAlertRequired =>
        SourceScope == ScanSourceScope.Internal || IsTrusted || Action == ScanDecisionAction.BlockNow;

    /// <summary>
    /// Gets whether the decision requests an automatic block.
    /// </summary>
    public bool IsAutomaticBlock => Action == ScanDecisionAction.BlockNow;
}
