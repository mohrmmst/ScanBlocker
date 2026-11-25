namespace ScanBlocker.Contracts;

/// <summary>
/// The action a scan decision requires.
/// </summary>
public enum ScanDecisionAction
{
    /// <summary>
    /// Internal scan — notify the user; the user decides between blocking and approving.
    /// No firewall change is requested by the decision itself.
    /// </summary>
    AlertUser = 0,

    /// <summary>
    /// External scan — block immediately (automatic enforcement).
    /// </summary>
    BlockNow = 1
}
