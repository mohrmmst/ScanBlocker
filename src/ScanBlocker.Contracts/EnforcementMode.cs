namespace ScanBlocker.Contracts;

/// <summary>
/// Defines how the engine responds to detected scanning activity.
/// </summary>
public enum EnforcementMode
{
    /// <summary>
    /// Detects and records scanning activity without requesting
    /// changes to Windows Firewall.
    /// </summary>
    MonitorOnly = 0,

    /// <summary>
    /// Detects scanning activity and records the firewall actions
    /// that would be requested, without applying those actions.
    /// </summary>
    DryRun = 1,

    /// <summary>
    /// Detects scanning activity and requests firewall enforcement
    /// according to the configured response policy.
    /// </summary>
    Enforce = 2
}
