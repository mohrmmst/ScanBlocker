using System;

namespace ScanBlocker.Contracts;

/// <summary>
/// Maps detections to scan decisions: internal sources → user alert; public/external
/// sources → alert + immediate block, except for trusted protocols (DNS, DHCP, …)
/// which are never auto-blocked — only an alert is produced.
/// </summary>
public static class ScanDecisionPolicy
{
    /// <summary>
    /// Decides the required action for a detection:
    /// - internal sources produce <see cref="ScanDecisionAction.AlertUser"/> (the user
    ///   then decides between blocking and approving);
    /// - external/public sources produce <see cref="ScanDecisionAction.BlockNow"/>, with
    ///   the alert also required (<see cref="ScanDecision.IsAlertRequired"/>);
    /// - trusted protocols (see <see cref="TrustedProtocols"/>) always produce
    ///   <see cref="ScanDecisionAction.AlertUser"/> — no automatic block, even in public IPs.
    /// </summary>
    public static ScanDecision Decide(ScanDetection detection)
    {
        if (detection is null)
        {
            throw new ArgumentNullException(nameof(detection));
        }

        var scope = SourceScopeResolver.Resolve(detection.SourceAddress);
        var trusted = detection.TrustedProtocol is not null &&
            TrustedProtocols.IsTrusted(detection.TrustedProtocol.Value);
        var action = scope == ScanSourceScope.Internal || trusted
            ? ScanDecisionAction.AlertUser
            : ScanDecisionAction.BlockNow;

        return new ScanDecision { Detection = detection, SourceScope = scope, Action = action };
    }
}
