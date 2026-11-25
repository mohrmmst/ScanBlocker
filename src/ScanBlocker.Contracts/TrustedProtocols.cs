using System.Collections.Generic;

namespace ScanBlocker.Contracts;

/// <summary>
/// The set of trusted protocols: detections by these protocols are never put
/// on the immediate blocklist — only an alert is produced
/// (see <see cref="ScanDecisionPolicy"/>).
/// </summary>
public static class TrustedProtocols
{
    /// <summary>
    /// Default trusted set: common network services (DNS, DHCP, NTP, SNMP,
    /// Syslog, NetBIOS, LDAP). The set is public so hosts can extend or trim it.
    /// </summary>
    public static IReadOnlyCollection<TrustedProtocol> Default { get; } =
        new HashSet<TrustedProtocol>
        {
            TrustedProtocol.Dns,
            TrustedProtocol.Dhcp,
            TrustedProtocol.Ntp,
            TrustedProtocol.Snmp,
            TrustedProtocol.Syslog,
            TrustedProtocol.NetBios,
            TrustedProtocol.Ldap,
        };

    /// <summary>
    /// True when the protocol is a member of <see cref="Default"/>.
    /// </summary>
    public static bool IsTrusted(TrustedProtocol protocol)
        => Default.Contains(protocol);
}
