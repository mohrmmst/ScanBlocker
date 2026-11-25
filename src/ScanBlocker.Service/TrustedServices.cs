using ScanBlocker.Contracts;

namespace ScanBlocker.Service;

/// <summary>
/// Identifies trusted-service scans (see <see cref="TrustedProtocols"/>) so they
/// produce an alert instead of an automatic block.
/// On the wire the trusted services in the model are UDP-based
/// (DNS 53, DHCP 67/68, NTP 123, SNMP 161/162, Syslog 514).
/// </summary>
public static class TrustedServices
{
    /// <summary>True when the traffic event is from a trusted (UDP) service.</summary>
    public static bool IsTrusted(TrafficEvent item) => item.Protocol == 17;

    /// <summary>True when the scan finding is from a trusted (UDP) service.</summary>
    public static bool IsTrusted(ScanFinding finding) => finding.Protocol == 17;
}
