namespace ScanBlocker.Contracts;

/// <summary>
/// Well-known network service protocols that are treated as trusted
/// by the scan decision policy (see <see cref="TrustedProtocols"/>).
/// </summary>
public enum TrustedProtocol
{
    /// <summary>
    /// Not applicable or unknown — the detection did not identify a trusted service.
    /// </summary>
    Unknown = 0,

    /// <summary>DNS — Domain Name System (UDP 53).</summary>
    Dns = 1,

    /// <summary>DHCP — Dynamic Host Configuration Protocol (UDP 67/68).</summary>
    Dhcp = 2,

    /// <summary>NTP — Network Time Protocol (UDP 123).</summary>
    Ntp = 3,

    /// <summary>SNMP — Simple Network Management Protocol (UDP 161/162).</summary>
    Snmp = 4,

    /// <summary>Syslog (UDP/TCP 514).</summary>
    Syslog = 5,

    /// <summary>NetBIOS name service (UDP 137–139).</summary>
    NetBios = 6,

    /// <summary>LDAP — Lightweight Directory Access Protocol (UDP 389).</summary>
    Ldap = 7
}
