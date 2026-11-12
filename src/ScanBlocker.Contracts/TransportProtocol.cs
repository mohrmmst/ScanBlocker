namespace ScanBlocker.Contracts;

/// <summary>
/// Identifies a supported transport protocol.
/// Unknown must never be interpreted as all protocols.
/// </summary>
public enum TransportProtocol
{
    Unknown = 0,
    Tcp = 6,
    Udp = 17
}
