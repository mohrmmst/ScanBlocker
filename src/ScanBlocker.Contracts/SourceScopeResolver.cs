using System;
using System.Net;

namespace ScanBlocker.Contracts;

/// <summary>
/// Classifies a scan source address as internal or external without performing I/O.
/// </summary>
/// <remarks>
/// Internal ranges: IPv4 10.0.0.0/8, 127.0.0.0/8 (loopback), 169.254.0.0/16
/// (link-local), 172.16.0.0/12, 192.168.0.0/16; IPv6 ::1, fc00::/7 (ULA),
/// fe80::/10 (link-local).
/// </remarks>
public static class SourceScopeResolver
{
    /// <summary>
    /// Resolves the scope of a scan source address.
    /// </summary>
    /// <param name="sourceAddress">Canonical IP address text; may be null or malformed.</param>
    /// <returns>
    /// <see cref="ScanSourceScope.Internal"/> when the address is within a known internal
    /// (private/local) range; <see cref="ScanSourceScope.External"/> otherwise.
    /// </returns>
    /// <remarks>
    /// Unparseable, null, or empty input resolves to <see cref="ScanSourceScope.External"/>.
    /// </remarks>
    public static ScanSourceScope Resolve(string? sourceAddress)
    {
        if (string.IsNullOrWhiteSpace(sourceAddress))
        {
            return ScanSourceScope.External;
        }

        if (!IPAddress.TryParse(sourceAddress, out IPAddress? address) || address is null)
        {
            return ScanSourceScope.External;
        }

        byte[] bytes = address.GetAddressBytes();

        if (bytes.Length == 4)
        {
            return IsPrivateV4(bytes) ? ScanSourceScope.Internal : ScanSourceScope.External;
        }

        return IsPrivateV6(bytes) ? ScanSourceScope.Internal : ScanSourceScope.External;
    }

    private static bool IsPrivateV4(byte[] bytes)
    {
        // 10.0.0.0/8 — first octet is 10.
        if (bytes[0] == 10)
        {
            return true;
        }

        // 127.0.0.0/8 — loopback.
        if (bytes[0] == 127)
        {
            return true;
        }

        // 169.254.0.0/16 — link-local.
        if (bytes[0] == 169 && bytes[1] == 254)
        {
            return true;
        }

        // 192.168.0.0/16.
        if (bytes[0] == 192 && bytes[1] == 168)
        {
            return true;
        }

        // 172.16.0.0/12 — second octet in 16..31 (0xAC, nibble 1).
        if (bytes[0] == 0xAC && (bytes[1] & 0xF0) == 0x10)
        {
            return true;
        }

        return false;
    }

    private static bool IsPrivateV6(byte[] bytes)
    {
        // ::1 — loopback (all zero except the last byte).
        bool allZeroExceptLast = true;
        for (int i = 0; i < bytes.Length - 1; i++)
        {
            if (bytes[i] != 0)
            {
                allZeroExceptLast = false;
                break;
            }
        }
        if (allZeroExceptLast && bytes[bytes.Length - 1] == 1)
        {
            return true;
        }

        // fc00::/7 — unique local (first 7 bits are 1111110 → 0xFC or 0xFD).
        if ((bytes[0] & 0xFE) == 0xFC)
        {
            return true;
        }

        // fe80::/10 — link-local (first 10 bits are 1111111010).
        if (bytes[0] == 0xFE && (bytes[1] & 0xC0) == 0x80)
        {
            return true;
        }

        return false;
    }
}
