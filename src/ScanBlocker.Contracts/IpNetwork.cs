using System;
using System.Net;
using System.Net.Sockets;

namespace ScanBlocker.Contracts;

/// <summary>
/// Immutable, canonical CIDR network (IPv4 or IPv6 only).
/// Parseable via <see cref="TryParse(string?, out IpNetwork?)"/>.
/// Strictly canonical: zero host bits, canonical prefix, no whitespace,
/// no leading zeros in prefix, no scope identifiers, no IPv4-mapped IPv6.
/// </summary>
public sealed class IpNetwork : IEquatable<IpNetwork>
{
    private readonly byte[] _addressBytes; // private copy; never exposed
    private readonly int _prefixLength;

    private IpNetwork(IPAddress address, int prefixLength)
    {
        _addressBytes = Normalize(address.GetAddressBytes());
        _prefixLength = prefixLength;
    }

    public AddressFamily Family =>
        _addressBytes.Length == 4 ? AddressFamily.InterNetwork : AddressFamily.InterNetworkV6;

    /// <summary>Parses a strictly canonical CIDR string.</summary>
    public static bool TryParse(string? value, out IpNetwork? network)
    {
        network = null;

        if (string.IsNullOrEmpty(value) || value.Length > 45 + 1 + 3)
        {
            return false;
        }

        int slash = value.IndexOf('/');
        if (slash < 0)
        {
            return false;
        }

        string ipText = value.Substring(0, slash);
        string prefixText = value.Substring(slash + 1);

        if (ipText.Length == 0 || prefixText.Length == 0 || ipText.Contains('%'))
        {
            return false;
        }

        foreach (char c in prefixText)
        {
            if (c < '0' || c > '9') return false;
        }

        if (prefixText.Length > 1 && prefixText[0] == '0') return false;

        if (!int.TryParse(prefixText, System.Globalization.CultureInfo.InvariantCulture, out int prefix))
        {
            return false;
        }

        if (!IPAddress.TryParse(ipText, out IPAddress? address) || address is null)
        {
            return false;
        }

        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            if (prefix is < 0 or > 32) return false;
        }
        else if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (prefix is < 0 or > 128) return false;
            if (IsIPv4Mapped(address) || IsIPv4Compatible(address)) return false;
        }
        else
        {
            return false;
        }

        if (!string.Equals(ipText, address.ToString(), StringComparison.Ordinal))
        {
            return false;
        }

        if (ipText.Contains('%')) return false;

        byte[] bytes = Normalize(address.GetAddressBytes());
        if (!HasZeroHostBits(bytes, prefix))
        {
            return false;
        }

        network = new IpNetwork(address, prefix);
        return true;
    }

    /// <summary>True when <paramref name="address"/> is in the same family, unmapped/unscoped, and inside this network.</summary>
    public bool Contains(IPAddress address)
    {
        if (address is null)
        {
            return false;
        }

        // Fix for SocketException: Only check ScopeId and specific IPv6 flags for IPv6
        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (address.IsIPv6LinkLocal || address.IsIPv6SiteLocal || address.IsIPv6Multicast || address.ScopeId != 0)
            {
                return false;
            }

            if (IsIPv4Mapped(address) || IsIPv4Compatible(address))
            {
                return false;
            }
        }

        byte[] candidate = Normalize(address.GetAddressBytes());
        if (candidate.Length != _addressBytes.Length)
        {
            return false;
        }

        int fullBytes = _prefixLength / 8;
        int remainder = _prefixLength % 8;

        for (int i = 0; i < fullBytes; i++)
        {
            if (candidate[i] != _addressBytes[i])
            {
                return false;
            }
        }

        if (remainder > 0)
        {
            byte mask = (byte)(0xFF << (8 - remainder));
            if ((candidate[fullBytes] & mask) != (_addressBytes[fullBytes] & mask))
            {
                return false;
            }
        }

        return true;
    }

    public bool Equals(IpNetwork? other)
    {
        if (other is null) return false;
        return _prefixLength == other._prefixLength
            && Family == other.Family
            && _addressBytes.AsSpan().SequenceEqual(other._addressBytes);
    }

    public override bool Equals(object? obj) => obj is IpNetwork other && Equals(other);

    public override int GetHashCode()
    {
        HashCode hc = default;
        hc.AddBytes(_addressBytes);
        hc.Add(Family);
        hc.Add(_prefixLength);
        return hc.ToHashCode();
    }

    public override string ToString()
    {
        var address = new IPAddress((byte[])_addressBytes.Clone());
        return address.ToString() + "/" + _prefixLength.ToString(System.Globalization.CultureInfo.InvariantCulture);
    }

    private static byte[] Normalize(byte[] bytes)
    {
        if (bytes.Length == 16)
        {
            bool allZeroExceptLast = true;
            for (int i = 0; i < 12; i++)
            {
                if (bytes[i] != 0) { allZeroExceptLast = false; break; }
            }
            if (allZeroExceptLast && bytes[12] == 0 && bytes[13] == 0 && bytes[14] == 0 && bytes[15] == 1)
            {
                return bytes;
            }
        }
        return bytes;
    }

    private static bool IsIPv4Mapped(IPAddress address) => address.IsIPv4MappedToIPv6;

    private static bool IsIPv4Compatible(IPAddress address)
    {
        byte[] b = address.GetAddressBytes();
        for (int i = 0; i < 12; i++)
        {
            if (b[i] != 0) return false;
        }
        return b[12] != 0 || b[13] != 0 || b[14] != 0 || b[15] > 1;
    }

    private static bool HasZeroHostBits(byte[] bytes, int prefix)
    {
        int totalBits = bytes.Length * 8;
        int hostBits = totalBits - prefix;
        if (hostBits == 0) return true;

        int fullBytes = prefix / 8;
        int remainder = prefix % 8;

        for (int i = fullBytes + (remainder > 0 ? 1 : 0); i < bytes.Length; i++)
        {
            if (bytes[i] != 0) return false;
        }

        if (remainder > 0)
        {
            byte hostMask = (byte)(0xFF >> remainder);
            if ((bytes[fullBytes] & hostMask) != 0) return false;
        }
        return true;
    }
}
