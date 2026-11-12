using System;
using System.Net;

namespace ScanBlocker.Contracts;

public static class WhitelistEntryExtensions
{
    /// <summary>
    /// Parses the string NetworkCidr into a functional IpNetwork object.
    /// This acts as a bridge between the DTO and the Domain Logic.
    /// </summary>
    public static IpNetwork? GetParsedNetwork(this WhitelistEntry entry)
    {
        if (IpNetwork.TryParse(entry.NetworkCidr, out var network))
        {
            return network;
        }
        return null;
    }
}
