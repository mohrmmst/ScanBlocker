using System.Buffers.Binary;
using System.Net;

namespace ScanBlocker.Service;

public readonly record struct LiveIpPacket(string Source, int SourcePort, string Destination, int DestinationPort, string Protocol, string Flags);

public static class LivePacketInspector
{
    public static bool TryParseIpv4(ReadOnlySpan<byte> bytes, out LiveIpPacket packet)
    {
        packet = default;
        if (bytes.Length < 20 || bytes[0] >> 4 != 4) return false;
        int header = (bytes[0] & 15) * 4;
        int total = BinaryPrimitives.ReadUInt16BigEndian(bytes[2..]);
        if (header < 20 || total > bytes.Length || total < header + 8 || (BinaryPrimitives.ReadUInt16BigEndian(bytes[6..]) & 0x3fff) != 0) return false;
        int protocol = bytes[9];
        if (protocol is not (6 or 17)) return false;
        var transport = bytes.Slice(header, total - header);
        string flags = "—";
        if (protocol == 6)
        {
            if (transport.Length < 20 || (transport[12] >> 4) * 4 < 20 || (transport[12] >> 4) * 4 > transport.Length) return false;
            flags = $"0x{transport[13]:X2}";
        }
        else
        {
            int udpLength = BinaryPrimitives.ReadUInt16BigEndian(transport[4..]);
            if (udpLength < 8 || udpLength > transport.Length) return false;
        }
        packet = new(new IPAddress(bytes.Slice(12, 4)).ToString(), BinaryPrimitives.ReadUInt16BigEndian(transport),
            new IPAddress(bytes.Slice(16, 4)).ToString(), BinaryPrimitives.ReadUInt16BigEndian(transport[2..]),
            protocol == 6 ? "TCP/IPv4" : "UDP/IPv4", flags);
        return true;
    }
}
