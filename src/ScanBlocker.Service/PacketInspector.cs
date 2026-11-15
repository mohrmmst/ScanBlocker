using System.Buffers.Binary;
using System.Net;

namespace ScanBlocker.Service;

// A flag pattern is evidence about one packet, not a finding of malicious activity.
public enum TcpFlagPattern { Syn, SynAck, Ack, Fin, Null, Xmas, Maimon, Other }

public readonly record struct TcpPacketObservation(IPAddress Source, IPAddress Destination,
    ushort SourcePort, ushort DestinationPort, byte Flags, TcpFlagPattern Pattern);

public static class PacketInspector
{
    public static bool TryParseIpv4(ReadOnlySpan<byte> packet, out TcpPacketObservation observation)
    {
        observation = default;
        if (packet.Length < 20 || packet[0] >> 4 != 4) return false;
        int ipHeader = (packet[0] & 15) * 4;
        int total = BinaryPrimitives.ReadUInt16BigEndian(packet[2..]);
        if (ipHeader < 20 || total < ipHeader + 20 || total > packet.Length || packet[9] != 6) return false;
        // Fragmented datagrams need reassembly before transport headers can be trusted.
        if ((BinaryPrimitives.ReadUInt16BigEndian(packet[6..]) & 0x3fff) != 0) return false;
        var tcp = packet.Slice(ipHeader, total - ipHeader);
        int tcpHeader = (tcp[12] >> 4) * 4;
        if (tcpHeader < 20 || tcpHeader > tcp.Length) return false;
        byte flags = tcp[13];
        observation = new(new IPAddress(packet.Slice(12, 4)), new IPAddress(packet.Slice(16, 4)),
            BinaryPrimitives.ReadUInt16BigEndian(tcp), BinaryPrimitives.ReadUInt16BigEndian(tcp[2..]),
            flags, Classify(flags));
        return true;
    }

    public static TcpFlagPattern Classify(byte flags) => (flags & 0x3f) switch
    {
        0x00 => TcpFlagPattern.Null,
        0x01 => TcpFlagPattern.Fin,
        0x02 => TcpFlagPattern.Syn,
        0x10 => TcpFlagPattern.Ack,
        0x11 => TcpFlagPattern.Maimon,
        0x12 => TcpFlagPattern.SynAck,
        0x29 => TcpFlagPattern.Xmas,
        _ => TcpFlagPattern.Other
    };
}
