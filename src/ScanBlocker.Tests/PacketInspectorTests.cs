using System.Buffers.Binary;
using ScanBlocker.Service;

namespace ScanBlocker.Tests;

public class PacketInspectorTests
{
    private static byte[] Packet(byte flags)
    {
        byte[] packet = new byte[40];
        packet[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2), 40);
        packet[9] = 6;
        packet[12] = 10; packet[15] = 2;
        packet[16] = 10; packet[19] = 1;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(20), 12345);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(22), 443);
        packet[32] = 0x50; packet[33] = flags;
        return packet;
    }

    [Theory]
    [InlineData(0, TcpFlagPattern.Null)]
    [InlineData(1, TcpFlagPattern.Fin)]
    [InlineData(2, TcpFlagPattern.Syn)]
    [InlineData(16, TcpFlagPattern.Ack)]
    [InlineData(17, TcpFlagPattern.Maimon)]
    [InlineData(18, TcpFlagPattern.SynAck)]
    [InlineData(41, TcpFlagPattern.Xmas)]
    [InlineData(3, TcpFlagPattern.Other)]
    [InlineData(194, TcpFlagPattern.Syn)]
    public void ClassifiesPacketFlags(byte flags, TcpFlagPattern expected)
    {
        Assert.True(PacketInspector.TryParseIpv4(Packet(flags), out var result));
        Assert.Equal(expected, result.Pattern);
        Assert.Equal("10.0.0.2", result.Source.ToString());
        Assert.Equal("10.0.0.1", result.Destination.ToString());
        Assert.Equal(12345, result.SourcePort);
        Assert.Equal(443, result.DestinationPort);
    }

    [Fact]
    public void RejectsTruncationFragmentsAndInvalidHeaders()
    {
        var packet = Packet(2);
        Assert.False(PacketInspector.TryParseIpv4(packet.AsSpan(0, 39), out _));
        packet[6] = 0x20;
        Assert.False(PacketInspector.TryParseIpv4(packet, out _));
        packet[6] = 0; packet[32] = 0x40;
        Assert.False(PacketInspector.TryParseIpv4(packet, out _));
        packet[32] = 0x50; packet[9] = 17;
        Assert.False(PacketInspector.TryParseIpv4(packet, out _));
    }

    [Fact]
    public void ArbitraryInputsDoNotThrow()
    {
        var random = new Random(123);
        for (var i = 0; i < 10000; i++)
        {
            var data = new byte[random.Next(0, 150)];
            random.NextBytes(data);
            PacketInspector.TryParseIpv4(data, out _);
        }
    }
}
