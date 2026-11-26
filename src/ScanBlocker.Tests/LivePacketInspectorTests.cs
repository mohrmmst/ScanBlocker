using ScanBlocker.Service;

namespace ScanBlocker.Tests;

public sealed class LivePacketInspectorTests
{
    private static byte[] Packet(byte protocol)
    {
        var b = new byte[protocol == 6 ? 40 : 28];
        b[0] = 0x45; b[2] = 0; b[3] = (byte)b.Length; b[9] = protocol;
        b[12] = 10; b[15] = 1; b[16] = 192; b[17] = 168; b[18] = 1; b[19] = 2;
        b[20] = 0x04; b[21] = 0xD2; b[22] = 0; b[23] = 53;
        if (protocol == 6) { b[32] = 0x50; b[33] = 0x12; }
        else { b[24] = 0; b[25] = 8; }
        return b;
    }

    [Theory]
    [InlineData(6, "TCP/IPv4", "0x12")]
    [InlineData(17, "UDP/IPv4", "—")]
    public void ReadsEndpointsForValidPackets(byte protocol, string label, string flags)
    {
        Assert.True(LivePacketInspector.TryParseIpv4(Packet(protocol), out var packet));
        Assert.Equal("10.0.0.1", packet.Source); Assert.Equal(1234, packet.SourcePort);
        Assert.Equal("192.168.1.2", packet.Destination); Assert.Equal(53, packet.DestinationPort);
        Assert.Equal(label, packet.Protocol); Assert.Equal(flags, packet.Flags);
    }

    [Fact]
    public void RejectsFragmentsAndMalformedTransport()
    {
        var fragment = Packet(6); fragment[6] = 0x20;
        Assert.False(LivePacketInspector.TryParseIpv4(fragment, out _));
        var invalidUdp = Packet(17); invalidUdp[25] = 32;
        Assert.False(LivePacketInspector.TryParseIpv4(invalidUdp, out _));
        Assert.False(LivePacketInspector.TryParseIpv4(new byte[5], out _));
    }
}
