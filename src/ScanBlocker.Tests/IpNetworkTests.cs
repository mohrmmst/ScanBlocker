using System.Net.Sockets;
using ScanBlocker.Contracts;
using Xunit;

namespace ScanBlocker.Tests;

public sealed class IpNetworkTests
{
    [Theory]
    [InlineData("192.168.10.0/24")]
    [InlineData("10.0.0.1/32")]
    [InlineData("172.16.0.0/12")]
    public void ParseValidIpv4CidrReturnsIpv4Network(string value)
    {
        var success = IpNetwork.TryParse(value, out var network);

        Assert.True(success);
        Assert.NotNull(network);
        Assert.Equal(AddressFamily.InterNetwork, network!.Family);
    }

    [Theory]
    [InlineData("2001:db8::/32")]
    [InlineData("::1/128")]
    [InlineData("fe80::/10")]
    public void ParseValidIpv6CidrReturnsIpv6Network(string value)
    {
        var success = IpNetwork.TryParse(value, out var network);

        Assert.True(success);
        Assert.NotNull(network);
        Assert.Equal(AddressFamily.InterNetworkV6, network!.Family);
    }

    [Fact]
    public void ParseNullReturnsFalseAndNullNetwork()
    {
        var success = IpNetwork.TryParse(null, out var network);

        Assert.False(success);
        Assert.Null(network);
    }

    [Theory]
    [InlineData("")]
    [InlineData("not-an-ip-network")]
    [InlineData("192.168.1.0/33")]
    [InlineData("2001:db8::/129")]
    [InlineData("2001:db8:://64")]
    public void ParseInvalidInputReturnsFalseAndNullNetwork(string value)
    {
        var success = IpNetwork.TryParse(value, out var network);

        Assert.False(success);
        Assert.Null(network);
    }
}
