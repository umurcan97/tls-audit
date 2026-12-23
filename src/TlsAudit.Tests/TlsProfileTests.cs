using Xunit;
using TlsAudit.Core;

namespace TlsAudit.Tests;

public class TlsProfileTests
{
    [Theory]
    [InlineData("baseline", 8443)]
    [InlineData("hardened-intermediate", 8444)]
    [InlineData("hardened-modern", 8445)]
    [InlineData("expired-cert", 8446)]
    [InlineData("wrong-cn", 8447)]
    [InlineData("weak-cipher", 8448)]
    public void Collect_And_Write_Profile(string container, int port)
    {
        var profile = TlsProfileCollector.Collect(container, "localhost", port);

        Assert.Equal(container, profile.Container);
        Assert.Equal(port, profile.Port);
        Assert.True(profile.Tcp.Connected, $"TCP baglantisi kurulamadi: {profile.Tcp.Error}");
        Assert.False(string.IsNullOrEmpty(profile.Endpoint.ResolvedIp), "ResolvedIp bos");

        // TLS el sikisma (TLS 1.2 veya 1.3 destekleyen profillerde basarili olmali)
        Assert.False(string.IsNullOrEmpty(profile.Certificate.Subject), "Certificate.Subject bos");

        ProfileWriter.Write(profile, $"results/profiles/{container}.json");
    }
}
