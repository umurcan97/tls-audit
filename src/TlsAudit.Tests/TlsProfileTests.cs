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
        Assert.False(string.IsNullOrEmpty(profile.Certificate.Subject), "Certificate.Subject bos");

        ProfileWriter.Write(profile, $"results/profiles/{container}.json");
    }

    // --- Profile-specific expectations ---

    [Fact]
    public void Baseline_Profile_Expectations()
    {
        var p = TlsProfileCollector.Collect("baseline", "localhost", 8443);

        Assert.True(p.Protocols.Tls10.Supported, "Baseline TLS 1.0 desteklemeli");
        Assert.True(p.Protocols.Tls11.Supported, "Baseline TLS 1.1 desteklemeli");
        Assert.True(p.Protocols.Tls12.Supported, "Baseline TLS 1.2 desteklemeli");
        Assert.False(p.Protocols.Tls13.Supported, "Baseline TLS 1.3 desteklememeli");

        Assert.False(p.Http.HstsPresent, "Baseline HSTS olmamali");
        Assert.False(p.Ocsp.StaplingPresent, "Baseline OCSP stapling olmamali");

        Assert.Contains("RC4-SHA", p.Ciphers.WeakAccepted);
        Assert.Contains("DES-CBC3-SHA", p.Ciphers.WeakAccepted);
    }

    [Fact]
    public void HardenedIntermediate_Profile_Expectations()
    {
        var p = TlsProfileCollector.Collect("hardened-intermediate", "localhost", 8444);

        Assert.False(p.Protocols.Tls10.Supported, "Intermediate TLS 1.0 reddetmeli");
        Assert.True(p.Protocols.Tls12.Supported, "Intermediate TLS 1.2 desteklemeli");
        Assert.True(p.Protocols.Tls13.Supported, "Intermediate TLS 1.3 desteklemeli");

        Assert.True(p.Http.HstsPresent, "Intermediate HSTS olmali");
        Assert.Contains("max-age", (p.Http.HstsValue ?? "").ToLower());
    }

    [Fact]
    public void HardenedModern_Profile_Expectations()
    {
        var p = TlsProfileCollector.Collect("hardened-modern", "localhost", 8445);

        Assert.False(p.Protocols.Tls12.Supported, "Modern TLS 1.2 reddetmeli");
        Assert.True(p.Protocols.Tls13.Supported, "Modern TLS 1.3 desteklemeli");

        Assert.True(p.Http.HstsPresent, "Modern HSTS olmali");
    }

    [Fact]
    public void ExpiredCert_Profile_Expectations()
    {
        var p = TlsProfileCollector.Collect("expired-cert", "localhost", 8446);

        Assert.True(p.Certificate.IsExpired, "Expired sertifika tespit edilmeli");
    }

    [Fact]
    public void WrongCN_Profile_Expectations()
    {
        var p = TlsProfileCollector.Collect("wrong-cn", "localhost", 8447);

        Assert.False(p.Certificate.HostnameMatches, "CN/SAN mismatch tespit edilmeli");
    }

    [Fact]
    public void WeakCipher_Profile_Expectations()
    {
        var p = TlsProfileCollector.Collect("weak-cipher", "localhost", 8448);

        Assert.False(p.Protocols.Tls12.Supported, "Weak-cipher TLS 1.2 reddetmeli");
    }
}
