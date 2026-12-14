using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using Xunit;

namespace TlsAudit.Tests;

public class BaselineProtocolTests
{
    private const string Host = "localhost";
    private const int Port = 8443;

    [Fact]
    public void TLS1_0_IsEnabled_Baseline()
    {
        // Baseline zayif oldugu icin TLS 1.0 baglantisi BASARILI olmali
        var exception = Record.Exception(() => ConnectWithProtocol(SslProtocols.Tls));
        Assert.Null(exception);
    }

    [Fact]
    public void TLS1_3_IsNotEnabled_Baseline()
    {
        // Baseline'da TLS 1.3 kapali oldugu icin baglanti BASARISIZ olmali
        Assert.ThrowsAny<Exception>(() => ConnectWithProtocol(SslProtocols.Tls13));
    }

    private static void ConnectWithProtocol(SslProtocols protocol)
    {
        using var client = new TcpClient(Host, Port);
        using var sslStream = new SslStream(
            client.GetStream(),
            leaveInnerStreamOpen: false,
            userCertificateValidationCallback: (sender, certificate, chain, errors) => true);

        sslStream.AuthenticateAsClient(new SslClientAuthenticationOptions
        {
            TargetHost = Host,
            EnabledSslProtocols = protocol,
            CertificateRevocationCheckMode =
                System.Security.Cryptography.X509Certificates.X509RevocationMode.NoCheck
        });
    }
}
