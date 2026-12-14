using System.Diagnostics;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Xunit;

namespace TlsAudit.Tests;

public class HardenedConfigTests
{
    // --- INTERMEDIATE (port 8444) ---
    [Fact]
    public void Intermediate_TLS12_Works()
    {
        var suite = GetNegotiatedCipher("localhost", 8444, SslProtocols.Tls12);
        Assert.False(string.IsNullOrEmpty(suite));
    }

    [Fact]
    public void Intermediate_TLS13_Works()
    {
        var output = RunOpenSsl("localhost", 8444, "tls1_3");
        Assert.Contains("TLSv1.3", output);
    }

    [Fact]
    public void Intermediate_TLS10_Rejected()
    {
        var rejected = false;
        try { GetNegotiatedCipher("localhost", 8444, SslProtocols.Tls); }
        catch (Exception) { rejected = true; }
        Assert.True(rejected, "TLS 1.0 reddedilmeli");
    }

    [Fact]
    public void Intermediate_HasHSTS()
    {
        var hsts = GetHstsHeaderViaSslStream("localhost", 8444, SslProtocols.Tls12);
        Assert.Contains("max-age", hsts.ToLower());
    }

    // --- MODERN (port 8445) ---
    [Fact]
    public void Modern_TLS13_Works()
    {
        var output = RunOpenSsl("localhost", 8445, "tls1_3");
        Assert.Contains("TLSv1.3", output);
    }

    [Fact]
    public void Modern_TLS12_Rejected()
    {
        var rejected = false;
        try { GetNegotiatedCipher("localhost", 8445, SslProtocols.Tls12); }
        catch (Exception) { rejected = true; }
        Assert.True(rejected, "TLS 1.2 reddedilmeli (Modern sadece TLS 1.3)");
    }

    [Fact]
    public void Modern_HasHSTS()
    {
        var output = RunOpenSsl("localhost", 8445, "tls1_3");
        Assert.Contains("Strict-Transport-Security", output);
    }

    // --- HELPERS ---
    private static string GetNegotiatedCipher(string host, int port, SslProtocols protocol)
    {
        using var client = new TcpClient(host, port);
        using var ssl = new SslStream(client.GetStream(), false,
            (_, _, _, _) => true);

        ssl.AuthenticateAsClient(new SslClientAuthenticationOptions
        {
            TargetHost = host,
            EnabledSslProtocols = protocol,
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck
        });

        return ssl.NegotiatedCipherSuite.ToString();
    }

    private static string GetHstsHeaderViaSslStream(string host, int port, SslProtocols protocol)
    {
        using var client = new TcpClient(host, port);
        using var ssl = new SslStream(client.GetStream(), false,
            (_, _, _, _) => true);

        ssl.AuthenticateAsClient(new SslClientAuthenticationOptions
        {
            TargetHost = host,
            EnabledSslProtocols = protocol,
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck
        });

        var request = $"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n";
        var requestBytes = Encoding.ASCII.GetBytes(request);
        ssl.Write(requestBytes);
        ssl.Flush();

        using var reader = new StreamReader(ssl, Encoding.ASCII);
        var response = reader.ReadToEnd();

        foreach (var line in response.Split(new[] { "\r\n" }, StringSplitOptions.RemoveEmptyEntries))
        {
            if (line.StartsWith("Strict-Transport-Security:", StringComparison.OrdinalIgnoreCase))
                return line;
        }
        return "";
    }

    private static string RunOpenSsl(string host, int port, string protocolFlag, string extraArgs = "")
    {
        // -brief: TLS protocol version ve cipher bilgisini gosterir
        // stdin uzerinden HTTP HEAD istegi gonder, HSTS header da alinir
        var request = $"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n";

        var psi = new ProcessStartInfo
        {
            FileName = "openssl",
            Arguments = $"s_client -connect {host}:{port} -{protocolFlag} -brief {extraArgs}",
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };

        using var process = new Process { StartInfo = psi };
        process.Start();

        process.StandardInput.WriteLine(request);
        process.StandardInput.Close();

        var stdout = process.StandardOutput.ReadToEnd();
        var stderr = process.StandardError.ReadToEnd();
        process.WaitForExit(10000);

        return stdout + "\n" + stderr;
    }
}
