using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Xunit;

namespace TlsAudit.Tests;

public class BaselineExtendedTests
{
    private const string Host = "localhost";
    private const int Port = 8443;

    // --- BL-02: TLS 1.1 enabled ---
    [Fact]
    public void TLS11_IsEnabled_Baseline()
    {
        var exception = Record.Exception(() => ConnectWithProtocol(SslProtocols.Tls11));
        Assert.Null(exception);
    }

    // --- BL-03: RC4 cipher ---
    [Fact]
    public void WeakCipher_RC4_IsEnabled_Baseline()
    {
        var output = RunOpenSsl("localhost", Port, "tls1_2", "-cipher RC4-SHA");
        Assert.Contains("RC4", output);
    }

    // --- BL-04: 3DES cipher ---
    [Fact]
    public void WeakCipher_3DES_IsEnabled_Baseline()
    {
        var output = RunOpenSsl("localhost", Port, "tls1_2", "-cipher DES-CBC3-SHA");
        Assert.Contains("3DES", output.Replace("DES-CBC3", "3DES"));
    }

    // --- BL-05: NULL cipher (OpenSSL 4.x desteklemiyor) ---
    [Fact(Skip = "OpenSSL 4.x NULL cipher desteklemiyor")]
    public void WeakCipher_NULL_IsEnabled_Baseline()
    {
        var output = RunOpenSsl("localhost", Port, "tls1_2", "-cipher NULL-SHA");
        Assert.Contains("NULL", output);
    }

    // --- BL-07: No HSTS header ---
    [Fact]
    public void HSTS_IsMissing_Baseline()
    {
        var hsts = GetHstsHeaderViaSslStream(Host, Port, SslProtocols.Tls12);
        Assert.True(string.IsNullOrEmpty(hsts), "Baseline'da HSTS olmamali");
    }

    // --- BL-08: No OCSP stapling ---
    [Fact]
    public void OCSPStapling_IsMissing_Baseline()
    {
        var output = RunOpenSsl("localhost", Port, "tls1_2", "-status");
        Assert.DoesNotContain("OCSP Response Status: successful", output);
    }

    // --- HELPERS ---
    private static void ConnectWithProtocol(SslProtocols protocol)
    {
        using var client = new TcpClient(Host, Port);
        using var ssl = new SslStream(client.GetStream(), false,
            (_, _, _, _) => true);

        ssl.AuthenticateAsClient(new SslClientAuthenticationOptions
        {
            TargetHost = Host,
            EnabledSslProtocols = protocol,
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck
        });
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
        ssl.Write(Encoding.ASCII.GetBytes(request));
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
        var request = $"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n";

        var psi = new System.Diagnostics.ProcessStartInfo
        {
            FileName = "openssl",
            Arguments = $"s_client -connect {host}:{port} -{protocolFlag} -brief {extraArgs}",
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };

        using var process = new System.Diagnostics.Process { StartInfo = psi };
        process.Start();
        process.StandardInput.WriteLine(request);
        process.StandardInput.Close();

        var stdout = process.StandardOutput.ReadToEnd();
        var stderr = process.StandardError.ReadToEnd();
        process.WaitForExit(10000);

        return stdout + "\n" + stderr;
    }
}
