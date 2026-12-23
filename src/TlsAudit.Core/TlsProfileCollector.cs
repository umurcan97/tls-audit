using System.Diagnostics;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

namespace TlsAudit.Core;

public static class TlsProfileCollector
{
    public static TlsProfile Collect(string container, string host, int port)
    {
        var profile = new TlsProfile
        {
            Container = container,
            Port = port,
            Timestamp = System.DateTime.UtcNow
        };

        profile.Endpoint = CollectEndpoint(host);
        profile.Tcp = CollectTcp(host, port);
        profile.Tls = CollectTls(host, port);

        // Sonraki parcalarda doldurulacak:
        // profile.Protocols   = CollectProtocols(host, port);
        // profile.Certificate = CollectCertificate(host, port);
        // profile.Http        = CollectHttp(host, port);
        // profile.Ocsp        = CollectOcsp(host, port);
        // profile.Ciphers     = CollectWeakCiphers(host, port);

        return profile;
    }

    private static EndpointInfo CollectEndpoint(string host)
    {
        var info = new EndpointInfo { Host = host };

        try
        {
            var addresses = System.Net.Dns.GetHostAddresses(host);
            if (addresses.Length > 0)
            {
                info.ResolvedIp = addresses[0].ToString();
                info.ResolvedFamily = addresses[0].AddressFamily == AddressFamily.InterNetwork
                    ? "IPv4" : "IPv6";
            }
        }
        catch
        {
            // DNS cozumlemesi basarisizsa alanlar bos kalir
        }

        return info;
    }

    private static TcpInfo CollectTcp(string host, int port)
    {
        var info = new TcpInfo { RemotePort = port };
        var sw = Stopwatch.StartNew();

        try
        {
            using var client = new TcpClient();
            client.Connect(host, port);
            sw.Stop();

            info.Connected = true;
            info.ConnectTimeMs = System.Math.Round(sw.Elapsed.TotalMilliseconds, 2);

            if (client.Client.LocalEndPoint is System.Net.IPEndPoint local)
                info.LocalPort = local.Port;
            if (client.Client.RemoteEndPoint is System.Net.IPEndPoint remote)
                info.RemotePort = remote.Port;
        }
        catch (System.Exception ex)
        {
            sw.Stop();
            info.Connected = false;
            info.ConnectTimeMs = System.Math.Round(sw.Elapsed.TotalMilliseconds, 2);
            info.Error = ex.GetType().Name + ": " + ex.Message;
        }

        return info;
    }

    private static TlsInfo CollectTls(string host, int port)
    {
        var info = new TlsInfo();
        var sw = Stopwatch.StartNew();

        try
        {
            using var client = new TcpClient(host, port);
            using var ssl = new SslStream(client.GetStream(), false,
                (_, _, _, _) => true);

            ssl.AuthenticateAsClient(new SslClientAuthenticationOptions
            {
                TargetHost = host,
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck
            });

            sw.Stop();

            info.Success = true;
            info.NegotiatedProtocol = ssl.SslProtocol.ToString();
            info.NegotiatedCipher = ssl.NegotiatedCipherSuite.ToString();
            info.HandshakeTimeMs = System.Math.Round(sw.Elapsed.TotalMilliseconds, 2);
            info.IsEncrypted = ssl.IsEncrypted;
            info.IsSigned = ssl.IsSigned;
            info.IsMutuallyAuthenticated = ssl.IsMutuallyAuthenticated;
        }
        catch (System.Exception ex)
        {
            sw.Stop();
            info.Success = false;
            info.HandshakeTimeMs = System.Math.Round(sw.Elapsed.TotalMilliseconds, 2);
            info.Error = ex.GetType().Name + ": " + ex.Message;
        }

        return info;
    }

    private static (string? Protocol, string? Cipher, double TimeMs, string? Error) TrySslStreamHandshake(
        string host, int port, SslProtocols protocol)
    {
        var sw = Stopwatch.StartNew();
        try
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

            sw.Stop();
            return (ssl.SslProtocol.ToString(), ssl.NegotiatedCipherSuite.ToString(),
                System.Math.Round(sw.Elapsed.TotalMilliseconds, 2), null);
        }
        catch (System.Exception ex)
        {
            sw.Stop();
            return (null, null, System.Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                ex.GetType().Name + ": " + ex.Message);
        }
    }

    private static string RunOpenSsl(string host, int port, string protocolFlag, string extraArgs = "")
    {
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
