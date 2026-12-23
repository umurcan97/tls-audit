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
        profile.Protocols = CollectProtocols(host, port);

        // Sonraki parcalarda doldurulacak:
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

    private static ProtocolMatrix CollectProtocols(string host, int port)
    {
        var matrix = new ProtocolMatrix();

        matrix.Tls10 = ProbeProtocol(host, port, SslProtocols.Tls, "tls1", "TLSv1");
        matrix.Tls11 = ProbeProtocol(host, port, SslProtocols.Tls11, "tls1_1", "TLSv1.1");
        matrix.Tls12 = ProbeProtocol(host, port, SslProtocols.Tls12, "tls1_2", "TLSv1.2");
        matrix.Tls13 = ProbeProtocol(host, port, SslProtocols.Tls13, "tls1_3", "TLSv1.3");

        return matrix;
    }

    private static ProtocolSupport ProbeProtocol(string host, int port, SslProtocols protocol,
        string opensslFlag, string expectedMarker)
    {
        var support = new ProtocolSupport();

        // TLS 1.3 Windows 10 Schannel tarafindan desteklenmez; dogrudan openssl kullan
        if (protocol == SslProtocols.Tls13)
        {
            return ProbeWithOpenSsl(host, port, opensslFlag, expectedMarker);
        }

        // Once SslStream dene
        var sslResult = TrySslStreamHandshake(host, port, protocol);
        if (sslResult.Protocol != null)
        {
            support.Supported = true;
            support.HandshakeTimeMs = sslResult.TimeMs;
            support.Method = "SslStream";
            return support;
        }

        // SslStream basarisiz olduysa openssl fallback dene (TLS 1.0/1.1 icin)
        var fallback = ProbeWithOpenSsl(host, port, opensslFlag, expectedMarker);
        if (fallback.Supported)
        {
            fallback.Method = "openssl";
            return fallback;
        }

        // Ikisi de basarisiz
        support.Supported = false;
        support.HandshakeTimeMs = sslResult.TimeMs;
        support.Error = sslResult.Error;
        support.Method = "SslStream";
        return support;
    }

    private static ProtocolSupport ProbeWithOpenSsl(string host, int port, string opensslFlag, string expectedMarker)
    {
        var support = new ProtocolSupport();
        var sw = Stopwatch.StartNew();

        try
        {
            var output = RunOpenSsl(host, port, opensslFlag);
            sw.Stop();

            if (output.Contains(expectedMarker))
            {
                support.Supported = true;
                support.HandshakeTimeMs = System.Math.Round(sw.Elapsed.TotalMilliseconds, 2);
                support.Method = "openssl";
            }
            else
            {
                support.Supported = false;
                support.HandshakeTimeMs = System.Math.Round(sw.Elapsed.TotalMilliseconds, 2);
                support.Error = FirstNonEmptyLine(output);
                support.Method = "openssl";
            }
        }
        catch (System.Exception ex)
        {
            sw.Stop();
            support.Supported = false;
            support.HandshakeTimeMs = System.Math.Round(sw.Elapsed.TotalMilliseconds, 2);
            support.Error = ex.GetType().Name + ": " + ex.Message;
            support.Method = "openssl";
        }

        return support;
    }

    private static string FirstNonEmptyLine(string text)
    {
        foreach (var line in text.Split(new[] { '\n', '\r' }, System.StringSplitOptions.RemoveEmptyEntries))
        {
            var trimmed = line.Trim();
            if (trimmed.Length > 0) return trimmed;
        }
        return "";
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
