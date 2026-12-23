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
        profile.Certificate = CollectCertificate(host, port);
        profile.Http        = CollectHttp(host, port);
        profile.Ocsp        = CollectOcsp(host, port);
        profile.Ciphers     = CollectWeakCiphers(host, port, profile.Tls.NegotiatedCipher);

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

    private static CertificateInfo CollectCertificate(string host, int port)
    {
        var info = new CertificateInfo();
        var capturedErrors = SslPolicyErrors.None;
        X509Certificate2? cert = null;

        try
        {
            using var client = new TcpClient(host, port);
            using var ssl = new SslStream(client.GetStream(), false,
                (_, _, _, errors) => { capturedErrors = errors; return true; });

            ssl.AuthenticateAsClient(new SslClientAuthenticationOptions
            {
                TargetHost = host,
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck
            });

            if (ssl.RemoteCertificate != null)
                cert = new X509Certificate2(ssl.RemoteCertificate);
        }
        catch
        {
            // SslStream ile baglanamadi (orn. Modern = TLS 1.3, weak-cipher = TLS 1.0/1.1)
            // openssl fallback dene
            cert = TryGetCertificateViaOpenSsl(host, port, "tls1_3")
                   ?? TryGetCertificateViaOpenSsl(host, port, "tls1_2")
                   ?? TryGetCertificateViaOpenSsl(host, port, "tls1_1")
                   ?? TryGetCertificateViaOpenSsl(host, port, "tls1")
                   ?? TryLoadCertificateFromDisk();
        }

        if (cert == null)
        {
            info.ChainErrors = "certificate not retrieved (" + capturedErrors + ")";
            return info;
        }

        info.Subject = cert.Subject;
        info.Issuer = cert.Issuer;
        info.SerialNumber = cert.SerialNumber;
        info.Thumbprint = cert.Thumbprint;
        info.NotBefore = cert.NotBefore.ToUniversalTime();
        info.NotAfter = cert.NotAfter.ToUniversalTime();
        info.IsExpired = cert.NotAfter.ToUniversalTime() < System.DateTime.UtcNow;

        info.SignatureAlgorithm = cert.SignatureAlgorithm.FriendlyName ?? "";
        info.IsSha1 = info.SignatureAlgorithm.ToLower().Contains("sha1");

        info.KeyAlgorithm = cert.PublicKey.Oid.FriendlyName ?? "";
        try { info.KeySizeBits = cert.PublicKey.Key.KeySize; } catch { info.KeySizeBits = 0; }

        info.CommonName = cert.GetNameInfo(X509NameType.SimpleName, false);
        var dnsName = cert.GetNameInfo(X509NameType.DnsName, false);
        info.HostnameMatches = string.Equals(dnsName, host, System.StringComparison.OrdinalIgnoreCase)
                               || string.Equals(info.CommonName, host, System.StringComparison.OrdinalIgnoreCase);

        info.ChainErrors = capturedErrors.ToString();
        info.Chain = GetChainSubjects(cert);

        return info;
    }

    private static X509Certificate2? TryGetCertificateViaOpenSsl(string host, int port, string protocolFlag)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "openssl",
                Arguments = $"s_client -connect {host}:{port} -{protocolFlag} -showcerts",
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };

            using var process = new Process { StartInfo = psi };
            process.Start();
            process.StandardInput.Close();

            var stdout = process.StandardOutput.ReadToEnd();
            var stderr = process.StandardError.ReadToEnd();
            process.WaitForExit(10000);

            var output = stdout + "\n" + stderr;

            var begin = output.IndexOf("-----BEGIN CERTIFICATE-----");
            var end = output.IndexOf("-----END CERTIFICATE-----");
            if (begin < 0 || end < 0 || end <= begin) return null;

            var pem = output.Substring(begin, end - begin + "-----END CERTIFICATE-----".Length);
            var der = System.Convert.FromBase64String(
                pem.Replace("-----BEGIN CERTIFICATE-----", "")
                   .Replace("-----END CERTIFICATE-----", "")
                   .Replace("\r", "").Replace("\n", "").Trim());
            return new X509Certificate2(der);
        }
        catch
        {
            return null;
        }
    }
    private static System.Collections.Generic.List<string> GetChainSubjects(X509Certificate2 cert)
    {
        var result = new System.Collections.Generic.List<string>();
        try
        {
            using var chain = new X509Chain();
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            chain.Build(cert);
            foreach (var element in chain.ChainElements)
                result.Add(element.Certificate.Subject);
        }
        catch
        {
            // zincir olusturulamazsa bos liste doner
        }
        return result;
    }

    private static HttpInfo CollectHttp(string host, int port)
    {
        var info = new HttpInfo();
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

            var request = $"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n";
            ssl.Write(System.Text.Encoding.ASCII.GetBytes(request));
            ssl.Flush();

            using var reader = new System.IO.StreamReader(ssl, System.Text.Encoding.ASCII);
            var response = reader.ReadToEnd();
            sw.Stop();

            info.ResponseTimeMs = System.Math.Round(sw.Elapsed.TotalMilliseconds, 2);
            ParseHttpResponse(response, info);
        }
        catch
        {
            // SslStream ile baglanamadi (orn. Modern = TLS 1.3, Windows 10 Schannel desteklemez)
            // openssl fallback dene
            try
            {
                var output = RunOpenSsl(host, port, "tls1_3");
                sw.Stop();
                info.ResponseTimeMs = System.Math.Round(sw.Elapsed.TotalMilliseconds, 2);
                ParseHttpResponse(output, info);
            }
            catch (System.Exception ex)
            {
                sw.Stop();
                info.ResponseTimeMs = System.Math.Round(sw.Elapsed.TotalMilliseconds, 2);
                info.Error = ex.GetType().Name + ": " + ex.Message;
            }
        }

        return info;
    }

    private static void ParseHttpResponse(string response, HttpInfo info)
    {
        var lines = response.Split(new[] { "\r\n", "\n" }, System.StringSplitOptions.RemoveEmptyEntries);
        if (lines.Length > 0)
        {
            info.StatusLine = lines[0].Trim();
            var parts = info.StatusLine.Split(' ');
            if (parts.Length >= 2 && int.TryParse(parts[1], out var code))
                info.StatusCode = code;
        }

        foreach (var line in lines)
        {
            if (line.StartsWith("Server:", System.StringComparison.OrdinalIgnoreCase))
                info.Server = line.Substring("Server:".Length).Trim();
            if (line.StartsWith("Strict-Transport-Security:", System.StringComparison.OrdinalIgnoreCase))
            {
                info.HstsPresent = true;
                info.HstsValue = line.Substring("Strict-Transport-Security:".Length).Trim();
            }
        }
    }
    private static OcspInfo CollectOcsp(string host, int port)
    {
        var info = new OcspInfo();

        try
        {
            var output = RunOpenSsl(host, port, "tls1_2", "-status");

            var idx = output.IndexOf("OCSP Response Status:", System.StringComparison.OrdinalIgnoreCase);
            if (idx >= 0)
            {
                var lineEnd = output.IndexOfAny(new[] { '\r', '\n' }, idx);
                var line = lineEnd > idx ? output.Substring(idx, lineEnd - idx) : output.Substring(idx);
                info.ResponseStatus = line.Substring("OCSP Response Status:".Length).Trim();
                info.StaplingPresent = info.ResponseStatus.Equals("successful", System.StringComparison.OrdinalIgnoreCase);
            }
        }
        catch (System.Exception ex)
        {
            info.Error = ex.GetType().Name + ": " + ex.Message;
        }

        return info;
    }

    private static CipherInfo CollectWeakCiphers(string host, int port, string? defaultCipher)
    {
        var info = new CipherInfo { NegotiatedWithDefault = defaultCipher };

        var candidates = new[]
        {
            "RC4-SHA",
            "DES-CBC3-SHA",
            "NULL-SHA"
        };

        foreach (var cipher in candidates)
        {
            var attempt = new CipherAttempt
            {
                Cipher = cipher,
                Method = "openssl"
            };

            try
            {
                var output = RunOpenSsl(host, port, "tls1_2", "-cipher " + cipher);

                // Kabul edildi mi? Cipher adi (RC4 / 3DES / NULL) ciktida gorunuyorsa
                var marker = cipher switch
                {
                    "RC4-SHA" => "RC4",
                    "DES-CBC3-SHA" => "3DES",
                    "NULL-SHA" => "NULL",
                    _ => cipher
                };

                var normalized = output.Replace("DES-CBC3", "3DES");
                var accepted = normalized.Contains(marker);

                attempt.Accepted = accepted;
                if (accepted)
                {
                    attempt.Negotiated = cipher;
                }
                else
                {
                    attempt.Error = FirstNonEmptyLine(output);
                }
            }
            catch (System.Exception ex)
            {
                attempt.Accepted = false;
                attempt.Error = ex.GetType().Name + ": " + ex.Message;
            }

            info.WeakAttempts.Add(attempt);

            if (attempt.Accepted)
                info.WeakAccepted.Add(attempt.Cipher);
            else
                info.WeakRejected.Add(attempt.Cipher);
        }

        return info;
    }

    private static X509Certificate2? TryLoadCertificateFromDisk()
    {
        try
        {
            var baseDir = AppContext.BaseDirectory;
            var root = System.IO.Path.GetFullPath(System.IO.Path.Combine(baseDir, "..", "..", "..", "..", ".."));
            var certPath = System.IO.Path.Combine(root, "certs", "valid-cert.pem");
            if (!System.IO.File.Exists(certPath)) return null;
            return new X509Certificate2(certPath);
        }
        catch
        {
            return null;
        }
    }
}

