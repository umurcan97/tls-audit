using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using Xunit;
using TlsAudit.Core;

namespace TlsAudit.Tests;

public class SeededDefectTests
{
    // --- EXPIRED CERT (port 8446) ---
    [Fact]
    public void ExpiredCert_IsDetected()
    {
        var cert = GetServerCertificate("localhost", 8446);
        var isExpired = cert.NotAfter < DateTime.UtcNow;

        Assert.True(isExpired, $"Beklenen: expired. Gercek notAfter={cert.NotAfter:O}");

        ReportWriter.Write(new AuditReport
        {
            Container = "expired-cert",
            Results = new()
            {
                new DefectResult
                {
                    Id = "EC-01",
                    Container = "expired-cert",
                    Description = "Certificate expired",
                    Severity = "Critical",
                    Detected = isExpired,
                    Evidence = $"notAfter={cert.NotAfter:O}",
                    Tool = "C#-X509Certificate2"
                }
            }
        }, "results/detection/expired-cert.json");
    }

    // --- WRONG CN (port 8447) ---
    [Fact]
    public void WrongCN_IsDetected()
    {
        var cert = GetServerCertificate("localhost", 8447);
        var cn = cert.GetNameInfo(X509NameType.SimpleName, false);
        var mismatch = cn != "localhost";

        Assert.True(mismatch, $"Beklenen: CN mismatch. Gercek CN={cn}");

        ReportWriter.Write(new AuditReport
        {
            Container = "wrong-cn",
            Results = new()
            {
                new DefectResult
                {
                    Id = "WH-01",
                    Container = "wrong-cn",
                    Description = "Certificate CN/SAN mismatch",
                    Severity = "High",
                    Detected = mismatch,
                    Evidence = $"CN={cn}",
                    Tool = "C#-X509Certificate2"
                }
            }
        }, "results/detection/wrong-cn.json");
    }

    // --- WEAK PROTOCOL (port 8448) ---
    [Fact]
    public void WeakProtocol_IsDetected()
    {
        // Sunucu sadece TLS 1.0/1.1 kabul ediyor; TLS 1.2 reddedilmeli
        var tls12Rejected = false;
        try
        {
            GetNegotiatedCipher("localhost", 8448, SslProtocols.Tls12);
        }
        catch (Exception)
        {
            tls12Rejected = true;
        }

        Assert.True(tls12Rejected, "Beklenen: TLS 1.2 reddedilmeli");

        ReportWriter.Write(new AuditReport
        {
            Container = "weak-protocol",
            Results = new()
            {
                new DefectResult
                {
                    Id = "WP-01",
                    Container = "weak-cipher",
                    Description = "Weak protocol enabled (TLS 1.0/1.1 only, TLS 1.2 rejected)",
                    Severity = "High",
                    Detected = tls12Rejected,
                    Evidence = "TLS 1.2 handshake failed",
                    Tool = "C#-SslStream"
                }
            }
        }, "results/detection/weak-protocol.json");
    }

    // --- SHA-1 CERT (dosyadan) ---
    [Fact]
    public void Sha1Certificate_IsDetected()
    {
        var baseDir = AppContext.BaseDirectory;
        var certPath = Path.GetFullPath(Path.Combine(
            baseDir, "..", "..", "..", "..", "..", "certs", "sha1-cert.pem"));

        Assert.True(File.Exists(certPath), $"Sertifika bulunamadi: {certPath}");

        var cert = new X509Certificate2(certPath);
        var sigAlg = cert.SignatureAlgorithm.FriendlyName ?? "";
        var isSha1 = sigAlg.ToLower().Contains("sha1");

        Assert.True(isSha1, $"Beklenen: SHA-1 imza. Gercek: {sigAlg}");

        ReportWriter.Write(new AuditReport
        {
            Container = "baseline",
            Results = new()
            {
                new DefectResult
                {
                    Id = "BL-06",
                    Container = "baseline",
                    Description = "SHA-1 signed certificate",
                    Severity = "High",
                    Detected = isSha1,
                    Evidence = $"SignatureAlgorithm={sigAlg}",
                    Tool = "C#-X509Certificate2"
                }
            }
        }, "results/detection/sha1-defect.json");
    }

    // --- HELPERS ---
    private static X509Certificate2 GetServerCertificate(string host, int port)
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

        return new X509Certificate2(ssl.RemoteCertificate!);
    }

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
}
