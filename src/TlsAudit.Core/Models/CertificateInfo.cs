namespace TlsAudit.Core;

public class CertificateInfo
{
    public string Subject { get; set; } = "";
    public string Issuer { get; set; } = "";
    public string SerialNumber { get; set; } = "";
    public string Thumbprint { get; set; } = "";
    public System.DateTime NotBefore { get; set; }
    public System.DateTime NotAfter { get; set; }
    public bool IsExpired { get; set; }
    public string SignatureAlgorithm { get; set; } = "";
    public bool IsSha1 { get; set; }
    public string KeyAlgorithm { get; set; } = "";
    public int KeySizeBits { get; set; }
    public System.Collections.Generic.List<string> San { get; set; } = new();
    public string CommonName { get; set; } = "";
    public bool HostnameMatches { get; set; }
    public string ChainErrors { get; set; } = "";
    public System.Collections.Generic.List<string> Chain { get; set; } = new();
}
