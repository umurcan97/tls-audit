namespace TlsAudit.Core;

public class TlsInfo
{
    public string NegotiatedProtocol { get; set; } = "";
    public string NegotiatedCipher { get; set; } = "";
    public double HandshakeTimeMs { get; set; }
    public bool IsEncrypted { get; set; }
    public bool IsSigned { get; set; }
    public bool IsMutuallyAuthenticated { get; set; }
    public bool Success { get; set; }
    public string? Error { get; set; }
}
