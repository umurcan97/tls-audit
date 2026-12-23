namespace TlsAudit.Core;

public class ProtocolSupport
{
    public bool Supported { get; set; }
    public double? HandshakeTimeMs { get; set; }
    public string? Error { get; set; }
    public string Method { get; set; } = "";
}
