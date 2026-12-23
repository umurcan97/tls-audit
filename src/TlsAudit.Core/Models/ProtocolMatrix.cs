namespace TlsAudit.Core;

public class ProtocolMatrix
{
    public ProtocolSupport Tls10 { get; set; } = new();
    public ProtocolSupport Tls11 { get; set; } = new();
    public ProtocolSupport Tls12 { get; set; } = new();
    public ProtocolSupport Tls13 { get; set; } = new();
}
