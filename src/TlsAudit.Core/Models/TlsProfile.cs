namespace TlsAudit.Core;

public class TlsProfile
{
    public string Container { get; set; } = "";
    public int Port { get; set; }
    public System.DateTime Timestamp { get; set; } = System.DateTime.UtcNow;
    public EndpointInfo Endpoint { get; set; } = new();
    public TcpInfo Tcp { get; set; } = new();
    public TlsInfo Tls { get; set; } = new();
    public ProtocolMatrix Protocols { get; set; } = new();
    public CipherInfo Ciphers { get; set; } = new();
    public CertificateInfo Certificate { get; set; } = new();
    public HttpInfo Http { get; set; } = new();
    public OcspInfo Ocsp { get; set; } = new();
    public System.Collections.Generic.List<DefectResult> Defects { get; set; } = new();
    public ProfileSummary Summary { get; set; } = new();
}
