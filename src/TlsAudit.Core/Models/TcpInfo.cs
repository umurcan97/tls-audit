namespace TlsAudit.Core;

public class TcpInfo
{
    public bool Connected { get; set; }
    public double ConnectTimeMs { get; set; }
    public int LocalPort { get; set; }
    public int RemotePort { get; set; }
    public string? Error { get; set; }
}
