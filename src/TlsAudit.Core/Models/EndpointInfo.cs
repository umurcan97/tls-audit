namespace TlsAudit.Core;

public class EndpointInfo
{
    public string Host { get; set; } = "";
    public string ResolvedIp { get; set; } = "";
    public string ResolvedFamily { get; set; } = "";
}
