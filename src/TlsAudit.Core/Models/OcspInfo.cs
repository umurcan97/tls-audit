namespace TlsAudit.Core;

public class OcspInfo
{
    public bool StaplingPresent { get; set; }
    public string? ResponseStatus { get; set; }
    public string? Error { get; set; }
}
