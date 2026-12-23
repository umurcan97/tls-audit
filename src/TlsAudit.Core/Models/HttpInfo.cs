namespace TlsAudit.Core;

public class HttpInfo
{
    public int? StatusCode { get; set; }
    public string? StatusLine { get; set; }
    public string? Server { get; set; }
    public bool HstsPresent { get; set; }
    public string? HstsValue { get; set; }
    public double? ResponseTimeMs { get; set; }
    public string? Error { get; set; }
}
