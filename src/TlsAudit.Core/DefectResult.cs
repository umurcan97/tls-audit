namespace TlsAudit.Core;

public class DefectResult
{
    public string Id { get; set; } = "";
    public string Container { get; set; } = "";
    public string Description { get; set; } = "";
    public string Severity { get; set; } = "";
    public bool Detected { get; set; }
    public string? Evidence { get; set; }
    public string Tool { get; set; } = "C#-SslStream";
}

public class AuditReport
{
    public string Container { get; set; } = "";
    public DateTime Timestamp { get; set; } = DateTime.UtcNow;
    public System.Collections.Generic.List<DefectResult> Results { get; set; } = new();
}
