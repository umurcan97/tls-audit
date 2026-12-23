namespace TlsAudit.Core;

public class CipherAttempt
{
    public string Cipher { get; set; } = "";
    public bool Accepted { get; set; }
    public string? Negotiated { get; set; }
    public string? Error { get; set; }
    public string Method { get; set; } = "";
}
