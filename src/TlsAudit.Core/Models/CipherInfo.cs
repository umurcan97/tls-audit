namespace TlsAudit.Core;

public class CipherInfo
{
    public string? NegotiatedWithDefault { get; set; }
    public System.Collections.Generic.List<string> WeakAccepted { get; set; } = new();
    public System.Collections.Generic.List<string> WeakRejected { get; set; } = new();
    public System.Collections.Generic.List<CipherAttempt> WeakAttempts { get; set; } = new();
}
