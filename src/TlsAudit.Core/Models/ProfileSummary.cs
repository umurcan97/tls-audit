namespace TlsAudit.Core;

public class ProfileSummary
{
    public int DefectsExpected { get; set; }
    public int DefectsDetected { get; set; }
    public double Precision { get; set; }
    public double Recall { get; set; }
    public double F1 { get; set; }
}
