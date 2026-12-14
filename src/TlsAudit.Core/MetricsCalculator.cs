namespace TlsAudit.Core;

public class Metrics
{
    public int TruePositives { get; set; }
    public int FalsePositives { get; set; }
    public int FalseNegatives { get; set; }
    public double Precision => (TruePositives + FalsePositives) == 0
        ? 0 : (double)TruePositives / (TruePositives + FalsePositives);
    public double Recall => (TruePositives + FalseNegatives) == 0
        ? 0 : (double)TruePositives / (TruePositives + FalseNegatives);
    public double F1 => (Precision + Recall) == 0
        ? 0 : 2 * Precision * Recall / (Precision + Recall);
}

public static class MetricsCalculator
{
    public static Metrics Calculate(
        System.Collections.Generic.IEnumerable<string> groundTruth,
        System.Collections.Generic.IEnumerable<string> detected)
    {
        var gt = new System.Collections.Generic.HashSet<string>(groundTruth);
        var dt = new System.Collections.Generic.HashSet<string>(detected);
        var tp = 0; var fp = 0; var fn = 0;
        foreach (var g in gt) if (dt.Contains(g)) tp++; else fn++;
        foreach (var d in dt) if (!gt.Contains(d)) fp++;
        return new Metrics { TruePositives = tp, FalsePositives = fp, FalseNegatives = fn };
    }
}
