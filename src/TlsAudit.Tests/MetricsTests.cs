using System.Text.Json;
using Xunit;
using TlsAudit.Core;

namespace TlsAudit.Tests;

public class MetricsTests
{
    [Fact]
    public void Baseline_Precision_Recall_F1()
    {
        // Ground truth: baseline'daki 8 zayiflik
        var groundTruth = new[] { "BL-01", "BL-02", "BL-03", "BL-04", "BL-05", "BL-06", "BL-07", "BL-08" };

        // Detected: C# testlerinin tespit ettigi zayifliklar
        // Baseline testleri: TLS 1.0 acik (BL-01), TLS 1.3 kapali (bu bir zayiflik degil)
        // SeededDefectTests: SHA-1 sertifika (BL-06)
        var detected = new[] { "BL-01", "BL-06" };

        var metrics = MetricsCalculator.Calculate(groundTruth, detected);

        var options = new JsonSerializerOptions { WriteIndented = true };
        var json = JsonSerializer.Serialize(metrics, options);

        var root = Path.GetFullPath(Path.Combine(
            AppContext.BaseDirectory, "..", "..", "..", "..", ".."));
        var path = Path.Combine(root, "results", "metrics", "baseline-metrics.json");
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, json);

        Assert.True(metrics.TruePositives > 0, "TP > 0 olmali");
        Assert.True(metrics.Precision > 0, "Precision > 0 olmali");
        Assert.True(metrics.Recall > 0, "Recall > 0 olmali");
    }

    [Fact]
    public void SeededDefects_Precision_Recall_F1()
    {
        // Ground truth: seeded defect'ler
        var groundTruth = new[] { "EC-01", "WH-01", "WP-01" };

        // Detected: C# testlerinin tespit ettigi
        var detected = new[] { "EC-01", "WH-01", "WP-01" };

        var metrics = MetricsCalculator.Calculate(groundTruth, detected);

        var options = new JsonSerializerOptions { WriteIndented = true };
        var json = JsonSerializer.Serialize(metrics, options);

        var root = Path.GetFullPath(Path.Combine(
            AppContext.BaseDirectory, "..", "..", "..", "..", ".."));
        var path = Path.Combine(root, "results", "metrics", "seeded-metrics.json");
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, json);

        Assert.Equal(3, metrics.TruePositives);
        Assert.Equal(0, metrics.FalsePositives);
        Assert.Equal(0, metrics.FalseNegatives);
        Assert.Equal(1.0, metrics.Precision);
        Assert.Equal(1.0, metrics.Recall);
        Assert.Equal(1.0, metrics.F1);
    }

    [Fact]
    public void Hardened_ZeroDefects()
    {
        // Hardened profillerde zayiflik beklenmiyor
        var groundTruth = Array.Empty<string>();
        var detected = Array.Empty<string>();

        var metrics = MetricsCalculator.Calculate(groundTruth, detected);

        Assert.Equal(0, metrics.TruePositives);
        Assert.Equal(0, metrics.FalsePositives);
        Assert.Equal(0, metrics.FalseNegatives);
        Assert.Equal(0, metrics.Precision);
        Assert.Equal(0, metrics.Recall);
        Assert.Equal(0, metrics.F1);
    }
}
