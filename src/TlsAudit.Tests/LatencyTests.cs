using System.Text.Json;
using Xunit;
using TlsAudit.Core;

namespace TlsAudit.Tests;

public class LatencyTests
{
    [Fact]
    public void Measure_All_Configurations()
    {
        var baseline = LatencyMeasurer.Measure("baseline", 8443, 200, useOpenSsl: false);
        var intermediate = LatencyMeasurer.Measure("hardened-intermediate", 8444, 200, useOpenSsl: false);
        // hardened-modern sadece TLS 1.3 kabul eder; Windows 10 Schannel TLS 1.3 desteklemez
        var modern = LatencyMeasurer.Measure("hardened-modern", 8445, 50, useOpenSsl: true);

        var results = new List<LatencyStats> { baseline, intermediate, modern };

        var options = new JsonSerializerOptions { WriteIndented = true };
        var json = JsonSerializer.Serialize(results, options);

        var root = Path.GetFullPath(Path.Combine(
            AppContext.BaseDirectory, "..", "..", "..", "..", ".."));
        var path = Path.Combine(root, "results", "performance", "latency.json");
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, json);

        Assert.True(baseline.Samples > 0, "Baseline basarisiz");
        Assert.True(intermediate.Samples > 0, "Intermediate basarisiz");
        Assert.True(modern.Samples > 0, "Modern basarisiz");
    }
}
