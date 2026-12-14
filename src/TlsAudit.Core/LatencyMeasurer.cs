using System.Diagnostics;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

namespace TlsAudit.Core;

public class LatencyStats
{
    public string Container { get; set; } = "";
    public int Port { get; set; }
    public int Samples { get; set; }
    public double MeanMs { get; set; }
    public double MedianMs { get; set; }
    public double StdDevMs { get; set; }
    public double MinMs { get; set; }
    public double MaxMs { get; set; }
    public double P95Ms { get; set; }
    public double P99Ms { get; set; }
}

public static class LatencyMeasurer
{
    public static LatencyStats Measure(string container, int port, int iterations = 500, bool useOpenSsl = false)
    {
        var times = new List<double>();

        for (int i = 0; i < iterations; i++)
        {
            try
            {
                var ms = useOpenSsl
                    ? MeasureWithOpenSsl(port)
                    : MeasureWithSslStream(port);

                if (ms > 0) times.Add(ms);
            }
            catch
            {
                // baglanti basarisiz olursa atla
            }
        }

        if (times.Count == 0)
            throw new InvalidOperationException($"No successful connections to {container}:{port}");

        times.Sort();
        var mean = times.Average();
        var median = times[times.Count / 2];
        var stdDev = Math.Sqrt(times.Select(t => Math.Pow(t - mean, 2)).Average());
        var p95 = times[(int)(times.Count * 0.95)];
        var p99 = times[(int)(times.Count * 0.99)];

        return new LatencyStats
        {
            Container = container,
            Port = port,
            Samples = times.Count,
            MeanMs = Math.Round(mean, 2),
            MedianMs = Math.Round(median, 2),
            StdDevMs = Math.Round(stdDev, 2),
            MinMs = Math.Round(times.First(), 2),
            MaxMs = Math.Round(times.Last(), 2),
            P95Ms = Math.Round(p95, 2),
            P99Ms = Math.Round(p99, 2)
        };
    }

    private static double MeasureWithSslStream(int port)
    {
        var sw = Stopwatch.StartNew();
        using var client = new TcpClient("localhost", port);
        using var ssl = new SslStream(client.GetStream(), false,
            (_, _, _, _) => true);

        ssl.AuthenticateAsClient(new SslClientAuthenticationOptions
        {
            TargetHost = "localhost",
            EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck
        });

        sw.Stop();
        return sw.Elapsed.TotalMilliseconds;
    }

    private static double MeasureWithOpenSsl(int port)
    {
        var sw = Stopwatch.StartNew();
        var psi = new ProcessStartInfo
        {
            FileName = "openssl",
            Arguments = $"s_client -connect localhost:{port} -tls1_3 -brief",
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };

        using var process = new Process { StartInfo = psi };
        process.Start();
        process.StandardInput.Close();
        process.WaitForExit(5000);
        sw.Stop();

        var output = process.StandardOutput.ReadToEnd() + process.StandardError.ReadToEnd();
        if (!output.Contains("TLSv1.3")) return 0;

        return sw.Elapsed.TotalMilliseconds;
    }

    public static double CohensD(LatencyStats a, LatencyStats b)
    {
        var pooledStd = Math.Sqrt((Math.Pow(a.StdDevMs, 2) + Math.Pow(b.StdDevMs, 2)) / 2);
        if (pooledStd == 0) return 0;
        return Math.Round((b.MeanMs - a.MeanMs) / pooledStd, 3);
    }
}
