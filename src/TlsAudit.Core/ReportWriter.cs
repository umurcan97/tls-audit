using System.Text.Json;

namespace TlsAudit.Core;

public static class ReportWriter
{
    private static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    public static void Write(AuditReport report, string path)
    {
        // Test calisma dizini bin/Debug/net11.0 altinda olur;
        // proje kokune (tls-audit/) cikip oraya yaz.
        var baseDir = AppContext.BaseDirectory;
        var root = Path.GetFullPath(Path.Combine(baseDir, "..", "..", "..", "..", ".."));
        var fullPath = Path.IsPathRooted(path) ? path : Path.Combine(root, path);

        var dir = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrEmpty(dir))
            Directory.CreateDirectory(dir);

        var json = JsonSerializer.Serialize(report, Options);
        File.WriteAllText(fullPath, json);
    }
}
