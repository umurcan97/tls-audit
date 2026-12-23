using System.Text.Json;

namespace TlsAudit.Core;

public static class ProfileWriter
{
    private static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    public static void Write(TlsProfile profile, string path)
    {
        // Test calisma dizini bin/Debug/net11.0 altinda olur;
        // proje kokune (tls-audit/) cikip oraya yaz.
        var baseDir = AppContext.BaseDirectory;
        var root = Path.GetFullPath(Path.Combine(baseDir, "..", "..", "..", "..", ".."));
        var fullPath = Path.IsPathRooted(path) ? path : Path.Combine(root, path);

        var dir = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrEmpty(dir))
            Directory.CreateDirectory(dir);

        var json = JsonSerializer.Serialize(profile, Options);
        File.WriteAllText(fullPath, json);
    }

    public static void WriteAll(System.Collections.Generic.IEnumerable<TlsProfile> profiles, string directory)
    {
        foreach (var profile in profiles)
        {
            var path = Path.Combine(directory, profile.Container + ".json");
            Write(profile, path);
        }
    }
}
