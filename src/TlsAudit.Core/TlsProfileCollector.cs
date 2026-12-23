using System.Diagnostics;
using System.Net.Sockets;

namespace TlsAudit.Core;

public static class TlsProfileCollector
{
    public static TlsProfile Collect(string container, string host, int port)
    {
        var profile = new TlsProfile
        {
            Container = container,
            Port = port,
            Timestamp = System.DateTime.UtcNow
        };

        profile.Endpoint = CollectEndpoint(host);
        profile.Tcp = CollectTcp(host, port);

        // Sonraki parcalarda doldurulacak:
        // profile.Tls         = CollectTls(host, port);
        // profile.Protocols   = CollectProtocols(host, port);
        // profile.Certificate = CollectCertificate(host, port);
        // profile.Http        = CollectHttp(host, port);
        // profile.Ocsp        = CollectOcsp(host, port);
        // profile.Ciphers     = CollectWeakCiphers(host, port);

        return profile;
    }

    private static EndpointInfo CollectEndpoint(string host)
    {
        var info = new EndpointInfo { Host = host };

        try
        {
            var addresses = System.Net.Dns.GetHostAddresses(host);
            if (addresses.Length > 0)
            {
                info.ResolvedIp = addresses[0].ToString();
                info.ResolvedFamily = addresses[0].AddressFamily == AddressFamily.InterNetwork
                    ? "IPv4" : "IPv6";
            }
        }
        catch
        {
            // DNS cozumlemesi basarisizsa alanlar bos kalir
        }

        return info;
    }

    private static TcpInfo CollectTcp(string host, int port)
    {
        var info = new TcpInfo { RemotePort = port };
        var sw = Stopwatch.StartNew();

        try
        {
            using var client = new TcpClient();
            client.Connect(host, port);
            sw.Stop();

            info.Connected = true;
            info.ConnectTimeMs = System.Math.Round(sw.Elapsed.TotalMilliseconds, 2);

            if (client.Client.LocalEndPoint is System.Net.IPEndPoint local)
                info.LocalPort = local.Port;
            if (client.Client.RemoteEndPoint is System.Net.IPEndPoint remote)
                info.RemotePort = remote.Port;
        }
        catch (System.Exception ex)
        {
            sw.Stop();
            info.Connected = false;
            info.ConnectTimeMs = System.Math.Round(sw.Elapsed.TotalMilliseconds, 2);
            info.Error = ex.GetType().Name + ": " + ex.Message;
        }

        return info;
    }
}
