using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Seeker.Core;

// Resolve proxy endpoints independently of Windows DNS while the TUN owns DNS.
// The HTTPS endpoint is an IP literal and certificate validation stays enabled.
public static class SystemTunBootstrap
{
    private static int active;
    private static readonly ConcurrentDictionary<string, (IPAddress Address, DateTimeOffset Until)> cache = new(StringComparer.OrdinalIgnoreCase);
    public static bool Active => Volatile.Read(ref active) != 0;
    internal static void SetActive(bool value)
    {
        Volatile.Write(ref active, value ? 1 : 0);
        if (!value) cache.Clear();
    }

    // Resolve before installing TUN routes. Resolving the proxy through its own
    // tunnel would otherwise depend on the connection being established.
    public static async Task<JsonObject> PrepareTunOutboundAsync(JsonObject outbound, CancellationToken token)
    {
        var host = (string?)outbound["settings"]?["address"] ?? throw new IOException("Missing proxy endpoint.");
        if (IPAddress.TryParse(host, out _)) return outbound;
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
        timeout.CancelAfter(TimeSpan.FromSeconds(8));
        try
        {
            var addresses = await Dns.GetHostAddressesAsync(host, timeout.Token).ConfigureAwait(false);
            PinResolvedEndpoint(outbound, host, addresses);
            return outbound;
        }
        catch (Exception ex) when (ex is SocketException or ArgumentException or IOException ||
            (ex is OperationCanceledException && !token.IsCancellationRequested))
        { throw new SystemTunException("Не удалось разрешить адрес VPN до запуска TUN.", ex); }
    }

    public static void PinResolvedEndpoint(JsonObject outbound, string host, IEnumerable<IPAddress> addresses)
    {
        var address = addresses.Where(a => !IPAddress.IsLoopback(a) && !a.Equals(IPAddress.Any) &&
            !a.Equals(IPAddress.IPv6Any) && !a.IsIPv6LinkLocal && !a.IsIPv6Multicast && !a.IsIPv4MappedToIPv6 &&
            (a.AddressFamily != AddressFamily.InterNetwork || a.GetAddressBytes()[0] < 224))
            .OrderBy(a => a.AddressFamily == AddressFamily.InterNetwork ? 0 : 1).FirstOrDefault()
            ?? throw new IOException("No usable proxy endpoint address.");
        ManagedTunSession.PinEndpoint(outbound, host, address);
    }

    public static async Task<JsonObject> PrepareOutboundAsync(JsonObject outbound, CancellationToken token)
    {
        if (!Active) return outbound;
        var host = (string?)outbound["settings"]?["address"] ?? throw new IOException("Missing proxy endpoint.");
        if (IPAddress.TryParse(host, out _)) return outbound;
        if (cache.TryGetValue(host, out var saved) && saved.Until > DateTimeOffset.UtcNow)
        {
            ManagedTunSession.PinEndpoint(outbound, host, saved.Address);
            return outbound;
        }
        using var handler = new SocketsHttpHandler { UseProxy = false, AllowAutoRedirect = false };
        using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(8) };
        client.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/dns-json"));
        IPAddress? result = null;
        foreach (var type in new[] { "A", "AAAA" })
        {
            using var response = await client.GetAsync(
                "https://1.1.1.1/dns-query?name=" + Uri.EscapeDataString(host) + "&type=" + type,
                HttpCompletionOption.ResponseHeadersRead, token).ConfigureAwait(false);
            response.EnsureSuccessStatusCode();
            using var stream = await response.Content.ReadAsStreamAsync(token).ConfigureAwait(false);
            using var buffer = new MemoryStream();
            var chunk = new byte[4096];
            int n;
            while ((n = await stream.ReadAsync(chunk, token).ConfigureAwait(false)) > 0)
            {
                if (buffer.Length + n > 65536) throw new IOException("DNS response too large.");
                buffer.Write(chunk, 0, n);
            }
            using var json = JsonDocument.Parse(buffer.ToArray());
            if (json.RootElement.TryGetProperty("Status", out var status) && status.GetInt32() != 0)
                throw new IOException("DNS resolution failed.");
            if (json.RootElement.TryGetProperty("Answer", out var answers))
                foreach (var answer in answers.EnumerateArray())
                    if (answer.TryGetProperty("type", out var t) && t.GetInt32() is 1 or 28 &&
                        answer.TryGetProperty("data", out var data) && IPAddress.TryParse(data.GetString(), out var ip) &&
                        !IPAddress.IsLoopback(ip) && !ip.Equals(IPAddress.Any) && !ip.Equals(IPAddress.IPv6Any))
                    { result = ip; break; }
            if (result is not null) break;
        }
        if (result is null) throw new IOException("Proxy endpoint could not be resolved.");
        if (cache.Count >= 1024) cache.Clear();
        cache[host] = (result, DateTimeOffset.UtcNow.AddMinutes(2));
        ManagedTunSession.PinEndpoint(outbound, host, result);
        return outbound;
    }
}
