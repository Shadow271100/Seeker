namespace Seeker.Core;

public sealed record ServerProfile(string Name, string Host, int Port, string UserId,
    string Transport, string Security, string? ServerName, string? PublicKey, string? ShortId,
    string? Path, string? ServiceName, string? Flow, string? Fingerprint,
    string? HostHeader = null, string? Alpn = null, string? SpiderX = null)
{
    public override string ToString() => "ServerProfile [redacted]";
}

public static class ServerImporter
{
    public static ServerProfile Parse(string link)
    {
        static FormatException Invalid() => new("Invalid or unsupported VLESS configuration.");
        if (string.IsNullOrWhiteSpace(link) ||
            !Uri.TryCreate(link, UriKind.Absolute, out var uri) ||
            !uri.Scheme.Equals("vless", StringComparison.OrdinalIgnoreCase) ||
            string.IsNullOrEmpty(uri.Host) || uri.Port is < 1 or > 65535 ||
            !Guid.TryParseExact(Uri.UnescapeDataString(uri.UserInfo), "D", out var id))
            throw Invalid();

        var query = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var pair in uri.Query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var parts = pair.Split('=', 2);
            var key = Uri.UnescapeDataString(parts[0]);
            var value = parts.Length == 2 ? Uri.UnescapeDataString(parts[1]) : "";
            if (key.ToLowerInvariant() is not ("type" or "security" or "sni" or "pbk" or "sid" or
                "path" or "servicename" or "flow" or "fp" or "host" or "alpn" or "spx" or "encryption") ||
                !query.TryAdd(key, value)) throw Invalid();
        }
        string? Get(string key) => query.TryGetValue(key, out var value) && value.Length > 0 ? value : null;
        var transport = (Get("type") ?? "tcp").ToLowerInvariant();
        var security = (Get("security") ?? "none").ToLowerInvariant();
        if (transport is not ("tcp" or "raw" or "grpc" or "ws") ||
            security is not ("none" or "tls" or "reality") ||
            (security == "reality" && (Get("pbk") is null || Get("sni") is null)) ||
            (transport == "grpc" && Get("serviceName") is null) ||
            (Get("encryption") is { } encryption && encryption != "none"))
            throw Invalid();
        var name = Uri.UnescapeDataString(uri.Fragment.TrimStart('#'));
        return new(name.Length == 0 ? uri.IdnHost : name, uri.IdnHost.Trim('[', ']'), uri.Port,
            id.ToString("D"), transport == "raw" ? "tcp" : transport, security,
            Get("sni"), Get("pbk"), Get("sid"), Get("path"), Get("serviceName"), Get("flow"), Get("fp"),
            Get("host"), Get("alpn"), Get("spx"));
    }
}
