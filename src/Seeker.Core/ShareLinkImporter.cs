using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Seeker.Core;

internal static class ShareLinkImporter
{
    private const string PlaceholderId = "11111111-2222-4333-8444-555555555555";

    internal static ImportedServer Parse(string link)
    {
        static FormatException Invalid() => new("Invalid or unsupported share link.");
        if (link.StartsWith("vmess://", StringComparison.OrdinalIgnoreCase)) return ParseVmess(link[8..]);
        if (link.StartsWith("ss://", StringComparison.OrdinalIgnoreCase))
        {
            var parts = link[5..].Split('#', 2);
            if (!parts[0].Contains('@'))
            {
                if (parts[0].Contains('?')) throw Invalid();
                try
                {
                    var encoded = parts[0].Replace('-', '+').Replace('_', '/');
                    encoded = encoded.PadRight((encoded.Length + 3) / 4 * 4, '=');
                    var decoded = new UTF8Encoding(false, true).GetString(Convert.FromBase64String(encoded));
                    int at = decoded.LastIndexOf('@');
                    if (at <= 0 || at == decoded.Length - 1) throw Invalid();
                    link = "ss://" + Uri.EscapeDataString(decoded[..at]) + "@" + decoded[(at + 1)..] +
                        (parts.Length == 2 ? "#" + parts[1] : "");
                }
                catch (Exception ex) when (ex is FormatException or DecoderFallbackException) { throw Invalid(); }
            }
        }
        if (!Uri.TryCreate(link, UriKind.Absolute, out var uri) || uri.Scheme is not ("trojan" or "ss"))
            throw Invalid();
        if (uri.Port is < 1 or > 65535 || string.IsNullOrEmpty(uri.Host)) throw Invalid();
        string credential = Uri.UnescapeDataString(uri.UserInfo);
        if (string.IsNullOrEmpty(credential)) throw Invalid();
        string name = Uri.UnescapeDataString(uri.Fragment.TrimStart('#'));
        if (name.Length == 0) name = uri.IdnHost;
        JsonObject settings = new() { ["address"] = uri.IdnHost.Trim('[', ']'), ["port"] = uri.Port };
        JsonObject stream;
        string protocol;
        if (uri.Scheme == "ss")
        {
            if (uri.Query.Length != 0 || uri.AbsolutePath is not ("" or "/")) throw Invalid();
            if (!credential.Contains(':'))
            {
                try
                {
                    var encoded = credential.Replace('-', '+').Replace('_', '/');
                    encoded = encoded.PadRight((encoded.Length + 3) / 4 * 4, '=');
                    credential = new UTF8Encoding(false, true).GetString(Convert.FromBase64String(encoded));
                }
                catch (Exception ex) when (ex is FormatException or DecoderFallbackException) { throw Invalid(); }
            }
            var pair = credential.Split(':', 2);
            if (pair.Length != 2 || string.IsNullOrWhiteSpace(pair[0]) || pair[1].Length == 0) throw Invalid();
            settings["method"] = pair[0];
            settings["password"] = pair[1];
            stream = new JsonObject { ["network"] = "tcp", ["security"] = "none" };
            protocol = "shadowsocks";
        }
        else
        {
            if (uri.AbsolutePath is not ("" or "/")) throw Invalid();
            // Reuse the transport parser so unsupported parameters are never silently dropped.
            string query = uri.Query;
            if (!query.Split('&', StringSplitOptions.RemoveEmptyEntries)
                .Any(p => p.TrimStart('?').StartsWith("security=", StringComparison.OrdinalIgnoreCase)))
                query += (query.Length == 0 ? "?" : "&") + "security=tls";
            var transport = ServerImporter.Parse("vless://" + PlaceholderId + "@" + uri.Authority.Split('@').Last() + query);
            var template = XraySubscriptionImporter.FromLink("vless://" + PlaceholderId + "@" +
                uri.Authority.Split('@').Last() + query).CreateXrayOutbound();
            if (transport.Flow is not null) throw Invalid();
            stream = (JsonObject)template["streamSettings"]!.DeepClone();
            settings["password"] = credential;
            protocol = "trojan";
        }
        return new ImportedServer(name, new JsonObject
        {
            ["tag"] = "proxy", ["protocol"] = protocol, ["settings"] = settings, ["streamSettings"] = stream
        });
    }

    private static ImportedServer ParseVmess(string payload)
    {
        static FormatException Invalid() => new("Invalid or unsupported VMess link.");
        try
        {
            if (payload.Length > 65536) throw Invalid();
            var encoded = payload.Replace('-', '+').Replace('_', '/');
            encoded = encoded.PadRight((encoded.Length + 3) / 4 * 4, '=');
            var json = new UTF8Encoding(false, true).GetString(Convert.FromBase64String(encoded));
            var obj = JsonNode.Parse(json) as JsonObject ?? throw Invalid();
            string? Get(string key) => obj[key] switch
            {
                null => null,
                JsonValue v when v.TryGetValue<string>(out var s) => s,
                JsonValue v when v.TryGetValue<int>(out var i) => i.ToString(System.Globalization.CultureInfo.InvariantCulture),
                _ => throw Invalid()
            };
            if (obj.Any(p => p.Key is not ("v" or "ps" or "add" or "port" or "id" or "aid" or
                "scy" or "net" or "type" or "host" or "path" or "tls" or "sni" or "alpn" or "fp")) ||
                Get("aid") is not (null or "" or "0") || Get("type") is not (null or "" or "none") ||
                !Guid.TryParseExact(Get("id"), "D", out var id) ||
                !int.TryParse(Get("port"), out int port) || port is < 1 or > 65535)
                throw Invalid();
            string host = Get("add") ?? throw Invalid();
            if (Uri.CheckHostName(host.Trim('[', ']')) == UriHostNameType.Unknown) throw Invalid();
            string network = Get("net") is null or "" ? "tcp" : Get("net")!;
            string security = Get("tls") is null or "" ? "none" : Get("tls")!;
            if (network is not ("tcp" or "ws" or "grpc") || security is not ("none" or "tls")) throw Invalid();
            string cipher = Get("scy") is null or "" ? "auto" : Get("scy")!;
            if (cipher is not ("auto" or "aes-128-gcm" or "chacha20-poly1305" or "none" or "zero")) throw Invalid();
            var stream = new JsonObject { ["network"] = network, ["security"] = security };
            if (security == "tls")
            {
                var tls = new JsonObject();
                if (Get("sni") is { Length: > 0 } sni) tls["serverName"] = sni;
                if (Get("fp") is { Length: > 0 } fp) tls["fingerprint"] = fp;
                if (Get("alpn") is { Length: > 0 } alpn)
                    tls["alpn"] = new JsonArray(alpn.Split(',').Select(s => (JsonNode?)JsonValue.Create(s)).ToArray());
                stream["tlsSettings"] = tls;
            }
            else if (Get("sni") is { Length: > 0 } || Get("fp") is { Length: > 0 } || Get("alpn") is { Length: > 0 })
                throw Invalid();
            if (network == "ws")
            {
                var ws = new JsonObject { ["path"] = Get("path") is { Length: > 0 } path ? path : "/" };
                if (Get("host") is { Length: > 0 } h) ws["headers"] = new JsonObject { ["Host"] = h };
                stream["wsSettings"] = ws;
            }
            else if (network == "grpc")
            {
                if (Get("host") is { Length: > 0 } || Get("path") is not { Length: > 0 } service) throw Invalid();
                stream["grpcSettings"] = new JsonObject { ["serviceName"] = service };
            }
            else if (Get("host") is { Length: > 0 } || Get("path") is { Length: > 0 } and not "/") throw Invalid();
            return new ImportedServer(Get("ps") is { Length: > 0 } name ? name : host, new JsonObject
            {
                ["tag"] = "proxy", ["protocol"] = "vmess",
                ["settings"] = new JsonObject { ["address"] = host.Trim('[', ']'), ["port"] = port,
                    ["id"] = id.ToString("D"), ["security"] = cipher }, ["streamSettings"] = stream
            });
        }
        catch (Exception ex) when (ex is JsonException or DecoderFallbackException or InvalidOperationException or ArgumentException)
        { throw Invalid(); }
    }
}
