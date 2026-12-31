using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Seeker.Core;

public sealed class ImportedServer
{
    private readonly JsonObject outbound;
    public string Name { get; }
    public string Id { get; private init; }
    public bool ExplicitEndpoint { get; private init; }
    public ImportedServer OriginalEndpoint() => new(Name, outbound) { Id = Id, ExplicitEndpoint = true };
    public int Mss { get; private init; }
    public bool CanTryMss => (string?)outbound["protocol"] is "vless" or "vmess" or "trojan" &&
        outbound["streamSettings"] is JsonObject stream && stream["sockopt"]==null &&
        (string?)stream["network"] is null or "tcp" or "raw" or "ws" or "grpc" &&
        outbound["settings"]?["port"] is not null;
    public ImportedServer WithMss(int size)=>CanTryMss && MssBridge.Sizes.Contains(size)
        ? new(Name,outbound) { Id=Id,ExplicitEndpoint=true,Mss=size } : this;
    public bool CanTryMux => !outbound.ContainsKey("mux") && outbound["settings"] is JsonObject fields && !fields.ContainsKey("multiplex") &&
        (string?)outbound["protocol"] is "vless" or "vmess" &&
        (string?)outbound["streamSettings"]?["network"] is null or "tcp" or "raw" or "ws" &&
        string.IsNullOrEmpty((string?)outbound["settings"]?["flow"]) &&
        outbound["settings"]?["vnext"]==null && outbound["streamSettings"]?["security"]?.ToString()!="reality";
    public ImportedServer WithMux()
    {
        if (!CanTryMux) return this;
        var config=CreateXrayOutbound();
        config["settings"]!["multiplex"]=new JsonObject { ["maxInnerConns"]=4 };
        return new(Name,config) { Id=Id,ExplicitEndpoint=true };
    }
    public bool CanTryFastOpen => outbound["streamSettings"] is JsonObject stream &&
        (string?)stream["network"] is null or "tcp" or "raw" or "ws" or "grpc" &&
        (stream["sockopt"] == null || stream["sockopt"] is JsonObject opts && !opts.ContainsKey("tcpFastOpen"));
    public ImportedServer WithFastOpen()
    {
        if (!CanTryFastOpen) return this;
        var config = CreateXrayOutbound();
        var options = config["streamSettings"]!["sockopt"] ??= new JsonObject();
        options["tcpFastOpen"] = true;
        return new(Name,config) { Id = Id, ExplicitEndpoint = true };
    }
    public ImportedServer AtAddress(System.Net.IPAddress ip)
    {
        var config = CreateXrayOutbound();
        var host = (string?)config["settings"]?["address"] ?? throw new FormatException("Missing endpoint");
        ManagedTunSession.PinEndpoint(config,host,ip);
        return new(Name,config) { Id = Id, ExplicitEndpoint = true };
    }
    private readonly Lazy<EngineKind[]> compatibleEngines;
    public IReadOnlyList<EngineKind> CompatibleEngines => compatibleEngines.Value;

    internal ImportedServer(string name, JsonObject outbound)
    {
        Name = name;
        this.outbound = (JsonObject)outbound.DeepClone();
        Id = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(
            Canonical(this.outbound))));
        compatibleEngines = new(() =>
        {
            var result = new List<EngineKind> { EngineKind.Xray };
            foreach (var engine in new[] { EngineKind.SingBox, EngineKind.Mihomo })
            {
                try { _ = EngineConfiguration.Build(engine, this.outbound, 10001, 10001, null, null); result.Add(engine); }
                catch (Exception ex) when (ex is IOException or FormatException or InvalidOperationException or ArgumentException) { }
            }
            return result.ToArray();
        });
    }

    public JsonObject CreateXrayOutbound() => (JsonObject)outbound.DeepClone();
    public string? EngineCompatibilityReason(EngineKind engine)
    {
        if (CompatibleEngines.Contains(engine)) return null;
        var stream = outbound["streamSettings"] as JsonObject;
        if (stream?["finalmask"] is JsonObject { Count: > 0 } mask)
            return mask["tcp"] is JsonArray tcp && tcp.Any(n => n is JsonObject o && o["type"]?.ToString() == "fragment")
                ? "Xray finalmask с фрагментацией TCP" : "Параметры Xray finalmask";
        if (stream?["network"]?.ToString() == "grpc") return "Неподдерживаемые параметры gRPC";
        return "Неподдерживаемые параметры транспорта или TLS";
    }
    public override string ToString() => "ImportedServer [redacted]";

    private static string Canonical(JsonNode? node) => node switch
    {
        JsonObject obj => "{" + string.Join(",", obj.OrderBy(p => p.Key, StringComparer.Ordinal)
            .Select(p => JsonSerializer.Serialize(p.Key) + ":" + Canonical(p.Value))) + "}",
        JsonArray array => "[" + string.Join(",", array.Select(Canonical)) + "]",
        _ => node?.ToJsonString() ?? "null"
    };
}

public sealed record ImportResult(IReadOnlyList<ImportedServer> Servers, int Unsupported, int Invalid);

public static class XraySubscriptionImporter
{
    public static ImportedServer FromLink(string link)
    {
        if (!link.StartsWith("vless://", StringComparison.OrdinalIgnoreCase))
            return ShareLinkImporter.Parse(link);
        var p = ServerImporter.Parse(link);
        var settings = new JsonObject
        {
            ["address"] = p.Host, ["port"] = p.Port, ["id"] = p.UserId, ["encryption"] = "none"
        };
        if (p.Flow is not null) settings["flow"] = p.Flow;
        var stream = new JsonObject { ["network"] = p.Transport, ["security"] = p.Security };
        if (p.Security != "none")
        {
            var tls = new JsonObject();
            if (p.ServerName is not null) tls["serverName"] = p.ServerName;
            if (p.Fingerprint is not null) tls["fingerprint"] = p.Fingerprint;
            if (p.Security == "reality")
            {
                tls["publicKey"] = p.PublicKey;
                if (p.ShortId is not null) tls["shortId"] = p.ShortId;
                if (p.SpiderX is not null) tls["spiderX"] = p.SpiderX;
            }
            else if (p.Alpn is not null)
                tls["alpn"] = new JsonArray(p.Alpn.Split(',').Select(s => (JsonNode?)JsonValue.Create(s)).ToArray());
            stream[p.Security + "Settings"] = tls;
        }
        if (p.Transport == "grpc")
            stream["grpcSettings"] = new JsonObject { ["serviceName"] = p.ServiceName };
        if (p.Transport == "ws")
        {
            var ws = new JsonObject { ["path"] = p.Path ?? "/" };
            if (p.HostHeader is not null) ws["headers"] = new JsonObject { ["Host"] = p.HostHeader };
            stream["wsSettings"] = ws;
        }
        var outbound = new JsonObject
        {
            ["tag"] = "proxy", ["protocol"] = "vless", ["settings"] = settings, ["streamSettings"] = stream
        };
        return new ImportedServer(p.Name, Normalize(outbound));
    }

    public static ImportResult Parse(string json)
    {
        if (string.IsNullOrWhiteSpace(json)) throw new FormatException("Empty subscription.");
        var content = json.Trim().TrimStart('\uFEFF').TrimStart();
        if (!content.StartsWith('{') && !content.StartsWith('['))
            return ParseShareList(content);
        JsonNode? root;
        try { root = JsonNode.Parse(json, documentOptions: new JsonDocumentOptions { MaxDepth = 48 }); }
        catch (JsonException) { throw new FormatException("Invalid subscription JSON."); }
        var configs = root is JsonArray array ? array.ToArray() : new[] { root };
        var servers = new List<ImportedServer>();
        var ids = new HashSet<string>(StringComparer.Ordinal);
        int unsupported = 0, invalid = 0;
        foreach (var config in configs)
        {
            if (config is not JsonObject obj || obj["outbounds"] is not JsonArray outbounds)
            { invalid++; continue; }
            foreach (var item in outbounds)
            {
                if (item is not JsonObject outbound) { invalid++; continue; }
                var protocol = StringValue(outbound["protocol"]);
                if (protocol is "freedom" or "blackhole" or "dns") continue;
                if (protocol is not ("vless" or "trojan" or "shadowsocks" or "vmess")) { unsupported++; continue; }
                try
                {
                    var normalized = Normalize(outbound);
                    var name = StringValue(obj["remarks"]) ?? protocol!.ToUpperInvariant();
                    var server = new ImportedServer(name, normalized);
                    if (ids.Add(server.Id)) servers.Add(server);
                }
                catch (Exception ex) when (ex is FormatException or InvalidOperationException or
                                           ArgumentException or NullReferenceException)
                { invalid++; }
            }
        }
        return new(servers, unsupported, invalid);
    }

    private static ImportResult ParseShareList(string content)
    {
        if (content.Length > 8 * 1024 * 1024) throw new FormatException("Subscription too large.");
        if (!content.Contains("://", StringComparison.Ordinal))
        {
            try
            {
                var encoded = string.Concat(content.Where(c => !char.IsWhiteSpace(c)))
                    .Replace('-', '+').Replace('_', '/');
                encoded = encoded.PadRight((encoded.Length + 3) / 4 * 4, '=');
                content = new UTF8Encoding(false, true).GetString(Convert.FromBase64String(encoded))
                    .Trim().TrimStart('\uFEFF');
                if (content.TrimStart().StartsWith('{') || content.TrimStart().StartsWith('['))
                    return Parse(content);
            }
            catch (Exception ex) when (ex is FormatException or DecoderFallbackException)
            { throw new FormatException("Invalid subscription format."); }
        }
        var lines = content.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (lines.Length > 10000) throw new FormatException("Too many subscription entries.");
        var servers = new List<ImportedServer>();
        var ids = new HashSet<string>(StringComparer.Ordinal);
        int unsupported = 0, invalid = 0;
        foreach (var line in lines)
        {
            if (!line.Contains("://", StringComparison.Ordinal)) { invalid++; continue; }
            if (!line.StartsWith("vless://", StringComparison.OrdinalIgnoreCase) &&
                !line.StartsWith("trojan://", StringComparison.OrdinalIgnoreCase) &&
                !line.StartsWith("vmess://", StringComparison.OrdinalIgnoreCase) &&
                !line.StartsWith("ss://", StringComparison.OrdinalIgnoreCase)) { unsupported++; continue; }
            try
            {
                var server = FromLink(line);
                if (ids.Add(server.Id)) servers.Add(server);
            }
            catch (FormatException) { invalid++; }
        }
        return new(servers, unsupported, invalid);
    }

    private static string? StringValue(JsonNode? node) =>
        node is JsonValue value && value.TryGetValue<string>(out var text) ? text : null;

    private static JsonObject Normalize(JsonObject source)
    {
        var protocol = StringValue(source["protocol"]) ?? throw new FormatException();
        var settings = source["settings"] as JsonObject ?? throw new FormatException();
        JsonObject flat;
        if (protocol is "vless" or "vmess" && settings["vnext"] is JsonArray next && next.Count == 1 &&
            next[0] is JsonObject server && server["users"] is JsonArray users &&
            users.Count == 1 && users[0] is JsonObject user)
        {
            flat = (JsonObject)user.DeepClone();
            flat["address"] = server["address"]?.DeepClone();
            flat["port"] = server["port"]?.DeepClone();
        }
        else flat = (JsonObject)settings.DeepClone();
        bool Allowed(string key) => key is "address" or "port" || protocol switch
        {
            "vless" => key is "id" or "flow" or "encryption",
            "vmess" => key is "id" or "security",
            "trojan" => key == "password",
            "shadowsocks" => key is "method" or "password",
            _ => false
        };
        if (flat.Any(p => !Allowed(p.Key)))
            throw new FormatException();
        if (string.IsNullOrWhiteSpace(StringValue(flat["address"])) ||
            flat["port"] is not JsonValue portValue || !portValue.TryGetValue<int>(out var port) ||
            port is < 1 or > 65535)
            throw new FormatException();
        if (protocol is "vless" or "vmess" && !Guid.TryParseExact(StringValue(flat["id"]), "D", out _))
            throw new FormatException();
        if (protocol is "trojan" or "shadowsocks" && string.IsNullOrEmpty(StringValue(flat["password"])))
            throw new FormatException();
        if (protocol == "shadowsocks" && string.IsNullOrEmpty(StringValue(flat["method"]))) throw new FormatException();
        if (protocol == "vless") flat["encryption"] ??= "none";
        var stream = source["streamSettings"] as JsonObject ?? throw new FormatException();
        var allowed = new HashSet<string>(StringComparer.Ordinal)
        {
            "network", "security", "tcpSettings", "rawSettings", "grpcSettings",
            "wsSettings", "tlsSettings", "realitySettings", "finalmask"
        };
        if (stream.Any(p => !allowed.Contains(p.Key))) throw new FormatException();
        var network = StringValue(stream["network"]) ?? "tcp";
        var security = StringValue(stream["security"]) ?? "none";
        if (network is not ("tcp" or "raw" or "grpc" or "ws") ||
            security is not ("none" or "tls" or "reality"))
            throw new FormatException();
        if (security == "reality" &&
            (stream["realitySettings"] is not JsonObject reality ||
             string.IsNullOrWhiteSpace(StringValue(reality["publicKey"])) ||
             string.IsNullOrWhiteSpace(StringValue(reality["serverName"]))))
            throw new FormatException();
        return new JsonObject
        {
            ["tag"] = "proxy", ["protocol"] = protocol,
            ["settings"] = flat, ["streamSettings"] = stream.DeepClone()
        };
    }
}
