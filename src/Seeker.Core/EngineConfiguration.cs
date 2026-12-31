using System.Net;
using System.Text.Json.Nodes;

namespace Seeker.Core;

public enum EngineKind { Xray, SingBox, Mihomo }

public static class EngineConfiguration
{
    // Translate only fields whose semantics are known. Reject everything else.
    public static JsonObject Build(EngineKind engine, JsonObject outbound, int port, int healthPort,
        int? httpPort, IReadOnlyCollection<string>? proxyHosts, string? physicalInterface = null)
    {
        if (engine == EngineKind.Xray) throw new ArgumentException("Xray uses its native configuration.");
        var settings = outbound["settings"] as JsonObject ?? throw new FormatException();
        if (settings.ContainsKey("multiplex")) throw new IOException("Xray Multiplex requires Xray.");
        bool localSocks=(string?)outbound["protocol"]=="socks" && (string?)settings["address"]=="127.0.0.1" &&
            physicalInterface==null && outbound["streamSettings"]==null;
        var stream = localSocks?new JsonObject():outbound["streamSettings"] as JsonObject ?? throw new FormatException();
        string? S(JsonNode? n) => n is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;
        string protocol = S(outbound["protocol"]) ?? throw new FormatException();
        string host = S(settings["address"]) ?? throw new FormatException();
        int serverPort = (int?)settings["port"] ?? throw new FormatException();
        string network = S(stream["network"]) ?? "tcp";
        string security = S(stream["security"]) ?? "none";
        if (!localSocks && protocol is not ("vless" or "vmess" or "trojan" or "shadowsocks") ||
            network is not ("tcp" or "raw" or "ws" or "grpc") ||
            security is not ("none" or "tls" or "reality") ||
            stream.Any(p => p.Key is not ("network" or "security" or "tcpSettings" or "rawSettings" or
                "wsSettings" or "grpcSettings" or "tlsSettings" or "realitySettings" or "finalmask")) ||
            (stream["finalmask"] is not null && stream["finalmask"] is not JsonObject { Count: 0 }) ||
            (stream["tcpSettings"] is not null && stream["tcpSettings"] is not JsonObject { Count: 0 }) ||
            (stream["rawSettings"] is not null && stream["rawSettings"] is not JsonObject { Count: 0 }))
            throw new IOException("Unsupported transport for this engine.");
        var tls = stream[security + "Settings"] as JsonObject ?? new();
        if (security != "none" && tls.Any(p => p.Key is not ("serverName" or "fingerprint" or "alpn" or
            "publicKey" or "shortId" or "spiderX") || p.Key == "spiderX" && !string.IsNullOrEmpty(S(p.Value))))
            throw new IOException("Unsupported TLS options for this engine.");
        var ws = stream["wsSettings"] as JsonObject ?? new();
        var grpc = stream["grpcSettings"] as JsonObject ?? new();
        if (network == "ws" && (ws.Any(p => p.Key is not ("path" or "headers")) ||
            ws["headers"] is JsonObject headers && headers.Any(p => !p.Key.Equals("host", StringComparison.OrdinalIgnoreCase))) ||
            network == "grpc" && grpc.Any(p => p.Key switch
            {
                "serviceName" => false,
                "authority" => !string.IsNullOrEmpty(S(p.Value)),
                "multiMode" => p.Value is not JsonValue v || !v.TryGetValue<bool>(out var multi) || multi,
                _ => true
            }))
            throw new IOException("Unsupported transport options for this engine.");
        string? sni = S(tls["serverName"]), fp = S(tls["fingerprint"]);
        var alpn = tls["alpn"]?.DeepClone();
        string? wsHost = (ws["headers"] as JsonObject)?.FirstOrDefault(p =>
            p.Key.Equals("host", StringComparison.OrdinalIgnoreCase)).Value?.GetValue<string>();
        static JsonArray Strings(IEnumerable<string> a) => new(a.Select(x => (JsonNode?)JsonValue.Create(x)).ToArray());
        var hosts = proxyHosts?.Select(RoutingHost.Normalize).Distinct().ToArray();
        if (engine == EngineKind.SingBox)
        {
            var proxy = new JsonObject { ["type"] = protocol == "shadowsocks" ? "shadowsocks" : protocol,
                ["tag"] = "proxy", ["server"] = host, ["server_port"] = serverPort };
            if (physicalInterface is not null) proxy["bind_interface"] = physicalInterface;
            if (protocol is "vless" or "vmess") proxy["uuid"] = settings["id"]?.DeepClone();
            if (protocol == "vless" && settings["flow"] is not null) proxy["flow"] = settings["flow"]?.DeepClone();
            if (protocol == "vmess") proxy["security"] = settings["security"]?.DeepClone() ?? JsonValue.Create("auto");
            if (protocol is "trojan" or "shadowsocks") proxy["password"] = settings["password"]?.DeepClone();
            if (protocol == "shadowsocks") proxy["method"] = settings["method"]?.DeepClone();
            if (security != "none")
            {
                var t = new JsonObject { ["enabled"] = true };
                if (sni is not null) t["server_name"] = sni;
                if (alpn is not null) t["alpn"] = alpn;
                if (fp is not null) t["utls"] = new JsonObject { ["enabled"] = true, ["fingerprint"] = fp };
                if (security == "reality")
                    t["reality"] = new JsonObject { ["enabled"] = true, ["public_key"] = tls["publicKey"]?.DeepClone(),
                        ["short_id"] = tls["shortId"]?.DeepClone() ?? JsonValue.Create("") };
                proxy["tls"] = t;
            }
            if (network == "ws")
            {
                var transport = new JsonObject { ["type"] = "ws", ["path"] = ws["path"]?.DeepClone() ?? JsonValue.Create("/") };
                if (wsHost is not null) transport["headers"] = new JsonObject { ["Host"] = wsHost };
                proxy["transport"] = transport;
            }
            if (network == "grpc") proxy["transport"] = new JsonObject { ["type"] = "grpc",
                ["service_name"] = grpc["serviceName"]?.DeepClone() ?? JsonValue.Create("") };
            var ins = new JsonArray();
            void In(string type, string tag, int p) => ins.Add(new JsonObject { ["type"] = type, ["tag"] = tag,
                ["listen"] = "127.0.0.1", ["listen_port"] = p });
            In("socks", "local", port);
            if (healthPort != port) In("socks", "health", healthPort);
            if (httpPort is int hp) In("http", "http", hp);
            var config = new JsonObject { ["log"] = new JsonObject { ["disabled"] = true }, ["inbounds"] = ins,
                ["outbounds"] = new JsonArray(proxy, new JsonObject { ["type"] = "direct", ["tag"] = "direct" }) };
            if (hosts is not null)
            {
                var rules = new JsonArray();
                if (healthPort != port) rules.Add(new JsonObject { ["inbound"] = Strings(["health"]), ["outbound"] = "proxy" });
                var domains = hosts.Where(h => !IPAddress.TryParse(h, out _)).ToArray();
                var ips = hosts.Where(h => IPAddress.TryParse(h, out _)).ToArray();
                if (domains.Length > 0) rules.Add(new JsonObject { ["domain"] = Strings(domains), ["outbound"] = "proxy" });
                if (ips.Length > 0) rules.Add(new JsonObject { ["ip_cidr"] = Strings(ips), ["outbound"] = "proxy" });
                config["route"] = new JsonObject { ["rules"] = rules, ["final"] = "direct" };
            }
            return config;
        }
        var pxy = new JsonObject { ["name"] = "proxy", ["type"] = localSocks?"socks5":protocol == "shadowsocks" ? "ss" : protocol,
            ["server"] = host, ["port"] = serverPort, ["udp"] = true };
        if (physicalInterface is not null) pxy["interface-name"] = physicalInterface;
        if (protocol is "vless" or "vmess") pxy["uuid"] = settings["id"]?.DeepClone();
        if (protocol == "vless" && settings["flow"] is not null) pxy["flow"] = settings["flow"]?.DeepClone();
        if (protocol == "vmess") { pxy["cipher"] = settings["security"]?.DeepClone() ?? JsonValue.Create("auto"); pxy["alterId"] = 0; }
        if (protocol is "trojan" or "shadowsocks") pxy["password"] = settings["password"]?.DeepClone();
        if (protocol == "shadowsocks") pxy["cipher"] = settings["method"]?.DeepClone();
        if (security != "none")
        {
            if (protocol != "trojan") pxy["tls"] = true;
            if (sni is not null) pxy[protocol == "trojan" ? "sni" : "servername"] = sni;
            if (fp is not null) pxy["client-fingerprint"] = fp;
            if (alpn is not null) pxy["alpn"] = alpn;
            if (security == "reality") pxy["reality-opts"] = new JsonObject
                { ["public-key"] = tls["publicKey"]?.DeepClone(), ["short-id"] = tls["shortId"]?.DeepClone() ?? JsonValue.Create("") };
        }
        else if (protocol == "trojan") throw new IOException("Mihomo requires TLS for Trojan.");
        if (network == "ws")
        {
            pxy["network"] = "ws";
            var opts = new JsonObject { ["path"] = ws["path"]?.DeepClone() ?? JsonValue.Create("/") };
            if (wsHost is not null) opts["headers"] = new JsonObject { ["Host"] = wsHost };
            pxy["ws-opts"] = opts;
        }
        if (network == "grpc") { pxy["network"] = "grpc"; pxy["grpc-opts"] = new JsonObject
            { ["grpc-service-name"] = grpc["serviceName"]?.DeepClone() ?? JsonValue.Create("") }; }
        var listeners = new JsonArray();
        void Listen(string tag, int p, string? target = null)
        {
            var l = new JsonObject { ["name"] = tag, ["type"] = "mixed", ["listen"] = "127.0.0.1", ["port"] = p };
            if (target is not null) l["proxy"] = target;
            listeners.Add(l);
        }
        Listen("local", port);
        if (healthPort != port) Listen("health", healthPort, "proxy");
        if (httpPort is int hp2) Listen("http", hp2);
        var rs = new List<string>();
        if (hosts is not null)
            foreach (var h in hosts) rs.Add(IPAddress.TryParse(h, out var ip) ?
                $"IP-CIDR{(ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? "6" : "")},{h}/{(ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? 128 : 32)},proxy,no-resolve" :
                $"DOMAIN,{h},proxy");
        rs.Add(hosts is null ? "MATCH,proxy" : "MATCH,DIRECT");
        return new JsonObject { ["mode"] = "rule", ["log-level"] = "silent", ["allow-lan"] = false,
            ["listeners"] = listeners, ["proxies"] = new JsonArray(pxy), ["rules"] = Strings(rs) };
    }
}
