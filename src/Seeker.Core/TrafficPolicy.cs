using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;

namespace Seeker.Core;

public sealed record TrafficRule(string Kind, string Value, string Via, string Ports = "", string Network = "",
    string Group = "", bool Enabled = true)
{
    public TrafficRule Checked()
    {
        if (Via is not ("proxy" or "direct" or "block") || Network is not ("" or "tcp" or "udp") ||
            Ports == null || Group == null || Group.Length > 60 || Group.Any(char.IsControl) ||
            Value == null || Value.Length > 255 || Value.Any(char.IsControl))
            throw new FormatException("Проверьте маршрут, группу и протокол.");
        if (Ports.Length != 0)
        {
            var p = Ports.Split('-');
            if (p.Length > 2 || p.Any(x => !ushort.TryParse(x, out var port) || port == 0 || x != port.ToString()) ||
                int.Parse(p[0]) > int.Parse(p[^1]))
                throw new FormatException("Укажите порт от 1 до 65535 или диапазон, например 8000-8100.");
        }
        var v = Value.Trim().ToLowerInvariant();
        switch (Kind)
        {
            case "domain": case "suffix":
                if (Kind == "suffix" && v.StartsWith("*.")) v = v[2..];
                try { v = RoutingHost.Normalize(v); }
                catch (ArgumentException) { throw new FormatException("Введите домен без https:// и пути."); }
                if (IPAddress.TryParse(v, out _)) throw new FormatException("Для IP выберите тип «IP или подсеть».");
                break;
            case "ip":
                if (IPAddress.TryParse(v, out var address)) v = address + (address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? "/32" : "/128");
                if (v.Contains('%') || !System.Net.IPNetwork.TryParse(v, out var subnet)) throw new FormatException("Пример подсети — 192.168.1.0/24.");
                v = subnet.ToString();
                break;
            case "geoip": case "geosite":
                if (v.Length is 0 or > 80 || v.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not '-' and not '_' and not '@'))
                    throw new FormatException("Укажите код страны или имя категории базы Geo.");
                break;
            case "any":
                if (v != "") throw new FormatException("Для всех адресов оставьте поле адреса пустым.");
                break;
            default: throw new FormatException("Неизвестный тип правила.");
        }
        return this with { Value = v, Group = Group.Trim() };
    }

    public bool Matches(string host, int port, string network)
    {
        if (!Enabled || Network != "" && network != Network) return false;
        if (Ports != "")
        {
            var p = Ports.Split('-');
            if (port < int.Parse(p[0]) || port > int.Parse(p[^1])) return false;
        }
        return Kind switch
        {
            "domain" => host == Value,
            "suffix" => host == Value || host.EndsWith("." + Value, StringComparison.Ordinal),
            "ip" => IPAddress.TryParse(host, out var ip) && System.Net.IPNetwork.Parse(Value).Contains(ip),
            "any" => true,
            _ => false
        };
    }

    internal JsonObject Xray()
    {
        var rule = new JsonObject { ["type"]="field", ["outboundTag"]=Via };
        if (Network != "" || Kind == "any") rule["network"] = Network == "" ? "tcp,udp" : Network;
        if (Ports != "") rule["port"] = Ports;
        if (Kind is "ip" or "geoip") rule["ip"] = new JsonArray(Kind == "ip" ? Value : "geoip:" + Value);
        if (Kind is "domain" or "suffix" or "geosite")
            rule["domain"] = new JsonArray((Kind == "domain" ? "full:" : Kind == "suffix" ? "domain:" : "geosite:") + Value);
        return rule;
    }
}

public sealed record TrafficPolicy(bool Lan = false, TrafficRule[]? Rules = null)
{
    public static readonly string[] PrivateNetworks = ["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","169.254.0.0/16","fc00::/7","fe80::/10"];
    [JsonIgnore] public bool Active => Lan || Rules?.Any(r => r.Enabled) == true;
    [JsonIgnore] public bool Geo => Rules?.Any(r => r.Enabled && r.Kind is "geoip" or "geosite") == true;
    public TrafficPolicy Checked()
    {
        if (Rules?.Length > 512) throw new FormatException("Допустимо до 512 правил.");
        return new(Lan, Rules?.Select(r => r?.Checked() ?? throw new FormatException("Пустое правило.")).ToArray());
    }
    public static TrafficPolicy Import(string json)
    {
        if (json.Length > 524288) throw new FormatException("Файл правил слишком большой.");
        var p = JsonSerializer.Deserialize<TrafficPolicy>(json, new JsonSerializerOptions
            { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow }) ?? throw new FormatException();
        if (p.Rules == null) throw new FormatException("Нет списка правил.");
        return p.Checked();
    }
    public IEnumerable<TrafficRule> Ordered()
    {
        foreach (var r in Checked().Rules ?? []) if (r.Enabled) yield return r;
        if (Lan) foreach (var net in PrivateNetworks) yield return new("ip", net, "direct");
    }
    public void InsertXray(JsonObject config, int start)
    {
        var rules = config["routing"]!["rules"]!.AsArray();
        foreach (var r in Ordered()) rules.Insert(start++, r.Xray());
        if (Rules?.Any(r => r.Enabled && r.Via == "block") == true)
            config["outbounds"]!.AsArray().Add(new JsonObject { ["tag"]="block", ["protocol"]="blackhole" });
    }
    public void ApplyProxy(JsonObject config, EngineKind engine, bool defaultProxy)
    {
        if (!Active) return;
        if (engine == EngineKind.Xray)
        {
            InsertXray(config, 1);
            if (defaultProxy) config["routing"]!["rules"]!.AsArray().Last()!["outboundTag"] = "proxy";
            return;
        }
        if (Geo) throw new IOException("Для баз Geo требуется Xray или TUN.");
        if (engine == EngineKind.SingBox)
        {
            var target = config["route"]!["rules"]!.AsArray();
            int i = 1;
            foreach (var r in Ordered())
            {
                var j = new JsonObject();
                if (r.Kind != "any") j[r.Kind switch { "domain"=>"domain", "suffix"=>"domain_suffix", _=>"ip_cidr" }] = new JsonArray(r.Value);
                if (r.Network != "" || r.Kind=="any") j["network"] = r.Network == "" ? new JsonArray("tcp","udp") : new JsonArray(r.Network);
                if (r.Ports.Contains('-')) j["port_range"] = new JsonArray(r.Ports.Replace('-', ':'));
                else if (r.Ports != "") j["port"] = int.Parse(r.Ports);
                if (r.Via == "block") j["action"] = "reject"; else j["outbound"] = r.Via;
                target.Insert(i++, j);
            }
            if (defaultProxy) config["route"]!["final"] = "proxy";
            return;
        }
        var list = config["rules"]!.AsArray();
        int at = 0;
        foreach (var r in Ordered())
        {
            var conditions = new List<string>();
            if (r.Kind != "any") conditions.Add(r.Kind switch
            {
                "domain" => "DOMAIN," + r.Value, "suffix" => "DOMAIN-SUFFIX," + r.Value,
                _ => (r.Value.Contains(':') ? "IP-CIDR6," : "IP-CIDR,") + r.Value
            });
            if (r.Network != "") conditions.Add("NETWORK," + r.Network.ToUpperInvariant());
            if (r.Ports != "") conditions.Add("DST-PORT," + r.Ports);
            if (r.Kind == "ip" && conditions.Count > 1) conditions[0] += ",no-resolve";
            string predicate = conditions.Count switch { 0=>"MATCH", 1=>conditions[0], _=>"AND,((" + string.Join("),(",conditions) + "))" };
            list.Insert(at++, predicate + "," + (r.Via == "proxy" ? "proxy" : r.Via == "block" ? "REJECT" : "DIRECT") + (r.Kind == "ip" && conditions.Count == 1 ? ",no-resolve" : ""));
        }
        if (defaultProxy) list[list.Count-1] = "MATCH,proxy";
    }
}
