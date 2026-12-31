using System.Net;
using System.Text.Json.Nodes;

namespace Seeker.Core;

public static class NativeTun
{
    static JsonArray Strings(IEnumerable<string> strings) => new(strings.Select(s => (JsonNode?)JsonValue.Create(s)).ToArray());
    public static Guid? Discover(string alias, NetworkStateSnapshot before, NetworkStateSnapshot state)
    {
        var found=state.Interfaces.Where(i=>i.Alias.Equals(alias,StringComparison.Ordinal)).ToArray();
        if (found.Length==0) return null;
        if(!Guid.TryParse(found[0].AdapterId,out var id) || id==Guid.Empty ||
            found.Any(i=>i.Index!=found[0].Index || !Guid.TryParse(i.AdapterId,out var other) || other!=id) ||
            before.Interfaces.Any(i=>i.Alias.Equals(alias,StringComparison.OrdinalIgnoreCase) ||
                Guid.TryParse(i.AdapterId,out var old) && old==id))
            throw new SystemTunException("Нельзя подтвердить принадлежность нового адаптера Seeker.");
        return id;
    }
    public static string GeoDirectory(string executable) =>
        Path.GetFullPath("../xray",Path.GetDirectoryName(Path.GetFullPath(executable))!);

    public static string[] Arguments(EngineKind kind, bool check, string executable) => kind switch
    {
        EngineKind.Xray => check ? ["run","-test","-format","json","-config","stdin:"] : ["run","-format","json","-config","stdin:"],
        EngineKind.SingBox => [check ? "check" : "run","--disable-color","-c","stdin"],
        EngineKind.Mihomo => check ? ["-t","-d",GeoDirectory(executable),"-f","-"] : ["-d",GeoDirectory(executable),"-f","-"],
        _ => throw new ArgumentOutOfRangeException(nameof(kind))
    };

    public static JsonObject Build(EngineKind engine, SystemTunSettings settings, Guid nonce, JsonObject outbound,
        int port, IEnumerable<string>? hosts, string? geoDirectory = null)
    {
        var selected = hosts?.ToArray();
        bool local=(string?)outbound["settings"]?["address"]=="127.0.0.1";
        if (engine == EngineKind.Xray)
        {
            var native=SystemTunSession.BuildConfig(settings, nonce, outbound, port, selected);
            if (local)
            {
                native["inbounds"]![0]!["settings"]!.AsObject().Remove("autoOutboundsInterface");
                native["outbounds"]![1]!["streamSettings"]=new JsonObject { ["sockopt"]=new JsonObject { ["interface"]=settings.OutboundInterface } };
            }
            return native;
        }
        SystemTunSession.ValidateSettings(settings, nonce, outbound, port);
        string name = "Seeker-" + nonce.ToString("N");
        string[] dns = string.IsNullOrEmpty(settings.BackupDns) ? [settings.DnsAddress] : [settings.DnsAddress,settings.BackupDns];
        bool full = !(settings.DefaultDirect ?? (selected != null || settings.OnlyApps));
        var cfg = EngineConfiguration.Build(engine,outbound,port,port+1,null,[],local ? null : settings.OutboundInterface);
        var policy = settings.Policy ?? new TrafficPolicy();
        var ordered = policy.Ordered().ToArray();
        // Keep native geographic matchers at their original position in the ordered list.
        var normal = ordered.Select(r => r.Kind is "geoip" or "geosite" ? r with { Kind="any", Value="" } : r).ToArray();
        if (normal.Length > 0) new TrafficPolicy(false,normal).ApplyProxy(cfg,engine,full);
        int mtu = settings.Mtu == 0 ? 1500 : settings.Mtu;
        var stack = settings.Stack switch { "system"=>"system","gvisor"=>"gvisor","mixed"=>"mixed",_=>throw new FormatException("Invalid TUN stack") };
        if (engine == EngineKind.SingBox)
        {
            var health = cfg["inbounds"]![1]!.DeepClone();
            health["listen_port"] = port;
            cfg["inbounds"] = new JsonArray(health,new JsonObject
            {
                ["type"]="tun",["tag"]="tun",["interface_name"]=name,["mtu"]=mtu,["stack"]=stack,
                ["address"]=settings.Ipv6 ? new JsonArray("198.18.0.1/30","fd7a:53e6:6b65::1/126") : new JsonArray("198.18.0.1/30"),
                ["auto_route"]=true,["strict_route"]=true,["dns_address"]=Strings(dns)
            });
            cfg["log"]=new JsonObject { ["level"]="info", ["timestamp"]=false };
            cfg["outbounds"]![1]!["bind_interface"]=settings.OutboundInterface;
            var route=cfg["route"]!.AsObject();
            route["default_interface"]=settings.OutboundInterface;
            route["find_process"]=true;
            route["final"]=full ? "proxy" : "direct";
            var rules=route["rules"]!.AsArray();
            for(int i=0;i<ordered.Length;i++)
                if(ordered[i].Kind is "geoip" or "geosite")
                {
                    var r=ordered[i];
                    var obj=rules[i+1]!.AsObject();
                    if(r.Network=="") obj.Remove("network");
                    obj["rule_set"]="geo-"+i;
                    if(route["rule_set"]==null) route["rule_set"]=new JsonArray();
                    route["rule_set"]!.AsArray().Add(new JsonObject { ["type"]="inline",["tag"]="geo-"+i,
                        ["rules"]=GeoMatcher.Load(geoDirectory,r.Kind,r.Value) });
                }
            int at=1;
            rules.Insert(at++, new JsonObject { ["port"]=53,["outbound"]="proxy" });
            void Apps(string[] paths,string via)
            {
                foreach(bool path in new[]{false,true})
                {
                    var entries=paths.Where(p=>Path.IsPathFullyQualified(p)==path).ToArray();
                    if(entries.Length>0) rules.Insert(at++,new JsonObject { [path?"process_path":"process_name"]=Strings(entries),["outbound"]=via });
                }
            }
            Apps(settings.DirectApplications,"direct");
            rules.Insert(at++,new JsonObject { ["action"]="sniff", ["sniffer"]=new JsonArray("tls","http","quic") });
            at+=ordered.Length;
            Apps(settings.VpnApplications ?? [],"proxy");
            foreach(var (host,via) in SystemTunSession.SiteRoutes(settings,selected))
            {
                if(System.Net.IPAddress.TryParse(host,out _))
                    rules.Insert(at++,new JsonObject { ["ip_cidr"]=host+(host.Contains(':')?"/128":"/32"), ["outbound"]=via });
                else rules.Insert(at++,new JsonObject { ["domain"]=host,["domain_suffix"]="."+host,["outbound"]=via });
            }
            return cfg;
        }

        var listener = cfg["listeners"]![1]!.DeepClone();
        listener["port"]=port;
        cfg["listeners"]=new JsonArray(listener);
        cfg["interface-name"]=settings.OutboundInterface;
        cfg["find-process-mode"]="always";
        cfg["ipv6"]=settings.Ipv6;
        cfg["log-level"]="info";
        cfg["tun"]=new JsonObject { ["enable"]=true,["device"]=name,["stack"]=stack,["mtu"]=mtu,
            ["auto-route"]=true,["strict-route"]=true,["auto-detect-interface"]=false,
            ["dns-hijack"]=new JsonArray("any:53","tcp://any:53"),
            ["inet6-address"]=settings.Ipv6 ? new JsonArray("fd7a:53e6:6b65::1/126") : new JsonArray() };
        cfg["dns"]=new JsonObject { ["enable"]=true,["enhanced-mode"]="redir-host",["ipv6"]=settings.Ipv6,
            ["nameserver"]=Strings(dns.Select(d=>d+"#proxy")),["fake-ip-range"]="198.18.0.1/16" };
        cfg["sniffer"]=new JsonObject { ["enable"]=true,["override-destination"]=false,["sniff"]=new JsonObject
        {
            ["HTTP"]=new JsonObject { ["ports"]=new JsonArray("1-65535") },
            ["TLS"]=new JsonObject { ["ports"]=new JsonArray("1-65535") },
            ["QUIC"]=new JsonObject { ["ports"]=new JsonArray(443) }
        }};
        var rs=cfg["rules"]!.AsArray();
        rs[rs.Count-1]=full ? "MATCH,proxy" : "MATCH,DIRECT";
        for(int i=0;i<ordered.Length;i++)
        {
            var r=ordered[i];
            if(r.Kind is not ("geoip" or "geosite")) continue;
            var geo=r.Kind.ToUpperInvariant()+","+r.Value;
            var line=rs[i]!.GetValue<string>();
            rs[i]=line.StartsWith("MATCH,") ? geo+line[5..] : line.StartsWith("AND,") ?
                line.Insert(5,"("+geo+"),") : "AND,(("+geo+"),("+line[..line.LastIndexOf(',')]+"))"+line[line.LastIndexOf(',')..];
        }
        if(policy.Geo) cfg["geodata-mode"]=true;
        int pos=0;
        rs.Insert(pos++,"DST-PORT,53,proxy");
        void Processes(IEnumerable<string> paths,string action)
        {
            foreach(var p in paths)
            {
                if(p.Contains(',')) throw new SystemTunException("Mihomo не поддерживает запятую в пути программы.");
                rs.Insert(pos++,(Path.IsPathFullyQualified(p)?"PROCESS-PATH,":"PROCESS-NAME,")+p+","+action);
            }
        }
        Processes(settings.DirectApplications,"DIRECT");
        pos+=ordered.Length;
        Processes(settings.VpnApplications ?? [],"proxy");
        foreach(var (host,via) in SystemTunSession.SiteRoutes(settings,selected))
        {
            var action=via=="direct"?"DIRECT":"proxy";
            rs.Insert(pos++, System.Net.IPAddress.TryParse(host,out _) ?
                (host.Contains(':')?"IP-CIDR6,"+host+"/128":"IP-CIDR,"+host+"/32")+","+action+",no-resolve" : "DOMAIN-SUFFIX,"+host+","+action);
        }
        return cfg;
    }
}
