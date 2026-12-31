using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Principal;
using System.Text.Json.Nodes;

namespace Seeker.Core;

public sealed record SystemTunSettings(string OutboundInterface, Guid OutboundAdapterId,
    string[] DirectApplications, string DnsAddress = "1.1.1.1", bool Ipv6 = true,
    bool AllowProxyTcpFallback = false, int Mtu = 0, string? BackupDns = null, bool OnlyApps = false,
    string[]? VpnApplications = null, TrafficPolicy? Policy = null, bool TraceRoutes = false, bool RetryOnce = false, string Stack = "mixed",
    bool? DefaultDirect = null, string[]? DirectHosts = null, Dictionary<string,string>? ProcessParents = null, string[]? IndependentApps = null, Dictionary<string,string[]>? AppOwners = null)
{
    [System.Text.Json.Serialization.JsonIgnore]
    public RoutingRuleEditor? SiteLinks {get;init;}
}

public sealed partial class SystemTunSession : IAsyncDisposable
{
    private readonly Process core, guard;
    private readonly WindowsProcessJob job;
    private readonly CancellationTokenSource stop = new();
    private readonly int healthPort;
    private readonly string manifest;
    private readonly string trafficHelper, dnsAddress;
    private readonly Guid adapterId;
    private readonly IReadOnlyDictionary<string, string> helperHashes;
    private static readonly string[] HelperFiles = ["Seeker.Recovery.exe", "Seeker.Recovery.dll", "Seeker.Core.dll",
        "Seeker.Recovery.deps.json", "Seeker.Recovery.runtimeconfig.json"];
    private Task monitor = Task.CompletedTask;
    private bool cleaned;
    public Task Completion => monitor;
    public IPAddress? MeasurementAddress()=>NetworkInterface.GetAllNetworkInterfaces()
        .FirstOrDefault(n=>Guid.TryParse(n.Id,out var id) && id==adapterId && n.OperationalStatus==OperationalStatus.Up)?
        .GetIPProperties().UnicastAddresses.Select(a=>a.Address).FirstOrDefault(ip=>ip.AddressFamily==AddressFamily.InterNetwork);
    private int proxyHealthy = 1;
    public bool ProxyHealthy => Volatile.Read(ref proxyHealthy) != 0;
    private int trafficFailure = -1;
    public TunStartupStage? FailureStage
    {
        get { int value = Volatile.Read(ref trafficFailure); return value < 0 ? null : (TunStartupStage)value; }
    }

    private SystemTunSession(Process core, WindowsProcessJob job, Process guard, int healthPort, string manifest,
        string trafficHelper, Guid adapterId, string dnsAddress, IReadOnlyDictionary<string, string> helperHashes)
    { this.core = core; this.job = job; this.guard = guard; this.healthPort = healthPort; this.manifest = manifest;
        this.trafficHelper = trafficHelper; this.adapterId = adapterId; this.dnsAddress = dnsAddress;
        this.helperHashes = new Dictionary<string, string>(helperHashes, StringComparer.Ordinal); }

    private static bool VerifyHelper(string directory, IReadOnlyDictionary<string, string> hashes)
    {
        try { return HelperFiles.All(name => hashes.TryGetValue(name, out var hash) &&
            CoreIntegrity.Verify(Path.Combine(directory, name), hash)); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return false; }
    }

    public static bool IsAdministrator()
    {
        if (!OperatingSystem.IsWindows()) return false;
        using var identity = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }

    internal static (string[] apps, List<string> resolvers, string[] include) ValidateSettings(SystemTunSettings settings, Guid id, JsonObject proxyOutbound, int healthPort)
    {
        if (id == Guid.Empty || (string?)proxyOutbound["tag"] != "proxy" || healthPort is < 1 or > 65535 ||
            string.IsNullOrWhiteSpace(settings.OutboundInterface) ||
            settings.OutboundInterface.Equals("auto", StringComparison.OrdinalIgnoreCase) ||
            !IPAddress.TryParse(settings.DnsAddress, out var dns) || dns.AddressFamily != AddressFamily.InterNetwork ||
            IPAddress.IsLoopback(dns) || dns.Equals(IPAddress.Any) || settings.DirectApplications.Length > 128)
            throw new ArgumentException("Invalid TUN settings.");

        var apps = settings.DirectApplications.Select(a => a.Replace('\\', '/')).Distinct(StringComparer.Ordinal).ToArray();
        if (apps.Any(a => string.IsNullOrWhiteSpace(a) || a.Length > 1024 || a.Any(char.IsControl)))
            throw new ArgumentException("Invalid application rule.");
        if (settings.Mtu != 0 && settings.Mtu is < 1280 or > 9000) throw new ArgumentException("MTU");
        var resolvers = new List<string> { dns.ToString() };
        if (!string.IsNullOrWhiteSpace(settings.BackupDns))
        {
            if (!IPAddress.TryParse(settings.BackupDns, out var extra) || extra.AddressFamily != AddressFamily.InterNetwork ||
                IPAddress.IsLoopback(extra) || extra.Equals(IPAddress.Any) || extra.Equals(dns)) throw new ArgumentException("DNS");
            resolvers.Add(extra.ToString());
        }
        var include = (settings.VpnApplications ?? []).Select(x => x.Replace('\\','/')).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        if ((include.Length > 128 || include.Any(x => string.IsNullOrWhiteSpace(x) ||
            x.Length > 1024 || x.Any(char.IsControl) || apps.Contains(x, StringComparer.OrdinalIgnoreCase))))
            throw new ArgumentException("Application include list");
        return (apps,resolvers,include);
    }

    internal static IEnumerable<(string Host,string Via)> SiteRoutes(SystemTunSettings settings,IEnumerable<string>? proxies)
    {
        var entries=(proxies??[]).Select(h=>(Host:RoutingHost.Normalize(h),Via:"proxy"))
            .Concat((settings.DirectHosts??[]).Select(h=>(Host:RoutingHost.Normalize(h),Via:"direct")))
            .DistinctBy(x=>x.Host).ToDictionary(x=>x.Host,x=>x.Via);
        if(settings.SiteLinks!=null)
        {
            var inherited=entries.SelectMany(pair=>settings.SiteLinks.AutomaticDomains(pair.Key)
                .Where(host=>!pair.Key.EndsWith("."+host,StringComparison.Ordinal)).Select(host=>(Host:host,Via:pair.Value))).GroupBy(x=>x.Host).ToArray();
            foreach(var group in inherited)
                if(!group.Select(x=>x.Via).Distinct().Skip(1).Any())
                    entries.TryAdd(group.Key,group.First().Via);
        }
        return entries.OrderByDescending(x=>x.Key.Length).Select(x=>(x.Key,x.Value));
    }

    public static JsonObject BuildConfig(SystemTunSettings settings, Guid id, JsonObject proxyOutbound, int healthPort,
        IEnumerable<string>? proxyHosts = null, bool bridge = false)
    {
        var (apps,resolvers,include)=ValidateSettings(settings,id,proxyOutbound,healthPort);
        static JsonArray Strings(IEnumerable<string> values) =>
            new(values.Select(v => (JsonNode?)JsonValue.Create(v)).ToArray());
        var routes = settings.Ipv6 ? new[] { "0.0.0.0/0", "::/0" } : ["0.0.0.0/0"];
        var gateway = settings.Ipv6 ? new[] { "198.18.0.1/30", "fd7a:53e6:6b65::1/126" } : ["198.18.0.1/30"];
        var rules = new JsonArray
        {
            new JsonObject { ["type"]="field", ["inboundTag"]=Strings(["health"]), ["outboundTag"]="proxy" },
            new JsonObject { ["type"]="field", ["inboundTag"]=Strings(["tun"]), ["port"]="53",
                ["network"]="tcp,udp", ["outboundTag"]="proxy" }
        };
        if (apps.Length > 0) rules.Add(new JsonObject
        { ["type"]="field", ["inboundTag"]=Strings(["tun"]), ["process"]=Strings(apps), ["outboundTag"]="direct" });
        int policyStart = rules.Count;
        if (include.Length > 0) rules.Add(new JsonObject { ["type"]="field", ["inboundTag"]=Strings(["tun"]),
            ["process"]=Strings(include), ["outboundTag"]="proxy" });
        foreach(var (host,via) in SiteRoutes(settings,proxyHosts))
        {
            bool ip=IPAddress.TryParse(host,out _);
            rules.Add(new JsonObject { ["type"]="field", ["inboundTag"]=Strings(["tun"]),
                [ip?"ip":"domain"]=Strings([ip?host:"domain:"+host]), ["outboundTag"]=via });
        }
        if (settings.DefaultDirect ?? (proxyHosts != null || settings.OnlyApps))
        {
            rules.Add(new JsonObject { ["type"]="field", ["inboundTag"]=Strings(["tun"]), ["network"]="tcp,udp", ["outboundTag"]="direct" });
        }
        var config = new JsonObject
        {
            ["log"] = new JsonObject { ["loglevel"]="error" },
            ["inbounds"] = new JsonArray(
                new JsonObject
                {
                    ["tag"]="tun", ["protocol"]="tun",
                    ["settings"]=new JsonObject
                    {
                        ["name"]="Seeker-" + id.ToString("N"), ["guid"]=id.ToString("D"),
                        ["gateway"]=Strings(gateway), ["dns"]=Strings(resolvers),
                        ["autoSystemRoutingTable"]=Strings(routes),
                        ["autoOutboundsInterface"]=settings.OutboundInterface,
                        ["autoSystemWfpBlockLeak"]=Strings(["dns", "misconfigtun"])
                    },
                    ["sniffing"]=new JsonObject { ["enabled"]=true, ["destOverride"]=Strings(["http","tls","quic"]), ["routeOnly"]=false, ["ipsExcluded"]=Strings(["127.0.0.0/8","10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","169.254.0.0/16","::1/128","fc00::/7","fe80::/10"]) }
                },
                new JsonObject { ["tag"]="health", ["listen"]="127.0.0.1", ["port"]=healthPort,
                    ["protocol"]="socks", ["settings"]=new JsonObject { ["udp"]=false } }),
            ["outbounds"]=new JsonArray(
                proxyOutbound.DeepClone(),
                new JsonObject { ["tag"]="direct", ["protocol"]="freedom", ["settings"]=new JsonObject { ["targetStrategy"]="UseIPv4v6" } }),
            ["routing"]=new JsonObject { ["domainStrategy"]="AsIs", ["rules"]=rules }
        };
        if (settings.Mtu != 0) config["inbounds"]![0]!["settings"]!["mtu"] = settings.Mtu;
        settings.Policy?.InsertXray(config, policyStart);
        config["log"]!["loglevel"]="info";
        config["log"]!["access"]=settings.TraceRoutes ? "" : "none";
        if (bridge)
        {
            if ((string?)proxyOutbound["protocol"] != "socks" || (string?)proxyOutbound["settings"]?["address"] != "127.0.0.1")
                throw new ArgumentException("A loopback SOCKS bridge is required.");
            // Leave loopback connections unbound and bind direct traffic to the physical interface.
            config["inbounds"]![0]!["settings"]!.AsObject().Remove("autoOutboundsInterface");
            config["outbounds"]![1]!["streamSettings"] = new JsonObject
            {
                ["sockopt"] = new JsonObject { ["interface"] = settings.OutboundInterface }
            };
        }
        return config;
    }
}
