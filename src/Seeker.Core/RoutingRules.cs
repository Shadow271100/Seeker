using System.Globalization;
using System.Net;
using System.Text.Json.Nodes;

namespace Seeker.Core;

// Rules apply only to traffic explicitly sent through the local SOCKS endpoint.
public sealed class RoutingRules
{
    public TrafficPolicy? Policy { get; set; }
    public bool FullProxy { get; set; }
    public int MaxHosts { get; init; } = 4096;
    private readonly object gate = new();
    private readonly ProxyNeedDetector detector = new();
    private readonly DomainRelationships relationships = new();
    private readonly HashSet<string> hosts = new(StringComparer.Ordinal);
    private readonly HashSet<string> permanent = new(StringComparer.Ordinal);
    private readonly Dictionary<string, DateTimeOffset> observed = new(StringComparer.Ordinal);
    private readonly Dictionary<string, bool> overrides = new(StringComparer.Ordinal);

    private void Prune(DateTimeOffset now)
    {
        foreach (var key in observed.Where(p => now - p.Value > detector.Lifetime).Select(p => p.Key).ToArray())
            observed.Remove(key);
        var temporary = relationships.RetainedTemporaryHosts(now);
        hosts.RemoveWhere(h => !permanent.Contains(h) && !overrides.ContainsKey(h) &&
            !observed.ContainsKey(h) && !temporary.Contains(h));
    }

    private void Register(params string[] names)
    {
        if (MaxHosts is < 1 or > 4096 || hosts.Union(names).Count() > MaxHosts)
            throw new InvalidOperationException("Routing host limit reached.");
        foreach (var name in names) hosts.Add(name);
    }

    public void SetOverride(string host, bool? useProxy)
    {
        host = RoutingHost.Normalize(host);
        lock (gate)
        {
            if (useProxy.HasValue) { Register(host); overrides[host] = useProxy.Value; }
            else overrides.Remove(host);
        }
    }

    public ProxyNeedDecision Observe(ProxyObservation observation)
    {
        var host = RoutingHost.Normalize(observation.Host);
        lock (gate)
        {
            Prune(observation.At);
            Register(host);
            if (!observed.TryGetValue(host, out var previous) || observation.At > previous)
                observed[host] = observation.At;
            return detector.Observe(observation with { Host = host });
        }
    }

    public void ConfirmAlias(string a, string b) => Relate(a, b, relationships.ConfirmAlias);
    public void Separate(string a, string b) => Relate(a, b, relationships.Separate);
    public void Merge(string a, string b) => Relate(a, b, relationships.Merge);

    public void ObserveDnsAliases(WindowsNetworkSnapshot snapshot, DateTimeOffset now)
    {
        if (!snapshot.DnsAvailable) return;
        foreach (var (owner, target) in WindowsNetworkObserver.AliasPairs(snapshot).Take(128))
        {
            try { ObserveTemporaryGroup("dns:" + owner, [owner, target], now, TimeSpan.FromMinutes(5)); }
            catch (ArgumentException) { }
            catch (InvalidOperationException) { break; }
        }
    }

    public void ObserveProcessSessions(WindowsNetworkSnapshot snapshot, IReadOnlySet<string> allowedNames, DateTimeOffset now)
    {
        foreach (var group in WindowsNetworkObserver.FindProcessGroups(snapshot, allowedNames))
        {
            try { ObserveTemporaryGroup(group.SessionId, group.Hosts, now, TimeSpan.FromMinutes(2)); }
            catch (ArgumentException) { }
            catch (InvalidOperationException) { break; }
        }
    }

    private void Relate(string a, string b, Action<string, string> action)
    {
        a = RoutingHost.Normalize(a);
        b = RoutingHost.Normalize(b);
        lock (gate) { Register(a, b); action(a, b); permanent.Add(a); permanent.Add(b); }
    }

    public void ObserveTemporaryGroup(string sessionId, IEnumerable<string> names, DateTimeOffset now, TimeSpan lifetime)
    {
        var group = names.Take(129).Select(RoutingHost.Normalize).Distinct().ToArray();
        lock (gate)
        {
            Prune(now);
            if (hosts.Union(group).Count() > MaxHosts) throw new InvalidOperationException("Routing host limit reached.");
            relationships.ObserveTemporaryGroup(sessionId, group, now, lifetime);
            Register(group);
        }
    }

    public ProxyNeedDecision Decide(string host, DateTimeOffset now)
    {
        host = RoutingHost.Normalize(host);
        lock (gate) return DecideLocked(host, now);
    }

    // Unknown destinations cannot use a direct failure fallback.
    public TrafficRouteClass ClassifyFailureRoute(string host, DateTimeOffset now)
    {
        host = RoutingHost.Normalize(host);
        lock (gate)
        {
            if (overrides.TryGetValue(host, out var manual)) return manual ? TrafficRouteClass.Proxy : TrafficRouteClass.Direct;
            return DecideLocked(host, now).UseProxy ? TrafficRouteClass.Proxy : TrafficRouteClass.Unknown;
        }
    }

    private ProxyNeedDecision DecideLocked(string host, DateTimeOffset now)
    {
        if (overrides.TryGetValue(host, out var manual)) return new(manual, "Manual");
        if (detector.IsActive(host, now)) return new(true, "RepeatedDifferentialEvidence");
        if (relationships.RelatedToAnyAt(ProxySources(now), now).Contains(host))
            return new(true, "RelatedHostEvidence");
        return new(false, "DirectOrUnconfirmed");
    }

    public string[] DirectHosts
    {
        get
        {
            lock(gate)
            {
                var now=DateTimeOffset.UtcNow;
                var direct=relationships.RelatedToAnyAt(overrides.Where(p=>!p.Value).Select(p=>p.Key),now);
                return direct.Except(GetProxyHosts(now)).Order(StringComparer.Ordinal).ToArray();
            }
        }
    }

    public IReadOnlyCollection<string> GetProxyHosts(DateTimeOffset now)
    {
        lock (gate)
        {
            var related = relationships.RelatedToAnyAt(ProxySources(now), now);
            return hosts.Where(h => overrides.TryGetValue(h, out var manual) ? manual : related.Contains(h))
                .Order(StringComparer.Ordinal).ToArray();
        }
    }

    private IEnumerable<string> ProxySources(DateTimeOffset now) =>
        observed.Keys.Where(h => detector.IsActive(h, now) && (!overrides.TryGetValue(h, out var manual) || manual))
            .Concat(overrides.Where(p => p.Value).Select(p => p.Key));
}

public static class RoutingHost
{
    public static string Normalize(string host)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(host);
        host = host.TrimEnd('.');
        if (host.Contains('%')) throw new ArgumentException("Scoped addresses are unsupported.");
        if (IPAddress.TryParse(host, out var address)) return address.ToString().ToLowerInvariant();
        string ascii;
        try { ascii = new IdnMapping().GetAscii(host).ToLowerInvariant(); }
        catch (ArgumentException) { throw new ArgumentException("Invalid host."); }
        if (ascii.Length > 253 || ascii.Split('.').Any(label => label.Length is < 1 or > 63 ||
            label[0] == '-' || label[^1] == '-' || label.Any(c => !char.IsAsciiLetterOrDigit(c) && c != '-')))
            throw new ArgumentException("Invalid host.");
        return ascii;
    }
}

public static class XrayRoutingConfiguration
{
    // The proxy outbound must already exist. Direct is an explicit final rule.
    public static void Apply(JsonObject config, IEnumerable<string> proxyHosts, string? healthInboundTag = null)
    {
        var hosts = proxyHosts.Select(RoutingHost.Normalize).Distinct().Order(StringComparer.Ordinal).ToArray();
        var outbounds = config["outbounds"]?.AsArray() ?? throw new ArgumentException("Missing outbounds.");
        if (!outbounds.Any(o => (string?)o?["tag"] == "proxy") ||
            outbounds.Any(o => (string?)o?["tag"] == "direct"))
            throw new ArgumentException("Expected a proxy outbound and no direct outbound.");
        var domains = hosts.Where(h => !IPAddress.TryParse(h, out _)).Select(h => "full:" + h).ToArray();
        var addresses = hosts.Where(h => IPAddress.TryParse(h, out _)).ToArray();
        var rules = new JsonArray();
        static JsonArray Strings(IEnumerable<string> values) =>
            new(values.Select(v => (JsonNode?)JsonValue.Create(v)).ToArray());
        if (healthInboundTag is not null) rules.Add(new JsonObject
            { ["type"] = "field", ["inboundTag"] = Strings([healthInboundTag]), ["outboundTag"] = "proxy" });
        if (domains.Length > 0) rules.Add(new JsonObject
            { ["type"] = "field", ["domain"] = Strings(domains), ["outboundTag"] = "proxy" });
        if (addresses.Length > 0) rules.Add(new JsonObject
            { ["type"] = "field", ["ip"] = Strings(addresses), ["outboundTag"] = "proxy" });
        rules.Add(new JsonObject { ["type"] = "field", ["network"] = "tcp,udp", ["outboundTag"] = "direct" });
        outbounds.Add(new JsonObject { ["tag"] = "direct", ["protocol"] = "freedom", ["settings"] = new JsonObject() });
        config["routing"] = new JsonObject { ["domainStrategy"] = "AsIs", ["rules"] = rules };
    }
}
