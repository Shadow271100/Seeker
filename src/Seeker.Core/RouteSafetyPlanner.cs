using System.Net;
using System.Net.Sockets;

namespace Seeker.Core;

public sealed record ScopedRouteProposal(string Prefix, string NextHop, int Metric);
public sealed record RouteSafetyRequest(Guid OwnedAdapterId, Guid OutboundAdapterId,
    string[] ProtectedAddresses, ScopedRouteProposal[] Routes);
public sealed record RouteSafetyAssessment(IReadOnlyList<string> Blockers, RouteRecoveryJournal? Journal);

// Read-only assessment of proposed on-link routes. It never writes to Windows.
// The caller must independently establish adapter ownership and the complete protected endpoint list.
public static class RouteSafetyPlanner
{
    public static RouteSafetyAssessment Evaluate(NetworkStateSnapshot state, RouteSafetyRequest request)
    {
        var blockers = new HashSet<string>(StringComparer.Ordinal);
        RouteSafetyAssessment Fail() => new(blockers.Order(StringComparer.Ordinal).ToArray(), null);
        if (request.OwnedAdapterId == Guid.Empty || request.OutboundAdapterId == Guid.Empty ||
            request.OwnedAdapterId == request.OutboundAdapterId) blockers.Add("DistinctAdaptersRequired");
        if (request.ProtectedAddresses is null || request.ProtectedAddresses.Length is < 1 or > 256)
            blockers.Add("ProtectedAddressesRequired");
        if (request.Routes is null || request.Routes.Length is < 1 or > 256) blockers.Add("RoutesRequired");
        if (blockers.Count != 0) return Fail();

        var owned = state.Interfaces.Where(i => Guid.TryParse(i.AdapterId, out var id) && id == request.OwnedAdapterId).ToArray();
        var outbound = state.Interfaces.Where(i => Guid.TryParse(i.AdapterId, out var id) && id == request.OutboundAdapterId).ToArray();
        if (owned.Select(i => i.Index).Distinct().Count() != 1) blockers.Add("OwnedAdapterMissingOrAmbiguous");
        if (outbound.Select(i => i.Index).Distinct().Count() != 1) blockers.Add("OutboundAdapterMissingOrAmbiguous");
        if (blockers.Count != 0) return Fail();

        var protectedIps = new List<IPAddress>();
        foreach (var value in request.ProtectedAddresses!)
        {
            if (!IPAddress.TryParse(value, out var ip) || IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) ||
                ip.Equals(IPAddress.IPv6Any) || ip.IsIPv6LinkLocal || ip.IsIPv6Multicast ||
                ip.IsIPv4MappedToIPv6 || (ip.AddressFamily == AddressFamily.InterNetworkV6 && ip.ScopeId != 0) ||
                Reserved.Any(n => n.BaseAddress.AddressFamily == ip.AddressFamily && n.Contains(ip)))
                blockers.Add("InvalidProtectedAddress");
            else protectedIps.Add(ip);
        }

        var existing = new List<(IPNetwork Prefix, NetworkRouteState Route)>();
        foreach (var route in state.Routes)
        {
            if (!IPNetwork.TryParse(route.Prefix, out var prefix)) blockers.Add("InvalidObservedRoute");
            else existing.Add((prefix, route));
        }
        foreach (var ip in protectedIps.Distinct())
        {
            string family = ip.AddressFamily == AddressFamily.InterNetwork ? "IPv4" : "IPv6";
            var candidates = new List<(int PrefixLength, long Cost, string? AdapterId)>();
            foreach (var route in existing.Where(r => r.Prefix.BaseAddress.AddressFamily == ip.AddressFamily && r.Prefix.Contains(ip)))
            {
                var interfaces = state.Interfaces.Where(i => i.Index == route.Route.InterfaceIndex && i.Family == family).ToArray();
                if (interfaces.Length != 1 || interfaces[0].Metric < 0 || route.Route.Metric < 0)
                { blockers.Add("ProtectedPathUnknown"); continue; }
                candidates.Add((route.Prefix.PrefixLength, (long)route.Route.Metric + interfaces[0].Metric, interfaces[0].AdapterId));
            }
            if (candidates.Count == 0) { blockers.Add("ProtectedPathUnknown"); continue; }
            int longest = candidates.Max(c => c.PrefixLength);
            long cost = candidates.Where(c => c.PrefixLength == longest).Min(c => c.Cost);
            var best = candidates.Where(c => c.PrefixLength == longest && c.Cost == cost).ToArray();
            if (best.Any(c => !Guid.TryParse(c.AdapterId, out var id) || id != request.OutboundAdapterId))
                blockers.Add("ProtectedPathNotExclusivelyOutbound");
        }

        var changes = new List<RouteChange>();
        var prefixes = new List<IPNetwork>();
        foreach (var proposal in request.Routes!)
        {
            if (proposal is null || !IPNetwork.TryParse(proposal.Prefix, out var prefix) ||
                !IPAddress.TryParse(proposal.NextHop, out var hop) || hop.AddressFamily != prefix.BaseAddress.AddressFamily ||
                !(hop.Equals(IPAddress.Any) || hop.Equals(IPAddress.IPv6Any)) || proposal.Metric is < 1 or > 65535)
            { blockers.Add("InvalidOnLinkRoute"); continue; }
            if (prefix.PrefixLength == 0) blockers.Add("DefaultRouteForbidden");
            if (Reserved.Any(n => n.BaseAddress.AddressFamily == prefix.BaseAddress.AddressFamily &&
                (n.Contains(prefix.BaseAddress) || prefix.Contains(n.BaseAddress)))) blockers.Add("SpecialUseRouteForbidden");
            string family = prefix.BaseAddress.AddressFamily == AddressFamily.InterNetwork ? "IPv4" : "IPv6";
            if (!owned.Any(i => i.Family == family)) blockers.Add("OwnedFamilyUnavailable");
            if (protectedIps.Any(ip => ip.AddressFamily == prefix.BaseAddress.AddressFamily && prefix.Contains(ip)))
                blockers.Add("ProtectedAddressCovered");
            if (existing.Any(r => r.Prefix.Equals(prefix))) blockers.Add("ExistingRouteConflict");
            if (prefixes.Any(p => p.BaseAddress.AddressFamily == prefix.BaseAddress.AddressFamily &&
                (p.Contains(prefix.BaseAddress) || prefix.Contains(p.BaseAddress)))) blockers.Add("ProposedRoutesOverlap");
            prefixes.Add(prefix);
            changes.Add(new(prefix.ToString(), hop.ToString(), request.OwnedAdapterId.ToString("D"), null, proposal.Metric, false));
        }
        if (blockers.Count != 0) return Fail();
        var journal = new RouteRecoveryJournal(1, Guid.NewGuid(), changes.ToArray());
        RouteRecovery.Validate(journal);
        return new([], journal);
    }

    private static readonly IPNetwork[] Reserved = new[]
    {
        "0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
        "::/128", "::1/128", "fe80::/10", "ff00::/8"
    }.Select(IPNetwork.Parse).ToArray();
}
