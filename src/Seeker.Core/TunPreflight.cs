using System.Net;
using System.Net.Sockets;

namespace Seeker.Core;

public sealed record TunPreflightResult(IReadOnlyList<string> Blockers, IReadOnlyList<string> Warnings);

public static class TunPreflight
{
    // VPN clients may install many small routes instead of a default or two /1s.
    public static bool HasConflictingRoutes(NetworkStateSnapshot snapshot, string outbound,
        IReadOnlySet<int>? tunnelIndices = null)
    {
        static bool NamedTunnel(string name) =>
            name.EndsWith("-tun", StringComparison.OrdinalIgnoreCase) ||
            name.StartsWith("Seeker-", StringComparison.OrdinalIgnoreCase) ||
            name.Contains("WireGuard", StringComparison.OrdinalIgnoreCase);
        var indices = snapshot.Interfaces.Where(i => !i.Alias.Equals(outbound, StringComparison.OrdinalIgnoreCase) &&
            (NamedTunnel(i.Alias) || tunnelIndices?.Contains(i.Index) == true)).Select(i => i.Index).ToHashSet();
        return snapshot.Routes.Any(r => indices.Contains(r.InterfaceIndex) &&
            IPNetwork.TryParse(r.Prefix, out var network) && network.PrefixLength <= 8);
    }

    // Read-only checks. A clean result never authorizes or proves safe activation.
    public static TunPreflightResult Evaluate(NetworkStateSnapshot snapshot, TunCandidateOptions options, bool managedRoutes = false)
    {
        var blockers = new List<string>();
        var warnings = managedRoutes
            ? new List<string> { "RuntimeIsolationAndRecoveryUnverified", "ScopedIpRoutesAffectAllApplications", "DnsNotManaged" }
            : new List<string> { "RuntimeIsolationAndRecoveryUnverified", "WfpMayAffectOtherVpn", "TunMayFlushDnsCache" };
        if (!options.RouteIpv4 && !options.RouteIpv6) blockers.Add("CandidateRoutesRequired");
        if (HasConflictingRoutes(snapshot, options.OutboundInterface)) blockers.Add("ConflictingTunnelRoutes");
        if (options.TunnelGuid == Guid.Empty || string.IsNullOrWhiteSpace(options.TunnelName) ||
            string.IsNullOrWhiteSpace(options.OutboundInterface) ||
            options.OutboundInterface.Equals("auto", StringComparison.OrdinalIgnoreCase))
            blockers.Add("ExplicitIdentitiesRequired");
        if (snapshot.Interfaces.Any(i => i.Alias.Equals(options.TunnelName, StringComparison.OrdinalIgnoreCase) ||
            (Guid.TryParse(i.AdapterId, out var id) && id == options.TunnelGuid)))
            blockers.Add("TunnelIdentityAlreadyExists");
        var selected = snapshot.Interfaces.Where(i => i.Alias.Equals(options.OutboundInterface,
            StringComparison.OrdinalIgnoreCase)).ToArray();
        if (selected.Length == 0) blockers.Add("OutboundInterfaceMissing");
        else if (selected.Select(i => i.Index).Distinct().Count() != 1 ||
                 selected.Any(i => !Guid.TryParse(i.AdapterId, out var id) || id == Guid.Empty))
            blockers.Add("OutboundInterfaceAmbiguous");
        else
        {
            var routed = selected.Where(i => (options.RouteIpv4 && i.Family == "IPv4") ||
                (options.RouteIpv6 && i.Family == "IPv6")).ToArray();
            if (routed.Any(i => i.WeakHostSend == "Enabled")) blockers.Add("OutboundWeakHostSendWouldChange");
            if (routed.Any(i => i.Forwarding == "Enabled")) blockers.Add("OutboundForwardingMayLoop");
            if (routed.Any(i => (i.WeakHostSend != "Enabled" && i.WeakHostSend != "Disabled") ||
                (i.Forwarding != "Enabled" && i.Forwarding != "Disabled")))
                blockers.Add("OutboundInterfaceStateUnknown");
            if (options.RouteIpv4 && !selected.Any(i => i.Family == "IPv4")) blockers.Add("OutboundIpv4Unavailable");
            if (options.RouteIpv6 && !selected.Any(i => i.Family == "IPv6")) blockers.Add("OutboundIpv6Unavailable");
            int index = selected[0].Index;
            if (options.RouteIpv4 && !snapshot.Routes.Any(r => r.InterfaceIndex == index && r.Prefix == "0.0.0.0/0"))
                warnings.Add("OutboundIpv4DefaultRouteNotFound");
            if (options.RouteIpv6 && !snapshot.Routes.Any(r => r.InterfaceIndex == index && r.Prefix == "::/0"))
                warnings.Add("OutboundIpv6DefaultRouteNotFound");
        }
        foreach (var dns in options.DnsServers)
        {
            if (!IPAddress.TryParse(dns, out var address) || IPAddress.IsLoopback(address) ||
                address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any) ||
                (address.AddressFamily == AddressFamily.InterNetwork && !options.RouteIpv4) ||
                (address.AddressFamily == AddressFamily.InterNetworkV6 && !options.RouteIpv6))
                blockers.Add("DnsOutsideCandidateRoutes");
        }
        if (!managedRoutes && options.DnsServers.Count is < 1 or > 8) blockers.Add("ExplicitDnsRequired");
        return new(blockers.Distinct().ToArray(), warnings.ToArray());
    }
}
