using System.Net;

namespace Seeker.Core;

public sealed record DomainEvidenceResult(bool? CnameLinked, bool? SharedAddress, bool? SameProcess);

public static class DomainEvidence
{
    public static DomainEvidenceResult Evaluate(WindowsNetworkSnapshot snapshot, string first, string second)
    {
        first = RoutingHost.Normalize(first);
        second = RoutingHost.Normalize(second);
        if (first == second || IPAddress.TryParse(first, out _) || IPAddress.TryParse(second, out _))
            throw new ArgumentException("Distinct domain names required.");
        if (!snapshot.DnsAvailable) return new(null, null, null);

        static string? Name(string value)
        {
            try
            {
                var name = RoutingHost.Normalize(value);
                return IPAddress.TryParse(name, out _) ? null : name;
            }
            catch (ArgumentException) { return null; }
        }

        var aliases = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
        var addresses = new Dictionary<string, HashSet<IPAddress>>(StringComparer.Ordinal);
        foreach (var record in snapshot.Dns)
        {
            var owner = Name(string.IsNullOrWhiteSpace(record.Name) ? record.Entry : record.Name);
            if (owner is null) continue;
            if (record.Type.Equals("CNAME", StringComparison.OrdinalIgnoreCase) || record.Type == "5")
            {
                var target = Name(record.Data);
                if (target is null) continue;
                if (!aliases.TryGetValue(owner, out var targets)) aliases[owner] = targets = new(StringComparer.Ordinal);
                targets.Add(target);
            }
            else if ((record.Type.Equals("A", StringComparison.OrdinalIgnoreCase) ||
                      record.Type.Equals("AAAA", StringComparison.OrdinalIgnoreCase) || record.Type is "1" or "28") &&
                     IPAddress.TryParse(record.Data, out var address))
            {
                if (!addresses.TryGetValue(owner, out var values)) addresses[owner] = values = new();
                values.Add(address);
            }
        }

        HashSet<string>? Chain(string start)
        {
            var visited = new HashSet<string>(StringComparer.Ordinal);
            string current = start;
            for (int i = 0; i < 32; i++)
            {
                if (!visited.Add(current)) return null;
                if (!aliases.TryGetValue(current, out var targets)) return visited;
                if (targets.Count != 1) return null;
                current = targets.Single();
            }
            return null;
        }
        var a = Chain(first);
        var b = Chain(second);
        bool? linked = a is null || b is null ? null : a.Contains(second) || b.Contains(first);
        bool shared = addresses.TryGetValue(first, out var firstAddresses) &&
            addresses.TryGetValue(second, out var secondAddresses) && firstAddresses.Overlaps(secondAddresses);

        bool? sameProcess = null;
        if (snapshot.TcpAvailable && snapshot.Processes is not null && snapshot.CapturedBeforeTcpUtcTicks > 0)
        {
            var validIds = snapshot.Processes.Where(p => p.Id > 0 && p.StartUtcTicks > 0 &&
                p.StartUtcTicks <= snapshot.CapturedBeforeTcpUtcTicks).Select(p => p.Id).ToHashSet();
            // Index addresses once. A shared CDN must not expand into a DNS × TCP join.
            var owners = new Dictionary<IPAddress, string?>();
            foreach (var (host, values) in addresses)
                foreach (var address in values)
                    if (!owners.TryAdd(address, host) && owners[address] != host) owners[address] = null;
            var firstIds = new HashSet<int>();
            var secondIds = new HashSet<int>();
            foreach (var connection in snapshot.Tcp)
            {
                if (!validIds.Contains(connection.OwningProcess) ||
                    !connection.State.Equals("Established", StringComparison.OrdinalIgnoreCase) ||
                    !IPAddress.TryParse(connection.RemoteAddress, out var address) ||
                    !owners.TryGetValue(address, out var owner)) continue;
                if (owner == first) firstIds.Add(connection.OwningProcess);
                if (owner == second) secondIds.Add(connection.OwningProcess);
            }
            sameProcess = firstIds.Overlaps(secondIds);
        }
        return new(linked, shared, sameProcess);
    }
}
