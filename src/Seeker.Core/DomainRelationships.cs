namespace Seeker.Core;

// Only confirmed relationships join groups. Shared addresses are weak evidence.
public sealed class DomainRelationships
{
    private readonly HashSet<(string, string)> confirmed = new();
    private readonly HashSet<(string, string)> separated = new();
    private readonly HashSet<(string, string)> shared = new();
    private sealed record TemporaryGroup(string[] Hosts, DateTimeOffset Start, DateTimeOffset End);
    private readonly Dictionary<string, TemporaryGroup> temporary = new(StringComparer.Ordinal);

    public void ObserveSharedAddress(string a, string b) => shared.Add(Pair(a, b));
    public void ConfirmAlias(string a, string b) => confirmed.Add(Pair(a, b));
    public void ConfirmSession(string a, string b) => confirmed.Add(Pair(a, b));
    public void Merge(string a, string b)
    {
        var pair = Pair(a, b);
        separated.Remove(pair);
        confirmed.Add(pair);
    }
    public void Separate(string a, string b) => separated.Add(Pair(a, b));

    public void ObserveTemporaryGroup(string sessionId, IEnumerable<string> hosts, DateTimeOffset now, TimeSpan lifetime)
    {
        if (string.IsNullOrWhiteSpace(sessionId) || sessionId.Length > 512 ||
            lifetime <= TimeSpan.Zero || lifetime > TimeSpan.FromHours(1))
            throw new ArgumentException("Invalid temporary group.");
        var names = hosts.Take(129).Select(Normalize).Distinct(StringComparer.Ordinal).ToArray();
        if (names.Length is < 2 or > 128) throw new ArgumentException("Invalid host count.");
        foreach (var key in temporary.Where(p => p.Value.End <= now).Select(p => p.Key).ToArray())
            temporary.Remove(key);
        if (!temporary.ContainsKey(sessionId) && temporary.Count >= 1024)
            throw new InvalidOperationException("Temporary group limit reached.");
        temporary[sessionId] = new(names, now, now + lifetime);
    }

    public HashSet<string> RetainedTemporaryHosts(DateTimeOffset now)
    {
        foreach (var key in temporary.Where(p => p.Value.End <= now).Select(p => p.Key).ToArray())
            temporary.Remove(key);
        return temporary.Values.SelectMany(g => g.Hosts).ToHashSet(StringComparer.Ordinal);
    }

    public bool AreRelated(string a, string b) => AreRelatedAt(a, b, DateTimeOffset.UtcNow);

    public bool AreRelatedAt(string a, string b, DateTimeOffset now)
    {
        var (left, right) = Pair(a, b);
        if (left == right) return true;
        var groups = BuildGroups(now);
        return groups.TryGetValue(left, out var group) && group.Contains(right);
    }

    public HashSet<string> RelatedToAnyAt(IEnumerable<string> hosts, DateTimeOffset now)
    {
        var groups = BuildGroups(now);
        var result = new HashSet<string>(StringComparer.Ordinal);
        foreach (var host in hosts.Select(Normalize))
        {
            if (groups.TryGetValue(host, out var group)) result.UnionWith(group);
            else result.Add(host);
        }
        return result;
    }

    private Dictionary<string, HashSet<string>> BuildGroups(DateTimeOffset now)
    {
        var groups = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
        HashSet<string> Group(string name)
        {
            if (!groups.TryGetValue(name, out var group)) groups[name] = group = new() { name };
            return group;
        }
        var temporaryEdges = temporary.Values.Where(g => g.Start <= now && now < g.End)
            .SelectMany(g => g.Hosts.Skip(1).Select(h => Pair(g.Hosts[0], h)));
        var orderedEdges = confirmed.OrderBy(p => p.Item1, StringComparer.Ordinal)
            .ThenBy(p => p.Item2, StringComparer.Ordinal)
            .Concat(temporaryEdges.OrderBy(p => p.Item1, StringComparer.Ordinal)
                .ThenBy(p => p.Item2, StringComparer.Ordinal));
        foreach (var (x, y) in orderedEdges)
        {
            var first = Group(x);
            var second = Group(y);
            if (ReferenceEquals(first, second)) continue;
            if (separated.Any(p => (first.Contains(p.Item1) && second.Contains(p.Item2)) ||
                                   (first.Contains(p.Item2) && second.Contains(p.Item1)))) continue;
            foreach (var name in second) { first.Add(name); groups[name] = first; }
        }
        return groups;
    }

    private static (string, string) Pair(string a, string b)
    {
        a = Normalize(a); b = Normalize(b);
        return StringComparer.Ordinal.Compare(a, b) <= 0 ? (a, b) : (b, a);
    }
    private static string Normalize(string name)
    {
        name = name.TrimEnd('.').ToLowerInvariant();
        if (Uri.CheckHostName(name) == UriHostNameType.Unknown) throw new ArgumentException("Invalid host.");
        return name;
    }
}
