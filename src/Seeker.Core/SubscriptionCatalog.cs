namespace Seeker.Core;

public sealed record ServerPreferences(bool Enabled = true, int Priority = 0);
public sealed record SubscriptionSource(string Id, Uri Url)
{
    public string? Title { get; internal set; }
    public override string ToString() => "SubscriptionSource [redacted]";
}

public sealed class SubscriptionCatalog
{
    private Dictionary<string, ImportedServer> servers = new(StringComparer.Ordinal);
    private readonly Dictionary<string, ServerPreferences> preferences = new(StringComparer.Ordinal);
    private SubscriptionSource[] sources = [];
    private HashSet<string> manualIds = new(StringComparer.Ordinal);
    private HashSet<string> excludedIds = new(StringComparer.Ordinal);
    private Dictionary<string, string[]> sourceProfiles = new(StringComparer.Ordinal);
    public IReadOnlyCollection<ImportedServer> Servers => servers.Values;
    public IReadOnlyList<SubscriptionSource> Sources => Array.AsReadOnly(sources);
    public IReadOnlySet<string> ManualIds => manualIds;
    public IReadOnlySet<string> ExcludedIds => excludedIds;
    public IEnumerable<(string Key,string Name,string[] Ids)> Groups()
    {
        var remaining=servers.Keys.ToHashSet(StringComparer.Ordinal);
        int index=0;
        foreach (var source in sources)
        {
            index++;
            if (!sourceProfiles.TryGetValue(source.Id,out var ids)) continue;
            var members=ids.Where(remaining.Remove).ToArray();
            if (members.Length==0) continue;
            string name=source.Title??source.Url.IdnHost;
            if (sources.Count(s=>(s.Title??s.Url.IdnHost)==name)>1) name+=$" · {index}";
            yield return ("@"+source.Id,name,members);
        }
        if (remaining.Count>0) yield return ("@","Другие серверы",servers.Keys.Where(remaining.Contains).ToArray());
    }
    internal IReadOnlyDictionary<string, string[]> SourceProfiles => sourceProfiles;

    internal void SetSourceProfiles(IEnumerable<KeyValuePair<string, string[]>> entries)
    {
        var next = entries.ToDictionary(p => p.Key, p => p.Value.Distinct(StringComparer.Ordinal).ToArray(), StringComparer.Ordinal);
        if (next.Count > sources.Length || next.Any(p => !sources.Any(s => s.Id == p.Key) ||
            p.Value.Length > 10_000 || p.Value.Any(id => !servers.ContainsKey(id))))
            throw new ArgumentException("Invalid source profiles.");
        sourceProfiles = next;
    }

    internal void SetLocalEdits(IEnumerable<string> manual, IEnumerable<string> excluded)
    {
        var m = manual.ToHashSet(StringComparer.Ordinal);
        var e = excluded.ToHashSet(StringComparer.Ordinal);
        static bool ValidId(string id) => id.Length == 64 && id.All(Uri.IsHexDigit) && id == id.ToUpperInvariant();
        if (m.Count > 10_000 || e.Count > 10_000 || m.Any(id => !ValidId(id) || !servers.ContainsKey(id)) ||
            e.Any(id => !ValidId(id)) || m.Overlaps(e)) throw new ArgumentException("Invalid catalog edits.");
        manualIds = m;
        excludedIds = e;
    }

    public void SetSources(IEnumerable<SubscriptionSource> incoming)
    {
        var next = incoming.Take(101).ToArray();
        if (next.Length > 100 || next.Any(s => string.IsNullOrWhiteSpace(s.Id) || s.Id.Length > 128 ||
            !s.Url.IsAbsoluteUri || s.Url.Scheme != Uri.UriSchemeHttps || s.Url.UserInfo.Length != 0) ||
            next.Select(s => s.Id).Distinct(StringComparer.Ordinal).Count() != next.Length)
            throw new ArgumentException("Invalid subscription sources.");
        sources = next;
        sourceProfiles = sourceProfiles.Where(p => sources.Any(s => s.Id == p.Key))
            .ToDictionary(p => p.Key, p => p.Value, StringComparer.Ordinal);
    }

    public void Replace(IEnumerable<ImportedServer> incoming)
    {
        var replacement = new Dictionary<string, ImportedServer>(StringComparer.Ordinal);
        foreach (var server in incoming) replacement.TryAdd(server.Id, server);
        servers = replacement;
        foreach (var key in sourceProfiles.Keys.ToArray())
            sourceProfiles[key] = sourceProfiles[key].Where(servers.ContainsKey).ToArray();
        foreach (var id in preferences.Keys.Where(id => !servers.ContainsKey(id)).ToArray())
            preferences.Remove(id);
    }

    public ServerPreferences GetPreferences(string id) =>
        preferences.TryGetValue(id, out var value) ? value : new();

    public void SetPreferences(string id, ServerPreferences value)
    {
        if (!servers.ContainsKey(id)) throw new KeyNotFoundException("Unknown server.");
        preferences[id] = value with { Priority = Math.Clamp(value.Priority, 0, ServerPriority.Maximum) };
    }
}
