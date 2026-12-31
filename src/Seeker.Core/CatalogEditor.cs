namespace Seeker.Core;

public static class CatalogEditor
{
    public static SubscriptionCatalog Copy(SubscriptionCatalog source)
    {
        var copy = new SubscriptionCatalog();
        copy.SetSources(source.Sources);
        copy.Replace(source.Servers);
        foreach (var server in source.Servers) copy.SetPreferences(server.Id, source.GetPreferences(server.Id));
        copy.SetLocalEdits(source.ManualIds, source.ExcludedIds);
        copy.SetSourceProfiles(source.SourceProfiles);
        return copy;
    }

    public static void AddLink(SubscriptionCatalog catalog, string link)
    {
        var server = XraySubscriptionImporter.FromLink(link);
        catalog.Replace(catalog.Servers.Append(server).ToArray());
        catalog.SetLocalEdits(catalog.ManualIds.Append(server.Id),
            catalog.ExcludedIds.Where(id => id != server.Id));
    }

    public static int ImportProfiles(SubscriptionCatalog catalog, string text)
    {
        var incoming = XraySubscriptionImporter.Parse(text).Servers;
        if (incoming.Count == 0) throw new FormatException();
        var ids = catalog.Servers.Select(s => s.Id).ToHashSet(StringComparer.Ordinal);
        var added = incoming.Where(s => ids.Add(s.Id)).ToArray();
        if (added.Length == 0) return 0;
        catalog.Replace(catalog.Servers.Concat(added).ToArray());
        var newIds = added.Select(s => s.Id).ToHashSet(StringComparer.Ordinal);
        catalog.SetLocalEdits(catalog.ManualIds.Concat(newIds), catalog.ExcludedIds.Except(newIds));
        return added.Length;
    }

    public static void RemoveProfile(SubscriptionCatalog catalog, string id)
    {
        if (!catalog.Servers.Any(s => s.Id == id)) throw new KeyNotFoundException("Unknown server.");
        var manual = catalog.ManualIds.Where(value => value != id).ToArray();
        var excluded = catalog.ExcludedIds.Append(id).Distinct().ToArray();
        catalog.Replace(catalog.Servers.Where(s => s.Id != id).ToArray());
        catalog.SetLocalEdits(manual, excluded);
    }

    // Work on a copy so a failed refresh cannot discard the current catalog.
    public static async Task<SubscriptionCatalog> AddSourceAsync(SubscriptionCatalog source, Uri url,
        SubscriptionRefreshService refresh, CancellationToken token = default)
    {
        if (source.Sources.Any(s => s.Url == url)) throw new ArgumentException("Subscription already exists.");
        var copy = Copy(source);
        var added = new SubscriptionSource(Guid.NewGuid().ToString("N"), url);
        copy.SetSources(copy.Sources.Append(added));
        var fetched = new SubscriptionCatalog();
        fetched.SetSources([added]);
        await refresh.RefreshAsync(fetched, token).ConfigureAwait(false);
        var merged = copy.Servers.Concat(fetched.Servers).Where(s => !copy.ExcludedIds.Contains(s.Id))
            .DistinctBy(s => s.Id).ToArray();
        if (merged.Length > 10_000) throw new IOException("Too many profiles.");
        copy.Replace(merged);
        var present = copy.Servers.Select(s => s.Id).ToHashSet(StringComparer.Ordinal);
        var mappings = copy.SourceProfiles.ToDictionary(p => p.Key, p => p.Value, StringComparer.Ordinal);
        mappings[added.Id] = fetched.SourceProfiles[added.Id].Where(present.Contains).ToArray();
        copy.SetSourceProfiles(mappings);
        return copy;
    }

    public static SubscriptionCatalog RemoveSource(SubscriptionCatalog source, string id)
    {
        if (!source.Sources.Any(s => s.Id == id)) throw new KeyNotFoundException("Unknown subscription.");
        var copy = Copy(source);
        copy.SetSources(copy.Sources.Where(s => s.Id != id));
        // Legacy catalogs may lack per-source ownership. Keep uncertain entries until a refresh.
        bool known = copy.Sources.All(s => copy.SourceProfiles.ContainsKey(s.Id));
        if (known)
        {
            var keep = copy.SourceProfiles.Values.SelectMany(ids => ids).Concat(copy.ManualIds).ToHashSet(StringComparer.Ordinal);
            copy.Replace(copy.Servers.Where(s => keep.Contains(s.Id)).ToArray());
        }
        return copy;
    }
}
