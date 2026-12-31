namespace Seeker.Core;

public sealed record RefreshSummary(int Sources, int Servers, int Unsupported, int FailedSources = 0);

public sealed class SubscriptionRefreshService(SubscriptionDownloader downloader)
{
    // Refresh sources independently. A failed source retains its previous profiles.
    public async Task<RefreshSummary> RefreshAvailableAsync(SubscriptionCatalog catalog, CancellationToken token = default)
    {
        var sources = catalog.Sources.ToArray();
        if (sources.Length == 0) throw new IOException("No subscription sources configured.");
        var imported = new List<ImportedServer>();
        var mappings = new Dictionary<string, string[]>(StringComparer.Ordinal);
        int failed = 0, unsupported = 0;
        bool unknownFailed = false;
        foreach (var source in sources)
        {
            token.ThrowIfCancellationRequested();
            try
            {
                var json = await downloader.DownloadAsync(source.Url, token).ConfigureAwait(false);
                source.Title=downloader.Title??source.Title;
                var result = XraySubscriptionImporter.Parse(json);
                if (result.Invalid != 0 || result.Servers.Count == 0) throw new FormatException();
                imported.AddRange(result.Servers);
                mappings[source.Id] = result.Servers.Select(s => s.Id).ToArray();
                unsupported += result.Unsupported;
            }
            catch (Exception ex) when (ex is IOException or HttpRequestException or FormatException or TimeoutException ||
                (ex is OperationCanceledException && !token.IsCancellationRequested))
            {
                failed++;
                if (catalog.SourceProfiles.TryGetValue(source.Id, out var ids)) mappings[source.Id] = ids;
                else unknownFailed = true;
            }
            if (imported.Count > 10_000) throw new IOException("Too many profiles.");
        }
        token.ThrowIfCancellationRequested();
        if (failed == sources.Length) throw new IOException("All subscriptions failed.");
        var keep = mappings.Values.SelectMany(x => x).Concat(catalog.ManualIds).ToHashSet(StringComparer.Ordinal);
        var existing = catalog.Servers.Where(s => unknownFailed || keep.Contains(s.Id));
        var merged = imported.Concat(existing).Where(s => !catalog.ExcludedIds.Contains(s.Id)).DistinctBy(s => s.Id).ToArray();
        if (merged.Length > 10_000) throw new IOException("Too many profiles.");
        catalog.Replace(merged);
        var present = merged.Select(s => s.Id).ToHashSet(StringComparer.Ordinal);
        catalog.SetSourceProfiles(mappings.Select(p => new KeyValuePair<string, string[]>(p.Key, p.Value.Where(present.Contains).ToArray())));
        return new(sources.Length, merged.Length, unsupported, failed);
    }

    public async Task<RefreshSummary> RefreshAsync(SubscriptionCatalog catalog, CancellationToken token = default)
    {
        var sources = catalog.Sources.ToArray();
        if (sources.Length == 0) throw new IOException("No subscription sources configured.");
        var imported = new List<ImportedServer>();
        var bySource = new Dictionary<string, string[]>(StringComparer.Ordinal);
        int unsupported = 0;
        foreach (var source in sources)
        {
            token.ThrowIfCancellationRequested();
            var json = await downloader.DownloadAsync(source.Url, token).ConfigureAwait(false);
                source.Title=downloader.Title??source.Title;
            ImportResult result;
            try { result = XraySubscriptionImporter.Parse(json); }
            catch (FormatException) { throw new IOException("Invalid subscription."); }
            if (result.Invalid != 0 || result.Servers.Count == 0)
                throw new IOException("Subscription has invalid or no supported profiles.");
            imported.AddRange(result.Servers);
            bySource[source.Id] = result.Servers.Select(s => s.Id).ToArray();
            if (imported.Count > 10_000) throw new IOException("Too many profiles.");
            unsupported += result.Unsupported;
        }
        token.ThrowIfCancellationRequested();
        var manual = catalog.Servers.Where(s => catalog.ManualIds.Contains(s.Id)).ToArray();
        catalog.Replace(imported.Concat(manual).Where(s => !catalog.ExcludedIds.Contains(s.Id)));
        var present = catalog.Servers.Select(s => s.Id).ToHashSet(StringComparer.Ordinal);
        catalog.SetSourceProfiles(bySource.Select(p => new KeyValuePair<string, string[]>(p.Key,
            p.Value.Where(present.Contains).ToArray())));
        return new(sources.Length, catalog.Servers.Count, unsupported);
    }
}
