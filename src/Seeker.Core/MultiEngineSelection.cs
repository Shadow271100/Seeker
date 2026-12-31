namespace Seeker.Core;

public sealed record EngineDefinition(EngineKind Kind, string Executable, string Sha256);

public sealed class EngineCoreFactory(IReadOnlyDictionary<EngineKind, EngineDefinition> definitions,
    RoutingRules? routing = null, bool enableHttp = false, string? physicalInterface = null) : IRoutingCoreFactory
{
    public Func<ImportedServer,EngineDefinition>? ResolveProfile { get; init; }
    public EngineKind Selected { get; set; } = EngineKind.Xray;
    public Task<IConnectionCore> StartAsync(ImportedServer server, CancellationToken token) => Start(server, token);
    private async Task<IConnectionCore> Start(ImportedServer server, CancellationToken token)
    {
        var d = ResolveProfile?.Invoke(server) ?? definitions[Selected];
        return await XrayProcess.StartAsync(d.Executable, Path.GetDirectoryName(d.Executable)!, server, d.Sha256,
            token, routing?.GetProxyHosts(DateTimeOffset.UtcNow), enableHttp, d.Kind, physicalInterface, routing?.Policy, routing?.FullProxy == true).ConfigureAwait(false);
    }
    public bool NeedsRefresh(IConnectionCore core) => routing is not null && core is XrayProcess p &&
        (p.RoutingHosts is null || !p.RoutingHosts.SequenceEqual(routing.GetProxyHosts(DateTimeOffset.UtcNow)));
}

public sealed class MultiEngineSelection(EngineCoreFactory factory, IReadOnlyList<EngineKind> order,
    Func<EngineKind, ServerScanner> scanner, ServerSelectionPolicy policy, bool exhaustive = false)
{
    public EngineKind Selected => factory.Selected;
    public bool CanRestore(EngineKind engine) => order.Contains(engine);
    public static bool Qualifies(SelectionDecision decision) => decision.Scores.Values.Any(s => s >= 70);
    public bool CanReuse(CachedTestResult result) => CanRestore(result.Engine) &&
        (result.Report.EngineReports is not null || order.Count == 1 ||
         (order[0] == result.Engine && result.Scores.Values.Any(s => s >= 70)));

    public async Task<ScanReport> ScanAsync(IEnumerable<ImportedServer> servers, string? currentId,
        IProgress<ScanProgress>? progress, CancellationToken token, IProgress<ScanUpdate>? updates,
        IReadOnlyDictionary<string, int>? priorities = null)
    {
        if (order.Count == 0) throw new InvalidOperationException("No engines enabled.");
        ScanReport? best = null;
        EngineKind bestEngine = order[0];
        double bestScore = double.NegativeInfinity;
        var reports = new Dictionary<EngineKind, ScanReport>();
        var candidates = servers.ToArray();
        var preferred = candidates.Select(s => ServerTuning.Get(s.Id)?.Engine).ToArray();
        foreach (var engine in order.OrderByDescending(e => preferred.Count(k => k == e)))
        {
            token.ThrowIfCancellationRequested();
            ScanReport report;
            try
            {
                report = await scanner(engine).ScanDetailedAsync(candidates.Where(s => s.CompatibleEngines.Contains(engine)),
                    engine == factory.Selected ? currentId : null, progress, token, updates, priorities).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is IOException or TimeoutException or HttpRequestException)
            { continue; }
            reports[engine] = report;
            var decision = policy.Select(report.Measurements, null, DateTimeOffset.UtcNow, null, priorities: priorities, baseline: report.Baseline);
            double score = decision.Scores.Values.DefaultIfEmpty(double.NegativeInfinity).Max();
            if (best is null || score > bestScore) { best = report; bestScore = score; bestEngine = engine; }
            if (!exhaustive && Qualifies(decision)) { factory.Selected = engine; return report with { EngineReports = reports }; }
        }
        // All enabled engines were tried. Keep the highest usable result if none reached 70.
        factory.Selected = bestEngine;
        if (best is not null && double.IsNegativeInfinity(bestScore))
            return best with { Measurements = best.Measurements.Select(m => m with
                { Complete = false, RejectionReason = m.RejectionReason ?? "Нет подтверждённой оценки" }).ToArray(),
                EngineReports = reports };
        return (best ?? new([], new Dictionary<string, LatencySample>())) with { EngineReports = reports };
    }

    public void Restore(EngineKind engine)
    {
        if (!order.Contains(engine)) throw new InvalidOperationException("Cached engine is disabled.");
        factory.Selected = engine;
    }
}
