namespace Seeker.Core;

public sealed class ScanCanceledException : OperationCanceledException { }

public sealed record ClientCycleResult(SelectionDecision Decision, string? ActiveServerId,
    bool Changed, IReadOnlyList<ServerMeasurement> Measurements, IReadOnlyDictionary<string, LatencySample>? Latencies = null,
    DirectNetworkBaseline? Baseline = null, bool FromScoreCache = false, EngineKind? Engine = null,
    ScanReport? Report = null, DateTimeOffset? TestedAt = null, EngineKind ReportEngine = EngineKind.Xray);

// System routing is opt-in and requires a separately verified, client-owned adapter.
public sealed class HeadlessClient(IConnectionCoreFactory factory, ServerScanner scanner,
    ServerSelectionPolicy policy, Func<IConnectionCore, CancellationToken, Task<bool>> healthCheck,
    SocksFailureRouter? failureRouter = null, SelectionScoreCache? scoreCache = null, MultiEngineSelection? engines = null)
    : IAsyncDisposable
{
    private readonly SemaphoreSlim gate = new(1, 1);
    private ConnectionSupervisor? supervisor;
    private GuardedRouteTransaction? routeSession;
    private DateTimeOffset? lastSwitch;
    private string? degradedServerId;
    private int degradationCycles;
    private bool disposed;
    private int monitoring;
    private readonly object scanLock = new();
    private CancellationTokenSource? activeScan;

    // Cancel only the current measurement. The monitor and active connection remain alive.
    public void CancelCurrentScan()
    {
        lock (scanLock) activeScan?.Cancel();
    }

    public ProxyTraffic? Traffic=>supervisor?.Traffic;
    public int? Port => supervisor?.Port;
    public string? CurrentServerId => supervisor?.CurrentId;
    public EngineKind? CurrentEngine => supervisor?.CurrentEngine;
    public System.Net.IPEndPoint? CurrentEndpoint => supervisor?.CurrentEndpoint;
    public string[] ActiveHosts => supervisor?.ActiveHosts ?? [];
    public int? HttpPort => supervisor?.HttpPort;

    // The caller must independently verify adapter ownership and the completeness of
    // protected endpoints. This entry point is never invoked by the headless CLI.
    public Task StartWindowsRoutesAsync(bool networkChangesApproved, bool adapterOwnershipVerified,
        RouteSafetyRequest request, string adapterAlias, string journalPath, string helperDirectory,
        IReadOnlyDictionary<string, string> trustedHelperHashes, CancellationToken token = default)
    {
        if (!networkChangesApproved || !adapterOwnershipVerified)
            throw new UnauthorizedAccessException("Network approval and verified adapter ownership are required.");
        if (!Path.IsPathFullyQualified(journalPath)) throw new ArgumentException("Absolute journal path required.");
        var backend = new WindowsRouteBackend(request.OwnedAdapterId, adapterAlias);
        var storage = new FileRouteTransactionStorage(journalPath, new WindowsUserProtector());
        return StartGuardedRoutesAsync(true, request, backend, storage,
            (journal, ct) => RecoveryProcessGuard.StartAsync(helperDirectory, trustedHelperHashes,
                journal.TransactionId, request.OwnedAdapterId, adapterAlias, journalPath, ct), token);
    }

    internal async Task StartGuardedRoutesAsync(bool approved, RouteSafetyRequest request,
        IRouteStateBackend backend, IRouteTransactionStorage storage,
        Func<RouteRecoveryJournal, CancellationToken, Task<IRouteRecoveryGuard>> startGuard,
        CancellationToken token = default)
    {
        if (!approved) throw new UnauthorizedAccessException("Network approval required.");
        await gate.WaitAsync(token).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            if (routeSession is not null || supervisor?.IsRunning != true ||
                !await supervisor.CheckHealthAsync(token).ConfigureAwait(false))
                throw new InvalidOperationException("A healthy client without an active route session is required.");
            var state = await backend.CaptureAsync(token).ConfigureAwait(false);
            var assessment = RouteSafetyPlanner.Evaluate(state, request);
            if (assessment.Journal is not { } journal)
                throw new IOException("Route preflight failed: " + string.Join(", ", assessment.Blockers));
            routeSession = await GuardedRouteTransaction.StartAsync(journal, request.OwnedAdapterId,
                backend, storage, ct => startGuard(journal, ct), token).ConfigureAwait(false);
        }
        finally { gate.Release(); }
    }

    public async Task StopRoutesAsync()
    {
        await gate.WaitAsync().ConfigureAwait(false);
        try { await StopRoutesLockedAsync().ConfigureAwait(false); }
        finally { gate.Release(); }
    }

    private async Task StopRoutesLockedAsync()
    {
        if (routeSession is null) return;
        var recovery = await routeSession.StopAsync().ConfigureAwait(false);
        if (recovery.Conflicts != 0) throw new IOException("Route recovery has conflicts; retain the journal.");
        routeSession = null;
    }

    public async Task RunMonitorAsync(SubscriptionCatalog catalog, TimeSpan interval,
        Action<ClientCycleResult>? onCycle, CancellationToken token, Action<Type>? onError = null,
        TimeSpan? healthInterval = null, IProgress<ScanProgress>? progress = null,
        IProgress<ScanUpdate>? updates = null, Func<SubscriptionCatalog>? catalogProvider = null,string? restoreServer=null)
    {
        if (interval < TimeSpan.FromMinutes(1)) throw new ArgumentOutOfRangeException(nameof(interval));
        var healthPeriod = healthInterval ?? TimeSpan.FromSeconds(policy.Adaptive?3:15);
        if (healthPeriod < TimeSpan.FromSeconds(1)) throw new ArgumentOutOfRangeException(nameof(healthInterval));
        if (Interlocked.Exchange(ref monitoring, 1) != 0) throw new InvalidOperationException("Monitor already running.");
        try
        {
            var next = DateTimeOffset.MinValue;
            if(restoreServer!=null && policy.Adaptive && !policy.RequireUdp && scoreCache!=null && engines==null)
            {
                var scopeKey=ConnectionOptimizer.Network;
                var enabled=catalog.Servers.Where(x=>catalog.GetPreferences(x.Id).Enabled && DeepRejections.Allowed(scopeKey,x.Id,catalog.GetPreferences(x.Id).Priority)).ToArray();
                var priorities=enabled.ToDictionary(x=>x.Id,x=>catalog.GetPreferences(x.Id).Priority);
                await gate.WaitAsync(token).ConfigureAwait(false);
                try
                {
                    if(supervisor==null)
                        foreach(var candidate in scoreCache.StartupOrder(enabled,restoreServer,priorities))
                        {
                            token.ThrowIfCancellationRequested();
                            using var budget=CancellationTokenSource.CreateLinkedTokenSource(token);
                            budget.CancelAfter(2000);
                            try
                            {
                                supervisor=await ConnectionSupervisor.StartAsync(factory,candidate,healthCheck,budget.Token,failureRouter).ConfigureAwait(false);
                            }
                            catch(Exception e) when(!token.IsCancellationRequested && e is IOException or TimeoutException or HttpRequestException or OperationCanceledException or System.Net.Sockets.SocketException)
                            {continue;}
                            failureRouter?.SetProxyAvailable(true);
                            lastSwitch=DateTimeOffset.UtcNow;
                            next=lastSwitch.Value+interval;
                            break;
                        }
                }
                finally{gate.Release();}
                if(supervisor!=null)onCycle?.Invoke(new(new(supervisor.CurrentId,"StartupRecovery",true,new Dictionary<string,double>()),
                    supervisor.CurrentId,true,[],Engine:supervisor.CurrentEngine));
            }
            var nextHealth = DateTimeOffset.UtcNow + healthPeriod;
            int failedChecks = 0;
            while (true)
            {
                token.ThrowIfCancellationRequested();
                if (catalogProvider is not null)
                {
                    var snapshot = catalogProvider();
                    if (!ReferenceEquals(snapshot, catalog))
                    {
                        catalog = snapshot;
                        next = DateTimeOffset.MinValue;
                    }
                }
                bool needsRecovery, routeStopped = false, refreshRouting = false;
                await gate.WaitAsync(token).ConfigureAwait(false);
                try
                {
                    ObjectDisposedException.ThrowIf(disposed, this);
                    needsRecovery = supervisor is not null && !supervisor.IsRunning;
                    if (routeSession is not null && (needsRecovery || routeSession.GuardMonitor.IsCompleted))
                    {
                        await StopRoutesLockedAsync().ConfigureAwait(false);
                        routeStopped = true;
                    }
                    if (needsRecovery) failureRouter?.SetProxyAvailable(false);
                    if (!needsRecovery && supervisor is not null && (policy.Adaptive && healthInterval==null
                        ? supervisor.Traffic.NeedsProbe : DateTimeOffset.UtcNow >= nextHealth))
                    {
                        bool healthy = policy.Adaptive
                            ? await supervisor.ResponsiveAsync(token).ConfigureAwait(false)
                            : await supervisor.CheckHealthAsync(token).ConfigureAwait(false);
                        failedChecks = healthy ? 0 : failedChecks + 1;
                        needsRecovery = failedChecks >= (policy.Adaptive?1:2);
                        if (needsRecovery) await StopRoutesLockedAsync().ConfigureAwait(false);
                        if (healthy || needsRecovery) failureRouter?.SetProxyAvailable(healthy);
                        refreshRouting = healthy && supervisor.NeedsRoutingRefresh;
                        nextHealth = DateTimeOffset.UtcNow + healthPeriod;
                    }
                }
                finally { gate.Release(); }
                if (routeStopped) onError?.Invoke(typeof(IOException));
                if (refreshRouting)
                {
                    try { await RefreshRoutingAsync(catalog, token).ConfigureAwait(false); }
                    catch (Exception ex) when (ex is IOException or HttpRequestException or TimeoutException ||
                        (ex is OperationCanceledException && !token.IsCancellationRequested))
                    { onError?.Invoke(ex.GetType()); }
                }
                if (needsRecovery || DateTimeOffset.UtcNow >= next)
                {
                    ClientCycleResult? result = null;
                    bool scanCanceled = false;
                    try { result = await EvaluateCoreAsync(catalog, progress, token, needsRecovery, updates,onCycle).ConfigureAwait(false); }
                    catch (ScanCanceledException) when (!token.IsCancellationRequested)
                    { scanCanceled = true; onError?.Invoke(typeof(ScanCanceledException)); }
                    catch (Exception ex) when (ex is IOException or HttpRequestException or TimeoutException ||
                        (ex is OperationCanceledException && !token.IsCancellationRequested))
                    { onError?.Invoke(ex.GetType()); }
                    if (result is not null) onCycle?.Invoke(result);
                    failedChecks = 0;
                    nextHealth = DateTimeOffset.UtcNow + healthPeriod;
                    next = DateTimeOffset.UtcNow + interval;
                    if (scanCanceled) continue;
                    if (result?.ActiveServerId is null)
                    {
                        next = DateTimeOffset.MinValue;
                        await Task.Delay(TimeSpan.FromSeconds(policy.Adaptive?3:10), token).ConfigureAwait(false);
                        continue;
                    }
                }
                await Task.Delay(TimeSpan.FromSeconds(1), token).ConfigureAwait(false);
            }
        }
        finally { Volatile.Write(ref monitoring, 0); }
    }

    public async Task<ClientCycleResult> EvaluateAsync(SubscriptionCatalog catalog,
        IProgress<ScanProgress>? progress = null, CancellationToken token = default) =>
        await EvaluateCoreAsync(catalog, progress, token, false).ConfigureAwait(false);

    public async Task<bool> RefreshRoutingAsync(SubscriptionCatalog catalog, CancellationToken token = default)
    {
        await gate.WaitAsync(token).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            if (supervisor?.IsRunning != true || !supervisor.NeedsRoutingRefresh) return false;
            var server = catalog.Servers.FirstOrDefault(s => s.Id == supervisor.CurrentId &&
                catalog.GetPreferences(s.Id).Enabled);
            if (server is null) return false;
            await StopRoutesLockedAsync().ConfigureAwait(false);
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(TimeSpan.FromSeconds(20));
            return await supervisor.SwitchAsync(server, healthCheck, timeout.Token, forceRestart: true)
                .ConfigureAwait(false);
        }
        finally { gate.Release(); }
    }

    public async Task<ProxyObservation?> ObserveRoutingAsync(RoutingRules rules, Uri target, Uri control,
        CancellationToken token = default)
    {
        ConnectionSupervisor observedSupervisor;
        int probePort;
        await gate.WaitAsync(token).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            if (supervisor?.IsRunning != true) return null;
            observedSupervisor = supervisor;
            probePort = supervisor.ProbePort;
        }
        finally { gate.Release(); }

        using var direct = ProxyObservationCollector.CreateDirectClient();
        using var proxy = ProxyObservationCollector.CreateProxyClient(probePort);
        var observation = await new ProxyObservationCollector(direct, proxy).CollectAsync(target, control, token)
            .ConfigureAwait(false);
        await gate.WaitAsync(token).ConfigureAwait(false);
        try
        {
            // Discard evidence collected while the selected core was being replaced.
            if (disposed || !ReferenceEquals(supervisor, observedSupervisor) || !observedSupervisor.IsRunning ||
                observedSupervisor.ProbePort != probePort) return null;
            rules.Observe(observation);
            return observation;
        }
        finally { gate.Release(); }
    }

    private async Task<ClientCycleResult> EvaluateCoreAsync(SubscriptionCatalog catalog,
        IProgress<ScanProgress>? progress, CancellationToken token, bool recover, IProgress<ScanUpdate>? updates = null,Action<ClientCycleResult>? notify=null)
    {
        await gate.WaitAsync(token).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            var scopeKey=ConnectionOptimizer.Network;
            var enabled = catalog.Servers.Where(s => catalog.GetPreferences(s.Id).Enabled && DeepRejections.Allowed(scopeKey,s.Id,catalog.GetPreferences(s.Id).Priority)).ToArray();
            var priorities = enabled.ToDictionary(s => s.Id, s => catalog.GetPreferences(s.Id).Priority, StringComparer.Ordinal);
            var previous = supervisor?.CurrentId;
            bool changed = false;
            if (routeSession is not null && (supervisor?.IsRunning != true || routeSession.GuardMonitor.IsCompleted ||
                !enabled.Any(s => s.Id == previous)))
                await StopRoutesLockedAsync().ConfigureAwait(false);
            if (supervisor is not null && !enabled.Any(s => s.Id == previous))
            {
                await supervisor.DisposeAsync().ConfigureAwait(false);
                supervisor = null;
                failureRouter?.SetProxyAvailable(false);
                previous = null;
                changed = true;
            }
            async Task<ClientCycleResult?> TryFailover()
            {
                if(!policy.Adaptive || policy.RequireUdp || supervisor==null || engines!=null)return null;
                var ranking=scoreCache??new SelectionScoreCache();
                var order=ranking.RecoveryOrder(enabled,supervisor.CurrentId,priorities);
                ranking.Clear();
                var replacement=await supervisor.RecoverAsync(order,token).ConfigureAwait(false);
                if(replacement==null)
                    return new(new(null,"NoFreshReachableServer",true,new Dictionary<string,double>()),null,false,[]);
                lastSwitch=DateTimeOffset.UtcNow;
                failureRouter?.SetProxyAvailable(true);
                return new(new(replacement.Id,"HealthCheckFailover",true,new Dictionary<string,double>()),
                    replacement.Id,true,[],Engine:supervisor.CurrentEngine);
            }
            if(recover && await TryFailover().ConfigureAwait(false) is {} replacement)return replacement;
            bool provisional=false;
            var eligibleCurrent = !recover && supervisor?.IsRunning == true && enabled.Any(s => s.Id == previous) ? previous : null;
            ScanReport scan;
            IReadOnlyDictionary<string, double>? cachedScores = null;
            DateTimeOffset? testedAt = null;
            if (!recover && scoreCache is not null &&
                scoreCache.TryGetReport(enabled.Select(s => s.Id), DateTimeOffset.UtcNow, out var saved, priorities) &&
                saved != null && (saved.Scores.Count>0 || enabled.Length>0 && enabled.All(s=>saved.Report.Measurements.Any(m=>m.ServerId==s.Id && m.RejectionReason!=null))) && (engines is null || engines.CanReuse(saved)))
            {
                engines?.Restore(saved.Engine);
                cachedScores = policy.Adaptive && saved.Scores.Count==0 ? null : saved.Scores;
                scan = saved.Report;
                testedAt = saved.MeasuredAt;
            }
            else
            {
                using var scanStop = CancellationTokenSource.CreateLinkedTokenSource(token);
                using var watchStop=CancellationTokenSource.CreateLinkedTokenSource(scanStop.Token);
                bool transportFailed=false;
                async Task WatchScan()
                {
                    if(!policy.Adaptive || recover || notify==null || engines!=null || policy.RequireUdp)return;
                    var ct=watchStop.Token;

                    try
                    {
                        while(true)
                        {
                            await Task.Delay(1000,ct).ConfigureAwait(false);
                            var live=supervisor;
                            if(live==null)continue;
                            if(live.IsRunning)
                            {
                                if(!live.Traffic.NeedsProbe)continue;
                                if(await live.ResponsiveAsync(ct).ConfigureAwait(false))continue;
                            }
                            if(ct.IsCancellationRequested)return;
                            transportFailed=true;
                            scanStop.Cancel();
                            return;
                        }
                    }
                    catch(OperationCanceledException) when(ct.IsCancellationRequested){}
                }
                lock (scanLock) activeScan = scanStop;
                var watch=WatchScan();
                try
                {
                    using var connectGate=new SemaphoreSlim(1,1);
                    async Task Early(ServerMeasurement m,DirectNetworkBaseline? reference,CancellationToken ct)
                    {
                        await connectGate.WaitAsync(ct).ConfigureAwait(false);
                        try { await ConnectFirst(m,ct).ConfigureAwait(false); }
                        finally { connectGate.Release(); }
                    }
                    async Task ConnectFirst(ServerMeasurement m,CancellationToken ct)
                    {
                        if(supervisor!=null || recover || policy.RequireUdp || m.LatencyMs>policy.MaxLatencyMs)return;
                        try
                        {
                            supervisor=await ConnectionSupervisor.StartAsync(factory,enabled.First(s=>s.Id==m.ServerId),
                                healthCheck,ct,failureRouter).ConfigureAwait(false);
                        }
                        catch(Exception e) when(!ct.IsCancellationRequested && e is IOException or HttpRequestException or TimeoutException or System.Net.Sockets.SocketException)
                        { return; }
                        provisional=true;
                        previous=eligibleCurrent=m.ServerId;
                        lastSwitch=DateTimeOffset.UtcNow;
                        changed=true;
                        failureRouter?.SetProxyAvailable(true);
                        notify?.Invoke(new(new(m.ServerId,"EarlySelection",false,new Dictionary<string,double>()),m.ServerId,true,[m]));
                    }
                    scan = engines is null
                        ? await scanner.ScanDetailedAsync(enabled, eligibleCurrent, progress, scanStop.Token, updates, priorities,notify==null || recover || supervisor!=null || policy.RequireUdp?null:Early).ConfigureAwait(false)
                        : await engines.ScanAsync(enabled, eligibleCurrent, progress, scanStop.Token, updates, priorities).ConfigureAwait(false);
                    scanStop.Token.ThrowIfCancellationRequested();
                }
                catch (OperationCanceledException) when (scanStop.IsCancellationRequested && !token.IsCancellationRequested)
                {
                    if(transportFailed && await TryFailover().ConfigureAwait(false) is {} alternate)return alternate;
                    throw new ScanCanceledException();
                }
                finally
                {
                    lock(scanLock)activeScan=null;
                    watchStop.Cancel();
                    await watch.ConfigureAwait(false);
                }
            }
            bool engineChanged = engines is not null && supervisor?.CurrentEngine is { } runningEngine &&
                runningEngine != engines.Selected;
            if (engineChanged) eligibleCurrent = null;
            var measurements = scan.Measurements.Where(m=>DeepRejections.Allowed(scopeKey,m.ServerId,ServerPriority.Level(m.ServerId,priorities))).ToArray();
            var now = DateTimeOffset.UtcNow;
            var currentMeasurement = measurements.FirstOrDefault(m => m.ServerId == eligibleCurrent);
            bool degraded = !policy.SoftQuality && eligibleCurrent is not null && currentMeasurement is { Reachable: true, LatencyAvailable: true } &&
                currentMeasurement.MeasuredAt <= now && now - currentMeasurement.MeasuredAt <= policy.Freshness &&
                double.IsFinite(currentMeasurement.LatencyMs) &&
                currentMeasurement.LatencyMs > ProfileQuality.LatencyLimit(scan.Baseline, policy.MaxLatencyMs);
            if (degraded)
            {
                degradationCycles = degradedServerId == eligibleCurrent ? Math.Min(2, degradationCycles + 1) : 1;
                degradedServerId = eligibleCurrent;
            }
            else
            {
                degradationCycles = 0;
                degradedServerId = null;
            }
            var decision = cachedScores is not null
                ? policy.SelectCachedScores(cachedScores, eligibleCurrent, now, lastSwitch, priorities)
                : policy.Select(measurements, provisional?null:eligibleCurrent, now, provisional?null:lastSwitch, degradationCycles, priorities, scan.Baseline);
            if (cachedScores is null && testedAt is null)
            {
                testedAt = now;
                scoreCache?.StoreReport(enabled.Select(s => s.Id), decision.MeasuredScores ?? decision.Scores,
                    scan, now, engines?.Selected ?? EngineKind.Xray, priorities);
            }
            if (policy.SoftQuality && decision.ServerId is { } winner &&
                (eligibleCurrent == null || decision.Reason is not ("Cooldown" or "InsufficientImprovement")) &&
                measurements.FirstOrDefault(m => m.ServerId == winner) is { FailedSites: not CheckSites.None } limited)
            {
                var alternative = measurements.Where(m => m.ServerId != winner && decision.Scores.ContainsKey(m.ServerId) &&
                        m.Complete && m.SpeedMeasured && m.Reachable && m.RejectionReason == null &&
                        m.LatencyMs <= policy.MaxLatencyMs && (!policy.RequireUdp || m.UdpReachable == true) &&
                        m.TestedSites == limited.TestedSites && m.FailedSites == CheckSites.None &&
                        ServerPriority.Level(m.ServerId, priorities) == ServerPriority.Level(winner, priorities))
                    .OrderByDescending(m => decision.Scores[m.ServerId]).ThenBy(m => m.LatencyMs).FirstOrDefault();
                if (alternative != null)
                    decision = decision with { ServerId = alternative.ServerId, Reason = "SiteCoverage" };
            }
            var target = enabled.FirstOrDefault(s => s.Id == decision.ServerId);
            // Withdraw owned routes before replacing or stopping the core they depend on.
            if (routeSession is not null && ((target is not null && (target.Id != previous || recover || engineChanged)) ||
                (target is null && (recover || currentMeasurement?.Reachable == false ||
                    (policy.RequireUdp && currentMeasurement?.UdpReachable == false)))))
                await StopRoutesLockedAsync().ConfigureAwait(false);
            if (supervisor is not null && target is null && (recover ||
                currentMeasurement?.Reachable == false || (policy.RequireUdp && currentMeasurement?.UdpReachable == false)))
            {
                failureRouter?.SetProxyAvailable(false);
                // Keep the opt-in relay alive for explicitly permitted direct fallback.
                if (failureRouter is null)
                {
                    await supervisor.DisposeAsync().ConfigureAwait(false);
                    supervisor = null;
                    changed = true;
                }
            }
            if (target is not null && (target.Id != previous || supervisor?.IsRunning == false || recover || engineChanged))
            {
                // Only fail over to already qualified profiles. Never stop a working core
                // merely because an optional upgrade failed its final health check.
                var backups = enabled.Where(s => s.Id != target.Id && decision.Scores.ContainsKey(s.Id) &&
                        (!policy.RequireUdp || measurements.Any(m => m.ServerId == s.Id && m.UdpReachable == true)) &&
                        (measurements.FirstOrDefault(m => m.ServerId == s.Id) is not { } m ||
                            m.LatencyMs <= policy.MaxLatencyMs || ServerPriority.IsProtected(s.Id, priorities)))
                    .OrderByDescending(s => decision.Scores[s.Id]).ThenBy(s => s.Id, StringComparer.Ordinal);
                var choices = supervisor == null || recover || !supervisor.IsRunning
                    ? backups.Prepend(target).ToArray() : [target];
                for (int i = 0; i < choices.Length; i++)
                {
                    token.ThrowIfCancellationRequested();
                    var candidate = choices[i];
                    try
                    {
                        if (supervisor is null)
                        {
                            supervisor = await ConnectionSupervisor.StartAsync(factory, candidate, healthCheck, token, failureRouter)
                                .ConfigureAwait(false);
                            changed = true;
                        }
                        else changed = await supervisor.SwitchAsync(candidate, healthCheck, token,
                            forceRestart: recover || engineChanged).ConfigureAwait(false);
                    }
                    catch (Exception ex) when (i + 1 < choices.Length && !token.IsCancellationRequested &&
                        ex is IOException or HttpRequestException or TimeoutException or System.Net.Sockets.SocketException)
                    {
                        scoreCache?.Clear();
                        continue;
                    }
                    catch { scoreCache?.Clear(); throw; }
                    if (!changed) { scoreCache?.Clear(); continue; }
                    if (i > 0) decision = decision with { ServerId = candidate.Id, Reason = "HealthCheckFailover" };
                    break;
                }
                if (changed)
                {
                    failureRouter?.SetProxyAvailable(true);
                    lastSwitch = DateTimeOffset.UtcNow;
                    degradationCycles = 0;
                    degradedServerId = null;
                }
            }
            return new(decision, supervisor?.IsRunning == true && failureRouter?.ProxyAvailable != false
                ? supervisor.CurrentId : null, changed, measurements, scan.Latencies, scan.Baseline, cachedScores is not null,
                supervisor?.CurrentEngine, scan, testedAt, engines?.Selected ?? EngineKind.Xray);
        }
        finally { gate.Release(); }
    }

    public async ValueTask DisposeAsync()
    {
        await gate.WaitAsync().ConfigureAwait(false);
        try
        {
            if (disposed) return;
            disposed = true;
            try { await StopRoutesLockedAsync().ConfigureAwait(false); }
            finally
            {
                if (supervisor is not null) await supervisor.DisposeAsync().ConfigureAwait(false);
                supervisor = null;
            }
        }
        finally { gate.Release(); }
    }
}
