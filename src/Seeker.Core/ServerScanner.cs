using System.Collections.Concurrent;

namespace Seeker.Core;

public sealed record LatencySample(double? MedianMs, int Attempts, int Successes, double? SpreadMs = null,
    double? TlsHandshakeMs = null, int TlsAttempts = 0, int TlsSuccesses = 0, double? SecondaryLatencyMs = null,
    double? ConfirmationLatencyMs = null, bool Reliable = true, Uri? PingTarget = null, string? Failure=null,double? PairedDirectMs=null,int SiteCount=0,int RawReplies=0);
public sealed record ScanProgress(string Phase, int Completed, int Total, int Deferred = 0);
public enum ProbeStep { None, Ping, Ip, Udp, Download, Upload }
public sealed record ScanUpdate(string ServerId, LatencySample? Latency = null, ServerMeasurement? Measurement = null,
    DirectNetworkBaseline? Baseline = null, ProbeStep Step = ProbeStep.None,bool Reset=false);
public sealed record ScanReport(IReadOnlyList<ServerMeasurement> Measurements,
    IReadOnlyDictionary<string, LatencySample> Latencies, DirectNetworkBaseline? Baseline = null,
    IReadOnlyDictionary<EngineKind, ScanReport>? EngineReports = null);

public interface IProfileProbe
{
    Task<LatencySample> LatencyAsync(ImportedServer server, CancellationToken token);
    Task<LatencySample> LatencyAsync(ImportedServer server, DirectNetworkBaseline? baseline, double maxLatencyMs,
        CancellationToken token) => LatencyAsync(server, token);
    Task<ServerMeasurement> FullAsync(ImportedServer server, LatencySample latency, CancellationToken token);
}

public interface IBudgetedProfileProbe : IProfileProbe
{
    long MaximumFullPayloadBytes { get; }
    Task<ServerMeasurement> FullAsync(ImportedServer server, LatencySample latency, CancellationToken token,
        ProbePayloadMeter meter) => FullAsync(server, latency, token);
}

public interface IStreamingProfileProbe : IBudgetedProfileProbe
{
    Task<ServerMeasurement> FullAsync(ImportedServer server, LatencySample latency, CancellationToken token,
        ProbePayloadMeter meter, Action<ServerMeasurement> publish);
}
public interface ISustainedProfileProbe : IProfileProbe
{
    long MaximumSpeedPayloadBytes { get; }
    long MaximumSpeedPayloadBytesFor(DirectNetworkBaseline? baseline) => MaximumSpeedPayloadBytes;
    Task<ServerMeasurement> SpeedAsync(ImportedServer server, ServerMeasurement measurement, CancellationToken token);
    Task<ServerMeasurement> SpeedAsync(ImportedServer server, ServerMeasurement measurement,
        DirectNetworkBaseline? baseline, CancellationToken token) => SpeedAsync(server, measurement, token);
}

public interface IStreamingLatencyProfileProbe : IProfileProbe
{
    Task<LatencySample> LatencyAsync(ImportedServer server, DirectNetworkBaseline? baseline, double maxLatencyMs,
        Action<LatencySample> publish, CancellationToken token);
}

public interface IStreamingSpeedProfileProbe : ISustainedProfileProbe
{
    Task<ServerMeasurement> SpeedAsync(ImportedServer server, ServerMeasurement measurement,
        DirectNetworkBaseline? baseline, Action<ServerMeasurement> publish, CancellationToken token);
}

// Only completed, usable measurements are reused. Cancellation never writes an entry.
internal static class ScanStageCache
{
    internal static readonly ConcurrentDictionary<(string Scope,string Id), (DateTimeOffset At,LatencySample? Ping,ServerMeasurement? Full,DirectNetworkBaseline? Baseline)> Entries=new();
    private static readonly object expiryGate=new();
    private static readonly Timer expiryTimer=new(_=>Expire(),null,Timeout.Infinite,Timeout.Infinite);
    private static DateTimeOffset nextExpiry=DateTimeOffset.MaxValue;
    private static void Schedule(DateTimeOffset due)
    {
        lock(expiryGate)
        {
            if(due>=nextExpiry)return;
            nextExpiry=due;
            expiryTimer.Change(TimeSpan.FromMilliseconds(Math.Max(1,(due-DateTimeOffset.UtcNow).TotalMilliseconds)),Timeout.InfiniteTimeSpan);
        }
    }
    private static void Expire()
    {
        lock(expiryGate)
        {
            var now=DateTimeOffset.UtcNow;
            nextExpiry=DateTimeOffset.MaxValue;
            foreach(var entry in Entries)
            {
                var due=entry.Value.At+TimeSpan.FromMinutes(10);
                if(due<=now)Entries.TryRemove(entry);
                else if(due<nextExpiry)nextExpiry=due;
            }
            if(nextExpiry!=DateTimeOffset.MaxValue)
                expiryTimer.Change(TimeSpan.FromMilliseconds(Math.Max(1,(nextExpiry-now).TotalMilliseconds)),Timeout.InfiniteTimeSpan);
        }
    }
    internal static bool Fresh(DateTimeOffset at) => DateTimeOffset.UtcNow-at is var age && age>=TimeSpan.Zero && age<TimeSpan.FromMinutes(10);
    internal static void Put((string Scope,string Id) key,LatencySample? ping,ServerMeasurement? full,DateTimeOffset? at=null,DirectNetworkBaseline? baseline=null)
    {
        if(Entries.Count>20000)foreach(var p in Entries.Where(p=>!Fresh(p.Value.At)))Entries.TryRemove(p.Key,out _);
        if(Entries.Count>40000)Entries.Clear();
        var measured=at??DateTimeOffset.UtcNow;
        Entries[key]=(measured,ping,full,baseline);
        Schedule(measured+TimeSpan.FromMinutes(10));
    }
}

public sealed class ServerScanner(IProfileProbe probe)
{
    public static bool UsesPrimarySpeedOnly(IEnumerable<ServerMeasurement> measurements) => measurements.Any(m =>
        m.SpeedMeasured && (m.DownloadDirectionsMbps is { Count: >= 2 } d && d[1] is null ||
            m.UploadDirectionsMbps is { Count: >= 2 } u && u[1] is null));

    private long rotation;
    public static void ForgetResults(IEnumerable<string> ids)
    {
        var selected=ids.ToHashSet(StringComparer.Ordinal);
        foreach(var key in ScanStageCache.Entries.Keys)
            if(selected.Contains(key.Id))ScanStageCache.Entries.TryRemove(key,out _);
    }
    internal static void RestoreStages(string scope,ScanReport report)
    {
        var now=DateTimeOffset.UtcNow;
        foreach(var m in report.Measurements)
            if(m.MeasuredAt<=now && now-m.MeasuredAt<TimeSpan.FromMinutes(10) &&
                (m.SpeedMeasured && m.Complete || m.RejectionReason!=null) &&
                report.Latencies.TryGetValue(m.ServerId,out var ping))
                ScanStageCache.Put((scope,m.ServerId),ping,m,m.MeasuredAt,report.Baseline);
    }
    public bool TrackRejections {get;init;}
    public string? CacheScope { get; init; }
    public bool RetryRejectedBatch { get; init; }
    public bool Adaptive {get;init;}
    public bool ForceSpeed {get;init;}
    public int DownloadTariff {get;init;}
    public int UploadTariff {get;init;}
    public bool ManualFull { get; init; }
    public int MaxConcurrency { get; init; } = 2;
    public int? PingConcurrency { get; init; }
    public double MaxLatencyMs { get; init; } = ProfileQuality.UnlimitedLatency;
    public bool SoftQuality { get; init; }
    public long MaxPayloadBytesPerScan { get; init; } = 64L * 1024 * 1024;
    public long MaxSpeedPayloadBytesPerScan { get; init; } = 2L * 1024 * 1024 * 1024;
    public long SpeedStartOffset { get; init; }
    public TimeSpan MaxDuration { get; init; } = TimeSpan.FromMinutes(5);
    public Action<DirectNetworkBaseline>? BaselineCompleted { get; init; }
    public IDirectBaselineProbe? BaselineProbe { get; init; }
    public int BaselineSpeedLimit { get; init; } = 1000;

    public async Task<IReadOnlyList<ServerMeasurement>> ScanAsync(IEnumerable<ImportedServer> input,
        string? currentId, IProgress<ScanProgress>? progress = null, CancellationToken token = default) =>
        (await ScanDetailedAsync(input, currentId, progress, token).ConfigureAwait(false)).Measurements;

    public async Task<ScanReport> ScanDetailedAsync(IEnumerable<ImportedServer> input,
        string? currentId, IProgress<ScanProgress>? progress = null, CancellationToken token = default,
        IProgress<ScanUpdate>? updates = null, IReadOnlyDictionary<string, int>? priorities = null,
        Func<ServerMeasurement,DirectNetworkBaseline?,CancellationToken,Task>? early=null)
    {
        if (MaxDuration <= TimeSpan.Zero || MaxDuration > TimeSpan.FromMinutes(10))
            throw new InvalidOperationException("Invalid scan duration.");
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        if (!ManualFull) deadline.CancelAfter(MaxDuration);
        try
        {
            var batch=input.Take(ManualFull?10001:1001).ToArray();
            Task<ScanReport> Run()=>ScanCoreAsync(batch,currentId,progress,deadline.Token,updates,priorities,token,early);
            var first=await Run().ConfigureAwait(false);
            if(!RetryRejectedBatch || first.Latencies.Count==0 || first.Measurements.Count!=first.Latencies.Count ||
                first.Measurements.Any(m=>m.RejectionReason==null))return first;
            deadline.Token.ThrowIfCancellationRequested();
            if(BaselineProbe is DirectBaselineProbe source)await source.InvalidateAsync(deadline.Token).ConfigureAwait(false);
            progress?.Report(new("retry",0,first.Latencies.Count));
            foreach(var id in first.Latencies.Keys)updates?.Report(new(id,Reset:true));
            return await Run().ConfigureAwait(false);
        }
        catch (OperationCanceledException ex) when (!token.IsCancellationRequested && deadline.IsCancellationRequested)
        { throw new TimeoutException("Scan duration exceeded.", ex); }
    }

    private async Task<ScanReport> ScanCoreAsync(IEnumerable<ImportedServer> input,
        string? currentId, IProgress<ScanProgress>? progress, CancellationToken token, IProgress<ScanUpdate>? updates,
        IReadOnlyDictionary<string, int>? priorities, CancellationToken caller, Func<ServerMeasurement,DirectNetworkBaseline?,CancellationToken,Task>? early)
    {
        if (MaxConcurrency is < 1 or > 8 || PingConcurrency is < 1 or > 10 || !double.IsFinite(MaxLatencyMs) || MaxLatencyMs <= 0)
            throw new InvalidOperationException("Invalid scan limits.");
        var network=TrackRejections?ConnectionOptimizer.Network:"";
        var reused=new System.Collections.Concurrent.ConcurrentDictionary<string,bool>();
        var budgeted = probe as IBudgetedProfileProbe;
        long cost = budgeted?.MaximumFullPayloadBytes ?? 0;
        if (MaxPayloadBytesPerScan <= 0 || cost < 0 || cost > MaxPayloadBytesPerScan)
            throw new InvalidOperationException("Payload budget must accommodate one full probe.");
        var servers = input.DistinctBy(s => s.Id).Take(ManualFull ? 10001 : 1001).ToArray();
        if (servers.Length > (ManualFull ? 10000 : 1000)) throw new ArgumentException("Too many servers.");
        DirectNetworkBaseline? baseline = null;
        async Task Reference()
        {
            if(servers.Length==0 || BaselineProbe==null)return;
            progress?.Report(new("baseline", 0, 1));
            var source = BaselineProbe;
            try
            {
                baseline = source is IStreamingDirectBaselineProbe streaming
                ? await streaming.MeasureAsync(partial => updates?.Report(new("", Baseline: partial)), token).ConfigureAwait(false)
                : await source.MeasureAsync(token).ConfigureAwait(false);
            }
            catch(Exception e) when(Adaptive && IsProbeFailure(e,token))
            { baseline=new(DateTimeOffset.UtcNow,null,null,null,null); }
            BaselineCompleted?.Invoke(baseline);
            updates?.Report(new("", Baseline: baseline));
            baseline=baseline.WithTariff(DownloadTariff,UploadTariff);
            progress?.Report(new("baseline", 1, 1));
        }
        // A new reference timestamp must not invalidate fresh server measurements.
        // If every server is already complete, reuse its reference as well.
        string? scope=CacheScope is {Length:>0} ? CacheScope : null;
        var savedEntries=scope==null || ForceSpeed ? Array.Empty<(DateTimeOffset At,LatencySample? Ping,ServerMeasurement? Full,DirectNetworkBaseline? Baseline)>() : servers.Select(s=>
            ScanStageCache.Entries.TryGetValue((scope,s.Id),out var entry) && ScanStageCache.Fresh(entry.At)
                ? entry : default).ToArray();
        if(servers.Length>0 && savedEntries.Length==servers.Length && savedEntries.All(e=>e.Full!=null) &&
            (BaselineProbe==null || savedEntries[0].Baseline is { } savedBaseline && ScanStageCache.Fresh(savedBaseline.MeasuredAt)))
            baseline=savedEntries[0].Baseline;
        else await Reference().ConfigureAwait(false);
        var latency = new ConcurrentDictionary<string, LatencySample>();
        var results = new ConcurrentDictionary<string, ServerMeasurement>();
        var completedStages = new ConcurrentDictionary<string, DateTimeOffset>();
        var reusedAt = new ConcurrentDictionary<string, DateTimeOffset>();
        var speedProbe = probe is ISustainedProfileProbe { MaximumSpeedPayloadBytes: > 0 } enabledSpeed ? enabledSpeed : null;
        var readyForSpeed = new ConcurrentDictionary<string, ServerMeasurement>();
        bool Cached(string id,out (DateTimeOffset At,LatencySample? Ping,ServerMeasurement? Full,DirectNetworkBaseline? Baseline) entry)
        {
            entry=default;
            return !ForceSpeed && scope!=null && ScanStageCache.Entries.TryGetValue((scope,id),out entry) && ScanStageCache.Fresh(entry.At);
        }
        void Remember(string id,LatencySample? ping,ServerMeasurement? full)
        {
            if(scope!=null)ScanStageCache.Put((scope,id),ping,full,baseline:baseline);
        }
            static bool ValidSpeed(ServerMeasurement m) => m.SpeedMeasured &&
                m.DownloadMbps is > 0 && double.IsFinite(m.DownloadMbps.Value) &&
                m.UploadMbps is > 0 && double.IsFinite(m.UploadMbps.Value);
            Task<ServerMeasurement> MeasureSpeed(ImportedServer server, ServerMeasurement initial) =>
                speedProbe is IStreamingSpeedProfileProbe streaming
                    ? streaming.SpeedAsync(server, initial, baseline,
                        partial => updates?.Report(new(server.Id, Measurement: partial)), token)
                    : speedProbe!.SpeedAsync(server, initial, baseline, token);
        async Task CheckFull(ImportedServer server,CancellationToken ct)
        {
            updates?.Report(new(server.Id, Step: ProbeStep.Ip));
            ServerMeasurement? lastPartial=null;
            var meter = budgeted is null ? null : new ProbePayloadMeter();
            try
            {
                results[server.Id] = budgeted is IStreamingProfileProbe streaming && updates is not null
                    ? await streaming.FullAsync(server, latency[server.Id], ct, meter!,
                        partial => { lastPartial=partial; updates.Report(new(server.Id, Measurement: partial)); }).ConfigureAwait(false)
                    : budgeted is null
                    ? await probe.FullAsync(server, latency[server.Id], ct).ConfigureAwait(false)
                    : await budgeted.FullAsync(server, latency[server.Id], ct, meter!).ConfigureAwait(false);
            }
            catch (Exception ex) when (IsProbeFailure(ex, ct))
            {
                var sample = latency[server.Id];
                if(lastPartial != null)
                    results[server.Id]=lastPartial with { Running=ProbeStep.None,
                        IpIssue=lastPartial.Running==ProbeStep.Ip ? "Проверка IP прервана" : lastPartial.IpIssue,
                        UdpIssue=lastPartial.Running==ProbeStep.Udp ? "Проверка UDP прервана" : lastPartial.UdpIssue };
                else
                // A failed full measurement does not establish that the active core failed.
                results[server.Id] = new(server.Id, DateTimeOffset.UtcNow, sample.MedianMs.HasValue,
                    sample.MedianMs ?? 0, 0, 0, 0, 1, false, TlsHandshakeMs: sample.TlsHandshakeMs,
                    TlsAttempts: sample.TlsAttempts, TlsSuccesses: sample.TlsSuccesses,
                    LatencyAvailable: sample.MedianMs.HasValue && sample.Successes > 0,
                    IpStabilityAvailable: false) { IpIssue="Не удалось начать проверку IP" };
            }
            if (meter is not null)
                results[server.Id] = results[server.Id] with { DownloadPayloadBytes = meter.DownloadBytes,
                    UploadSubmittedBytes = meter.UploadSubmittedBytes };
            var measured = results[server.Id] with { PingTarget = latency[server.Id].PingTarget, PairedDirectMs=latency[server.Id].PairedDirectMs, LatencySpreadMs = latency[server.Id].SpreadMs,
                SecondaryLatencyMs = latency[server.Id].SecondaryLatencyMs };
            string? rejection = ProfileQuality.RejectReason(measured, Adaptive?null:baseline, MaxLatencyMs, SoftQuality);
            if (ServerPriority.IsProtected(server.Id, priorities) && ServerPriority.Reachable(measured)) rejection = null;
            measured = measured with { RejectionReason = rejection };
            if (rejection is null)
                measured = measured with { PreliminaryScore = ProfileQuality.Explain(measured, baseline, false).Total };
            results[server.Id] = measured;
            if (speedProbe is not null)
            {
                if (measured is { Reachable: true, Complete: true, RejectionReason: null } ready)
                    readyForSpeed[server.Id] = ready;
                results[server.Id] = results[server.Id] with { Complete = false, SpeedMeasured = false,
                    Mbps = 0, DownloadMbps = null, UploadMbps = null };
            }
            updates?.Report(new(server.Id, Measurement: results[server.Id]));
        }
        var options = new ParallelOptions { MaxDegreeOfParallelism = MaxConcurrency, CancellationToken = token };
        int completed = 0;
        await Parallel.ForEachAsync(servers,new ParallelOptions { CancellationToken=token,MaxDegreeOfParallelism=PingConcurrency??MaxConcurrency },async (server,ct)=>
        {
            token.ThrowIfCancellationRequested();
            if(Cached(server.Id,out var cached) && cached.Ping is { } savedPing)
            {
                reused[server.Id]=cached.Full!=null;
                latency[server.Id]=savedPing;
                if(cached.Full is { } savedFull)
                {
                    reusedAt[server.Id]=cached.At;
                    results[server.Id]=savedFull;
                    updates?.Report(new(server.Id,savedPing,savedFull));
                }
                else updates?.Report(new(server.Id,Latency:savedPing));
                progress?.Report(new("latency",Interlocked.Increment(ref completed),servers.Length));
                return;
            }
            updates?.Report(new(server.Id, Step: ProbeStep.Ping));
            using var timeout=CancellationTokenSource.CreateLinkedTokenSource(ct);
            if (ManualFull && servers.Length>12) timeout.CancelAfter(TimeSpan.FromSeconds(25));
            try
            {
                latency[server.Id] = probe is IStreamingLatencyProfileProbe streaming
                    ? await streaming.LatencyAsync(server, baseline, MaxLatencyMs,
                        sample => updates?.Report(new(server.Id, Latency: sample, Step: ProbeStep.Ping)), timeout.Token).ConfigureAwait(false)
                    : await probe.LatencyAsync(server, baseline, MaxLatencyMs, timeout.Token).ConfigureAwait(false);
            }
            catch (Exception ex) when (IsProbeFailure(ex, token)) { latency[server.Id] = new(null, 0, 0); }
            var sample = latency[server.Id];
            if(sample.Reliable && sample.Successes>0 && sample.MedianMs is >=0)
                Remember(server.Id,sample,null);
            string? latencyRejection = ProfileQuality.RejectLatency(sample, Adaptive?null:baseline, MaxLatencyMs, checkSecondary: true, softQuality: SoftQuality);
            if (ServerPriority.IsProtected(server.Id, priorities) && sample.Successes > 0 &&
                sample.MedianMs is >= 0 && double.IsFinite(sample.MedianMs.Value)) latencyRejection = null;
            if(Adaptive && !ForceSpeed && latencyRejection==null && sample.MedianMs>200)
                latencyRejection=TransferWindow.Skipped;
            if (latencyRejection is not null)
            {
                var rejected = new ServerMeasurement(server.Id, DateTimeOffset.UtcNow, sample.Successes > 0 && sample.MedianMs.HasValue,
                    sample.MedianMs ?? 0, 0, 0, 0, 1, Complete: false, LatencyAvailable: sample.MedianMs.HasValue,
                    IpStabilityAvailable: false, LatencySpreadMs: sample.SpreadMs,
                    TlsAttempts: sample.TlsAttempts, TlsSuccesses: sample.TlsSuccesses, TlsHandshakeMs: sample.TlsHandshakeMs,
                    PairedDirectMs:sample.PairedDirectMs, RejectionReason: latencyRejection, SecondaryLatencyMs: sample.SecondaryLatencyMs);
                results[server.Id] = rejected;
                completedStages[server.Id]=DateTimeOffset.UtcNow;
                updates?.Report(new(server.Id, sample, rejected));
            }
            else updates?.Report(new(server.Id, Latency: sample));
            progress?.Report(new("latency", Interlocked.Increment(ref completed), servers.Length));

        }).ConfigureAwait(false);
        long speedCost = speedProbe?.MaximumSpeedPayloadBytesFor(baseline) ?? 0;
        if (speedProbe is not null && (speedCost <= 0 || MaxSpeedPayloadBytesPerScan < speedCost))
            throw new InvalidOperationException("Speed budget must accommodate one speed probe.");
        var reachable = servers.Where(s => !results.ContainsKey(s.Id) &&
            latency[s.Id].MedianMs is >= 0 and < double.PositiveInfinity).ToArray();
        var full = reachable.Where(s => !results.ContainsKey(s.Id) && (ServerPriority.IsProtected(s.Id, priorities) || latency[s.Id].MedianMs <= MaxLatencyMs)).ToArray();
        int fullCount = full.Length;
        long availableBytes=MaxPayloadBytesPerScan;
        if (!ManualFull && cost > 0 && full.Length > availableBytes / cost)
        {
            int slots = (int)Math.Min(full.Length, availableBytes / cost);
            var current = full.Where(s => s.Id == currentId).ToArray();
            var others = full.Where(s => s.Id != currentId).ToArray();
            int available = slots - current.Length;
            if (available == 0 && others.Length > 0)
                throw new InvalidOperationException("Payload budget must accommodate the current and one alternative probe.");
            // Advance by the number of available slots so every candidate gets a turn.
            long start = Interlocked.Add(ref rotation, Math.Max(1, available)) - Math.Max(1, available);
            int offset = others.Length == 0 ? 0 : (int)((ulong)start % (ulong)others.Length);
            full = current.Concat(others.Skip(offset).Concat(others.Take(offset)).Take(available)).ToArray();
        }
        progress?.Report(new("full", 0, full.Length, fullCount - full.Length));
        completed = 0;
        await Parallel.ForEachAsync(full, options, async (server, ct) =>
        {
            await CheckFull(server,ct).ConfigureAwait(false);
            if(speedProbe is null)completedStages[server.Id]=DateTimeOffset.UtcNow;
            progress?.Report(new("full", Interlocked.Increment(ref completed), full.Length, fullCount - full.Length));
        }).ConfigureAwait(false);
        if (speedProbe is not null)
        {
            var candidates = full.Where(s => readyForSpeed.ContainsKey(s.Id))
                .OrderByDescending(s => (readyForSpeed[s.Id].PreliminaryScore ?? 0) + ServerPriority.Bonus(s.Id, priorities))
                .ThenBy(s => latency[s.Id].MedianMs).ThenBy(s => s.Id, StringComparer.Ordinal).ToArray();
            if (!Adaptive && BaselineProbe is not null && (baseline?.DownloadMbps is not > 0 || baseline.UploadMbps is not > 0))
            {
                foreach (var server in candidates)
                {
                    results[server.Id] = results[server.Id] with { RejectionReason = "Нет прямого эталона скорости" };
                    updates?.Report(new(server.Id, Measurement: results[server.Id]));
                }
                candidates = [];
            }
            int slots = ManualFull ? candidates.Length : (int)Math.Min(candidates.Length,Math.Min(20, MaxSpeedPayloadBytesPerScan / speedCost));
            // A comparison needs a final score for the active profile as well as a challenger.
            // Keep the best challenger when the budget has at least two slots.
            var active = candidates.FirstOrDefault(s => s.Id == currentId);
            var selected = active is not null && slots >= 2
                ? candidates.Where(s => s.Id != active.Id).Take(slots - 1).Prepend(active).ToArray()
                : candidates.Take(slots).ToArray();
            progress?.Report(new("speed", 0, selected.Length, candidates.Length - selected.Length));
            int speedDone = 0;
            long speedBudgetUsed = 0;
            bool HaveCompletedResult() => results.Values.Any(m => m.SpeedMeasured && m.Complete && m.RejectionReason == null);
            foreach (var server in selected)
            {
                caller.ThrowIfCancellationRequested();
                if (token.IsCancellationRequested && HaveCompletedResult()) break;
                token.ThrowIfCancellationRequested();
                if (!ManualFull && MaxSpeedPayloadBytesPerScan - speedBudgetUsed < speedCost) break;
                speedBudgetUsed += speedCost;
                var initial = readyForSpeed[server.Id];
                updates?.Report(new(server.Id, Step: ProbeStep.Download));
                try
                {
                    var measured = await MeasureSpeed(server, initial).ConfigureAwait(false);
                    if (measured.RejectionReason is not null)
                        results[server.Id] = measured;
                    else if (!ValidSpeed(measured))
                        results[server.Id] = measured with { Complete = false, SpeedMeasured = false,
                            SpeedIssue = "Замер скорости не завершён", RejectionReason = "Замер скорости не завершён" };
                    else if (!Adaptive && !RetryRejectedBatch && SoftQuality && ProfileQuality.NeedsSpeedConfirmation(measured, baseline))
                    {
                        if (!ManualFull && MaxSpeedPayloadBytesPerScan - speedBudgetUsed < speedCost)
                            results[server.Id] = measured with { Complete = false, SpeedMeasured = false,
                                RejectionReason = "Недостаточно бюджета для подтверждения скорости" };
                        else
                        {
                            speedBudgetUsed += speedCost;
                            var confirmation = await MeasureSpeed(server, initial with { MeasuredSite = measured.MeasuredSite, UploadSite=measured.UploadSite }).ConfigureAwait(false);
                            if (confirmation.RejectionReason is not null)
                                results[server.Id] = confirmation;
                            else if (!ValidSpeed(confirmation))
                                results[server.Id] = measured with { Complete = false, SpeedMeasured = false,
                                    RejectionReason = "Не удалось подтвердить скорость" };
                            else
                                results[server.Id] = confirmation with
                                { RejectionReason = ProfileQuality.ConfirmedSpeedRejection(measured, confirmation, baseline) };
                        }
                    }
                    else results[server.Id] = measured;
                }
                catch (OperationCanceledException) when (token.IsCancellationRequested && !caller.IsCancellationRequested && HaveCompletedResult())
                {
                    break;
                }
                catch (Exception ex) when (IsProbeFailure(ex, token))
                {
                    results[server.Id] = initial with { Complete = false, SpeedMeasured = false,
                        SpeedIssue = "Замер скорости не завершён", RejectionReason = "Замер скорости не завершён" };
                }
                completedStages[server.Id]=DateTimeOffset.UtcNow;
                updates?.Report(new(server.Id, Measurement: results[server.Id]));
                progress?.Report(new("speed", ++speedDone, selected.Length, candidates.Length - selected.Length));
            }
            caller.ThrowIfCancellationRequested();
            // Compare the same provider set for every profile in this scan.
            var measuredResults = results.Values.Where(m => m.SpeedMeasured).ToArray();
            bool missingSecondary = UsesPrimarySpeedOnly(measuredResults) ||
                baseline is { SecondaryExpected: true, SecondaryComplete: false };
            if (missingSecondary)
            {
                if (baseline is not null)
                    baseline = baseline with { DownloadMbps = baseline.PrimaryDownloadMbps, UploadMbps = baseline.PrimaryUploadMbps };
                foreach (var m in measuredResults)
                {
                    if (m.DownloadDirectionsMbps is not { Count: >= 1 } down || down[0] is not double d ||
                        m.UploadDirectionsMbps is not { Count: >= 1 } up || up[0] is not double u) continue;
                    var normalized = m with { DownloadMbps = d, UploadMbps = u, Mbps = (d + u) / 2 };
                    results[m.ServerId] = normalized;
                    updates?.Report(new(m.ServerId, Measurement: normalized));
                }
            }
            // Apply the same reference and provider set to every completed speed measurement.
            foreach (var m in results.Values.Where(m => m.SpeedMeasured).ToArray())
            {
                string? reason = ProfileQuality.RejectReason(m, Adaptive?null:baseline, MaxLatencyMs, SoftQuality);
                var evaluated = m with { RejectionReason = reason, Complete = reason is null };
                results[m.ServerId] = evaluated;
                updates?.Report(new(m.ServerId, Measurement: evaluated));
            }
        }
        foreach (var server in servers.Where(s => ServerPriority.IsProtected(s.Id, priorities) && !results.ContainsKey(s.Id)))
        {
            var sample = latency[server.Id];
            if (sample.Successes > 0 && sample.MedianMs is >= 0 && double.IsFinite(sample.MedianMs.Value))
                results[server.Id] = new(server.Id, DateTimeOffset.UtcNow, true, sample.MedianMs.Value, 0, 0, 0, 0,
                    Complete: false, IpStabilityAvailable: false, LatencySpreadMs: sample.SpreadMs);
        }
        // A protected profile remains eligible when HTTPS was reachable, even if
        // speed, IP stability or another quality check failed or was deferred.
        foreach (var m in results.Values.Where(m => ServerPriority.IsProtected(m.ServerId, priorities) &&
                     ServerPriority.Reachable(m)).ToArray())
        {
            var reachableResult = m with { RejectionReason = null };
            results[m.ServerId] = reachableResult;
            updates?.Report(new(m.ServerId, Measurement: reachableResult));
        }
        var finishedAt=DateTimeOffset.UtcNow;
        // Cache completed rejections and attempted speed checks too. Deferred
        // candidates remain eligible for a later scan. Never renew a reused entry.
        foreach(var (id,at) in completedStages)
            if(results.TryGetValue(id,out var result) && latency.TryGetValue(id,out var ping))
            {
                results[id]=result with { MeasuredAt=at };
                if(scope!=null)ScanStageCache.Put((scope,id),ping,results[id],at,baseline);
            }
        if(network.Length>0 && network==ConnectionOptimizer.Network && !token.IsCancellationRequested)
        {
            bool online=baseline?.ComparableLatencyMs>0 || latency.Any(x=>!reused.ContainsKey(x.Key) && x.Value.Successes>0);
            foreach(var (id,ping) in latency)
            {
                if(reused.GetValueOrDefault(id))continue;
                DeepRejections.Shared.Observe(network,id,ServerPriority.Level(id,priorities),finishedAt,
                    reused.ContainsKey(id)?null:ping,results.GetValueOrDefault(id),baseline,online);
            }
            DeepRejections.Shared.Flush(network);
        }
        return new(servers.Where(s => results.ContainsKey(s.Id)).Select(s => results[s.Id] with
            { MeasuredAt=reusedAt.GetValueOrDefault(s.Id,completedStages.GetValueOrDefault(s.Id,finishedAt)) }).ToArray(),
            new Dictionary<string, LatencySample>(latency), baseline);
    }

    private static bool IsProbeFailure(Exception ex, CancellationToken token) =>
        ex is IOException or HttpRequestException or TimeoutException ||
        (ex is OperationCanceledException && !token.IsCancellationRequested);
}
