using System.Net;

namespace Seeker.Core;

public sealed record XrayProbeOptions(Uri Target, IReadOnlyList<Uri> Downloads,
    IReadOnlyList<Uri> IpServices, IReadOnlyList<Uri>? Uploads = null, int DownloadBytes = 262144, IPEndPoint? UdpResolver = null,
    bool MeasureTlsHandshake = true, SustainedSpeedOptions? SustainedSpeed = null, bool SoftQuality = false, bool RegionalTests=false);

public sealed class XrayProfileProbe(string executable, string directory, string sha256,
    XrayProbeOptions options, EngineKind engine = EngineKind.Xray, string? physicalInterface = null) : IStreamingProfileProbe, IStreamingSpeedProfileProbe, IStreamingLatencyProfileProbe
{
    internal const int IpUdpTimeoutMs=3000;
    public bool Adaptive {get;set;}
    public bool Automatic {get;set;}
    public bool ForceSpeed {get;set;}
    public bool QuickSpeed {get;set;}
    public long MaximumSpeedPayloadBytes => 2 * (options.SustainedSpeed?.MaximumDirectionBytes ?? 0);
    private static SustainedSpeedOptions SiteLimit(SustainedSpeedOptions speed, SpeedSite site) =>
        speed with { MaxBytes = Math.Min(speed.MaxBytes, 128L * 1048576) };

    public long MaximumSpeedPayloadBytesFor(DirectNetworkBaseline? baseline)
    {
        if (options.SustainedSpeed is not { } speed) return 0;
        if(options.RegionalTests) return 3*speed.MaximumDirectionBytes;
        long Cost(SpeedSite site)
        {
            var limit = SiteLimit(speed, site);
            var reference = baseline;
            long down = NetworkSpeedSuite.ReferenceBudget(limit, reference?.DownloadMbps).MaximumDirectionBytes;
            if (site != SpeedSite.Cloudflare) down = Math.Max(down, Math.Min(limit.MaximumDirectionBytes, 1048576));
            long up = NetworkSpeedSuite.ReferenceBudget(limit, reference?.UploadMbps).MaximumDirectionBytes;
            return Math.Max(down + up, options.SoftQuality ? 2 * down : down);
        }
        var sites = baseline?.Sites.Where(x => x.Complete || x.Site==baseline.DownloadSite).ToArray();
        return sites is { Length: > 0 } ? sites.Sum(x => Cost(x.Site))
            : Cost(baseline?.AlternateSpeed == true ? SpeedSite.Clouvider : SpeedSite.Cloudflare);
    }

    public Action<string,SpeedSite,bool,double,double?,string>? SpeedObservation { get; set; }
    public Func<ImportedServer, EngineDefinition>? ResolveProfile { get; set; }
    private Task<XrayProcess> StartProfile(ImportedServer server, CancellationToken token)
    {
        var d = ResolveProfile?.Invoke(server);
        return XrayProcess.StartAsync(d?.Executable ?? executable, d == null ? directory : Path.GetDirectoryName(d.Executable)!,
            server, d?.Sha256 ?? sha256, token, engine: d?.Kind ?? engine, physicalInterface: physicalInterface, probeRoute:true);
    }

    public Task<ServerMeasurement> SpeedAsync(ImportedServer server, ServerMeasurement measurement, CancellationToken token) =>
        SpeedAsync(server, measurement, null, token);

    public Task<ServerMeasurement> SpeedAsync(ImportedServer server, ServerMeasurement measurement,
        DirectNetworkBaseline? baseline, CancellationToken token) =>
        SpeedAsync(server, measurement, baseline, _ => { }, token);

    public async Task<ServerMeasurement> SpeedAsync(ImportedServer server, ServerMeasurement measurement,
        DirectNetworkBaseline? baseline, Action<ServerMeasurement> publish, CancellationToken token)
    {
        var speed = options.SustainedSpeed ?? throw new InvalidOperationException("Speed testing is disabled.");
        await using var core = await StartProfile(server,token);
        using var client = CreateClient(core.Port);
        if(options.RegionalTests)
            return await RegionalSpeedAsync(client,measurement,baseline,speed,publish,token,
                ResolveProfile?.Invoke(server)?.Sha256 ?? sha256).ConfigureAwait(false);
        var sites = baseline?.Sites.Where(x => x.Complete).OrderByDescending(x=>x.Download!.Mbps).Select(x => x.Site).ToArray();
        if(baseline?.DownloadSite is {} best && baseline.UploadSite!=null)
            sites=new[]{best}.Concat(sites??[]).Distinct().ToArray();
        if (measurement.MeasuredSite is { } confirmed) sites = [confirmed];
        if (sites is not { Length: > 0 })
            sites = baseline == null ? [SpeedSite.Cloudflare, SpeedSite.Moscow, SpeedSite.Clouvider]
                : [baseline.AlternateSpeed ? SpeedSite.Clouvider : SpeedSite.Cloudflare];
        ServerMeasurement? partial = null;
        foreach (var site in sites)
        {
            var uploadSite=site;
            var result = await MeasureSiteAsync(client, measurement with { MeasuredSite = site, UploadSite=uploadSite },
                baseline, SiteLimit(speed, site), site, publish, token).ConfigureAwait(false);
            if (result.SpeedMeasured)
            {
                if (options.SoftQuality && baseline != null && options.Target == NetworkMeasurements.DefaultPing)
                    result = await VerifySitesAsync(client, result, baseline, token).ConfigureAwait(false);
                return result;
            }
            if (result.RejectionReason == "Скорость загрузки ниже порога") return result;
            if (partial?.DownloadMbps == null || result.DownloadMbps.HasValue) partial = result;
        }
        return partial!;
    }

    internal async Task<ServerMeasurement> RegionalSpeedAsync(HttpClient client,ServerMeasurement seed,
        DirectNetworkBaseline? baseline,SustainedSpeedOptions speed,Action<ServerMeasurement> publish,CancellationToken token,
        string? profileEngineHash=null)
    {
        bool quick=QuickSpeed && baseline==null;
        var window=Adaptive?TransferWindow.For(seed.LatencyMs,ForceSpeed):null;
        if(Adaptive && window==null)return seed with {Complete=false,SpeedMeasured=false,
            SpeedIssue=TransferWindow.Skipped,RejectionReason=TransferWindow.Skipped};
        int wanted=quick?1:Automatic?2:TestRegions.Vpn.Count;
        var perSite=speed with {MaxBytes=speed.MaxBytes/TestRegions.Vpn.Count,Window=window};
        var history=SpeedSiteHistory.Shared;
        var key=SpeedSiteHistory.Key(ConnectionOptimizer.Network,profileEngineHash ?? sha256,seed.ServerId);
        var remembered=history.Get(key);
        var sites=seed.MeasuredSite is {} confirmed ? new[]{confirmed} :
            TestRegions.Vpn.OrderByDescending(s=>s==remembered)
                .ThenByDescending(s=>TestRegions.Ping(s)==seed.PingTarget).ToArray();
        var results=new List<SiteSpeed>();
        var current=seed with {Complete=false,SpeedMeasured=false,DownloadMbps=null,UploadMbps=null};
        ServerMeasurement? bestDownload=null;
        bool retriedDown=false,retriedUp=false;
        var failures=new List<string>();
        foreach(var site in sites)
        {
            token.ThrowIfCancellationRequested();
            current=seed with {Complete=false,SpeedMeasured=false,DownloadMbps=null,UploadMbps=null};
            async Task<SustainedSpeedResult?> Direction(bool upload)
            {
                var step=upload?ProbeStep.Upload:ProbeStep.Download;
                var partial=upload ? current with {MeasuredSite=site,UploadSite=site,Running=step} :
                    current with {MeasuredSite=site,UploadSite=site,Running=step};
                publish(partial);
                var progress=new InlineProgress<SustainedSpeedProgress>(sample=>publish(partial with {LiveSpeed=sample}));
                try
                {
                    using var attempt=CancellationTokenSource.CreateLinkedTokenSource(token);
                    if(quick && !Adaptive)attempt.CancelAfter(TimeSpan.FromSeconds(perSite.Seconds+2));
                    var r=await NetworkSpeedSuite.TransferAsync(client,upload,perSite,site,progress,attempt.Token).ConfigureAwait(false);
                    if(r.Mbps is not (>0 and <double.PositiveInfinity))return null;
                    double? floor=(upload?baseline?.UploadMbps*ProfileQuality.MinimumUploadRatio:
                        baseline?.DownloadMbps*ProfileQuality.MinimumDownloadRatio);
                    SpeedObservation?.Invoke(seed.ServerId,site,upload,r.Mbps,floor,"site");
                    return r;
                }
                catch(Exception e) when(!token.IsCancellationRequested &&
                    e is IOException or HttpRequestException or TimeoutException or OperationCanceledException)
                {
                    string reason=e is HttpRequestException {StatusCode: {} status} ? $"HTTP {(int)status}" :
                        e is OperationCanceledException or TimeoutException ? "тайм-аут" : "ошибка передачи";
                    failures.Add($"{TestRegions.Label(site)} {(upload ? "отдача" : "загрузка")} — {reason}");
                    return null;
                }
            }
            var down=await Direction(false).ConfigureAwait(false);
            if(down==null && !retriedDown && results.Count==0)
            {
                retriedDown=true;
                down=await Direction(false).ConfigureAwait(false);
            }
            if(down==null)continue;
            current=current with {DownloadMbps=down.Mbps,MeasuredSite=site};
            if(bestDownload==null || down.Mbps>bestDownload.DownloadMbps)bestDownload=current;
            var up=await Direction(true).ConfigureAwait(false);
            if(up==null && !retriedUp && results.Count==0)
            {
                retriedUp=true;
                up=await Direction(true).ConfigureAwait(false);
            }
            if(up==null)continue;
            results.Add(new(site,down,up));
            if(results.Count>=wanted)break;
        }
        token.ThrowIfCancellationRequested();
        var winner=SpeedSiteSelection.Choose(results,baseline?.DownloadMbps,baseline?.UploadMbps);
        if(winner?.Download==null || winner.Upload==null)
            return (bestDownload ?? current) with {SpeedIssue=failures.Count>0 ? string.Join("; ",failures.Distinct()) :
                    "Нет полной пары замеров на одной площадке",
                RejectionReason="Нет полной пары замеров скорости"};
        history.Set(key,winner.Site);
        double d=winner.Download.Mbps, u=winner.Upload.Mbps;
        string? reason=d<baseline?.DownloadMbps*ProfileQuality.MinimumDownloadRatio ? "Скорость загрузки ниже порога" :
            u<baseline?.UploadMbps*ProfileQuality.MinimumUploadRatio ? "Скорость отдачи ниже порога" : null;
        return current with {DownloadMbps=d,UploadMbps=u,MeasuredSite=winner.Site,UploadSite=winner.Site,
            DownloadDirectionsMbps=[d],UploadDirectionsMbps=[u],Mbps=(d+u)/2,
            SpeedMeasured=true,Complete=reason==null,MeasuredAt=DateTimeOffset.UtcNow,RejectionReason=reason};
    }

    // Only check destinations that answered without the profile. One site failure
    // can affect the choice between peers, never the reachability of the whole server.
    internal static async Task<ServerMeasurement> VerifySitesAsync(HttpClient client, ServerMeasurement result,
        DirectNetworkBaseline baseline, CancellationToken token)
    {
        var sites = new List<(CheckSites Id, Uri Address)>();
        if (baseline.Latencies.ContainsKey(NetworkMeasurements.DefaultPing) || baseline.Latencies.Count==0 && baseline.PingTarget == NetworkMeasurements.DefaultPing && baseline.ComparableLatencyMs > 0)
            sites.Add((CheckSites.Google, NetworkMeasurements.DefaultPing));
        if (baseline.LocalLatencyMs > 0) sites.Add((CheckSites.Yandex, DirectBaselineProbe.LocalTarget));
        if (baseline.MoscowLatencyMs > 0) sites.Add((CheckSites.Moscow, DirectBaselineProbe.MoscowTarget));
        async Task<CheckSites> Check((CheckSites Id, Uri Address) site)
        {
            for (int attempt = 0; attempt < 2; attempt++)
            {
                using var limit = CancellationTokenSource.CreateLinkedTokenSource(token);
                limit.CancelAfter(TimeSpan.FromSeconds(3));
                try
                {
                    using var request = new HttpRequestMessage(HttpMethod.Head, site.Address);
                    using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead,
                        limit.Token).ConfigureAwait(false);
                    if (response.IsSuccessStatusCode) return CheckSites.None;
                }
                catch (Exception ex) when (!token.IsCancellationRequested &&
                    ex is IOException or HttpRequestException or OperationCanceledException or TimeoutException) { }
            }
            return site.Id;
        }
        var failed = await Task.WhenAll(sites.Select(Check)).ConfigureAwait(false);
        token.ThrowIfCancellationRequested();
        return result with
        {
            TestedSites = sites.Aggregate(CheckSites.None, (set, item) => set | item.Id),
            FailedSites = failed.Aggregate(CheckSites.None, (set, item) => set | item)
        };
    }

    private async Task<ServerMeasurement> MeasureSiteAsync(HttpClient client, ServerMeasurement measurement,
        DirectNetworkBaseline? baseline, SustainedSpeedOptions speed, SpeedSite site, Action<ServerMeasurement> publish,
        CancellationToken token)
    {
        double? down = null, up = null;
        object gate = new();
        var progress = new InlineProgress<SustainedSpeedProgress>(sample =>
        {
            if (sample.Elapsed <= TimeSpan.Zero) return;
            lock (gate)
            {
                double rate = sample.LiveMbps ?? SustainedSpeedTest.MegabitsPerSecond(sample.Bytes, sample.Elapsed);
                if (sample.Upload) up = rate;
                else down = rate;
                publish(measurement with { DownloadMbps = down, UploadMbps = up,
                    SpeedMeasured = false, Complete = false, LiveSpeed = sample, Running=sample.Upload ? ProbeStep.Upload : ProbeStep.Download });
            }
        });
        int downloadAttempt=0;
        SpeedSuiteResult suite;
        double? completedDownload = null;
        var tracked = new InlineProgress<SustainedSpeedProgress>(sample =>
        {
            if (sample is { Finished: true, Upload: false }) completedDownload = sample.LiveMbps;
            progress.Report(sample);
        });
        try
        {
            suite = await NetworkSpeedSuite.MeasureAsync(client, speed, token, baseline?.DownloadMbps,
                baseline?.UploadMbps, progress: tracked,
                minimumDownloadMbps: baseline?.DownloadMbps * ProfileQuality.MinimumDownloadRatio,
                confirmLowDownload: options.SoftQuality, site: site, uploadSite:measurement.UploadSite,
                observed:(upload,rate)=>SpeedObservation?.Invoke(measurement.ServerId,upload ? measurement.UploadSite??site : site,
                    upload,rate,(upload ? baseline?.UploadMbps * ProfileQuality.MinimumUploadRatio : baseline?.DownloadMbps * ProfileQuality.MinimumDownloadRatio),
                    upload ? "upload-result" : rate<baseline?.DownloadMbps*ProfileQuality.MinimumDownloadRatio
                        ? options.SoftQuality && ++downloadAttempt==1 ? "retry-download" : "skip-upload"
                        : "start-upload"),
                starting: upload => publish(measurement with { Complete=false,SpeedMeasured=false,
                    DownloadMbps=upload ? completedDownload : null, Running=upload ? ProbeStep.Upload : ProbeStep.Download }));
        }
        catch (Exception ex) when (!token.IsCancellationRequested &&
            ex is HttpRequestException or IOException or TimeoutException or OperationCanceledException)
        {
            string reason = ex is HttpRequestException { StatusCode: { } status }
                ? $"Сервис замера скорости вернул HTTP {(int)status}"
                : completedDownload.HasValue ? "Замер отдачи не завершён" : "Замер загрузки не завершён";
            return measurement with { SpeedMeasured = false, Complete = false, DownloadMbps = completedDownload,
                UploadMbps = null, SpeedIssue=reason, RejectionReason = reason };
        }
        double download = suite.DownloadMbps;
        if (suite.DownloadRejected)
            return measurement with { SpeedMeasured = false, Complete = false, MeasuredAt = DateTimeOffset.UtcNow,
                DownloadMbps = download, UploadMbps = null, DownloadDirectionsMbps = [download],
                UploadDirectionsMbps = null, DownloadLoaded = suite.Download.Latency,
                RejectionReason = "Скорость загрузки ниже порога" };
        double upload = suite.UploadMbps!.Value;
        double?[] downloadResults = suite.SecondaryExpected ? [suite.Download.Speed.Mbps, suite.SecondaryDownload] : [download];
        double?[] uploadResults = suite.SecondaryExpected ? [suite.Upload!.Speed.Mbps, suite.SecondaryUpload] : [upload];
        return measurement with { SpeedMeasured = true, Complete = true, MeasuredAt = DateTimeOffset.UtcNow,
            DownloadMbps = download, UploadMbps = upload, Mbps = (download + upload) / 2,
            DownloadDirectionsMbps = downloadResults, UploadDirectionsMbps = uploadResults,
            DownloadLoaded = suite.Download.Latency, UploadLoaded = suite.Upload!.Latency };
    }
    public long MaximumFullPayloadBytes
    {
        get
        {
            if (options.DownloadBytes is < 1 or > 1048576 || options.Downloads.Count > 3 || (options.Uploads?.Count ?? 0) > 3)
                throw new InvalidOperationException("Invalid payload limits.");
            return (options.SustainedSpeed is null ? (long)options.DownloadBytes * options.Downloads.Count +
                16384L * (options.Uploads?.Count ?? 0) : 0) + (options.IpServices.Count * 4L * 129);
        }
    }

    public Task<LatencySample> LatencyAsync(ImportedServer server, CancellationToken token) =>
        LatencyAsync(server, null, ProfileQuality.UnlimitedLatency, token);

    public Task<LatencySample> LatencyAsync(ImportedServer server, DirectNetworkBaseline? baseline,
        double maxLatencyMs, CancellationToken token) => LatencyAsync(server, baseline, maxLatencyMs, _ => { }, token);

    public async Task<LatencySample> LatencyAsync(ImportedServer server, DirectNetworkBaseline? baseline,
        double maxLatencyMs, Action<LatencySample> publish, CancellationToken token)
    {
        var network=ConnectionOptimizer.Network;
        if(server.ExplicitEndpoint || ServerTuning.Get(server.Id)==null)
            return await ProbeLatency(server,baseline,maxLatencyMs,publish,token);
        LatencySample tuned;
        try { tuned=await ProbeLatency(server,baseline,maxLatencyMs,publish,token); }
        catch(Exception e) when(!token.IsCancellationRequested && e is IOException or HttpRequestException or TimeoutException or OperationCanceledException)
        { tuned=new(null,1,0,Reliable:false); }
        token.ThrowIfCancellationRequested();
        if(tuned.Reliable && tuned.Successes>0)
        {
            TuningHistory.Observe(network,server.Id,true,false);
            return tuned;
        }
        var original=await ProbeLatency(server.OriginalEndpoint(),baseline,maxLatencyMs,publish,token);
        token.ThrowIfCancellationRequested();
        if(network!=ConnectionOptimizer.Network)return tuned;
        if(!original.Reliable || original.Successes==0)
            return tuned with { RawReplies=Math.Max(tuned.RawReplies,original.RawReplies) };
        TuningHistory.Observe(network,server.Id,false,true);
        return original;
    }

    private async Task<LatencySample> ProbeLatency(ImportedServer server,DirectNetworkBaseline? baseline,
        double maxLatencyMs,Action<LatencySample> publish,CancellationToken token)
    {
        await using var core = await StartProfile(server,token);
        using var client = CreateClient(core.Port);
        if(options.RegionalTests)
        {
            var batches=await LatencySites.MeasureAsync(client,TestRegions.Vpn.Select(TestRegions.Ping),token,Automatic || QuickSpeed && baseline==null).ConfigureAwait(false);
            var paired=LatencySites.Pair(batches,null) with {PairedDirectMs=baseline?.ComparableLatencyMs};
            return paired.Reliable ? paired : paired with {Failure=core.Failure};
        }
        if(options.SoftQuality && !options.MeasureTlsHandshake && (baseline==null || baseline.Latencies.Count>0))
        {
            var targets=baseline==null?LatencySites.Targets(options.Target):baseline.Latencies.Keys.ToArray();
            async Task<LatencySample> Series()
            {
                var batches=await LatencySites.MeasureAsync(client,targets,token).ConfigureAwait(false);
                var paired=LatencySites.Pair(batches,baseline?.Latencies);
                return paired.Reliable?paired:paired with {Failure=core.Failure};
            }
            var sampleSet=await Series().ConfigureAwait(false);
            publish(sampleSet);
            if(!sampleSet.Reliable || sampleSet.MedianMs>Math.Min(maxLatencyMs,
                ProfileQuality.SevereLatencyLimit(baseline?.ForLatency(sampleSet.PingTarget,sampleSet.PairedDirectMs))))
            {
                var retrySet=await Series().ConfigureAwait(false);
                if(retrySet.Reliable)sampleSet=retrySet;
            }
            return sampleSet;
        }
        var target = baseline?.PingTarget ?? options.Target;
        var batch = await NetworkMeasurements.MeasureIdleAsync(client, target, token,
            sample => publish(new(sample.MedianMs, sample.Successes + sample.Failures, sample.Successes, sample.SpreadMs)));
        int attempts = batch.Successes + batch.Failures;
        if (batch.Successes < 3)
        {
            if (options.Target == NetworkMeasurements.DefaultPing)
            {
                if (target != DirectBaselineProbe.SecondaryLatencyTarget &&
                    (baseline == null || baseline.RussianSiteLatencyMs > 0)) target = DirectBaselineProbe.SecondaryLatencyTarget;
                else if (target != DirectBaselineProbe.LocalTarget && baseline?.LocalLatencyMs > 0)
                    target = DirectBaselineProbe.LocalTarget;
            }
            var retry = await NetworkMeasurements.MeasureIdleAsync(client, target, token);
            if (retry.Successes < 3)
            {
                var observed = retry.Successes > batch.Successes ? retry : batch;
                return new(observed.MedianMs, attempts + retry.Successes + retry.Failures,
                    batch.Successes + retry.Successes, observed.SpreadMs, Reliable: false,Failure:core.Failure);
            }
            batch = retry;
            attempts = batch.Successes + batch.Failures;
        }
        var initial = new LatencySample(batch.MedianMs, attempts, batch.Successes, batch.SpreadMs, PingTarget: target);
        if (options.SoftQuality && initial.MedianMs > Math.Min(maxLatencyMs,
            ProfileQuality.SevereLatencyLimit(baseline?.ForLatency(target))))
        {
            var repeat = await NetworkMeasurements.MeasureIdleAsync(client, target, token).ConfigureAwait(false);
            if (repeat.Successes >= 3)
                initial = new(repeat.MedianMs, repeat.Successes + repeat.Failures, repeat.Successes, repeat.SpreadMs,
                    PingTarget: target);
        }
        if (ProfileQuality.RejectLatency(initial, baseline, maxLatencyMs, softQuality: options.SoftQuality) is not null) return initial;
        var tls = options.MeasureTlsHandshake
            ? await SocksTlsProbe.MeasureAsync(core.Endpoint, target, 3, token).ConfigureAwait(false) : null;
        var sample = initial with { TlsHandshakeMs = tls?.MedianMs, TlsAttempts = tls?.Attempts ?? 0,
            TlsSuccesses = tls?.Successes ?? 0 };
        if (ProfileQuality.RejectLatency(sample, baseline, maxLatencyMs, softQuality: options.SoftQuality) is not null) return sample;
        if (!options.SoftQuality && baseline?.RussianSiteLatencyMs is > 0)
        {
            var secondary = await NetworkMeasurements.MeasureIdleAsync(client, DirectBaselineProbe.SecondaryLatencyTarget, token);
            if (secondary.Successes >= 3) sample = sample with { SecondaryLatencyMs = secondary.MedianMs };
        }
        return sample;
    }

    public Task<ServerMeasurement> FullAsync(ImportedServer server, LatencySample latency, CancellationToken token) =>
        FullAsync(server, latency, token, new ProbePayloadMeter());

    public Task<ServerMeasurement> FullAsync(ImportedServer server, LatencySample latency, CancellationToken token,
        ProbePayloadMeter meter) => FullAsync(server, latency, token, meter, null);

    public async Task<ServerMeasurement> FullAsync(ImportedServer server, LatencySample latency, CancellationToken token,
        ProbePayloadMeter meter, Action<ServerMeasurement>? publish)
    {
        await using var core = await StartProfile(server,token);
        using var client = CreateClient(core.Port);
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
        budget.CancelAfter(TimeSpan.FromSeconds(60));
        // A valid external IP response also confirms HTTPS on this fresh core.
        bool useIpCheck = options.SoftQuality && options.SustainedSpeed != null && options.IpServices.Count > 0;
        var batch = useIpCheck ? new MeasurementBatch([],0,[]) :
            await NetworkMeasurements.MeasureAsync(client, latency.PingTarget ?? options.Target, options.SustainedSpeed is null ? options.Downloads : [],
                1, options.DownloadBytes, budget.Token, meter);
        var speeds = batch.Downloads.Where(d => d.Success && d.Bytes > 0 && d.ElapsedMs > 0)
            .Select(d => d.Bytes * 8.0 / (d.ElapsedMs * 1000)).ToArray();
        var downloadDirections = batch.Downloads.Select(d => d.Success && d.Bytes > 0 && d.ElapsedMs > 0
            ? (double?)(d.Bytes * 8.0 / (d.ElapsedMs * 1000)) : null).ToArray();
        IReadOnlyList<UploadMeasurement> uploadSamples = [];
        double? ipStability = null, upload = null;
        string? externalIp = null;
        const double stability = 1; // Legacy field; no stability measurement in the normal profile probe.
        double errors = 1 - (double)(latency.Successes + latency.TlsSuccesses) /
            Math.Max(1, latency.Attempts + latency.TlsAttempts);
        double? download = speeds.Length == 0 ? null : speeds.Average();
        string? ipIssue=null;
        void PublishPartial(ProbeStep step=ProbeStep.None) => publish?.Invoke(new(server.Id, DateTimeOffset.UtcNow, latency.Successes > 0,
            latency.MedianMs ?? 0, stability, 0, ipStability ?? 0, errors, false, download, upload,
            TlsHandshakeMs: latency.TlsHandshakeMs, TlsAttempts: latency.TlsAttempts, TlsSuccesses: latency.TlsSuccesses,
            DownloadDirectionsMbps: downloadDirections, UploadDirectionsMbps: uploadSamples.Select(s => s.Mbps).ToArray(),
            LatencyAvailable: latency.MedianMs.HasValue, IpStabilityAvailable: ipStability.HasValue, ExternalIp: externalIp) { IpIssue=ipIssue, Running=step });
        async Task CheckIp()
        {
            if(options.IpServices.Count==0)return;
            async Task<IPAddress?> ReadFreshIp(Uri uri,CancellationToken ct)
            {
                using var requestClient = CreateClient(core.Port);
                return await NetworkMeasurements.ReadExternalIpAsync(requestClient,uri,ct,meter);
            }
            var addresses = new List<IPAddress?>();
            var errorsByService = new HashSet<string>();
            var samples=await Task.WhenAll(options.IpServices.Select(service=>
                ExternalIpStability.SampleServiceAsync(service,ReadFreshIp,budget.Token))).ConfigureAwait(false);
            foreach(var sample in samples)
            {
                addresses.AddRange(sample.Addresses);
                if(sample.Error!=null)errorsByService.Add(sample.Error);
            }
            externalIp = addresses.FirstOrDefault(a => a is not null)?.ToString();
            ipStability = (samples.Length==1 ? ExternalIpStability.ComparePair(addresses) : ExternalIpStability.Consensus(addresses,options.IpServices.Distinct().Count())) switch
            { true=>1, false=>0, null=>null };
            if(ipStability==null)
                ipIssue=errorsByService.Count>0 ? string.Join(", ",errorsByService) :
                    "Ответы IPv4 и IPv6 несопоставимы";
        }
        (bool? udp,string? udpIssue)=(null,null);
        async Task CheckUdp()
        {
            if(options.UdpResolver==null)return;
            (udp,udpIssue)=await UdpDnsProbe.ProbeAsync(core.Endpoint,options.UdpResolver,budget.Token,
                IpUdpTimeoutMs).ConfigureAwait(false);
        }
        PublishPartial(options.IpServices.Count>0 ? ProbeStep.Ip : ProbeStep.Udp);
        var ipTask=CheckIp();
        var udpTask=CheckUdp();
        await Task.WhenAll(ipTask,udpTask).ConfigureAwait(false);
        PublishPartial();
        if (!Adaptive && useIpCheck && externalIp == null)
        {
            batch = await NetworkMeasurements.MeasureAsync(client, latency.PingTarget ?? options.Target, [],
                1, options.DownloadBytes, budget.Token, meter);
        }
        if (!Adaptive && batch.Successes == 0 && options.SoftQuality && options.SustainedSpeed != null && (!useIpCheck || externalIp == null))
        {
            batch = await NetworkMeasurements.MeasureAsync(client, latency.PingTarget ?? options.Target, [],
                1, options.DownloadBytes, budget.Token, meter);
        }
        if (options.SustainedSpeed is null && options.Uploads is { Count: > 0 } uploads)
        {
            uploadSamples = await NetworkMeasurements.MeasureUploadsAsync(client, uploads, 16384, budget.Token, meter);
            if (uploadSamples.All(s => s.Mbps.HasValue)) upload = uploadSamples.Average(s => s.Mbps!.Value);
        }
        PublishPartial();
        bool complete = latency.MedianMs.HasValue && latency.Successes > 0 &&
            (options.SustainedSpeed is not null || (speeds.Length == options.Downloads.Count && speeds.Length > 0 && upload.HasValue)) &&
            latency.SpreadMs.HasValue &&
            (!options.MeasureTlsHandshake || latency.TlsSuccesses > 0);
        double speed = download.HasValue && upload.HasValue ? (download.Value + upload.Value) / 2 : 0;
        return new(server.Id, DateTimeOffset.UtcNow, (Adaptive && latency.Reliable && latency.Successes>0) || batch.Successes > 0 || speeds.Length > 0 || (useIpCheck && externalIp != null), latency.MedianMs ?? 0,
            stability, speed, ipStability ?? 0, errors, complete, download, upload, udp,
            latency.TlsHandshakeMs, latency.TlsAttempts, latency.TlsSuccesses,
            DownloadDirectionsMbps: downloadDirections, UploadDirectionsMbps: uploadSamples.Select(s => s.Mbps).ToArray(),
            LatencyAvailable: latency.MedianMs.HasValue && latency.Successes > 0,
            IpStabilityAvailable: ipStability.HasValue, ExternalIp: externalIp) { IpIssue=ipIssue,UdpIssue=udpIssue };
    }

    private static HttpClient CreateClient(int port) => new(new SocketsHttpHandler
    {
        Proxy = new WebProxy(new Uri($"socks5://127.0.0.1:{port}")),
        UseProxy = true, AllowAutoRedirect = false, MaxResponseDrainSize = 0,
        ConnectTimeout = TimeSpan.FromSeconds(8)
    }) { Timeout = TimeSpan.FromSeconds(12) };
}
