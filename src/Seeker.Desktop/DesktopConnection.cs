using System.Net;
using Seeker.Core;

namespace Seeker.Desktop;

// Owns only the local processes started by this window.
internal sealed class DesktopConnection : IAsyncDisposable
{
    static DesktopConnection()
    {
        const string path=@"HKEY_CURRENT_USER\Software\Seeker\SpeedSites";
        DeepRejections.Shared.Load=key=>SpeedSiteHistory.Shared.Load?.Invoke("Deep-"+key);
        DeepRejections.Shared.Save=(key,value)=>SpeedSiteHistory.Shared.Save?.Invoke("Deep-"+key,value);
        SpeedSiteHistory.Shared.Load=key=>
        {
            try { return Seeker.Core.PortableRegistry.GetValue(path,key,null) as string; }
            catch(Exception e) when(e is IOException or UnauthorizedAccessException or System.Security.SecurityException) { return null; }
        };
        SpeedSiteHistory.Shared.Save=(key,value)=>
        {
            try { Seeker.Core.PortableRegistry.SetValue(path,key,value); }
            catch(Exception e) when(e is IOException or UnauthorizedAccessException or System.Security.SecurityException) { }
        };
    }
    internal static ProbePreferences Tests { get; private set; } = new();
    internal static DirectBaselineProbe Baseline = new();
    private static PhysicalRoute? testRoute;
    internal static PhysicalRoute? TestRoute
    {
        get=>testRoute;
        set
        {
            if(value==testRoute)return;
            testRoute=value;
            Baseline=NewBaseline(Tests);
            ClearScores();
        }
    }
    internal static DirectBaselineProbe NewBaseline(ProbePreferences tests) =>
        new(new(tests.Target), new(tests.IpOne), null, new(Streams: 4, Seconds: tests.Seconds), regional: true,testInterface:TestRoute?.Index);
    internal static void Configure(ProbePreferences tests)
    {
        Tests = tests with { Streams=4 };
        Baseline = NewBaseline(tests);
        ClearScores();
    }
    internal static readonly SelectionScoreCache Scores = new(()=>ConnectionOptimizer.Network)
    {
        LoadRecent=()=>
        {
            try
            {
                var json=PortableRegistry.GetValue(@"HKEY_CURRENT_USER\Software\Seeker","RecentSelectionReport",null) as string;
                return string.IsNullOrEmpty(json)?null:System.Text.Json.JsonSerializer.Deserialize<StoredSelectionReport>(json,RecentJson);
            }
            catch(Exception e) when(e is IOException or UnauthorizedAccessException or System.Text.Json.JsonException or NotSupportedException){return null;}
        },
        SaveRecent=report=>
        {
            try { PortableRegistry.SetValue(@"HKEY_CURRENT_USER\Software\Seeker","RecentSelectionReport",
                System.Text.Json.JsonSerializer.Serialize(report,RecentJson)); }
            catch(Exception e) when(e is IOException or UnauthorizedAccessException or System.Text.Json.JsonException or NotSupportedException){}
        },
        DeleteRecent=()=>
        {
            try { PortableRegistry.DeleteValue(@"HKEY_CURRENT_USER\Software\Seeker","RecentSelectionReport"); }
            catch(Exception e) when(e is IOException or UnauthorizedAccessException){}
        },
        LoadRanking=scope=>
        {
            try
            {
                var text=Seeker.Core.PortableRegistry.GetValue(@"HKEY_CURRENT_USER\Software\Seeker\RecoveryScores",scope,null) as string;
                return text==null?null:System.Text.Json.JsonSerializer.Deserialize<Dictionary<string,double>>(text);
            }
            catch(Exception e) when(e is IOException or UnauthorizedAccessException or System.Text.Json.JsonException){return null;}
        },
        SaveRanking=(scope,scores)=>
        {
            try
            {
                Seeker.Core.PortableRegistry.SetValue(@"HKEY_CURRENT_USER\Software\Seeker\RecoveryScores",scope,
                    System.Text.Json.JsonSerializer.Serialize(scores));
            }
            catch(Exception e) when(e is IOException or UnauthorizedAccessException){}
        }
    };
    private static readonly System.Text.Json.JsonSerializerOptions RecentJson=new()
    {
        NumberHandling=System.Text.Json.Serialization.JsonNumberHandling.AllowNamedFloatingPointLiterals
    };
    public static void RememberReport(IEnumerable<string> serverIds, IReadOnlyDictionary<string, double> scores,
        ScanReport report, DateTimeOffset now, EngineKind engine = EngineKind.Xray,
        IReadOnlyDictionary<string, int>? priorities = null) =>
        Scores.StoreReport(serverIds, scores, report, now, engine, priorities);
    public static void ClearScores() => Scores.Clear();
    private volatile SubscriptionCatalog? automaticCatalog;
    public void UpdateCatalog(SubscriptionCatalog catalog) => automaticCatalog = CatalogEditor.Copy(catalog);
    private volatile RoutingRules? routing;
    internal void UpdateTunRules(RoutingRules? rules)=>routing=rules;
    private readonly bool observeDns;
    private readonly HashSet<string> processNames;
    private readonly SocksFailureRouter? failureRouter;
    private readonly string[] probeHosts;
    private Task? observations;
    public DesktopConnection(RoutingRules? routing = null, bool observeDns = false, IEnumerable<string>? processes = null,
        SocksFailureRouter? failureRouter = null, IEnumerable<string>? probeHosts = null)
    {
        this.routing = routing;
        this.observeDns = observeDns;
        processNames = new(processes ?? [], StringComparer.OrdinalIgnoreCase);
        this.failureRouter = failureRouter;
        this.probeHosts = (probeHosts ?? []).Take(16).ToArray();
    }
    private ConnectionSupervisor? selected;
    private HeadlessClient? automatic;
    private CancellationTokenSource? stop;
    private Task? monitor;

    public ProxyTraffic? Traffic=>selected?.Traffic??automatic?.Traffic;
    public int? Port => selected?.Port ?? automatic?.Port;
    public string? CurrentServerId => selected?.CurrentId ?? automatic?.CurrentServerId;
    public EngineKind? CurrentEngine => selected?.CurrentEngine ?? automatic?.CurrentEngine;
    public IPEndPoint? CurrentEndpoint => selected?.CurrentEndpoint ?? automatic?.CurrentEndpoint;
    public string[] DirectHosts => routing?.DirectHosts ?? [];
    public IReadOnlyCollection<string>? ProxyHosts => routing?.GetProxyHosts(DateTimeOffset.UtcNow);
    public string[] ActiveHosts => selected?.ActiveHosts ?? automatic?.ActiveHosts ?? [];
    public int? HttpPort => selected?.HttpPort ?? automatic?.HttpPort;
    public bool IsRunning => selected?.IsRunning ?? (monitor is { IsCompleted: false } && automatic?.Port is not null);
    public Task? Monitor => monitor;
    private volatile ImportedServer? manualServer;
    internal Task<bool> CheckSelectedAsync()=>selected?.ResponsiveAsync(stop?.Token??default)??Task.FromResult(false);
    internal async Task<ImportedServer?> RecoverSelectedAsync(SubscriptionCatalog catalog)
    {
        if(selected==null)return null;
        var network=ConnectionOptimizer.Network;
        var enabled=catalog.Servers.Where(s=>catalog.GetPreferences(s.Id).Enabled && DeepRejections.Allowed(network,s.Id,catalog.GetPreferences(s.Id).Priority)).ToArray();
        var priorities=enabled.ToDictionary(s=>s.Id,s=>catalog.GetPreferences(s.Id).Priority);
        var order=Scores.RecoveryOrder(enabled,selected.CurrentId,priorities);
        Scores.Clear();
        var winner=await selected.RecoverAsync(order,stop!.Token);
        if(winner!=null)manualServer=winner;
        return winner;
    }
    internal bool CanSwitchSelected => selected!=null;
    internal async Task<bool> SwitchSelectedAsync(ImportedServer server,CancellationToken token)
    {
        if(selected==null)return false;
        bool switched=await selected.SwitchAsync(server,HealthCheck,token).ConfigureAwait(false);
        if(switched)manualServer=server;
        return switched;
    }
    public void CancelAutomaticScan() => automatic?.CancelCurrentScan();

    public async Task StartSelectedAsync(ImportedServer server, string executable, string hash, string directory,
        CancellationToken token, EngineDefinition? engine = null, string? physicalInterface = null, IReadOnlyDictionary<EngineKind,EngineDefinition>? profiles=null)
    {
        EnsureStopped();
        IConnectionCoreFactory factory = engine is null || engine.Kind == EngineKind.Xray && physicalInterface==null
            ? new XrayCoreFactory(executable, directory, hash, routing, enableHttp: true)
            : new EngineCoreFactory(new Dictionary<EngineKind, EngineDefinition> { [engine.Kind] = engine }, physicalInterface == null ? routing : null, true, physicalInterface)
                { Selected = engine.Kind };
        if(profiles!=null && engine!=null)
            factory=new EngineCoreFactory(profiles,physicalInterface==null?routing:null,true,physicalInterface)
                {ResolveProfile=s=>s.Id==server.Id?engine:Resolve(s,profiles)};
        manualServer=server;
        selected = await ConnectionSupervisor.StartAsync(factory, server,
            HealthCheck, token, failureRouter);
        stop=new CancellationTokenSource();
        if (routing is not null && (observeDns || processNames.Count > 0 || probeHosts.Length > 0))
        {
            observations = ObserveDomainsAsync(stop.Token, server);
        }
    }

    public void StartAutomatic(SubscriptionCatalog catalog, string executable, string hash, string directory,
        Action<ClientCycleResult> onCycle, Action<Type> onError, Action<ScanProgress>? onProgress = null,
        Action<ScanUpdate>? onUpdate = null, IReadOnlyDictionary<EngineKind, EngineDefinition>? definitions = null,
        IReadOnlyList<EngineKind>? order = null, string? physicalInterface = null,string? restoreServer=null)
    {
        EnsureStopped();
        UpdateCatalog(catalog);
        var policy = new ServerSelectionPolicy { Adaptive=true, SoftQuality = true };
        EngineCoreFactory? factory = definitions is null ? null : new(definitions, physicalInterface == null ? routing : null, true, physicalInterface) { ResolveProfile = s => Resolve(s,definitions) };
        ServerScanner Scanner(EngineKind kind)
        {
            var d = definitions![kind];
            return CreateScanner(d.Executable, d.Sha256, Path.GetDirectoryName(d.Executable)!, engine: kind,
                physicalInterface: physicalInterface, profiles: definitions);
        }

        automatic = new HeadlessClient(factory is null ? new XrayCoreFactory(executable, directory, hash, routing, enableHttp: true) : factory,
            order is { Count: > 0 } && definitions != null ? Scanner(order[0]) : CreateScanner(executable, hash, directory), policy, HealthCheck, failureRouter, Scores);
        stop = new CancellationTokenSource();
        var progress = onProgress is null ? null : new InlineProgress<ScanProgress>(onProgress);
        var updates = onUpdate is null ? null : new InlineProgress<ScanUpdate>(onUpdate);
        monitor = automatic.RunMonitorAsync(catalog, TimeSpan.FromMinutes(Tests.AutoMinutes), onCycle, stop.Token, onError,
            progress: progress, updates: updates, catalogProvider: () => automaticCatalog ?? catalog,restoreServer:restoreServer);
        if (routing is not null && (observeDns || processNames.Count > 0 || probeHosts.Length > 0))
            observations = ObserveDomainsAsync(stop.Token);
    }

    private async Task ObserveDomainsAsync(CancellationToken token, ImportedServer? selectedServer = null)
    {
        try
        {
            while (!token.IsCancellationRequested)
            {
                try
                {
                    if (observeDns || processNames.Count > 0)
                    {
                        var snapshot = await new WindowsNetworkObserver().CaptureAsync(token, processNames.Count > 0);
                        var now = DateTimeOffset.UtcNow;
                        if (observeDns) routing!.ObserveDnsAliases(snapshot, now);
                        if (processNames.Count > 0) routing!.ObserveProcessSessions(snapshot, processNames, now);
                    }
                    foreach (var host in probeHosts)
                    {
                        var target = new UriBuilder("https", host).Uri;
                        var control = new Uri(host.Equals("cp.cloudflare.com", StringComparison.OrdinalIgnoreCase)
                            ? "https://www.microsoft.com/" : "https://cp.cloudflare.com/");
                        try
                        {
                            if (automatic is not null)
                                await automatic.ObserveRoutingAsync(routing!, target, control, token).ConfigureAwait(false);
                            else if (selected is { } current)
                            {
                                int port = current.ProbePort;
                                using var direct = ProxyObservationCollector.CreateDirectClient();
                                using var proxy = ProxyObservationCollector.CreateProxyClient(port);
                                var observation = await new ProxyObservationCollector(direct, proxy)
                                    .CollectAsync(target, control, token).ConfigureAwait(false);
                                if (ReferenceEquals(selected, current) && current.IsRunning && current.ProbePort == port)
                                    routing!.Observe(observation);
                            }
                        }
                        catch (Exception ex) when (ex is HttpRequestException or IOException) { }
                    }
                    if (selectedServer is not null && selected?.NeedsRoutingRefresh == true)
                        await selected.SwitchAsync(manualServer??selectedServer, HealthCheck, token, forceRestart: true);
                }
                catch (Exception ex) when (ex is IOException or System.Text.Json.JsonException or
                    System.ComponentModel.Win32Exception or UnauthorizedAccessException ||
                    (ex is OperationCanceledException && !token.IsCancellationRequested)) { }
                await Task.Delay(TimeSpan.FromMinutes(2), token);
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
    }

    internal static EngineDefinition Resolve(ImportedServer s,IReadOnlyDictionary<EngineKind,EngineDefinition> available)
    {
        if (!s.ExplicitEndpoint && ServerTuning.Get(s.Id) is {} p && s.CompatibleEngines.Contains(p.Engine) && available.TryGetValue(p.Engine,out var tuned)) return tuned;
        return available.OrderBy(k=>k.Key==EngineKind.Xray ? 0 : 1).Select(k=>k.Value).FirstOrDefault(d=>s.CompatibleEngines.Contains(d.Kind))
            ?? throw new IOException("Нет совместимого движка.");
    }

    internal static ServerScanner CreateScanner(string executable, string hash, string directory, bool manual = false,
        EngineKind engine = EngineKind.Xray, string? physicalInterface = null, IDirectBaselineProbe? shared = null, int passes = 1,IReadOnlyDictionary<EngineKind,EngineDefinition>? profiles=null,bool forceSpeed=false)
    {
        var probe=CreateProbe(executable, hash, directory, engine, physicalInterface,passes,manual);
        probe.Automatic=!manual;
        probe.ForceSpeed=forceSpeed;
        if(profiles!=null) probe.ResolveProfile=s=>Resolve(s,profiles);
        string? scope=ConnectionOptimizer.Network.Length==0 ? null : System.Text.Json.JsonSerializer.Serialize(new
        {
            Network=ConnectionOptimizer.Network, Engine=profiles==null?hash:null, Tests,
            PhysicalInterface=TestRoute==null?physicalInterface:null,
            RouteId=TestRoute?.Id, RouteIndex=TestRoute?.Index,
            Profiles=profiles?.OrderBy(p=>p.Key).Select(p=>new {p.Key,p.Value.Sha256}).ToArray()
        });
        if(scope!=null)scope=Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(scope)));
        Scores.UseContext(scope);
        return new ServerScanner(probe)
        {
            TrackRejections=shared==null, Adaptive=true, ForceSpeed=forceSpeed, DownloadTariff=Tests.DownloadTariff, UploadTariff=Tests.UploadTariff,
            BaselineCompleted = MainForm.RecordDirectTest,
            BaselineProbe = shared ?? Baseline,
            CacheScope = scope,
            SoftQuality = true,
            ManualFull=manual,
            MaxConcurrency = Tests.Parallel,
            PingConcurrency = 10,
            MaxDuration = manual ? TimeSpan.FromMinutes(10) : TimeSpan.FromMinutes(5),
            MaxSpeedPayloadBytesPerScan = manual ? 6L*1024*1024*1024 : 6L * 1024 * 1024 * 1024 / passes
        };
    }

    internal static XrayProfileProbe CreateProbe(string executable, string hash, string directory,
        EngineKind engine, string? physicalInterface,int passes=1,bool manual=false)
    {
        var options = new XrayProbeOptions(new Uri(Tests.Target),
            [new("https://www.rfc-editor.org/rfc/rfc9110.txt"), new("https://httpbin.org/bytes/32768")],
            [new(Tests.IpOne)],
            [new("https://httpbin.org/post"), new("https://postman-echo.com/post")], 32768,
            new IPEndPoint(IPAddress.Parse(Tests.Resolver), 53), MeasureTlsHandshake: false, SustainedSpeed: new(Streams: 4, Seconds: manual && passes>12 ? Math.Min(3,Tests.Seconds) : Tests.Seconds, MaxBytes: manual ? 128L*1048576 : Math.Min(128L*1048576,6L*1024*1048576/passes/6)), SoftQuality: true, RegionalTests:true);
        return new XrayProfileProbe(executable, directory, hash, options, engine, TestRoute?.Name??physicalInterface)
            { Adaptive=true, SpeedObservation=MainForm.RecordSpeedObservation };
    }

    public static async Task<ScanReport> TestAsync(IEnumerable<ImportedServer> servers, string? currentId,
        string executable, string hash, string directory, IProgress<ScanProgress> progress, CancellationToken token,
        IProgress<ScanUpdate> updates, EngineKind engine = EngineKind.Xray,
        IReadOnlyDictionary<string, int>? priorities = null,IReadOnlyDictionary<EngineKind,EngineDefinition>? profiles=null,bool forceSpeed=false)
    {
        return await CreateScanner(executable, hash, directory, manual: true, engine,passes:Math.Max(1,servers.Count()),
            profiles:profiles,forceSpeed:forceSpeed)
            .ScanDetailedAsync(servers, currentId, progress, token, updates, priorities).ConfigureAwait(false);
    }

    private static async Task<bool> HealthCheck(IConnectionCore core, CancellationToken token)
    {
        var endpoint = core is XrayProcess xray ? new IPEndPoint(IPAddress.Loopback, xray.HealthPort) : core.Endpoint;
        async Task<bool> Probe(Uri uri,CancellationToken ct)=>
            (await SocksTlsProbe.MeasureAsync(endpoint,uri,1,ct).ConfigureAwait(false)).Successes>0;
        return await ProxyTraffic.CheckTargetsAsync(ct=>Probe(NetworkMeasurements.DefaultPing,ct),
            ct=>Probe(DirectBaselineProbe.LocalTarget,ct),token).ConfigureAwait(false);
    }

    private void EnsureStopped()
    {
        if (selected is not null || automatic is not null) throw new InvalidOperationException("Connection already started.");
    }

    public async ValueTask DisposeAsync()
    {
        stop?.Cancel();
        try
        {
            await Task.WhenAll(monitor ?? Task.CompletedTask, observations ?? Task.CompletedTask);
        }
        catch (OperationCanceledException) when (stop?.IsCancellationRequested == true) { }
        finally
        {
            if (automatic is not null) await automatic.DisposeAsync();
            if (selected is not null) await selected.DisposeAsync();
            stop?.Dispose();
            selected = null;
            automatic = null;
            monitor = null;
            observations = null;
            stop = null;
        }
    }
}
