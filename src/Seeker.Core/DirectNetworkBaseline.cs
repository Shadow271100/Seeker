using System.Net;
using System.Net.Sockets;
using System.Collections.Concurrent;
using System.Net.NetworkInformation;

namespace Seeker.Core;

public sealed record DirectNetworkBaseline(DateTimeOffset MeasuredAt, double? ComparableLatencyMs,
    double? RussianSiteLatencyMs, double? DownloadMbps, double? UploadMbps,
    double? LatencySpreadMs = null, int HttpsAttempts = 0, int HttpsSuccesses = 0,
    double? TlsHandshakeMs = null, int TlsAttempts = 0, int TlsSuccesses = 0,
    bool? IpStable = null, bool? UdpReachable = null,
    LoadedLatency? DownloadLoaded = null, LoadedLatency? UploadLoaded = null,
    double? PrimaryDownloadMbps = null, double? PrimaryUploadMbps = null,
    bool SecondaryExpected = false, bool SecondaryComplete = false, string? ExternalIp = null, SustainedSpeedProgress? LiveSpeed = null, bool AlternateSpeed = false, Uri? PingTarget = null)
{
    public string? IpIssue { get; init; }
    public ProbeStep Running { get; init; }
    public SiteSpeed[] Sites { get; init; } = [];
    public SpeedSite? LiveSite { get; init; }
    public double? MoscowLatencyMs { get; init; }
    public double? LocalLatencyMs { get; init; }
    public IReadOnlyDictionary<Uri,double> Latencies { get; init; } = new Dictionary<Uri,double>();
    public DirectNetworkBaseline WithTariff(int download, int upload)
    {
        static double? Cap(double? value, int limit) =>
            value is > 0 && limit > 0 ? Math.Min(value.Value, limit) : value;
        return this with { DownloadMbps=Cap(DownloadMbps,download), UploadMbps=Cap(UploadMbps,upload),
            PrimaryDownloadMbps=Cap(PrimaryDownloadMbps,download), PrimaryUploadMbps=Cap(PrimaryUploadMbps,upload) };
    }
    public DirectNetworkBaseline ForLatency(Uri? address,double? paired=null)
    {
        if(paired is >0)return this with { ComparableLatencyMs=paired };
        if (address == null || address == PingTarget) return this;
        if (address == DirectBaselineProbe.SecondaryLatencyTarget) return this with { ComparableLatencyMs = RussianSiteLatencyMs };
        if (address == DirectBaselineProbe.LocalTarget) return this with { ComparableLatencyMs = LocalLatencyMs };
        return this;
    }
    public SiteSpeed? LocalSpeed => Sites.FirstOrDefault(x => x.Site == SpeedSite.Moscow && x.Complete);
    internal static SiteSpeed? Best(IEnumerable<SiteSpeed> sites,bool upload) =>
        sites.Where(x=>(upload ? x.Upload : x.Download)?.Mbps is >0 and <double.PositiveInfinity)
            .OrderByDescending(x=>(upload ? x.Upload : x.Download)!.Mbps)
            .ThenBy(x=>x.Site).FirstOrDefault();
    public SpeedSite? PairedSite { get; init; }
    public SpeedSite? DownloadSite => PairedSite ?? Best(Sites,false)?.Site;
    public SpeedSite? UploadSite => PairedSite ?? Best(Sites,true)?.Site;
    public string[] Interfaces { get; init; } = [];
    public string? DownloadError { get; init; }
    public string? UploadError { get; init; }
    public SustainedSpeedResult? DownloadResult { get; init; }
    public SustainedSpeedResult? UploadResult { get; init; }
    public bool CanReuse => Running==ProbeStep.None && LiveSpeed is null && HttpsSuccesses >= 3 &&
        ComparableLatencyMs is > 0 and < double.PositiveInfinity &&
        DownloadMbps is > 0 and < double.PositiveInfinity && UploadMbps is > 0 and < double.PositiveInfinity;
}

public interface IDirectBaselineProbe
{
    Task<DirectNetworkBaseline> MeasureAsync(CancellationToken token);
}

public interface IStreamingDirectBaselineProbe : IDirectBaselineProbe
{
    Task<DirectNetworkBaseline> MeasureAsync(Action<DirectNetworkBaseline> publish, CancellationToken token);
}

// Bypasses application and Windows HTTP proxies. OS-level tunnels still apply.
public sealed class DirectBaselineProbe(Uri? target = null, Uri? first = null, Uri? second = null, SustainedSpeedOptions? speed = null, bool regional = false, int? testInterface = null) : IStreamingDirectBaselineProbe
{
    public static void BindPhysical(Socket socket,int index)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        var properties = NetworkInterface.GetAllNetworkInterfaces().Select(n => n.GetIPProperties())
            .FirstOrDefault(p => p.GetIPv4Properties()?.Index == index);
        var localIp = properties?.UnicastAddresses.FirstOrDefault(x => x.Address.AddressFamily == AddressFamily.InterNetwork)?.Address
            ?? throw new IOException("Selected interface unavailable");
        socket.SetSocketOption(SocketOptionLevel.IP, (SocketOptionName)31, IPAddress.HostToNetworkOrder(index));
        socket.Bind(new IPEndPoint(localIp, 0));
    }

    public static readonly Uri SecondaryLatencyTarget = new("https://speedtest.ru/");
    public static readonly Uri MoscowTarget = new("https://msk.loc.mnogoweb.com/backend/empty.php");
    public static readonly Uri LocalTarget = new("https://ya.ru/robots.txt");
    private readonly SemaphoreSlim gate = new(1, 1);
    private DirectNetworkBaseline? cached;
    private Timer? expiry;
    private string? networkKey;
    private SustainedSpeedOptions? cachedOptions;

    public async Task InvalidateAsync(CancellationToken token)
    {
        await gate.WaitAsync(token).ConfigureAwait(false);
        try { cached=null; expiry?.Dispose(); expiry=null; } finally { gate.Release(); }
    }

    private async Task ExpireAsync()
    {
        await gate.WaitAsync().ConfigureAwait(false);
        try
        {
            if(cached is null || DateTimeOffset.UtcNow-cached.MeasuredAt>=TimeSpan.FromMinutes(10))
            { cached=null; expiry?.Dispose(); expiry=null; }
            else expiry?.Change(TimeSpan.FromMilliseconds(Math.Max(1,(cached.MeasuredAt+TimeSpan.FromMinutes(10)-DateTimeOffset.UtcNow).TotalMilliseconds)),Timeout.InfiniteTimeSpan);
        }
        finally { gate.Release(); }
    }

    public Task<DirectNetworkBaseline> MeasureAsync(CancellationToken token) =>
        MeasureCoreAsync(speed ?? new(), token);

    public Task<DirectNetworkBaseline> MeasureAsync(Action<DirectNetworkBaseline> publish, CancellationToken token) =>
        MeasureCoreAsync(speed ?? new(), token, publish);

    // Explicit limits are useful for short diagnostic checks.
    public Task<DirectNetworkBaseline> MeasureAsync(int speedLimit, CancellationToken token)
    {
        if (speedLimit is < 1 or > 1000) throw new ArgumentOutOfRangeException(nameof(speedLimit));
        return MeasureCoreAsync(new(MaxMbps: speedLimit), token);
    }

    private async Task<DirectNetworkBaseline> MeasureCoreAsync(SustainedSpeedOptions options, CancellationToken token,
        Action<DirectNetworkBaseline>? publish = null)
    {
        await gate.WaitAsync(token).ConfigureAwait(false);
        try
        {
            bool buffered = ConnectionOptimizer.Buffered;
            string key = NetworkKey() + ":" + buffered + ":" + ConnectionOptimizer.Network;
            if (cached is not null && networkKey == key && cachedOptions == options &&
                DateTimeOffset.UtcNow - cached.MeasuredAt < TimeSpan.FromMinutes(10)) return cached;

            var resolved=new ConcurrentDictionary<string,IPAddress[]>(StringComparer.OrdinalIgnoreCase);
            var routes = new ConcurrentDictionary<(string Site, IPAddress Local), byte>();
            async ValueTask<Stream> Connect(SocketsHttpConnectionContext context, CancellationToken ct)
            {
                var socket = testInterface.HasValue ? new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp)
                    : new Socket(SocketType.Stream, ProtocolType.Tcp);
                socket.NoDelay = true;
                ConnectionOptimizer.Apply(socket, buffered);
                try
                {
                    if (testInterface is int index)
                    {
                        BindPhysical(socket,index);
                        if(!resolved.TryGetValue(context.DnsEndPoint.Host,out var ips))
                            resolved[context.DnsEndPoint.Host]=ips=await ProbeDns.Resolve(context.DnsEndPoint.Host,index,ct).ConfigureAwait(false);
                        await socket.ConnectAsync(ips, context.DnsEndPoint.Port, ct).ConfigureAwait(false);
                    }
                    else await socket.ConnectAsync(context.DnsEndPoint, ct).ConfigureAwait(false);
                    var host = context.DnsEndPoint.Host;
                    var site = host switch
                    {
                        "www.gstatic.com" or "cp.cloudflare.com" or "speedtest.ru" or "speed.cloudflare.com"
                            or "ams.speedtest.clouvider.net" or "msk.loc.mnogoweb.com" or "ya.ru" or "librespeed.10g-com.ru" or "checkrunet.ru" or "s.ipeye.ru" => host,
                        _ => "other"
                    };
                    if (socket.LocalEndPoint is IPEndPoint local)
                        routes.TryAdd((site, local.Address), 0);
                    return new NetworkStream(socket, ownsSocket: true);
                }
                catch { socket.Dispose(); throw; }
            }
            using var handler = new SocketsHttpHandler { ConnectCallback = Connect, UseProxy = false, AllowAutoRedirect = false,
                AutomaticDecompression = DecompressionMethods.None, ConnectTimeout = TimeSpan.FromSeconds(5) };
            using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(10) };
            using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
            budget.CancelAfter(TimeSpan.FromSeconds(100));
            string? externalIp = null;
            string? ipIssue=null;
            async Task<bool?> IpStability()
            {
                if(regional && second==null)
                {
                    async Task<IPAddress?> Read(Uri uri,CancellationToken ct)
                    {
                        using var fresh=new HttpClient(new SocketsHttpHandler { ConnectCallback=Connect,
                            UseProxy=false, AllowAutoRedirect=false });
                        return await NetworkMeasurements.ReadExternalIpAsync(fresh,uri,ct).ConfigureAwait(false);
                    }
                    var pair=await ExternalIpStability.SampleServiceAsync(first??new Uri("https://api.ipify.org/"),Read,budget.Token).ConfigureAwait(false);
                    externalIp=pair.Addresses.FirstOrDefault(x=>x!=null)?.ToString();
                    var match=ExternalIpStability.ComparePair(pair.Addresses);
                    ipIssue=pair.Error??(match==null?"Ответы IPv4 и IPv6 несопоставимы":null);
                    return match;
                }
                var addresses = new List<IPAddress?>();
                var services = new[] { first ?? new Uri("https://api.ipify.org/"), second ?? new Uri("https://checkip.amazonaws.com/") };
                var issues=new HashSet<string>();
                for(int round=0;round<2;round++)
                    foreach(var reply in await Task.WhenAll(services.Select(service=>ExternalIpStability.ReadWithRetryAsync(service,
                        (uri,ct)=>NetworkMeasurements.ReadExternalIpAsync(client,uri,ct),budget.Token))).ConfigureAwait(false))
                    {
                        addresses.Add(reply.Address);
                        if(reply.Error!=null)issues.Add(reply.Error);
                    }
                if(issues.Count>0)ipIssue=string.Join(", ",issues);
                externalIp = addresses.FirstOrDefault(a => a is not null)?.ToString();
                return regional ? ExternalIpStability.Consensus(addresses,services.Distinct().Count()) : ExternalIpStability.Evaluate(addresses, 2);
            }
            async Task<bool?> Udp()
            {
                if(testInterface is int nic && regional)return await UdpDnsProbe.PhysicalResultAsync(nic,budget.Token).ConfigureAwait(false);
                try { return await UdpDnsProbe.DirectResultAsync(new IPEndPoint(IPAddress.Parse("1.1.1.1"), 53), budget.Token,testInterface)
                    .ConfigureAwait(false); }
                catch (Exception ex) when (Failed(ex, token)) { return null; }
            }
            cached = null;
            var latencyTarget = regional ? MoscowTarget : target ?? NetworkMeasurements.DefaultPing;
            publish?.Invoke(new(DateTimeOffset.UtcNow,null,null,null,null){Running=ProbeStep.Ping});
            var batches=await LatencySites.MeasureAsync(client,regional ? TestRegions.Direct.Select(TestRegions.Ping) :
                [latencyTarget,SecondaryLatencyTarget],budget.Token).ConfigureAwait(false);
            var valid=LatencySites.Valid(batches);
            double? Time(Uri uri)=>valid.TryGetValue(uri,out var ms)?ms:null;
            if(!regional && !valid.ContainsKey(latencyTarget) && latencyTarget==NetworkMeasurements.DefaultPing &&
               valid.ContainsKey(SecondaryLatencyTarget))latencyTarget=SecondaryLatencyTarget;
            double? comparable=regional?LatencySites.Representative(valid.Values):Time(latencyTarget);
            var counts=regional?batches.Values.ToArray():[batches[latencyTarget]];
            int ok=counts.Sum(b=>b.Successes), attempts=ok+counts.Sum(b=>b.Failures);
            var spread=LatencySites.Median(counts.Where(b=>b.Successes>=3).Select(b=>b.SpreadMs??0))??0;
            var readings=regional?valid:new Dictionary<Uri,double>();
            bool useAlternate = false;
            if (!regional && options.MaximumDirectionBytes >= 1048576 && !budget.IsCancellationRequested)
            {
                using var check = CancellationTokenSource.CreateLinkedTokenSource(budget.Token);
                check.CancelAfter(TimeSpan.FromSeconds(4));
                try { useAlternate = await NetworkSpeedSuite.SpeedSiteDeniedAsync(client, check.Token).ConfigureAwait(false); }
                catch (Exception ex) when (Failed(ex, token)) { useAlternate = true; }
            }
            publish?.Invoke(new(DateTimeOffset.UtcNow,comparable,Time(SecondaryLatencyTarget),null,null)
                {Running=ProbeStep.Ip,Latencies=readings});
            var ipTask = IpStability();
            var udpTask = Udp();
            await Task.WhenAll(ipTask, udpTask).ConfigureAwait(false);
            var stableIp=await ipTask; var udpResult=await udpTask;
            double? moscowMs = Time(MoscowTarget);
            double? localMs = Time(LocalTarget);
            double? partialDown = null, partialUp = null;
            object progressGate = new();
            var site = useAlternate ? SpeedSite.Clouvider : SpeedSite.Cloudflare;
            var progress = publish is null ? null : new InlineProgress<SustainedSpeedProgress>(sample =>
            {
                if (sample.Elapsed <= TimeSpan.Zero) return;
                lock (progressGate)
                {
                    var rate = sample.LiveMbps ?? SustainedSpeedTest.MegabitsPerSecond(sample.Bytes, sample.Elapsed);
                    if (sample.Upload) partialUp = rate; else partialDown = rate;
                    publish!(new(DateTimeOffset.UtcNow, comparable, Time(SecondaryLatencyTarget),
                        partialDown, partialUp, HttpsAttempts: attempts,
                        HttpsSuccesses: ok, IpStable:stableIp,UdpReachable:udpResult, LiveSpeed: sample, PingTarget:latencyTarget) { Latencies=readings, LocalLatencyMs = localMs, MoscowLatencyMs = moscowMs, LiveSite = site, Running=sample.Upload ? ProbeStep.Upload : ProbeStep.Download });
                }
            });
            var sites = new List<SiteSpeed>();
            var limits = options;
            string? downError = null, upError = null;
            async Task<SustainedSpeedResult?> Direction(bool upload)
            {
                try
                {
                    publish?.Invoke(new(DateTimeOffset.UtcNow,comparable,Time(SecondaryLatencyTarget),partialDown,null,
                        IpStable:stableIp, UdpReachable:udpResult)
                        { Running=upload ? ProbeStep.Upload : ProbeStep.Download,LiveSite=site,Latencies=readings,DownloadError=downError });
                    var result = await NetworkSpeedSuite.TransferAsync(client, upload, limits, site, progress, budget.Token)
                        .ConfigureAwait(false);
                    if(regional && result.Elapsed.TotalSeconds>limits.Seconds+.5 && result.Bytes<=1048576)
                    {
                        throw new IOException("Получен только один запоздалый блок");
                    }
                    return result;
                }
                catch (Exception ex) when (Failed(ex, token))
                {
                    string reason = ex is HttpRequestException { StatusCode: { } status } ? $"HTTP {(int)status}" : ex.GetType().Name;
                    if (upload) upError = reason; else downError = reason;
                    return null;
                }
            }
            async Task MeasureSite(SpeedSite next, long maxBytes)
            {
                site = next;
                limits = options with { MaxBytes = maxBytes, Window=regional?TransferWindow.For(comparable??100,true):null };
                partialDown = partialUp = null;
                downError = upError = null;
                var download = await Direction(false).ConfigureAwait(false);
                partialDown = download?.Mbps;
                var upload = await Direction(true).ConfigureAwait(false);
                token.ThrowIfCancellationRequested();
                sites.Add(new(site, download, upload, downError, upError));
            }
            if(regional)
            {
                long perSite=options.MaxBytes/TestRegions.Direct.Count;
                foreach(var endpoint in TestRegions.Direct)
                {
                    token.ThrowIfCancellationRequested();
                    if(budget.IsCancellationRequested || perSite<65536)break;
                    await MeasureSite(endpoint,perSite).ConfigureAwait(false);
                }
            }
            else await MeasureSite(site,options.MaxBytes).ConfigureAwait(false);
            if(sites.Count==0) throw new IOException("Нет данных прямого замера");
            var paired = SpeedSiteSelection.Choose(sites);
            var chosen = paired ?? sites[0];
            var outgoing = chosen;
            double? down = paired?.Download?.Mbps, up = paired?.Upload?.Mbps;
            var result = new DirectNetworkBaseline(DateTimeOffset.UtcNow, comparable,
                Time(SecondaryLatencyTarget), down, up,
                spread, attempts,
                ok, null, 0, 0,
                await ipTask.ConfigureAwait(false), await udpTask.ConfigureAwait(false),
                PrimaryDownloadMbps: down, PrimaryUploadMbps: up, ExternalIp: externalIp,
                AlternateSpeed: chosen.Site != SpeedSite.Cloudflare, PingTarget: latencyTarget)
            {
                Interfaces = routes.Keys.Select(r => r.Site + " via " + InterfaceType(r.Local)).Distinct().Order().ToArray(),
                PairedSite=paired?.Site, Sites = sites.ToArray(), Latencies=readings, LocalLatencyMs = localMs, MoscowLatencyMs = moscowMs,
                IpIssue=ipIssue, DownloadError = chosen.DownloadError, UploadError = outgoing.UploadError,
                DownloadResult = chosen.Download, UploadResult = outgoing.Upload
            };
            // A finished attempt is also reusable when a site or direction failed.
            // Otherwise its changing timestamp invalidates every server stage on each scan.
            cached = result; networkKey = key; cachedOptions = options;
            expiry ??= new Timer(state=>{ _ = ExpireAsync(); },null,Timeout.Infinite,Timeout.Infinite);
            expiry.Change(TimeSpan.FromMilliseconds(Math.Max(1,(result.MeasuredAt+TimeSpan.FromMinutes(10)-DateTimeOffset.UtcNow).TotalMilliseconds)),Timeout.InfiniteTimeSpan);
            return result;
        }
        finally { gate.Release(); }
    }

    private static string InterfaceType(IPAddress local)
    {
        if (local.IsIPv4MappedToIPv6) local = local.MapToIPv4();
        try
        {
            foreach (var adapter in NetworkInterface.GetAllNetworkInterfaces())
            {
                var properties = adapter.GetIPProperties();
                if (!properties.UnicastAddresses.Any(a => a.Address.Equals(local))) continue;
                if (adapter.Name.Equals("throne-tun", StringComparison.OrdinalIgnoreCase)) return "throne-tun";
                return $"{adapter.NetworkInterfaceType} #{properties.GetIPv4Properties()?.Index}";
            }
        }
        catch (Exception ex) when (ex is NetworkInformationException or NotSupportedException) { }
        return "unknown";
    }

    private static bool Failed(Exception ex, CancellationToken token) => ex is HttpRequestException or IOException or TimeoutException ||
        (ex is OperationCanceledException && !token.IsCancellationRequested);

    internal static string NetworkKey()
    {
        try
        {
            return string.Join("|", NetworkInterface.GetAllNetworkInterfaces()
                .Where(n => n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType != NetworkInterfaceType.Loopback)
                .OrderBy(n => n.Id, StringComparer.Ordinal)
                .Select(n => n.Id + ":" + string.Join(",", n.GetIPProperties().UnicastAddresses
                    .Select(a => a.Address.ToString()).Order(StringComparer.Ordinal))));
        }
        catch (NetworkInformationException) { return "unknown"; }
    }
}
