using System.Diagnostics;

namespace Seeker.Core;

public enum SpeedSite { Cloudflare, Clouvider, Moscow, TenGCom, Ipeye, CheckRunet, Cesnet, Sox, Frankfurt }
public static class TestRegions
{
    public static IReadOnlyList<SpeedSite> Direct { get; } = Array.AsReadOnly(new[]{SpeedSite.Moscow,SpeedSite.TenGCom,SpeedSite.Ipeye,SpeedSite.CheckRunet});
    public static IReadOnlyList<SpeedSite> Vpn { get; } = Array.AsReadOnly(new[]{SpeedSite.Clouvider,SpeedSite.Cesnet,SpeedSite.Sox,SpeedSite.Frankfurt});
    public static string Label(SpeedSite site)=>site switch {
        SpeedSite.Clouvider=>"Clouvider (Амстердам)", SpeedSite.Moscow=>"Mnogoweb (Москва)",SpeedSite.TenGCom=>"10G-COM",
        SpeedSite.Ipeye=>"IPEYE", SpeedSite.CheckRunet=>"ЧекРунет",SpeedSite.Cesnet=>"CESNET (Прага)",
        SpeedSite.Sox=>"SOX (Белград)",SpeedSite.Frankfurt=>"FS IT-Systeme (Франкфурт)",_=>site.ToString() };
    public static Uri Ping(SpeedSite site)=>Endpoint(site,true,0);
    public static Uri Endpoint(SpeedSite site,bool upload,int bytes)
    {
        string host=site switch {
            SpeedSite.Clouvider=>"ams.speedtest.clouvider.net",SpeedSite.Moscow=>"msk.loc.mnogoweb.com",
            SpeedSite.TenGCom=>"librespeed.10g-com.ru",SpeedSite.Ipeye=>"s.ipeye.ru",
            SpeedSite.CheckRunet=>"checkrunet.ru/speed",SpeedSite.Cesnet=>"speedtest.cesnet.cz",
            SpeedSite.Sox=>"speedtest1.sox.rs/librespeed",SpeedSite.Frankfurt=>"speed.fs-it.systems",
            _=>throw new ArgumentOutOfRangeException(nameof(site)) };
        return new($"https://{host}/backend/"+(upload?"empty.php":$"garbage.php?ckSize={bytes/1048576}"));
    }
}
public sealed record SiteSpeed(SpeedSite Site, SustainedSpeedResult? Download, SustainedSpeedResult? Upload,
    string? DownloadError = null, string? UploadError = null)
{
    public bool Complete => Download?.Mbps > 0 && Upload?.Mbps > 0 &&
        double.IsFinite(Download.Mbps) && double.IsFinite(Upload.Mbps);
}

public sealed record LoadedLatency(double? MedianMs, double? P95Ms, int Successes, int Attempts);
public sealed record SpeedPhase(SustainedSpeedResult Speed, LoadedLatency Latency);
public sealed record SpeedSuiteResult(SpeedPhase Download, SpeedPhase? Upload,
    double? SecondaryDownload, double? SecondaryUpload, bool SecondaryExpected, bool DownloadRejected = false)
{
    public bool SecondaryComplete => SecondaryExpected && SecondaryDownload.HasValue && SecondaryUpload.HasValue;
    // Keep the comparable primary endpoint as the reference. Secondary endpoints
    // are diagnostics and can have very different capacity.
    public double DownloadMbps => Download.Speed.Mbps;
    public double? UploadMbps => Upload?.Speed.Mbps;
}

public sealed class InlineProgress<T>(Action<T> report) : IProgress<T>
{
    public void Report(T value) => report(value);
}

public static class NetworkSpeedSuite
{
    public static async Task<(SpeedPhase Download, SpeedPhase? Upload)> MeasureDirectionsAsync(
        Func<bool, Task<SpeedPhase>> measure, double? minimumDownloadMbps, bool confirmLowDownload)
    {
        var download = await measure(false).ConfigureAwait(false);
        if (minimumDownloadMbps is > 0 && double.IsFinite(minimumDownloadMbps.Value) &&
            download.Speed.Mbps < minimumDownloadMbps.Value)
        {
            if (confirmLowDownload) download = await measure(false).ConfigureAwait(false);
            if (download.Speed.Mbps < minimumDownloadMbps.Value) return (download, null);
        }
        return (download, await measure(true).ConfigureAwait(false));
    }

    private static readonly Uri LatencyTarget = new("https://cp.cloudflare.com/");
    private static Uri Cloudflare(bool upload, int bytes) => new(
        $"https://speed.cloudflare.com/{(upload ? "__up" : "__down")}?bytes={bytes}");
    private static Uri Clouvider(bool upload, int bytes, bool moscow = false) => new(
        (moscow ? "https://msk.loc.mnogoweb.com/backend/" : "https://ams.speedtest.clouvider.net/backend/") +
        (upload ? "empty.php" : $"garbage.php?ckSize={bytes / 1048576}"));

    public static async Task<bool> SpeedSiteDeniedAsync(HttpClient client, CancellationToken token)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, Cloudflare(false, 1024));
        using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token).ConfigureAwait(false);
        return !response.IsSuccessStatusCode;
    }

    public static Task<SustainedSpeedResult> TransferAsync(HttpClient client, bool upload,
        SustainedSpeedOptions direction, bool alternate, IProgress<SustainedSpeedProgress>? progress, CancellationToken token)
    {
        return TransferAsync(client, upload, direction, alternate ? SpeedSite.Clouvider : SpeedSite.Cloudflare, progress, token);
    }

    public static async Task<SustainedSpeedResult> TransferAsync(HttpClient client, bool upload,
        SustainedSpeedOptions direction, SpeedSite site, IProgress<SustainedSpeedProgress>? progress, CancellationToken token)
    {
        if (site != SpeedSite.Cloudflare && !upload) direction = direction with { ChunkUnitBytes = 1048576 };
        Uri Endpoint(int stream,int n)=>site==SpeedSite.Cloudflare ? Cloudflare(upload,n) : TestRegions.Endpoint(site,upload,n);
        if(direction.Window==null)direction=await WarmAsync(client,upload,Endpoint,direction,token).ConfigureAwait(false);
        return await SustainedSpeedTest.MeasureAsync(client,upload,Endpoint,direction,progress,token).ConfigureAwait(false);
    }

    private static async Task<SustainedSpeedOptions> WarmAsync(HttpClient client,bool upload,Func<int,int,Uri> endpoint,
        SustainedSpeedOptions direction,CancellationToken token)
    {
        if (direction.MaxMbps==null && direction.MaxBytes>=32L*1048576)
        {
            // Reserve a small unmeasured startup phase inside the same byte budget.
            long warmBytes=direction.Streams*1048576L;
            var warm=direction with { MaxBytes=warmBytes,Seconds=1,InitialBytes=1048576 };
            using var timeout=CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(TimeSpan.FromSeconds(2));
            try { await SustainedSpeedTest.MeasureAsync(client,upload,endpoint,warm,token:timeout.Token).ConfigureAwait(false); }
            catch(Exception e) when (!token.IsCancellationRequested && e is IOException or HttpRequestException or OperationCanceledException) { }
            direction=direction with { MaxBytes=direction.MaxBytes-warmBytes, InitialBytes=1048576 };
        }
        return direction;
    }

    public static async Task<SpeedPhase> MeasureSitePhaseAsync(HttpClient client,bool upload,SustainedSpeedOptions options,
        SpeedSite site,Uri target,CancellationToken token)
    {
        if (!upload && site != SpeedSite.Cloudflare) options = options with { ChunkUnitBytes=1048576 };
        Uri Endpoint(int stream,int n)=>site==SpeedSite.Cloudflare ? Cloudflare(upload,n) : TestRegions.Endpoint(site,upload,n);
        options=await WarmAsync(client,upload,Endpoint,options,token).ConfigureAwait(false);
        return await MeasurePhaseAsync(client,upload,Endpoint,options,target,token).ConfigureAwait(false);
    }

    public static LoadedLatency Summarize(IReadOnlyList<double> samples, int attempts)
    {
        var sorted = samples.Order().ToArray();
        if (sorted.Length < 3) return new(null, null, sorted.Length, attempts);
        int n = sorted.Length;
        double median = n % 2 == 0 ? (sorted[n / 2 - 1] + sorted[n / 2]) / 2 : sorted[n / 2];
        return new(median, sorted[(int)Math.Ceiling(n * .95) - 1], n, attempts);
    }

    public static async Task<SpeedPhase> MeasurePhaseAsync(HttpClient client, bool upload,
        Func<int, int, Uri> endpoint, SustainedSpeedOptions options, Uri latencyTarget, CancellationToken token)
    {
        async Task<double?> Ping(CancellationToken ct)
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(2));
            try
            {
                var clock = Stopwatch.StartNew();
                using var request = new HttpRequestMessage(HttpMethod.Head, latencyTarget);
                using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token)
                    .ConfigureAwait(false);
                return response.IsSuccessStatusCode ? clock.Elapsed.TotalMilliseconds : null;
            }
            catch (Exception ex) when (ex is HttpRequestException or IOException ||
                (ex is OperationCanceledException && !ct.IsCancellationRequested)) { return null; }
        }
        // Establish the probe connection before measuring loaded latency.
        await Ping(token).ConfigureAwait(false);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(token);
        var speed = SustainedSpeedTest.MeasureAsync(client, upload, endpoint, options, token: token);
        var samples = new List<double>();
        int attempts = 0;
        async Task Sample()
        {
            try
            {
                while (!speed.IsCompleted && !stop.IsCancellationRequested)
                {
                    var value = await Ping(stop.Token).ConfigureAwait(false);
                    attempts++;
                    if (value.HasValue) samples.Add(value.Value);
                    await Task.Delay(250, stop.Token).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        }
        var sampling = Sample();
        SustainedSpeedResult result;
        try { result = await speed.ConfigureAwait(false); }
        finally { stop.Cancel(); await sampling.ConfigureAwait(false); }
        return new(result, Summarize(samples, attempts));
    }

    public static SustainedSpeedOptions ReferenceBudget(SustainedSpeedOptions options, double? referenceMbps)
    {
        if (referenceMbps is not double rate || !double.IsFinite(rate) || rate <= 0) return options;
        double bytes = Math.Ceiling(rate * 1_000_000 * options.Seconds / 8);
        return options with { MaxBytes = (long)Math.Clamp(bytes, 65536, options.MaxBytes) };
    }

    public static async Task<SpeedSuiteResult> MeasureAsync(HttpClient client, SustainedSpeedOptions options,
        CancellationToken token, double? referenceDownload = null, double? referenceUpload = null, bool diagnostics = false, IProgress<SustainedSpeedProgress>? progress = null,
        double? minimumDownloadMbps = null, bool confirmLowDownload = false, SpeedSite site = SpeedSite.Cloudflare, Action<bool>? starting=null, SpeedSite? uploadSite=null, Action<bool,double>? observed=null)
    {
        var downOptions = ReferenceBudget(options, referenceDownload);
        if (site != SpeedSite.Cloudflare && downOptions.MaxBytes < 1048576)
            downOptions = downOptions with { MaxBytes = Math.Min(1048576, options.MaxBytes) };
        var upOptions = ReferenceBudget(options, referenceUpload);
        int downloads=0;
        async Task<SpeedPhase> Phase(bool upload, SustainedSpeedOptions direction)
        {
            starting?.Invoke(upload);
            if (diagnostics)
                return await MeasurePhaseAsync(client, upload, (_, n) => Cloudflare(upload, n), direction, LatencyTarget, token)
                    .ConfigureAwait(false);
            if(!upload && confirmLowDownload && downloads++==0)
                direction=direction with {EarlyDownloadFloor=minimumDownloadMbps};
            var speed = await TransferAsync(client, upload, direction, upload ? uploadSite ?? site : site, progress, token).ConfigureAwait(false);
            observed?.Invoke(upload,speed.Mbps);
            return new(speed, new(null, null, 0, 0));
        }
        var (down, up) = await MeasureDirectionsAsync(upload => Phase(upload, upload ? upOptions : downOptions),
            minimumDownloadMbps, confirmLowDownload).ConfigureAwait(false);
        if (up is null) return new(down, null, null, null, false, DownloadRejected: true);
        bool expected = diagnostics && options.MaxMbps is null or >= 20;
        async Task<double?> Secondary(bool upload)
        {
            try
            {
                var direction = upload ? upOptions : downOptions;
                if (direction.MaximumDirectionBytes < 1048576) return null;
                return (await SustainedSpeedTest.MeasureAsync(client, upload, (_, n) => Clouvider(upload, n),
                    direction with { ChunkUnitBytes = 1048576 }, token: token).ConfigureAwait(false)).Mbps;
            }
            catch (Exception ex) when (ex is HttpRequestException or IOException or TimeoutException ||
                (ex is OperationCanceledException && !token.IsCancellationRequested)) { return null; }
        }
        double? secondDown = expected ? await Secondary(false).ConfigureAwait(false) : null;
        double? secondUp = expected ? await Secondary(true).ConfigureAwait(false) : null;
        return new(down, up, secondDown, secondUp, expected);
    }
}
