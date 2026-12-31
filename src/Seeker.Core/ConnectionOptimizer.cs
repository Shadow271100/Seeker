using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace Seeker.Core;

public sealed record DirectTrial(double Ping, double Download, double Upload, double? Loaded = null)
{
    // Reverse the order in the second pair to reduce warm-up and time-of-day bias.
    public static bool Choose(DirectTrial? a, DirectTrial? b, DirectTrial? repeatB, DirectTrial? repeatA) =>
        Wins(a,b) && Wins(repeatA, repeatB);

    private static bool Wins(DirectTrial? standard, DirectTrial? tuned)
    {
        if (standard is null || tuned is null || !standard.Valid || !tuned.Valid) return false;
        var down = tuned.Download / standard.Download;
        var up = tuned.Upload / standard.Upload;
        bool lessQueueing = false;
        if (standard.Loaded is double previous)
        {
            if (tuned.Loaded is not double current || current > previous + Math.Max(15,previous*.2)) return false;
            lessQueueing = current < previous*.8 && previous-current>=10 && up>=.95 && down>=.95;
        }
        return tuned.Ping <= standard.Ping + Math.Max(5, standard.Ping * .1)
            && down >= .9 && up >= .9 && (lessQueueing || Math.Sqrt(up * down) >= 1.10 ||
                (standard.Ping - tuned.Ping >= Math.Max(5, standard.Ping * .15) && down >= .95 && up >= .95));
    }
    private bool Valid => Ping > 0 && Download > 0 && Upload > 0 && double.IsFinite(Ping + Download + Upload);
}

public static class ConnectionOptimizer
{
    public sealed record Comparison(SpeedSite Site, DirectTrial[] Runs)
    {
        public bool Tuned => DirectTrial.Choose(Runs[0], Runs[1], Runs[2], Runs[3]);
    }

    public static async Task<Comparison?> CompareAsync(IEnumerable<SpeedSite> sites,
        Func<SpeedSite,int,Task<DirectTrial?>> measure, CancellationToken token)
    {
        foreach (var site in sites.Distinct())
        {
            var runs = new DirectTrial[4];
            for (int i = 0; i < runs.Length; i++)
            {
                token.ThrowIfCancellationRequested();
                var sample = await measure(site,i);
                token.ThrowIfCancellationRequested();
                if (sample == null) break;
                runs[i] = sample;
                if (i == 3) return new(site,runs);
            }
        }
        return null;
    }

    private static string? tunedNetwork;
    private static string? scope;
    public static void SetProfileScope(string? value)=>Volatile.Write(ref scope,value);
    public static string ScopeKey(string physical,string mode) => physical.Length==0?"":Convert.ToHexString(
        SHA256.HashData(Encoding.UTF8.GetBytes(physical+"|"+mode)));
    public static string Network
    {
        get
        {
            if(Volatile.Read(ref scope) is {} selected)return selected;
            return LegacyNetwork;
        }
    }
    public static string LegacyNetwork
    {
        get
        {
            var key = DirectBaselineProbe.NetworkKey();
            return key is "" or "unknown" ? "" : Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(key)));
        }
    }
    public static string? TunedNetwork
    {
        get => Volatile.Read(ref tunedNetwork);
        set => Volatile.Write(ref tunedNetwork, value);
    }
    public static bool Buffered => TunedNetwork is { Length: > 0 } key && Network == key;
    public static void Apply(Socket socket, bool buffered)
    {
        if (!buffered) return;
        try { socket.SendBufferSize = 1024 * 1024; socket.ReceiveBufferSize = 1024 * 1024; }
        catch (SocketException) { /* Keep platform defaults if socket options are unavailable. */ }
    }
    public static SocketsHttpHandler Handler(bool buffered, bool useProxy = false, System.Net.IPAddress? source = null,int? interfaceIndex=null)
    {
        var handler = new SocketsHttpHandler { AllowAutoRedirect = false, UseProxy = useProxy };
        handler.ConnectCallback = async (context, token) =>
        {
            var socket = interfaceIndex!=null ? new Socket(AddressFamily.InterNetwork,SocketType.Stream,ProtocolType.Tcp) : source == null ? new Socket(SocketType.Stream,ProtocolType.Tcp)
                : new Socket(source.AddressFamily,SocketType.Stream,ProtocolType.Tcp);
            socket.NoDelay = true;
            try
            {
                if(interfaceIndex is int index) DirectBaselineProbe.BindPhysical(socket,index);
                else if (source != null) socket.Bind(new System.Net.IPEndPoint(source,0));
                Apply(socket,buffered);
                if(interfaceIndex!=null)await socket.ConnectAsync(context.DnsEndPoint.Host,context.DnsEndPoint.Port,token).ConfigureAwait(false);
                else await socket.ConnectAsync(context.DnsEndPoint, token).ConfigureAwait(false);
                return new NetworkStream(socket, ownsSocket:true);
            }
            catch { socket.Dispose(); throw; }
        };
        return handler;
    }

    public static bool UseRelay(string id, EngineKind? engine) =>
        ServerTuning.Get(id) is { Relay:true } p && engine == p.Engine;

    public static async Task<DirectTrial?> MeasureAsync(bool buffered, CancellationToken token,
        System.Net.IPEndPoint? upstream = null, SpeedSite site = SpeedSite.Moscow, Uri? target = null, System.Net.IPAddress? source = null,int? interfaceIndex=null)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(token);
        limit.CancelAfter(TimeSpan.FromSeconds(30));
        await using var relay = upstream == null ? null : new TcpSwitchRelay(upstream, tuned: buffered);
        using var client = relay == null ? new HttpClient(Handler(buffered,source:source,interfaceIndex:interfaceIndex)) :
            ProxyObservationCollector.CreateProxyClient(relay.Port);
        try
        {
            var response = await NetworkMeasurements.MeasureIdleAsync(client, target ?? DirectBaselineProbe.MoscowTarget, limit.Token).ConfigureAwait(false);
            if (response.Successes < 3 || response.MedianMs is not double ping) return null;
            var options = new SustainedSpeedOptions(4, 4, 96L * 1024 * 1024);
            var down = await NetworkSpeedSuite.MeasureSitePhaseAsync(client,false,options,site,
                target ?? DirectBaselineProbe.MoscowTarget,limit.Token).ConfigureAwait(false);
            var up = await NetworkSpeedSuite.MeasureSitePhaseAsync(client,true,options,site,
                target ?? DirectBaselineProbe.MoscowTarget,limit.Token).ConfigureAwait(false);
            var loaded = new[]{ down.Latency.P95Ms,up.Latency.P95Ms }.Max();
            return down.Speed.Bytes >= 1048576 && up.Speed.Bytes >= 1048576 ?
                new(ping, down.Speed.Mbps, up.Speed.Mbps,loaded) : null;
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or TimeoutException ||
            ex is OperationCanceledException && !token.IsCancellationRequested) { return null; }
    }
}
