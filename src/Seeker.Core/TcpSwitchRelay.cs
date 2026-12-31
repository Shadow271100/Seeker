using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;

namespace Seeker.Core;

// Each accepted TCP stream keeps the upstream selected at acceptance time.
// SOCKS negotiation is forwarded unchanged to the selected upstream.
public sealed class TcpSwitchRelay : IAsyncDisposable
{
    private readonly TcpListener listener = new(IPAddress.Loopback, 0);
    private readonly CancellationTokenSource stop = new();
    private readonly ConcurrentDictionary<int, Task> sessions = new();
    private readonly Task accepting;
    private readonly SocksFailureRouter? failureRouter;
    private readonly object sync = new();
    private readonly Dictionary<IPEndPoint, int> active = new();
    private IPEndPoint upstream;
    private ProxyTraffic? httpTraffic;
    private int sequence;
    private bool tuned;
    private readonly bool trackHttpHosts;
    private readonly ConcurrentDictionary<int,string> activeHosts=new();
    public string[] ActiveHosts=>activeHosts.Values.Distinct().ToArray();

    public TcpSwitchRelay(IPEndPoint endpoint, SocksFailureRouter? failureRouter = null, bool tuned = false, bool trackHttpHosts=false,ProxyTraffic? httpTraffic=null)
    {
        this.trackHttpHosts=trackHttpHosts;
        this.httpTraffic=httpTraffic;
        upstream = Validate(endpoint);
        this.failureRouter = failureRouter;
        this.tuned = tuned;
        listener.Start();
        accepting = AcceptAsync();
    }

    public int Port => ((IPEndPoint)listener.LocalEndpoint).Port;

    public void Switch(IPEndPoint endpoint, bool tuned = false,ProxyTraffic? httpTraffic=null)
    {
        var target = Validate(endpoint);
        lock (sync) { upstream = target; this.tuned = tuned;this.httpTraffic=httpTraffic; }
    }

    public int ActiveSessions(IPEndPoint endpoint)
    {
        lock (sync) return active.GetValueOrDefault(endpoint);
    }

    private static IPEndPoint Validate(IPEndPoint endpoint)
    {
        if (!IPAddress.IsLoopback(endpoint.Address) || endpoint.Port == 0)
            throw new ArgumentException("A loopback endpoint with a port is required.");
        return new IPEndPoint(endpoint.Address, endpoint.Port);
    }

    private async Task AcceptAsync()
    {
        try
        {
            while (!stop.IsCancellationRequested)
            {
                var client = await listener.AcceptTcpClientAsync(stop.Token).ConfigureAwait(false);
                IPEndPoint target;
                bool tune;
                ProxyTraffic? activity;
                lock (sync)
                {
                    target = upstream;
                    tune = tuned;
                    activity=httpTraffic;
                    active[target] = active.GetValueOrDefault(target) + 1;
                }
                var id = Interlocked.Increment(ref sequence);
                var task = ForwardTrackedAsync(client, target, stop.Token, tune,id,activity);
                sessions[id] = task;
                _ = task.ContinueWith(_ => sessions.TryRemove(id, out var ignored),
                    CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        catch (SocketException) when (stop.IsCancellationRequested) { }
        catch (ObjectDisposedException) when (stop.IsCancellationRequested) { }
    }

    private async Task ForwardTrackedAsync(TcpClient client, IPEndPoint target, CancellationToken token, bool tune,int id,ProxyTraffic? activity)
    {
        try
        {
            if (failureRouter is null) await ForwardAsync(client, target, token, tune,id,activity).ConfigureAwait(false);
            else await failureRouter.ForwardAsync(client, target, token, tune).ConfigureAwait(false);
        }
        finally
        {
            activeHosts.TryRemove(id,out _);
            lock (sync)
            {
                if (active[target] == 1) active.Remove(target);
                else active[target]--;
            }
        }
    }

    internal static string? ConnectHost(ReadOnlySpan<byte> prefix)
    {
        if(!prefix.StartsWith("CONNECT "u8))return null;
        prefix=prefix[8..];
        int end=prefix.IndexOf((byte)' ');
        if(end<=0 || end>260)return null;
        var authority=System.Text.Encoding.ASCII.GetString(prefix[..end]);
        return Uri.TryCreate("https://"+authority,UriKind.Absolute,out var uri) && uri.UserInfo=="" &&
            uri.HostNameType==UriHostNameType.Dns && uri.Host.Contains('.') ? uri.IdnHost : null;
    }

    private async Task ForwardAsync(TcpClient client, IPEndPoint target, CancellationToken token, bool tune,int id,ProxyTraffic? activity)
    {
        using (client)
        using (var server = new TcpClient(target.AddressFamily))
        {
            try
            {
                ConfigurePair(client, server, tune);
                await server.ConnectAsync(target, token).ConfigureAwait(false);
                if(trackHttpHosts)
                {
                    var prefix=new byte[280];
                    int length=await client.Client.ReceiveAsync(prefix.AsMemory(),SocketFlags.Peek,token).ConfigureAwait(false);
                    if(ConnectHost(prefix.AsSpan(0,length)) is {} host) activeHosts[id]=host;
                }
                await BridgeAsync(client, server, token,activity,http:true).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is IOException or SocketException or OperationCanceledException
                                       or ObjectDisposedException) { }
        }
    }

    internal static void ConfigurePair(TcpClient client, TcpClient server, bool tune)
    {
        if (!tune) return;
        client.NoDelay = server.NoDelay = true;
        ConnectionOptimizer.Apply(client.Client, true);
        ConnectionOptimizer.Apply(server.Client, true);
    }

    internal static async Task BridgeAsync(TcpClient client,TcpClient server,CancellationToken token,
        ProxyTraffic? traffic=null,bool http=false)
    {
        using var life=CancellationTokenSource.CreateLinkedTokenSource(token);
        var send=PumpAsync(client,server,life.Token,traffic,false,false);
        var receive=PumpAsync(server,client,life.Token,traffic,true,http);
        // A clean FIN still allows the peer to finish its response. A broken
        // stream must not leave the opposite read blocked indefinitely.
        var first=await Task.WhenAny(send,receive).ConfigureAwait(false);
        if(!first.IsCompletedSuccessfully)life.Cancel();
        await Task.WhenAll(send,receive).ConfigureAwait(false);
    }

    private static async Task PumpAsync(TcpClient source,TcpClient destination,CancellationToken token,
        ProxyTraffic? traffic,bool inbound,bool http)
    {
        try
        {
            var input=source.GetStream();
            var output=destination.GetStream();
            if(traffic==null)
            {
                await input.CopyToAsync(output,token).ConfigureAwait(false);
                return;
            }
            var headers=http?new HttpTunnelTraffic(traffic):null;
            var buffer=System.Buffers.ArrayPool<byte>.Shared.Rent(65536);
            try
            {
                int count;
                while((count=await input.ReadAsync(buffer.AsMemory(),token).ConfigureAwait(false))>0)
                {
                    long now=Environment.TickCount64;
                    if(!inbound)traffic.Sent(now);
                    else if(headers!=null)headers.Reply(buffer.AsSpan(0,count),now);
                    else traffic.Received(now);
                    await output.WriteAsync(buffer.AsMemory(0,count),token).ConfigureAwait(false);
                }
            }
            finally {System.Buffers.ArrayPool<byte>.Shared.Return(buffer);}
        }
        finally
        {
            try { destination.Client?.Shutdown(SocketShutdown.Send); }
            catch (Exception ex) when (ex is SocketException or ObjectDisposedException) { }
        }
    }

    public async ValueTask DisposeAsync()
    {
        await stop.CancelAsync().ConfigureAwait(false);
        listener.Stop();
        await accepting.ConfigureAwait(false);
        await Task.WhenAll(sessions.Values).ConfigureAwait(false);
        stop.Dispose();
    }
}
