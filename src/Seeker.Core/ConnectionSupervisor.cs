using System.Net;

namespace Seeker.Core;

public interface IConnectionCore : IAsyncDisposable
{
    IPEndPoint Endpoint { get; }
    bool IsRunning { get; }
}

public interface IConnectionCoreFactory
{
    Task<IConnectionCore> StartAsync(ImportedServer server, CancellationToken token);
}
public interface IHttpProxyCore
{
    int? HttpPort { get; }
}

public interface IRoutingCoreFactory : IConnectionCoreFactory
{
    bool NeedsRefresh(IConnectionCore core);
}

public sealed class XrayCoreFactory(string executable, string directory, string sha256,
    RoutingRules? routing = null, bool enableHttp = false) : IRoutingCoreFactory
{
    public async Task<IConnectionCore> StartAsync(ImportedServer server, CancellationToken token) =>
        await XrayProcess.StartAsync(executable, directory, server, sha256, token,
            routing?.GetProxyHosts(DateTimeOffset.UtcNow), enableHttp, policy: routing?.Policy, fullProxy: routing?.FullProxy == true).ConfigureAwait(false);

    public bool NeedsRefresh(IConnectionCore core) => routing is not null && core is XrayProcess xray &&
        (xray.RoutingHosts is null || !xray.RoutingHosts.SequenceEqual(routing.GetProxyHosts(DateTimeOffset.UtcNow)));
}

// Owns only the cores it starts. The old core is closed only after the replacement passes its health check.
public sealed class ConnectionSupervisor : IAsyncDisposable
{
    private readonly IConnectionCoreFactory factory;
    private readonly Func<IConnectionCore, CancellationToken, Task<bool>> healthCheckForMonitor;
    private readonly TcpSwitchRelay relay;
    private readonly TcpSwitchRelay? httpRelay;
    private readonly SemaphoreSlim gate = new(1, 1);
    private IConnectionCore current;
    private volatile ProxyTraffic traffic=new();
    public ProxyTraffic Traffic=>traffic;
    private static ProxyTraffic? HttpActivity(IConnectionCore core,ProxyTraffic traffic)=>
        core is XrayProcess {RoutingHosts:not null}?null:traffic;
    private string currentId;
    private int disposed;

    private ConnectionSupervisor(IConnectionCoreFactory factory, IConnectionCore core, string id,
        Func<IConnectionCore, CancellationToken, Task<bool>> healthCheck, SocksFailureRouter? failureRouter)
    {
        this.factory = factory;
        healthCheckForMonitor = healthCheck;
        current = core;
        currentId = id;
        var tune = ConnectionOptimizer.UseRelay(id, CurrentEngine);
        relay = new TcpSwitchRelay(core.Endpoint, failureRouter, tune);
        if (core is IHttpProxyCore { HttpPort: int httpPort })
            httpRelay = new TcpSwitchRelay(new IPEndPoint(IPAddress.Loopback, httpPort), tuned: tune,trackHttpHosts:true,httpTraffic:HttpActivity(core,traffic));

    }

    public int Port => relay.Port;
    public string[] ActiveHosts => httpRelay?.ActiveHosts ?? [];
    public int? HttpPort => httpRelay?.Port;
    public int ProbePort => current is XrayProcess xray ? xray.HealthPort : current.Endpoint.Port;
    public string CurrentId => Volatile.Read(ref currentId);
    public IPEndPoint CurrentEndpoint => current.Endpoint;
    public EngineKind? CurrentEngine => current is XrayProcess process ? process.Engine : null;
    public bool IsRunning => current.IsRunning;
    public bool NeedsRoutingRefresh => factory is IRoutingCoreFactory routing && routing.NeedsRefresh(current);

    public async Task<bool> ResponsiveAsync(CancellationToken token)
    {
        var activity=traffic;
        for(int i=0;i<2;i++)
        {
            if(!IsRunning)return false;
            if(activity.HasReplies)return true;
            using var check=CancellationTokenSource.CreateLinkedTokenSource(token);
            check.CancelAfter(900);
            try
            {
                if(await CheckHealthAsync(check.Token).ConfigureAwait(false))
                {
                    activity.Checked(Environment.TickCount64);
                    return true;
                }
            }
            catch(OperationCanceledException) when(!token.IsCancellationRequested){}
        }
        token.ThrowIfCancellationRequested();
        return IsRunning && activity.HasReplies;
    }

    public async Task<bool> CheckHealthAsync(CancellationToken token)
    {
        await gate.WaitAsync(token).ConfigureAwait(false);
        try
        {
            if (!current.IsRunning) return false;
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(TimeSpan.FromSeconds(10));
            try { return await healthCheckForMonitor(current, timeout.Token).ConfigureAwait(false); }
            catch (Exception ex) when (ex is IOException or HttpRequestException or TimeoutException ||
                (ex is OperationCanceledException && !token.IsCancellationRequested)) { return false; }
        }
        finally { gate.Release(); }
    }

    public static async Task<ConnectionSupervisor> StartAsync(IConnectionCoreFactory factory,
        ImportedServer server, Func<IConnectionCore, CancellationToken, Task<bool>> healthCheck,
        CancellationToken token = default, SocksFailureRouter? failureRouter = null)
    {
        var core = await factory.StartAsync(server, token).ConfigureAwait(false);
        try
        {
            if (!await healthCheck(core, token).ConfigureAwait(false))
                throw new IOException("Initial core health check failed.");
            return new ConnectionSupervisor(factory, core, server.Id, healthCheck, failureRouter);
        }
        catch
        {
            await core.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    private IConnectionCore Adopt(ImportedServer server,IConnectionCore candidate)
    {
        var tune = ConnectionOptimizer.UseRelay(server.Id, (candidate as XrayProcess)?.Engine);
        var next=new ProxyTraffic();
        relay.Switch(candidate.Endpoint, tune);
        if (httpRelay is not null && candidate is IHttpProxyCore { HttpPort: int httpPort })
            httpRelay.Switch(new IPEndPoint(IPAddress.Loopback, httpPort), tune,HttpActivity(candidate,next));
        var previous = current;
        current = candidate;
        traffic=next;
        Volatile.Write(ref currentId, server.Id);
        return previous;
    }

    // Start the actual replacement cores once. Prefer the highest ranked
    // ready candidate, giving better-ranked peers a short chance to finish.
    public async Task<ImportedServer?> RecoverAsync(IReadOnlyList<ImportedServer> order,CancellationToken token)
    {
        await gate.WaitAsync(token).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed)!=0,this);
            var failed=CurrentId;
            var groups=order.Where(s=>s.Id!=failed).Chunk(3)
                .Concat(order.Where(s=>s.Id==failed).Take(1).Chunk(1));
            foreach(var group in groups)
            {
                token.ThrowIfCancellationRequested();
                using var batch=CancellationTokenSource.CreateLinkedTokenSource(token);
                batch.CancelAfter(3000);
                async Task<IConnectionCore?> TryStart(ImportedServer server)
                {
                    IConnectionCore? core=null;
                    try
                    {
                        core=await factory.StartAsync(server,batch.Token).ConfigureAwait(false);
                        if(httpRelay!=null && core is not IHttpProxyCore {HttpPort:not null})return null;
                        if(!await healthCheckForMonitor(core,batch.Token).ConfigureAwait(false))return null;
                        batch.Token.ThrowIfCancellationRequested();
                        var ready=core;
                        core=null;
                        return ready;
                    }
                    catch(Exception ex) when(ex is IOException or HttpRequestException or TimeoutException or
                        System.Net.Sockets.SocketException or OperationCanceledException or FormatException or System.ComponentModel.Win32Exception)
                    { return null; }
                    finally { if(core!=null)await core.DisposeAsync().ConfigureAwait(false); }
                }
                var tasks=group.Select(TryStart).ToArray();
                var waiting=tasks.ToList();
                IConnectionCore? winner=null;
                try
                {
                    while(waiting.Count>0)
                    {
                        var done=await Task.WhenAny(waiting).ConfigureAwait(false);
                        waiting.Remove(done);
                        if(await done.ConfigureAwait(false)==null)continue;
                        var higher=tasks.TakeWhile(t=>t!=done).Where(t=>!t.IsCompleted).ToArray();
                        if(higher.Length>0)
                            await Task.WhenAny(Task.WhenAll(higher),Task.Delay(250,token)).ConfigureAwait(false);
                        break;
                    }
                    token.ThrowIfCancellationRequested();
                    for(int i=0;i<tasks.Length;i++)
                    {
                        if(!tasks[i].IsCompletedSuccessfully || tasks[i].Result is not {IsRunning:true} ready)continue;
                        var previous=Adopt(group[i],ready);
                        winner=ready;
                        batch.Cancel();
                        await previous.DisposeAsync().ConfigureAwait(false);
                        return group[i];
                    }
                }
                finally
                {
                    batch.Cancel();
                    async Task Release(Task<IConnectionCore?> task)
                    {
                        var core=await task.ConfigureAwait(false);
                        if(core!=null && core!=winner)await core.DisposeAsync().ConfigureAwait(false);
                    }
                    await Task.WhenAll(tasks.Select(Release)).ConfigureAwait(false);
                }
            }
            return null;
        }
        finally {gate.Release();}
    }

    public async Task<bool> SwitchAsync(ImportedServer server,
        Func<IConnectionCore, CancellationToken, Task<bool>> healthCheck, CancellationToken token = default,
        bool forceRestart = false)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);
        await gate.WaitAsync(token).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);
            if (server.Id == currentId && current.IsRunning && !forceRestart) return true;
            var candidate = await factory.StartAsync(server, token).ConfigureAwait(false);
            bool adopted = false;
            try
            {
                if (!await healthCheck(candidate, token).ConfigureAwait(false)) return false;
                if (httpRelay is not null && candidate is not IHttpProxyCore { HttpPort: not null })
                    throw new IOException("Replacement core has no HTTP endpoint.");
                token.ThrowIfCancellationRequested();
                var previous=Adopt(server,candidate);
                adopted = true;
                await previous.DisposeAsync().ConfigureAwait(false);
                return true;
            }
            finally
            {
                if (!adopted) await candidate.DisposeAsync().ConfigureAwait(false);
            }
        }
        finally { gate.Release(); }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref disposed, 1) != 0) return;

        await gate.WaitAsync().ConfigureAwait(false);
        try
        {
            var tcpStop=relay.DisposeAsync().AsTask();
            var httpStop=httpRelay?.DisposeAsync().AsTask() ?? Task.CompletedTask;
            await Task.WhenAll(tcpStop,httpStop).ConfigureAwait(false);
            await current.DisposeAsync().ConfigureAwait(false);
        }
        finally { gate.Release(); }
    }
}
