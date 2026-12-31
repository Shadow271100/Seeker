using System.Net;
using Seeker.Core;

sealed class FakeCore(int port) : IConnectionCore
{
    public bool IsRunning { get; set; } = true;
    public bool Disposed { get; private set; }
    public IPEndPoint Endpoint => new(IPAddress.Loopback, port);
    public ValueTask DisposeAsync()
    {
        Disposed = true;
        return ValueTask.CompletedTask;
    }
}

sealed class FakeCoreFactory : IConnectionCoreFactory
{
    public List<FakeCore> Cores { get; } = new();
    public Task<IConnectionCore> StartAsync(ImportedServer server, CancellationToken token)
    {
        var core = new FakeCore(40000 + Cores.Count);
        Cores.Add(core);
        return Task.FromResult<IConnectionCore>(core);
    }
}

sealed class FakeRoutingFactory : IRoutingCoreFactory
{
    public readonly FakeCoreFactory Inner = new();
    public volatile bool Refresh;
    public Task<IConnectionCore> StartAsync(ImportedServer server, CancellationToken token)
    {
        Refresh = false;
        return Inner.StartAsync(server, token);
    }
    public bool NeedsRefresh(IConnectionCore core) => Refresh;
}

sealed class FailingProfileProbe : IProfileProbe
{
    public bool Failed { get; set; }
    public Task<LatencySample> LatencyAsync(ImportedServer server, CancellationToken token) =>
        Task.FromResult(new LatencySample(Failed ? null : 10, 3, Failed ? 0 : 3, 0));
    public Task<ServerMeasurement> FullAsync(ImportedServer server, LatencySample latency, CancellationToken token) =>
        Task.FromResult(new ServerMeasurement(server.Id, DateTimeOffset.UtcNow, !Failed, 10, 1, 100, 1, 0, !Failed));
}
