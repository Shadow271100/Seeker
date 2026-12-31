using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text.Json.Nodes;

namespace Seeker.Core;

public sealed class XrayProcess : IConnectionCore, IHttpProxyCore
{
    private MssBridge? bridge;
    public string ExecutablePath=>process.StartInfo.FileName;
    public int MeasuredMss=>bridge?.Measured??0;
    private readonly Process process;
    private readonly WindowsProcessJob job;
    private XrayProcess(Process process, WindowsProcessJob job, int port, int healthPort, int? httpPort, string[]? routingHosts, EngineKind engine)
    { this.process = process; this.job = job; Port = port; HealthPort = healthPort; HttpPort = httpPort; RoutingHosts = routingHosts; Engine = engine; }
    public EngineKind Engine { get; }
    internal IReadOnlyList<string>? RoutingHosts { get; }
    public int Port { get; }
    public int HealthPort { get; }
    public int? HttpPort { get; }
    public IPEndPoint Endpoint => new(IPAddress.Loopback, Port);
    public bool IsRunning => !process.HasExited;
    public (long WorkingSetBytes, TimeSpan CpuTime, long PrivateBytes) ReadResources()
    {
        process.Refresh();
        return (process.WorkingSet64, process.TotalProcessorTime, process.PrivateMemorySize64);
    }

    public static async Task<XrayProcess> StartAsync(string executable, string workingDirectory,
        ImportedServer server, string expectedSha256, CancellationToken cancellationToken = default,
        IReadOnlyCollection<string>? proxyHosts = null, bool enableHttp = false, EngineKind engine = EngineKind.Xray,
        string? physicalInterface = null, TrafficPolicy? policy = null, bool fullProxy = false, bool probeRoute=false)
    {
        var selected=EngineVersions.ForServer(server,new(engine,executable,expectedSha256));
        if (selected.Executable!=executable)
        {
            executable=selected.Executable;
            expectedSha256=selected.Sha256;
            workingDirectory=Path.GetDirectoryName(executable)!;
        }
        if (!CoreIntegrity.Verify(executable, expectedSha256))
            throw new IOException("Xray integrity verification failed.");
        int? probeIndex=probeRoute && !string.IsNullOrWhiteSpace(physicalInterface)?ProbeDns.Index(physicalInterface):null;
        server = await ServerTuning.ForConnectionAsync(server, engine, cancellationToken,probeIndex).ConfigureAwait(false);
        var routingHosts = proxyHosts?.ToArray();
        var reservation = new TcpListener(IPAddress.Loopback, 0);
        reservation.Start();
        int port = ((IPEndPoint)reservation.LocalEndpoint).Port;
        using var healthReservation = new TcpListener(IPAddress.Loopback, 0);
        using var httpReservation = new TcpListener(IPAddress.Loopback, 0);
        if (routingHosts is not null) healthReservation.Start();
        if (enableHttp) httpReservation.Start();
        int healthPort = routingHosts is null ? port : ((IPEndPoint)healthReservation.LocalEndpoint).Port;
        int? httpPort = enableHttp ? ((IPEndPoint)httpReservation.LocalEndpoint).Port : null;
        reservation.Stop();
        healthReservation.Stop();
        httpReservation.Stop();
        // Resolve the upstream before Windows redirects DNS to this same proxy.
        var raw=server.CreateXrayOutbound();
        if(probeIndex is int index && (string?)raw["settings"]?["address"] is {} host && !IPAddress.TryParse(host,out _))
            SystemTunBootstrap.PinResolvedEndpoint(raw,host,await ProbeDns.Resolve(host,index,cancellationToken).ConfigureAwait(false));
        var destination=probeIndex!=null ? raw : !string.IsNullOrWhiteSpace(physicalInterface) && !SystemTunBootstrap.Active
            ? await SystemTunBootstrap.PrepareTunOutboundAsync(raw,cancellationToken).ConfigureAwait(false)
            : await SystemTunBootstrap.PrepareOutboundAsync(raw,cancellationToken).ConfigureAwait(false);
        var mss=await MssBridge.PrepareAsync(server,destination,physicalInterface,cancellationToken).ConfigureAwait(false);
        try
        {
        if (mss!=null) physicalInterface=null;
        var config = new JsonObject
        {
            ["log"] = new JsonObject { ["loglevel"] = "none" },
            ["inbounds"] = new JsonArray(new JsonObject
            {
                ["listen"] = "127.0.0.1", ["port"] = port, ["protocol"] = "socks",
                ["settings"] = new JsonObject { ["udp"] = true }
            }),
            ["outbounds"] = new JsonArray(destination)
        };
        if (httpPort is int http)
            config["inbounds"]!.AsArray().Add(new JsonObject
            {
                ["listen"] = "127.0.0.1", ["port"] = http, ["protocol"] = "http", ["settings"] = new JsonObject()
            });
        if (routingHosts is not null)
        {
            foreach (var inbound in config["inbounds"]!.AsArray())
                inbound!["sniffing"] = new JsonObject
                {
                    ["enabled"] = true, ["routeOnly"] = true,
                    ["destOverride"] = new JsonArray("http", "tls", "quic")
                };
            config["inbounds"]!.AsArray().Add(new JsonObject
            {
                ["tag"] = "health", ["listen"] = "127.0.0.1", ["port"] = healthPort, ["protocol"] = "socks",
                ["settings"] = new JsonObject { ["udp"] = false }
            });
            XrayRoutingConfiguration.Apply(config, routingHosts, "health");
        }
        if (engine != EngineKind.Xray)
            config = EngineConfiguration.Build(engine, config["outbounds"]![0]!.AsObject(), port, healthPort, httpPort,
                routingHosts, physicalInterface);
        else if (!string.IsNullOrWhiteSpace(physicalInterface))
        {
            var outbound = config["outbounds"]![0]!.AsObject();
            var stream = outbound["streamSettings"] ??= new JsonObject();
            var sockopt = stream["sockopt"] ??= new JsonObject();
            sockopt["interface"] = physicalInterface;
        }
        if (server.ExplicitEndpoint && engine==EngineKind.Xray)
            config["log"]!["loglevel"]="warning";
        policy?.ApplyProxy(config, engine, fullProxy);
        var info = new ProcessStartInfo(Path.GetFullPath(executable))
        {
            WorkingDirectory = Path.GetFullPath(workingDirectory),
            UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true
        };
        string[] arguments = engine switch
        {
            EngineKind.Xray => ["run", "-format", "json", "-config", "stdin:"],
            EngineKind.SingBox => ["run", "-c", "stdin"],
            EngineKind.Mihomo => NativeTun.Arguments(EngineKind.Mihomo, false, executable),
            _ => throw new ArgumentOutOfRangeException(nameof(engine))
        };
        foreach (var arg in arguments)
            info.ArgumentList.Add(arg);
        var process = new Process { StartInfo = info };
        var job = new WindowsProcessJob();
        try
        {
            if (!process.Start()) throw new IOException("Unable to start Xray.");
            job.Assign(process);
            mss?.Start(process.Id);
        }
        catch
        {
            job.Dispose();
            try { if (!process.HasExited) process.Kill(); }
            catch (InvalidOperationException) { }
            finally { process.Dispose(); }
            throw;
        }
        var instance = new XrayProcess(process, job, port, healthPort, httpPort, routingHosts, engine) { bridge=mss };
        mss=null;
        _ = instance.DrainAsync(process.StandardOutput);
        _ = instance.DrainAsync(process.StandardError);
        try
        {
            await process.StandardInput.WriteAsync(config.ToJsonString().AsMemory(), cancellationToken).ConfigureAwait(false);
            process.StandardInput.Close();
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(TimeSpan.FromSeconds(8));
            while (!timeout.IsCancellationRequested)
            {
                if (process.HasExited) throw new IOException("Xray exited during startup.");
                try
                {
                    await VerifyEndpointAsync(port, process.Id, timeout.Token).ConfigureAwait(false);
                    if (healthPort != port)
                        await VerifyEndpointAsync(healthPort, process.Id, timeout.Token).ConfigureAwait(false);
                    if (httpPort is int hp)
                        await VerifyEndpointAsync(hp, process.Id, timeout.Token).ConfigureAwait(false);
                    if (process.HasExited) throw new IOException("Xray exited during startup.");
                    return instance;
                }
                catch (SocketException) { await Task.Delay(100, timeout.Token).ConfigureAwait(false); }
            }
            throw new TimeoutException("Xray startup timed out.");
        }
        catch
        {
            await instance.DisposeAsync().ConfigureAwait(false);
            throw;
        }
        }
        finally { mss?.Dispose(); }
    }

    private static async Task VerifyEndpointAsync(int port, int processId, CancellationToken token)
    {
        using var client = new TcpClient(AddressFamily.InterNetwork);
        await client.ConnectAsync(IPAddress.Loopback, port, token).ConfigureAwait(false);
        var peer = (IPEndPoint)client.Client.LocalEndPoint!;
        var endpoint = new IPEndPoint(IPAddress.Loopback, port);
        for (int attempt = 0; attempt < 20; attempt++)
        {
            if (WindowsTcpOwnership.OwnsConnection(processId, endpoint, peer)) return;
            await Task.Delay(25, token).ConfigureAwait(false);
        }
        throw new IOException("Xray endpoint ownership could not be verified.");
    }

    internal volatile string? Failure;
    public static string? FailureLabel(string line)
    {
        bool Contains(string s)=>line.Contains(s,StringComparison.OrdinalIgnoreCase);
        if (Contains("authentication failed") || Contains("invalid user") || Contains("unauthorized")) return "Ошибка авторизации";
        if (Contains("x509:") || Contains("certificate verify failed")) return "Ошибка сертификата TLS";
        if (Contains("no such host") || Contains("failed to resolve")) return "Ошибка DNS движка";
        if (Contains("network is unreachable") || Contains("no route to host")) return "Нет маршрута до узла";
        if (Contains("connection refused")) return "Узел отклонил соединение";
        if (Contains("tls handshake")) return "Ошибка согласования TLS";
        if (Contains("i/o timeout")) return "Тайм-аут обмена данными";
        return null;
    }
    private async Task DrainAsync(StreamReader reader)
    {
        var buffer = new char[2048];
        try
        {
            int length;
            while ((length=await reader.ReadAsync(buffer).ConfigureAwait(false))!=0)
                Failure ??= FailureLabel(new string(buffer,0,length));
        }
        catch (IOException) { }
        catch (ObjectDisposedException) { }
    }

    public async ValueTask DisposeAsync()
    {
        try
        {
            job.Dispose();
            await process.WaitForExitAsync().ConfigureAwait(false);
        }
        catch (InvalidOperationException) { }
        finally { bridge?.Dispose(); job.Dispose(); process.Dispose(); }
    }
}
