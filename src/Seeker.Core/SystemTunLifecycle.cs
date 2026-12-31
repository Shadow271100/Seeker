using System.Text.Json.Nodes;
using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace Seeker.Core;

public sealed partial class SystemTunSession
{
    private static readonly object healthLogLock=new();
    private static void HealthEvent(string stage)
    {
        if(!OperatingSystem.IsWindows())return;
        try
        {
            lock(healthLogLock)
            {
                using var key=PortableRegistry.CurrentUser.CreateSubKey(@"Software\Seeker\Desktop");
                var history=key.GetValue("TunHealth") as string[]??[];
                key.SetValue("TunHealth",history.TakeLast(63).Append($"{DateTimeOffset.Now:O} {stage}").ToArray(),
                    Microsoft.Win32.RegistryValueKind.MultiString);
            }
        }
        catch(Exception ex) when(ex is IOException or UnauthorizedAccessException or System.Security.SecurityException){}
    }
    internal static JsonObject LocalProxy(int port)=>new()
    {
        ["tag"]="proxy",["protocol"]="socks",
        ["settings"]=new JsonObject{["address"]="127.0.0.1",["port"]=port}
    };

    private ApplicationRelay? applications;
    private MssBridge? bridge;
    public static async Task<SystemTunSession> StartAsync(bool approved, SystemTunSettings settings, EngineDefinition definition,
         ImportedServer server, IEnumerable<string>? proxyHosts, string helperDirectory, IReadOnlyDictionary<string,string> helperHashes,
        CancellationToken token = default, EngineDefinition? frontend=null,int? upstreamPort=null,LearnedRoutes? learned=null)
    {
        if (!approved || !IsAdministrator()) throw new UnauthorizedAccessException("Explicit approval and administrator rights required.");
        if (settings.AllowProxyTcpFallback)
            throw new SystemTunException("Прямой обход при отказе прокси недоступен в системном TUN. Отключите его в расширенных настройках TUN.");
        definition=EngineVersions.ForServer(server,definition);
        var transport=definition;
        bool bridged=frontend is not null;
        if(bridged)
        {
            if(upstreamPort is not (>0 and <=65535))throw new ArgumentException();
            definition=frontend!;
        }
        var engine = definition.Kind;
        settings=settings with { DirectApplications=settings.DirectApplications.Append(Path.GetFullPath(transport.Executable)).Append(Path.GetFullPath(definition.Executable))
            .Distinct(StringComparer.OrdinalIgnoreCase).ToArray() };
        if (!server.ExplicitEndpoint && ServerTuning.Get(server.Id) is { Tun: {} choice } profile && profile.Engine==transport.Kind)
            settings=choice.Apply(settings,transport.Kind);
        string executable = Path.GetFullPath(definition.Executable);
        if (!CoreIntegrity.Verify(executable, definition.Sha256)) throw new SystemTunException($"Не совпадает хеш движка {engine}.");
        const string wintunHash = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce";
        if (engine == EngineKind.Xray && !CoreIntegrity.Verify(Path.Combine(Path.GetDirectoryName(executable)!, "wintun.dll"), wintunHash))
            throw new SystemTunException("Рядом с Xray отсутствует доверенная библиотека wintun.dll.");
        var physical = NetworkInterface.GetAllNetworkInterfaces().Where(n =>
            Guid.TryParse(n.Id, out var id) && id == settings.OutboundAdapterId &&
            n.Name.Equals(settings.OutboundInterface, StringComparison.OrdinalIgnoreCase) &&
            n.OperationalStatus == OperationalStatus.Up &&
            n.NetworkInterfaceType is NetworkInterfaceType.Ethernet or NetworkInterfaceType.GigabitEthernet or NetworkInterfaceType.Wireless80211)
            .ToArray();
        if (physical.Length != 1) throw new SystemTunException("Выбранный сетевой интерфейс недоступен. Выберите его заново в «Режим TUN…».");
        var id = Guid.NewGuid();
        var options = new TunCandidateOptions("Seeker-" + id.ToString("N"), id, settings.OutboundInterface,
            [settings.DnsAddress], true, settings.Ipv6);
        HealthEvent($"preflight ipv6={settings.Ipv6} defaultDirect={settings.DefaultDirect} bridge={bridged}");
        var before = await WindowsNetworkState.CaptureAsync(token).ConfigureAwait(false);
        var tunnelIds = NetworkInterface.GetAllNetworkInterfaces().Where(n =>
            n.OperationalStatus == OperationalStatus.Up && (n.NetworkInterfaceType is NetworkInterfaceType.Tunnel or NetworkInterfaceType.Ppp ||
                n.Description.Contains("Wintun", StringComparison.OrdinalIgnoreCase) ||
                n.Description.Contains("WireGuard", StringComparison.OrdinalIgnoreCase)))
            .Select(n => Guid.TryParse(n.Id, out var g) ? g : Guid.Empty).Where(g => g != Guid.Empty).ToHashSet();
        var tunnelIndices = before.Interfaces.Where(i => Guid.TryParse(i.AdapterId, out var g) && tunnelIds.Contains(g))
            .Select(i => i.Index).ToHashSet();
        if (TunPreflight.HasConflictingRoutes(before, settings.OutboundInterface, tunnelIndices))
            throw new SystemTunException("Другой VPN использует системные маршруты. Отключите его перед запуском TUN Seeker. Seeker не отключает другие VPN автоматически.");
        var preflight = TunPreflight.Evaluate(before, options);
        if (preflight.Blockers.Count != 0 || !before.Interfaces.Any(i => Guid.TryParse(i.AdapterId, out var g) &&
            g == settings.OutboundAdapterId && i.Alias.Equals(settings.OutboundInterface, StringComparison.OrdinalIgnoreCase)))
            throw new SystemTunException("Проверка сетевого интерфейса не пройдена: " +
                string.Join(", ", preflight.Blockers.Select(SystemTunException.ExplainBlocker)));
        using var reservation = new TcpListener(IPAddress.Loopback, 0); reservation.Start();
        int port = ((IPEndPoint)reservation.LocalEndpoint).Port;
        if(!bridged) server = await ServerTuning.ForConnectionAsync(server, engine, token).ConfigureAwait(false);
        var outbound = bridged ? LocalProxy(upstreamPort!.Value) : await SystemTunBootstrap.PrepareTunOutboundAsync(server.CreateXrayOutbound(), token).ConfigureAwait(false);
        ApplicationRelay? relay=null;
        var mss=bridged?null:await MssBridge.PrepareAsync(server,outbound,settings.OutboundInterface,token).ConfigureAwait(false);
        try
        {
        var config = NativeTun.Build(engine,settings,id,outbound,port,proxyHosts,NativeTun.GeoDirectory(executable));
        using var apiPort=new TcpListener(IPAddress.Loopback,0);
        int configuredRevision=learned?.Revision??0;
        LiveRouting? live=null;
        if(engine==EngineKind.Xray)
        {
            apiPort.Start();
            live=new LiveRouting(executable,definition.Sha256,((IPEndPoint)apiPort.LocalEndpoint).Port);
            if(learned!=null)
            {
                config["log"]!["access"]="";
                learned.BeginObservation();
                var saved=learned.Snapshot(false).Where(r=>r.Web).Select(r=>(r.Host,r.Proxy));
                learned.ConfigureLinks(settings,proxyHosts?.ToArray());
                var routing=PrepareRoutes(settings,proxyHosts?.ToArray(),saved,learned);
                learned.InsertPrograms(routing,settings);
                config["routing"]=routing;
            }
            live.Configure(config);
            if(learned==null && !(settings.DefaultDirect??(proxyHosts!=null||settings.OnlyApps)))
                config["routing"]!["rules"]!.AsArray().Add(DefaultProxy());
            config["routing"]!["rules"]!.AsArray()[^1]!["ruleTag"]="seeker-base";
            relay=new ApplicationRelay(!(settings.DefaultDirect??(proxyHosts!=null||settings.OnlyApps)),port,
                physical[0].GetIPProperties().GetIPv4Properties().Index);
            relay.Book=learned;relay.Owners.Book=learned;relay.Restore();
            relay.Configure(config);
        }
        if (!await XrayTunCandidate.ValidateAsync(executable, definition.Sha256, config, token, engine).ConfigureAwait(false))
            throw new SystemTunException($"{engine} отклонил конфигурацию TUN.");
        if (!VerifyHelper(helperDirectory, helperHashes))
            throw new SystemTunException("Файлы восстановления TUN отсутствуют или изменены. Пересоберите Seeker.");
        using var parent = Process.GetCurrentProcess();
        Directory.CreateDirectory(PortableRegistry.TempDirectory);
        string manifest = Path.Combine(PortableRegistry.TempDirectory, "Seeker-tun-" + id.ToString("N") + ".bin");
        var ownership = engine == EngineKind.Xray
            ? new SystemTunManifest(1,id,parent.Id,parent.StartTime.ToUniversalTime().Ticks,settings.Ipv6)
            : new SystemTunManifest(2,Guid.Empty,parent.Id,parent.StartTime.ToUniversalTime().Ticks,settings.Ipv6,id);
        SystemTunRecovery.Create(manifest, ownership);
        Process? guard = null, core = null;
        WindowsProcessJob? job = null;
        var stage = TunStartupStage.Adapter;
        TunStartupStage? logged=null;
        bool checkingReadiness = false;
        try
        {
            var g = new ProcessStartInfo(Path.Combine(helperDirectory, HelperFiles[0]))
            { UseShellExecute=false, CreateNoWindow=true, RedirectStandardInput=true, RedirectStandardOutput=true, RedirectStandardError=true };
            g.ArgumentList.Add("--system-tun-watch"); g.ArgumentList.Add(manifest);
            var runtime = new DirectoryInfo(System.Runtime.InteropServices.RuntimeEnvironment.GetRuntimeDirectory());
            if (runtime.Parent?.Name == "Microsoft.NETCore.App" && runtime.Parent.Parent?.Name == "shared" &&
                runtime.Parent.Parent.Parent is { } root) g.Environment["DOTNET_ROOT"] = root.FullName;
            guard = Process.Start(g) ?? throw new SystemTunException("Не удалось запустить помощник восстановления TUN.");
            _ = guard.StandardError.ReadToEndAsync();
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(TimeSpan.FromSeconds(15));
            if (await guard.StandardOutput.ReadLineAsync(timeout.Token).ConfigureAwait(false) != "Ready")
                throw new SystemTunException("Помощник восстановления TUN не запустился. Проверьте сборку и среду .NET.");
            var info = new ProcessStartInfo(executable)
            { UseShellExecute=false, CreateNoWindow=true, WorkingDirectory=Path.GetDirectoryName(executable)!,
                RedirectStandardInput=true, RedirectStandardOutput=true, RedirectStandardError=true };
            foreach (var arg in NativeTun.Arguments(engine,false,executable)) info.ArgumentList.Add(arg);
            core = new Process { StartInfo=info }; job = new WindowsProcessJob();
            if (!core.Start()) throw new IOException("TUN core did not start.");
            job.Assign(core);
            mss?.Start(core.Id);
            var recent = settings.TraceRoutes ? new System.Collections.Concurrent.ConcurrentQueue<string>() : null;
            if(relay!=null){relay.Trace=recent;relay.Start(core.Id);}
            var pendingChecks=new RouteFailures{Detection=learned?.Detection};
            if(relay!=null)relay.Owners.Checks=pendingChecks;
            if(learned!=null)
            {
                pendingChecks.OnTarget=learned.ObserveEndpoint;
                pendingChecks.OnFailure=learned.ObserveFailure;
            }
            var domains=new DomainWindow{Owners=relay?.Owners,Errors=live!=null?pendingChecks:null};
            var output = ReadDiagnosticAsync(core.StandardOutput, recent,domains);
            var errors = ReadDiagnosticAsync(core.StandardError, recent,domains);
            reservation.Stop(); apiPort.Stop();
            SystemTunBootstrap.SetActive(true);
            await core.StandardInput.WriteAsync(config.ToJsonString().AsMemory(), token).ConfigureAwait(false);
            core.StandardInput.Close();
            using var start = CancellationTokenSource.CreateLinkedTokenSource(token);
            start.CancelAfter(TimeSpan.FromSeconds(45));
            checkingReadiness = true;
            while (true)
            {
                start.Token.ThrowIfCancellationRequested();
                if (core.HasExited)
                    throw new SystemTunException(SystemTunException.ExplainCoreExit(core.ExitCode,
                        (await errors.ConfigureAwait(false)) + (await output.ConfigureAwait(false))));
                if (guard.HasExited) throw new SystemTunException("Процесс восстановления TUN завершился при запуске.");
                var state = await WindowsNetworkState.CaptureAsync(start.Token).ConfigureAwait(false);
                if (ownership.AdapterId == Guid.Empty)
                {
                    if (NativeTun.Discover(ownership.Alias,before,state) is not Guid actual)
                    { await Task.Delay(250,start.Token).ConfigureAwait(false); continue; }
                    ownership = ownership with { AdapterId = actual };
                    string replacement = manifest + ".confirmed";
                    SystemTunRecovery.Create(replacement,ownership);
                    try { File.Move(replacement,manifest,true); }
                    finally { if (File.Exists(replacement)) File.Delete(replacement); }
                    id = actual;
                }
                stage = TunStartupReadiness.Evaluate(state, id, settings.Ipv6);
                if (stage == TunStartupStage.Proxy)
                {
                    stage = await HealthAsync(core, port, start.Token).ConfigureAwait(false);
                    if(logged!=stage){HealthEvent($"proxy {stage}");logged=stage;}
                    if (stage == TunStartupStage.Ready)
                    {
                        string helper = Path.Combine(helperDirectory, HelperFiles[0]);
                        for (int attempt = 0; attempt < 2; attempt++)
                        {
                            stage = await TrafficHealthAsync(helper, helperHashes, id, settings.DnsAddress, start.Token).ConfigureAwait(false);
                            HealthEvent($"startup traffic {stage}");
                            if (stage == TunStartupStage.Ready) break;
                            if (attempt == 0) await Task.Delay(1000, start.Token).ConfigureAwait(false);
                        }
                        if (stage != TunStartupStage.Ready)
                            throw new SystemTunException("TUN не подключён. " + SystemTunException.ExplainStartup(stage));
                        break;
                    }
                }
                await Task.Delay(250, start.Token).ConfigureAwait(false);
            }
            var session = new SystemTunSession(core, job, guard, port, manifest,
                Path.Combine(helperDirectory, HelperFiles[0]), id, settings.DnsAddress, helperHashes);
            session.bridge=mss;
            mss=null;
            session.recentRoutes = recent;
            session.domains=domains;
            if(live!=null)
            {
                session.transportPath=Path.GetFullPath(transport.Executable);session.live=live;session.applied=settings;session.manualProxy=proxyHosts?.ToArray();
                session.failures=pendingChecks;
                var index=physical[0].GetIPProperties().GetIPv4Properties().Index;
                session.applications=relay;
                session.book=learned;
                if(learned!=null)
                {
                    session.automatic=learned.Snapshot(false).Where(r=>r.Web && !Fixed(r.Host,settings,session.manualProxy))
                        .ToDictionary(r=>r.Host,r=>new Choice(r.Proxy,Environment.TickCount64-110000));
                    session.revision=configuredRevision;
                }
                session.watcher=Task.Run(()=>Task.WhenAll(session.WatchRoutes(index,session.stop.Token),session.ExploreSites(index,session.stop.Token)));
            }
            session.applications=relay;relay=null;
            session.monitor = session.MonitorAsync();
            return session;
        }
        catch (Exception ex)
        {
            HealthEvent($"startup failed {stage} {ex.GetType().Name}");
            job?.Dispose();
            SystemTunBootstrap.SetActive(false);
            if (core is not null)
            {
                try { if (!core.HasExited) core.Kill(); await core.WaitForExitAsync(); } catch (InvalidOperationException) { }
                core.Dispose();
            }
            if (guard is not null)
            {
                try { await RecoverGuardAsync(guard).ConfigureAwait(false); }
                catch { await RecoverLocallyAsync(guard, manifest).ConfigureAwait(false); }
                finally { guard.Dispose(); }
            }
            else await SystemTunRecovery.RecoverAsync(manifest, ownerHasExited: false).ConfigureAwait(false);
            if (ex is OperationCanceledException && !token.IsCancellationRequested)
                throw new SystemTunException(checkingReadiness
                    ? "TUN не подтвердил готовность за 45 секунд. " + SystemTunException.ExplainStartup(stage)
                    : "Помощник восстановления TUN не ответил вовремя.", ex);
            throw;
        }
        }
        finally { mss?.Dispose();if(relay!=null)await relay.DisposeAsync(); }
    }

    private System.Collections.Concurrent.ConcurrentQueue<string>? recentRoutes;
    public string[] RecentRoutes => recentRoutes?.ToArray() ?? [];

    private static bool RecordNativeRoute(string line, System.Collections.Concurrent.ConcurrentQueue<string> recent)
    {
        string? route = null, destination = null;
        // Parse just the destination and selected outbound. Never retain the raw line.
        if (line.Contains("outbound/",StringComparison.Ordinal))
        {
            int idx = line.LastIndexOf(" to ", StringComparison.Ordinal);
            if (idx >= 0)
            {
                destination = line[(idx+4)..].Split(' ')[0];
                route = line.Contains("[proxy]") ? "proxy" : line.Contains("[direct]") ? "direct" : null;
            }
        }
        else if (line.Contains("[TCP]") || line.Contains("[UDP]"))
        {
            int idx=line.IndexOf(" --> ",StringComparison.Ordinal);
            if(idx>=0)
            {
                destination=line[(idx+5)..].Split(' ')[0];
                route=line.Contains("using proxy") ? "proxy" : line.Contains("using DIRECT") ? "direct" :
                    line.Contains("using REJECT") ? "block" : null;
            }
        }
        if(route==null || destination==null || destination.Length>300 || destination.Any(char.IsControl) ||
            !System.Net.IPEndPoint.TryParse(destination,out _) && (!Uri.TryCreate("tcp://"+destination,UriKind.Absolute,out var uri) ||
                uri.UserInfo.Length!=0 || uri.Port<1 || uri.AbsolutePath.Length>1 || uri.Query.Length!=0 || uri.Fragment.Length!=0)) return false;
        recent.Enqueue($"{DateTime.Now:HH:mm:ss}   {destination}   {route}");
        while(recent.Count>80) recent.TryDequeue(out _);
        return true;
    }

    private DomainWindow? domains;
    public string[] RecentDomains=>domains?.Names() ?? [];
    public record DomainEvent(string Host,long At,string? App=null,bool Failed=false);
    public DomainEvent[] RecentEvents=>domains?.Events() ?? [];
    internal sealed class DomainWindow
    {
        private readonly Dictionary<string,long> seen=new(StringComparer.OrdinalIgnoreCase);
        private readonly Queue<DomainEvent> history=new();
        public DomainEvent[] Events()
        {
            lock(seen) return history.Where(x=>Environment.TickCount64-x.At<300000).ToArray();
        }
        public string[] Names()
        {
            lock(seen) return seen.Where(p=>Environment.TickCount64-p.Value<300000)
                .OrderByDescending(p=>p.Value).Select(p=>p.Key).ToArray();
        }
        internal FlowOwner? Owners;
        internal volatile RouteFailures? Errors;
        public void Observe(string line)
        {
            Owners?.Observe(line);
            Errors?.Observe(line);
            const string sniff="sniffed domain: ";
            int i=line.IndexOf(sniff,StringComparison.Ordinal);
            string host;
            if(i>=0) host=line[(i+sniff.Length)..].Trim();
            else if(line.Contains(" accepted tcp:") || line.Contains(" accepted udp:"))
            {
                var target=line[(line.IndexOf(" accepted ",StringComparison.Ordinal)+14)..].Split(' ',2)[0];
                if(!Uri.TryCreate("tcp://"+target,UriKind.Absolute,out var uri))return;
                host=uri.Host;
            }
            else
            {
                string marker=line.Contains("outbound/")?" to ":" --> ";
                i=line.LastIndexOf(marker,StringComparison.Ordinal);
                if(i<0)return;
                var target=line[(i+marker.Length)..].Split(' ',2)[0];
                if(!Uri.TryCreate("tcp://"+target,UriKind.Absolute,out var u) || u.HostNameType!=UriHostNameType.Dns)return;
                host=u.Host;
            }
            if(host.Length>253 || !host.Contains('.') || Uri.CheckHostName(host)!=UriHostNameType.Dns)return;
            lock(seen)
            {
                long now=Environment.TickCount64;
                host=host.ToLowerInvariant();
                string? app=null;
                int end=line.IndexOf(") --> ",StringComparison.Ordinal);
                if(end>0 && line.LastIndexOf('(',end) is int start && start>=0 && end-start<128)
                {
                    var name=line[(start+1)..end];
                    if(name.EndsWith(".exe",StringComparison.OrdinalIgnoreCase))app=Path.GetFileName(name).ToLowerInvariant();
                }
                bool failed=line.Contains("dial failed",StringComparison.OrdinalIgnoreCase) ||
                    line.Contains("error:",StringComparison.OrdinalIgnoreCase) || line.Contains("-> block]");
                if(failed || !seen.TryGetValue(host,out var last) || now-last>=250)
                {
                    history.Enqueue(new(host,now,app,failed));
                    while(history.Count>4096 || now-history.Peek().At>=300000)history.Dequeue();
                }
                seen[host]=now;
                foreach(var key in seen.Where(p=>now-p.Value>=300000).Select(p=>p.Key).ToArray())seen.Remove(key);
                if(seen.Count>512) seen.Remove(seen.MinBy(p=>p.Value).Key);
            }
        }
    }

    private static async Task<string> ReadDiagnosticAsync(StreamReader reader,
        System.Collections.Concurrent.ConcurrentQueue<string>? recent,DomainWindow names)
    {
        var result = new System.Text.StringBuilder();
        while (await reader.ReadLineAsync().ConfigureAwait(false) is { } line)
        {
            names.Observe(line);
            if (recent != null && RecordNativeRoute(line, recent)) continue;
            int accepted = line.IndexOf(" accepted ", StringComparison.Ordinal);
            if (accepted >= 0)
            {
                if (recent == null) continue;
                string? tag = new[] { "proxy", "direct", "block" }.FirstOrDefault(t =>
                    line.Contains("-> " + t + "]") || line.Contains(">> " + t + "]"));
                string target = line[(accepted+10)..].Split(' ', 2)[0];
                if (tag == null || !line.Contains("[tun ") || target.Length > 300 ||
                    !(target.StartsWith("tcp:") || target.StartsWith("udp:")) || target.Any(char.IsControl)) continue;
                recent.Enqueue($"{DateTime.Now:HH:mm:ss}   {target}   {tag}");
                while (recent.Count > 80) recent.TryDequeue(out _);
            }
            else if (!line.Contains("[Info]") && !line.Contains("level=info") && !line.Contains("INFO") && result.Length < 8192) result.Append(line, 0, Math.Min(line.Length, 8192 - result.Length));
        }
        return result.ToString();
    }

    private static async Task<TunStartupStage> HealthAsync(Process core, int port, CancellationToken token)
    {
        try
        {
            if (core.HasExited) return TunStartupStage.Listener;
            // The ownership table below is AF_INET. The default TcpClient can
            // return IPv4-mapped IPv6 endpoints, which that table cannot match.
            using var socket = new TcpClient(AddressFamily.InterNetwork);
            await socket.ConnectAsync(IPAddress.Loopback, port, token).ConfigureAwait(false);
            var peer = (IPEndPoint)socket.Client.LocalEndPoint!;
            var endpoint = new IPEndPoint(IPAddress.Loopback, port);
            bool owned = false;
            for (int attempt = 0; attempt < 20; attempt++)
            {
                if (WindowsTcpOwnership.OwnsConnection(core.Id, endpoint, peer)) { owned = true; break; }
                await Task.Delay(25, token).ConfigureAwait(false);
            }
            if (!owned) return TunStartupStage.Ownership;
            async Task<bool> Probe(Uri uri,CancellationToken ct)=>
                (await SocksTlsProbe.MeasureAsync(endpoint,uri,1,ct).ConfigureAwait(false)).Successes>0;
            bool ok=await ProxyTraffic.CheckTargetsAsync(ct=>Probe(NetworkMeasurements.DefaultPing,ct),
                ct=>Probe(DirectBaselineProbe.LocalTarget,ct),token).ConfigureAwait(false);
            return ok?TunStartupStage.Ready:TunStartupStage.Proxy;
        }
        catch (SocketException) { return TunStartupStage.Listener; }
        catch (IOException) { return TunStartupStage.Ownership; }
    }

    private static async Task<TunStartupStage> TrafficHealthAsync(string helper, IReadOnlyDictionary<string, string> hashes,
        Guid id, string dns, CancellationToken token)
    {
        if (!VerifyHelper(Path.GetDirectoryName(helper)!, hashes))
            return TunStartupStage.TrafficHelper;
        var info = new ProcessStartInfo(helper) { UseShellExecute = false, CreateNoWindow = true };
        foreach (var arg in new[] { "--system-tun-traffic-check", id.ToString("D"), dns }) info.ArgumentList.Add(arg);
        var runtime = new DirectoryInfo(System.Runtime.InteropServices.RuntimeEnvironment.GetRuntimeDirectory());
        if (runtime.Parent?.Name == "Microsoft.NETCore.App" && runtime.Parent.Parent?.Name == "shared" &&
            runtime.Parent.Parent.Parent is { } root) info.Environment["DOTNET_ROOT"] = root.FullName;
        Process? started;
        try { started = Process.Start(info); }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or IOException or UnauthorizedAccessException)
        { return TunStartupStage.TrafficHelper; }
        if (started is null) return TunStartupStage.TrafficHelper;
        using var probe = started;
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
        timeout.CancelAfter(TimeSpan.FromSeconds(18));
        try { await probe.WaitForExitAsync(timeout.Token).ConfigureAwait(false); }
        catch (OperationCanceledException) when (!token.IsCancellationRequested) { return TunStartupStage.TrafficHttps; }
        finally
        {
            try { if (!probe.HasExited) { probe.Kill(); await probe.WaitForExitAsync().ConfigureAwait(false); } }
            catch (InvalidOperationException) { }
        }
        return Enum.IsDefined(typeof(TunTrafficResult), probe.ExitCode)
            ? TunTrafficProbe.ToStartupStage((TunTrafficResult)probe.ExitCode) : TunStartupStage.TrafficHttps;
    }

    public Func<bool>? RecentProxyReplies {get;set;}
    private async Task MonitorAsync()
    {
        int ticks = 0, trafficFailures = 0;
        try
        {
            while (!stop.IsCancellationRequested)
            {
                await Task.Delay(TimeSpan.FromSeconds(10), stop.Token).ConfigureAwait(false);
                if (core.HasExited || guard.HasExited) break;
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stop.Token);
                timeout.CancelAfter(TimeSpan.FromSeconds(8));
                bool ok;
                try { ok = RecentProxyReplies?.Invoke()==true || await HealthAsync(core, healthPort, timeout.Token).ConfigureAwait(false) == TunStartupStage.Ready; }
                catch (OperationCanceledException) when (!stop.IsCancellationRequested) { ok = false; }
                // Keep the TUN up on upstream failure. Its direct routes remain usable
                // and proxied TCP follows the configured relay failure policy.
                if(ProxyHealthy!=ok)HealthEvent($"proxy healthy={ok}");
                Volatile.Write(ref proxyHealthy, ok ? 1 : 0);
                // A working local SOCKS listener does not prove Windows traffic works.
                // Check the data path once a minute. Keep the tunnel in place on
                // failure so that protected traffic cannot silently escape directly.
                if (++ticks==1 || ticks % 6 == 0 || trafficFailures==1)
                {
                    var stage = await TrafficHealthAsync(trafficHelper, helperHashes, adapterId, dnsAddress, stop.Token).ConfigureAwait(false);
                    if(ticks==1 || stage!=TunStartupStage.Ready || trafficFailures>0)HealthEvent($"monitor traffic {stage}");
                    trafficFailures = stage == TunStartupStage.Ready ? 0 : trafficFailures + 1;
                    if (trafficFailures >= 2) Volatile.Write(ref trafficFailure, (int)stage);
                    else if (stage == TunStartupStage.Ready) Volatile.Write(ref trafficFailure, -1);
                }
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        finally { await CleanupAsync().ConfigureAwait(false); }
    }

    private static async Task RecoverGuardAsync(Process guard)
    {
        if (guard.HasExited) throw new IOException("TUN recovery helper exited; retain the recovery manifest.");
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(90));
        await guard.StandardInput.WriteLineAsync("Recover".AsMemory(), timeout.Token).ConfigureAwait(false);
        await guard.StandardInput.FlushAsync(timeout.Token).ConfigureAwait(false);
        if (await guard.StandardOutput.ReadLineAsync(timeout.Token).ConfigureAwait(false) != "Recovered")
            throw new IOException("TUN recovery failed; retain the recovery manifest.");
        await guard.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
        if (guard.ExitCode != 0) throw new IOException("TUN recovery failed.");
    }

    private static async Task RecoverLocallyAsync(Process guard, string manifest)
    {
        try { if (!guard.HasExited) { guard.Kill(); await guard.WaitForExitAsync().ConfigureAwait(false); } }
        catch (InvalidOperationException) { }
        if (File.Exists(manifest)) await SystemTunRecovery.RecoverAsync(manifest, ownerHasExited: false).ConfigureAwait(false);
    }

    private async Task CleanupAsync()
    {
        if (cleaned) return;
        stop.Cancel();
        try { await watcher.ConfigureAwait(false); } catch(Exception) { }
        await routeLock.WaitAsync().ConfigureAwait(false);
        routeLock.Release();
        if(applications!=null)await applications.DisposeAsync();
        book?.FlushLinks();
        bridge?.Dispose();
        job.Dispose();
        SystemTunBootstrap.SetActive(false);
        try { await core.WaitForExitAsync().ConfigureAwait(false); }
        finally { core.Dispose(); }
        try { await RecoverGuardAsync(guard).ConfigureAwait(false); }
        catch { await RecoverLocallyAsync(guard, manifest).ConfigureAwait(false); }
        finally { guard.Dispose(); cleaned = true; }
    }

    public async ValueTask DisposeAsync()
    {
        stop.Cancel();
        try { await monitor.ConfigureAwait(false); }
        finally { stop.Dispose(); }
    }
}
