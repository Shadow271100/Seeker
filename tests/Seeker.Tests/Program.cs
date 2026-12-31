using Seeker.Core;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Diagnostics;

if(args is ["--check-owner",var portText,var expectedName])
{
    int sourcePort=int.Parse(portText);
    long clock=Environment.TickCount64;
    var testBook=new LearnedRoutes(Guid.Empty){Ticks=()=>clock};
    var owner=new FlowOwner{Book=testBook};
    testBook.Remember("native.example",0,false,true,null);
    var stamp=DateTime.Now.ToString("yyyy/MM/dd HH:mm:ss.ffffff ",System.Globalization.CultureInfo.InvariantCulture);
    owner.Observe(stamp+"[Info] [27] app/dispatcher: sniffed domain: native.example");
    owner.Observe(stamp+"[Info] [27] app/dispatcher: Hit route rule: [seeker-auto-1] so taking detour [proxy] for [tcp:native.example:443]");
    owner.Observe(stamp+$"from tcp:127.0.0.1:{sourcePort} accepted tcp:192.0.2.1:443 [tun -> proxy]");
    testBook.SuspendChecks(new RouteFailures(),["native.example"],testBook.Detection.Token,owner);
    clock+=7L*86400000;
    testBook.BeginObservation();
    owner=new FlowOwner{Book=testBook};
    if(testBook.ResumeChecks(owner).Single()!="native.example" || !owner.RememberProgram("native.example",true))return 2;
    var file=testBook.Programs(true).Single();
    if(!Path.GetFileName(file).Equals(expectedName,StringComparison.OrdinalIgnoreCase) ||
        !testBook.Dependencies(file).Contains("native.example"))return 3;
    Console.WriteLine($"OWNER OK {Path.GetFileName(file)}");
    return 0;
}
if(args is ["--check-browser",var mainSocket,var imageSocket])
{
    var book=new LearnedRoutes(Guid.Empty);
    var flow=new FlowOwner{Book=book};
    void Visit(string host,string port,bool reversed)
    {
        string stamp=DateTime.Now.ToString("yyyy/MM/dd HH:mm:ss.ffffff ",System.Globalization.CultureInfo.InvariantCulture);
        string line=stamp+$"from tcp:127.0.0.1:{port} accepted tcp:192.0.2.1:443 [tun -> direct]";
        if(reversed)flow.Observe(line);
        flow.Observe(stamp+$"[Info] [29] app/dispatcher: Hit route rule: [seeker-base] so taking detour [direct] for [tcp:{host}:443]");
        if(!reversed)flow.Observe(line);
    }
    Visit("portal.example",mainSocket,false);
    Visit("images.example",imageSocket,true);
    book.Remember("portal.example",0,false,true,null);
    using var client=new HttpClient(new WebProbeFixture("""<img src="https://images.example/file">""",200));
    await SystemTunSession.Check(client,"portal.example",default,false,h=>book.NoteResources("portal.example",h));
    if(!book.Dependencies("portal.example").Contains("images.example")||book.Programs(true).Length!=0)return 4;
    Console.WriteLine("BROWSER OK "+book.DomainReport());
    return 0;
}
if(args is ["--slow-site-check"])
{
    async Task<bool?[]> Slow(){await Task.Delay(3000);return [false,true,true,true];}
    var timer=Stopwatch.StartNew();
    await Slow();await Task.Delay(180);await Slow();
    Console.WriteLine($"sequential={timer.ElapsedMilliseconds}ms");
    timer.Restart();
    var decision=await SystemTunSession.Confirm(false,Slow,default);
    Console.WriteLine($"overlap={timer.ElapsedMilliseconds}ms proxy={decision}");
    return decision==true?0:1;
}
if(args is ["--route-load-check"])
{
    // Same deterministic response time for both schedules. No external traffic.
    foreach(int width in new[]{4,RouteProbeWindow.Limit})
    {
        var queue=new RouteFailures();
        for(int i=0;i<24;i++)queue.Request($"load{i}.example");
        var window=new RouteProbeWindow();
        int passed=0,controls=0;
        var timer=Stopwatch.StartNew();
        async Task Worker()
        {
            while(queue.Reader.TryRead(out _))
            {
                int round=0;
                async Task<bool?[]> Control()
                {
                    Interlocked.Increment(ref controls);
                    await Task.Delay(100);
                    return [true,true];
                }
                var answer=await SystemTunSession.Confirm(false,async ()=>
                {
                    var health=width==4?Control():window.Control("control.example",round++,default,Control);
                    await Task.Delay(100);
                    return [false,true,..await health];
                },default);
                if(answer==true)Interlocked.Increment(ref passed);
            }
        }
        await Task.WhenAll(Enumerable.Range(0,width).Select(_=>Worker()));
        Console.WriteLine($"slots={width} sites={passed} controlPairs={controls} elapsedMs={timer.ElapsedMilliseconds}");
        if(passed!=24)return 1;
    }
    return 0;
}
if(args is ["--sniff-check"])
{
    foreach(var x in EngineVersions.Installed(Path.GetFullPath("vendor")).Where(d=>d.Kind==EngineKind.Xray).SelectMany(EngineVersions.Options))
    {
        int port;
        using(var srv=new TcpListener(IPAddress.Loopback,0)){srv.Start();port=((IPEndPoint)srv.LocalEndpoint).Port;}
        await SniffCheck.Run(x.Executable,port);
    }
    return 0;
}
if(args is ["--game-check"]){await GameCheck.Run();return 0;}
if(args is ["--live-check"]){await LiveCheck.Run();return 0;}
if (args is ["--mss-check"])
{
    var builds=EngineVersions.Installed(Path.GetFullPath("vendor")).SelectMany(EngineVersions.Options).ToArray();
    if (builds.Length!=6) throw new IOException("Missing builds");
    foreach (var d in builds)
    foreach (var size in MssBridge.Sizes)
    {
        using var limit=new CancellationTokenSource(10000);
        var ct=limit.Token;
        using var server=new TcpListener(IPAddress.Loopback,0);
        server.Start();
        var profile=XraySubscriptionImporter.FromLink($"vless://11111111-2222-4333-8444-555555555555@127.0.0.1:{((IPEndPoint)server.LocalEndpoint).Port}?security=none&type=tcp");
        var primary=EngineVersions.Installed(Path.GetFullPath("vendor")).Single(b=>b.Kind==d.Kind);
        ServerTuning.Set(profile.Id,new(ConnectionOptimizer.Network,d.Kind,null,false,BuildHash:d.Sha256,Mss:size));
        await using var core=await XrayProcess.StartAsync(primary.Executable,Path.GetDirectoryName(primary.Executable)!,profile,primary.Sha256,ct,engine:d.Kind);
        Console.WriteLine($"{d.Kind} {EngineVersions.Version(d)}");
        if (core.ExecutablePath!=d.Executable) throw new IOException("Wrong executable");
        using var client=new TcpClient(AddressFamily.InterNetwork);
        await client.ConnectAsync(core.Endpoint,ct);
        var stream=client.GetStream();
        await stream.WriteAsync(new byte[]{5,1,0},ct);
        await stream.ReadExactlyAsync(new byte[2],ct);
        await stream.WriteAsync(new byte[]{5,1,0,1,192,0,2,1,1,187,65,66,67},ct);
        using var peer=await server.AcceptTcpClientAsync(ct);
        var bytes=new byte[29];
        await peer.GetStream().ReadExactlyAsync(bytes,ct);
        if (core.MeasuredMss!=size || !bytes.AsSpan(26).SequenceEqual("ABC"u8)) throw new IOException("TCP validation failed");
        await peer.GetStream().WriteAsync(new byte[]{0,0,68,69,70},ct);
        var answer=new byte[13];
        await stream.ReadExactlyAsync(answer,ct);
        if (!answer.AsSpan(10).SequenceEqual("DEF"u8)) throw new IOException("Missing reply");
        Console.WriteLine($"MSS {size} OK");
        ServerTuning.Set(profile.Id,null);
    }
    return 0;
}

if (args.Length == 1 && args[0] == "--native-tun-check")
{
    var server = XraySubscriptionImporter.FromLink("vless://11111111-2222-4333-8444-555555555555@example.org:443?security=tls");
    var outbound = server.CreateXrayOutbound();
    SystemTunBootstrap.PinResolvedEndpoint(outbound,"example.org",[IPAddress.Parse("192.0.2.10")]);
    foreach (var build in EngineVersions.Installed(Path.GetFullPath("vendor")).SelectMany(EngineVersions.Options))
    foreach (var engine in new[]{build.Kind})
    foreach (bool mss in new[]{false,true})
    foreach (string stack in engine == EngineKind.Xray ? new[]{"mixed"} : new[]{"mixed","system","gvisor"})
    foreach (bool split in new[]{false,true})
    {
        var settings = new SystemTunSettings("Ethernet",Guid.NewGuid(),[@"C:\Apps\client.exe"],
            Ipv6:split, Mtu:1420,BackupDns:"9.9.9.9",OnlyApps:split,VpnApplications:[@"C:\Apps\browser.exe"],
            Policy:split ? new(true,[new("suffix","example.org","block","443","tcp"),new("geoip","ru","direct"),
                new("geosite","google","proxy"),new("ip","2001:db8::/32","direct","1000-1100","udp")]) : null,
            TraceRoutes:split,Stack:stack,DirectHosts:["direct.example.org"]);
        string exe=build.Executable;
        if(!mss && stack=="mixed")
        {
            var local=NativeTun.Build(engine,settings,Guid.NewGuid(),SystemTunSession.LocalProxy(23456),12346,
                split?["example.org"]:null,NativeTun.GeoDirectory(exe));
            if(!await XrayTunCandidate.ValidateAsync(exe,build.Sha256,local,engine:engine))
                throw new IOException($"Local TUN bridge failed: {engine}");
            Console.WriteLine($"BRIDGE OK {engine} split={split}");
        }
        var testOutbound=outbound.DeepClone().AsObject();
        if (mss) testOutbound["settings"]!["address"]="127.0.0.1";
        var config=NativeTun.Build(engine,settings,Guid.NewGuid(),testOutbound,12346,split?["example.org","192.0.2.1"]:null,NativeTun.GeoDirectory(exe));
        bool ok=await XrayTunCandidate.ValidateAsync(exe,build.Sha256,config,engine:engine);
        Console.WriteLine($"{engine} {EngineVersions.Version(build)} MSS={mss} {stack} split={split} accepted={ok}");
        if (!ok)
        {
            var info = new ProcessStartInfo(exe) { RedirectStandardInput=true,UseShellExecute=false,CreateNoWindow=true };
            foreach(var arg in NativeTun.Arguments(engine,true,exe)) info.ArgumentList.Add(arg);
            using var proc = Process.Start(info)!;
            await proc.StandardInput.WriteAsync(config.ToJsonString()); proc.StandardInput.Close();
            await proc.WaitForExitAsync(); return 1;
        }
    }
    return 0;
}

if (args.Length == 1 && args[0] == "--engine-smoke")
{
    var server = XraySubscriptionImporter.FromLink("vless://11111111-2222-4333-8444-555555555555@example.com:443?security=reality&sni=example.org&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&fp=chrome&sid=abcd");
    foreach (var (kind, path) in new[] { (EngineKind.Xray, "vendor/xray/xray.exe"),
        (EngineKind.SingBox, "vendor/sing-box/sing-box.exe"), (EngineKind.Mihomo, "vendor/mihomo/mihomo.exe") })
    {
        string exe = Path.GetFullPath(path);
        try
        {
            await using var core = await XrayProcess.StartAsync(exe, Path.GetDirectoryName(exe)!, server,
                CoreIntegrity.Hash(exe), proxyHosts: ["example.org"], enableHttp: true, engine: kind, policy: new TrafficPolicy(true,
                    [new("suffix","example.org","block","443","tcp"), new("ip","192.0.2.0/24","direct","1000-1100","udp"),
                     new("any","","proxy","8443")]));
            Console.WriteLine($"{kind}: listening={core.IsRunning}, http={core.HttpPort.HasValue}");
        }
        catch (Exception ex) { Console.WriteLine($"{kind}: {ex.GetType().Name}: {ex.Message}"); return 1; }
    }
    return 0;
}

if (args.Length == 3 && args[0] == "--share-core-test")
{
    const string vmess = """{"v":"2","ps":"Test","add":"example.com","port":"443","id":"11111111-2222-4333-8444-555555555555","aid":"0","scy":"auto","net":"ws","type":"none","host":"cdn.example.org","path":"/socket","tls":"tls","sni":"example.org"}""";
    string[] links =
    [
        "vless://11111111-2222-4333-8444-555555555555@example.com:443?security=tls",
        "trojan://secret@example.com:443?sni=example.org",
        "ss://YWVzLTEyOC1nY206c2VjcmV0@example.com:8388",
        "vmess://" + Convert.ToBase64String(Encoding.UTF8.GetBytes(vmess))
    ];
    foreach (var link in links)
    {
        var server = XraySubscriptionImporter.FromLink(link);
        var config = new System.Text.Json.Nodes.JsonObject
        {
            ["outbounds"] = new System.Text.Json.Nodes.JsonArray(server.CreateXrayOutbound())
        };
        bool valid = await XrayTunCandidate.ValidateAsync(args[1], args[2], config);
        Console.WriteLine($"{server.CreateXrayOutbound()["protocol"]}: {valid}");
        if (!valid) return 1;
    }
    return 0;
}

if (args.Length == 3 && args[0] == "--xray-system-tun-config-test")
{
    try
    {
        var settings = new SystemTunSettings("Ethernet", Guid.NewGuid(), ["sample", "Seeker.Desktop"]);
        var server = XraySubscriptionImporter.FromLink("vless://11111111-2222-4333-8444-555555555555@example.com:443?security=tls");
        var outbound = server.CreateXrayOutbound();
        SystemTunBootstrap.PinResolvedEndpoint(outbound, "example.com", [IPAddress.Parse("192.0.2.10")]);
        var advanced = SystemTunSession.BuildConfig(settings with { Mtu=1420, BackupDns="9.9.9.9", TraceRoutes=true,
            Policy=new TrafficPolicy(true, [new("suffix","example.org","block","443","tcp"),
                new("geoip","ru","direct"),new("geosite","google","proxy"),new("ip","2001:db8::/32","direct","1000-1100","udp")]) },
            Guid.NewGuid(), outbound, 12345);
        if (!await XrayTunCandidate.ValidateAsync(args[1], args[2], advanced)) { Console.WriteLine("Advanced rejected"); return 1; }
        var config = SystemTunSession.BuildConfig(settings, Guid.NewGuid(), outbound, 12346);
        var split = SystemTunSession.BuildConfig(settings, Guid.NewGuid(), outbound, 12347, ["example.org", "192.0.2.1"]);
        bool valid = await XrayTunCandidate.ValidateAsync(args[1], args[2], config) &&
            await XrayTunCandidate.ValidateAsync(args[1], args[2], split);
        var bridge = SystemTunSession.BuildConfig(settings, Guid.NewGuid(), new System.Text.Json.Nodes.JsonObject
        {
            ["tag"] = "proxy", ["protocol"] = "socks",
            ["settings"] = new System.Text.Json.Nodes.JsonObject { ["address"] = "127.0.0.1", ["port"] = 12345 }
        }, 12346, ["example.org"], bridge: true);
        valid = valid && await XrayTunCandidate.ValidateAsync(args[1], args[2], bridge);
        Console.WriteLine($"System TUN config accepted={valid}; no network settings changed.");
        return valid ? 0 : 1;
    }
    catch (Exception ex) { Console.Error.WriteLine($"Validation failed ({ex.GetType().Name})."); return 1; }
}

if (args.Length == 3 && args[0] == "--xray-managed-config-test")
{
    try
    {
        var server = XraySubscriptionImporter.FromLink(
            "vless://11111111-2222-4333-8444-555555555555@example.com:443?security=tls&sni=example.com");
        var options = new TunCandidateOptions("SeekerValidation", Guid.NewGuid(), "Ethernet", [], true, false);
        var config = ManagedTunSession.BuildConfig(server, options, 12345);
        bool valid = await XrayTunCandidate.ValidateAsync(args[1], args[2], config);
        Console.WriteLine($"Managed TUN config accepted={valid}; no network settings changed.");
        return valid ? 0 : 1;
    }
    catch (Exception ex) { Console.Error.WriteLine($"Validation failed ({ex.GetType().Name})."); return 1; }
}

if (args.Length == 1 && args[0] == "--direct-baseline-smoke")
{
    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(120));
    var probe = new DirectBaselineProbe();
    var baseline = await probe.MeasureAsync(1, timeout.Token);
    var cached = await probe.MeasureAsync(1, timeout.Token);
    Console.WriteLine($"Baseline: Cloudflare latency={baseline.ComparableLatencyMs.HasValue}, " +
        $"Russian site latency={baseline.RussianSiteLatencyMs.HasValue}, download={baseline.DownloadMbps.HasValue}, " +
        $"upload={baseline.UploadMbps.HasValue}, TLS={baseline.TlsSuccesses}/{baseline.TlsAttempts}, " +
        $"IP stable={baseline.IpStable?.ToString() ?? "unavailable"}, UDP={baseline.UdpReachable?.ToString() ?? "unavailable"}, " +
        $"loaded download={baseline.DownloadLoaded?.Successes}/{baseline.DownloadLoaded?.Attempts}, " +
        $"loaded upload={baseline.UploadLoaded?.Successes}/{baseline.UploadLoaded?.Attempts}, " +
        $"cached={ReferenceEquals(baseline, cached)}");
    return baseline is { ComparableLatencyMs: > 0, RussianSiteLatencyMs: > 0, DownloadMbps: > 0, UploadMbps: > 0 } &&
        ReferenceEquals(baseline, cached) ? 0 : 1;
}

if (args.Length == 4 && args[0] == "--xray-http-proxy-test")
{
    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
    var token = timeout.Token;
    try
    {
        var profile = XraySubscriptionImporter.FromLink(
            "vless://11111111-2222-4333-8444-555555555555@example.com:443?security=tls&sni=example.com");
        await using var core = await XrayProcess.StartAsync(args[1], args[2], profile, args[3], token, [], true);
        using var target = new TcpListener(IPAddress.Loopback, 0);
        target.Start();
        int port = ((IPEndPoint)target.LocalEndpoint).Port;
        var serving = Task.Run(async () =>
        {
            using var client = await target.AcceptTcpClientAsync(token);
            var stream = client.GetStream();
            var buffer = new byte[4096];
            await stream.ReadAtLeastAsync(buffer, 1, throwOnEndOfStream: true, cancellationToken: token);
            await stream.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nSeeker"), token);
        }, token);
        await using var relay = new TcpSwitchRelay(new IPEndPoint(IPAddress.Loopback, core.HttpPort!.Value));
        using var request = new TcpClient();
        await request.ConnectAsync(IPAddress.Loopback, relay.Port, token);
        var wire = request.GetStream();
        await wire.WriteAsync(Encoding.ASCII.GetBytes(
            $"GET http://127.0.0.1:{port}/ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"), token);
        using var reader = new StreamReader(wire);
        string body = await reader.ReadToEndAsync(token);
        await serving;
        if (!body.StartsWith("HTTP/1.1 200", StringComparison.Ordinal) || !body.EndsWith("Seeker", StringComparison.Ordinal))
            throw new IOException("Unexpected HTTP proxy response.");
        Console.WriteLine("PASS Xray HTTP proxy through local relay");
        return 0;
    }
    catch (Exception ex) { Console.WriteLine($"FAIL HTTP proxy: {ex.GetType().Name}"); return 1; }
}

if (args.Length == 3 && args[0] == "--watchdog-crash-parent")
{
    string directory = Path.GetFullPath(args[1]);
    string journal = Path.GetFullPath(args[2]);
    if (File.Exists(journal) || Directory.Exists(Path.GetDirectoryName(journal))) return 2;
    string[] files = ["Seeker.Recovery.exe", "Seeker.Recovery.dll", "Seeker.Core.dll",
        "Seeker.Recovery.deps.json", "Seeker.Recovery.runtimeconfig.json"];
    var hashes = files.ToDictionary(f => f, f => CoreIntegrity.Hash(Path.Combine(directory, f)));
    var guard = (RecoveryProcessGuard)await RecoveryProcessGuard.StartAsync(directory, hashes,
        Guid.NewGuid(), Guid.NewGuid(), "TestAbsent", journal);
    Console.WriteLine($"Ready {guard.ProcessId}");
    Console.Out.Flush();
    Console.ReadLine();
    await guard.ReleaseAsync(true);
    return 0;
}

if (args.Length == 3 && args[0] == "--guard-start-test")
{
    string directory = Path.GetFullPath(args[1]);
    string journal = Path.Combine(Path.GetFullPath(args[2]), $"seeker-absent-{Guid.NewGuid():N}.bin");
    string[] files = ["Seeker.Recovery.exe", "Seeker.Recovery.dll", "Seeker.Core.dll",
        "Seeker.Recovery.deps.json", "Seeker.Recovery.runtimeconfig.json"];
    var hashes = files.ToDictionary(f => f, f => CoreIntegrity.Hash(Path.Combine(directory, f)));
    var bad = new Dictionary<string, string>(hashes) { [files[0]] = new string('0', 64) };
    bool rejected = false;
    try { await RecoveryProcessGuard.StartAsync(directory, bad, Guid.NewGuid(), Guid.NewGuid(), "Test", journal); }
    catch (IOException) { rejected = true; }
    if (!rejected || File.Exists(journal)) return 1;
    var guard = await RecoveryProcessGuard.StartAsync(directory, hashes, Guid.NewGuid(), Guid.NewGuid(), "Test", journal);
    if (guard.Exited.IsCompleted) return 1;
    await guard.ReleaseAsync(true);
    if (!guard.Exited.IsCompleted || File.Exists(journal)) return 1;
    Console.WriteLine("PASS recovery helper integrity, readiness and disarm without routes");
    return 0;
}

if (args.Contains("--watchdog-parent"))
{
    Console.ReadLine();
    return 0;
}

if (args.Contains("--job-crash-child"))
{
    using var job = new WindowsProcessJob();
    var child = Process.Start(new ProcessStartInfo(
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "WindowsPowerShell", "v1.0", "powershell.exe"))
    {
        UseShellExecute = false, CreateNoWindow = true,
        RedirectStandardOutput = true, RedirectStandardError = true,
        ArgumentList = { "-NoProfile", "-NonInteractive", "-Command", "Start-Sleep -Seconds 30" }
    }) ?? throw new IOException("Child failed to start.");
    job.Assign(child);
    Console.WriteLine(child.Id);
    Console.Out.Flush();
    Environment.Exit(37);
}

if (args.Contains("--inspect-stdin"))
{
    try
    {
        var result = XraySubscriptionImporter.Parse(Console.In.ReadToEnd());
        Console.WriteLine($"Imported={result.Servers.Count} Unsupported={result.Unsupported} Invalid={result.Invalid}");
        return result.Servers.Count > 0 && result.Invalid == 0 ? 0 : 1;
    }
    catch (FormatException) { Console.WriteLine("Invalid subscription"); return 1; }
}

if (args.Length == 3 && args[0] == "--xray-tun-config-test")
{
    var server = XraySubscriptionImporter.FromLink("vless://11111111-2222-4333-8444-555555555555@example.com:443?security=tls&sni=example.com");
    var candidate = XrayTunCandidate.Build(server, ["example.com"],
        new("SeekerPreflight", Guid.NewGuid(), "Existing VPN", ["1.1.1.1"]));
    bool valid = await XrayTunCandidate.ValidateAsync(args[1], args[2], candidate);
    Console.WriteLine($"XrayTunConfigValid={valid}; server not launched");
    return valid ? 0 : 1;
}

if (args.Length == 4 && args[0] == "--xray-routing-test")
{
    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(25));
    var token = timeout.Token;
    using var target = new TcpListener(IPAddress.Loopback, 0);
    target.Start();
    int targetPort = ((IPEndPoint)target.LocalEndpoint).Port;
    using var unused = new TcpListener(IPAddress.Loopback, 0);
    unused.Start();
    int upstreamPort = ((IPEndPoint)unused.LocalEndpoint).Port;
    unused.Stop();
    var server = XraySubscriptionImporter.FromLink($"vless://11111111-2222-4333-8444-555555555555@127.0.0.1:{upstreamPort}?security=none&type=tcp");
    try
    {
        await using var core = await XrayProcess.StartAsync(args[1], args[2], server, args[3], token, []);
        var serving = Task.Run(async () =>
        {
            using var connection = await target.AcceptTcpClientAsync(token);
            await connection.GetStream().WriteAsync(new byte[] { 0x7f }, token);
        }, token);
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, core.Port, token);
        var stream = client.GetStream();
        await stream.WriteAsync(new byte[] { 5, 1, 0 }, token);
        var greeting = new byte[2];
        await stream.ReadExactlyAsync(greeting, token);
        if (greeting[0] != 5 || greeting[1] != 0) throw new IOException("SOCKS greeting failed.");
        await stream.WriteAsync(new byte[] { 5, 1, 0, 1, 127, 0, 0, 1,
            (byte)(targetPort >> 8), (byte)targetPort }, token);
        var reply = new byte[10];
        await stream.ReadExactlyAsync(reply, token);
        var marker = new byte[1];
        await stream.ReadExactlyAsync(marker, token);
        await serving;
        if (reply[1] != 0 || marker[0] != 0x7f) throw new IOException("Direct route failed.");
        await using var routed = await XrayProcess.StartAsync(args[1], args[2], server, args[3], token, ["127.0.0.1"]);
        async Task<bool> ReachesTarget(int port)
        {
            using var socket = new TcpClient();
            await socket.ConnectAsync(IPAddress.Loopback, port, token);
            var channel = socket.GetStream();
            await channel.WriteAsync(new byte[] { 5, 1, 0 }, token);
            var hello = new byte[2];
            await channel.ReadExactlyAsync(hello, token);
            await channel.WriteAsync(new byte[] { 5, 1, 0, 1, 127, 0, 0, 1,
                (byte)(targetPort >> 8), (byte)targetPort }, token);
            var result = new byte[10];
            try
            {
                await channel.ReadExactlyAsync(result, token);
                if (result[1] != 0) return false;
                return await channel.ReadAsync(new byte[1], token) != 0;
            }
            catch (IOException) { return false; }
        }
        if (await ReachesTarget(routed.Port) || await ReachesTarget(core.HealthPort) || target.Pending())
            throw new IOException("Proxy route leaked to direct.");
        await using (var gateway = new TcpSwitchRelay(core.Endpoint,
            new SocksFailureRouter(new(SocksFailureMode.Reject, SocksFailureMode.Reject), _ => TrafficRouteClass.Unknown)))
        {
            var local = Task.Run(async () =>
            {
                using var connection = await target.AcceptTcpClientAsync(token);
                await connection.GetStream().WriteAsync(new byte[] { 0x7f }, token);
            }, token);
            if (!await ReachesTarget(gateway.Port)) throw new IOException("SOCKS gateway failed through Xray.");
            await local;
        }
        var fallbackRouter = new SocksFailureRouter(new(SocksFailureMode.Reject, SocksFailureMode.Direct),
            _ => TrafficRouteClass.Proxy);
        fallbackRouter.SetProxyAvailable(false);
        await using (var gateway = new TcpSwitchRelay(routed.Endpoint, fallbackRouter))
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
            deadline.CancelAfter(TimeSpan.FromSeconds(4));
            var local = Task.Run(async () =>
            {
                try
                {
                    using var connection = await target.AcceptTcpClientAsync(deadline.Token);
                    await connection.GetStream().WriteAsync(new byte[] { 0x7f }, deadline.Token);
                    return true;
                }
                catch (OperationCanceledException) when (deadline.IsCancellationRequested) { return false; }
            });
            bool reached = await ReachesTarget(gateway.Port);
            deadline.Cancel();
            bool accepted = await local;
            if (!reached || !accepted) throw new IOException("Confirmed proxy failure fallback failed.");
            Console.WriteLine("PASS Xray confirmed proxy failure fallback");
        }
        async Task CheckUdp(IPAddress address)
        {
            using var dns = new UdpClient(new IPEndPoint(address, 0));
            var endpoint = (IPEndPoint)dns.Client.LocalEndPoint!;
            var answer = Task.Run(async () =>
            {
                var packet = await dns.ReceiveAsync(token);
                var response = packet.Buffer.Concat(Convert.FromHexString("C00C000100010000003C0004C0000201")).ToArray();
                response[2] |= 0x80;
                response[7] = 1;
                await dns.SendAsync(response, packet.RemoteEndPoint, token);
            }, token);
            if (!await UdpDnsProbe.CheckAsync(core.Endpoint, endpoint, token))
                throw new IOException($"UDP {address.AddressFamily} route failed; responder={answer.IsCompleted}.");
            await answer;
        }
        await CheckUdp(IPAddress.Loopback);
        if (Socket.OSSupportsIPv6)
        {
            async Task<bool> NativeUdp6()
            {
                using var receiver = new UdpClient(new IPEndPoint(IPAddress.IPv6Loopback, 0));
                using var sender = new UdpClient(AddressFamily.InterNetworkV6);
                using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
                deadline.CancelAfter(TimeSpan.FromSeconds(2));
                try
                {
                    await sender.SendAsync(new byte[] { 1 }, (IPEndPoint)receiver.Client.LocalEndPoint!, deadline.Token);
                    return (await receiver.ReceiveAsync(deadline.Token)).Buffer[0] == 1;
                }
                catch (Exception ex) when (ex is SocketException ||
                    (ex is OperationCanceledException && !token.IsCancellationRequested)) { return false; }
            }
            if (await NativeUdp6()) await CheckUdp(IPAddress.IPv6Loopback);
            else Console.WriteLine("SKIP IPv6 UDP: native loopback baseline did not respond");
            async Task<bool> NativeTcp6()
            {
                using var listener = new TcpListener(IPAddress.IPv6Loopback, 0);
                listener.Start();
                using var client = new TcpClient(AddressFamily.InterNetworkV6);
                using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
                deadline.CancelAfter(TimeSpan.FromSeconds(2));
                try
                {
                    await client.ConnectAsync((IPEndPoint)listener.LocalEndpoint, deadline.Token);
                    using var accepted = await listener.AcceptTcpClientAsync(deadline.Token);
                    return true;
                }
                catch (Exception ex) when (ex is SocketException ||
                    (ex is OperationCanceledException && !token.IsCancellationRequested)) { return false; }
            }
            if (!await NativeTcp6()) Console.WriteLine("SKIP IPv6 TCP: native loopback baseline did not respond");
            else
            {
            using var ipv6 = new TcpListener(IPAddress.IPv6Loopback, 0);
            ipv6.Start();
            var endpoint = (IPEndPoint)ipv6.LocalEndpoint;
            var serve = Task.Run(async () =>
            {
                using var connection = await ipv6.AcceptTcpClientAsync(token);
                await connection.GetStream().WriteAsync(new byte[] { 0x7f }, token);
            }, token);
            using var socket = new TcpClient();
            await socket.ConnectAsync(core.Endpoint, token);
            var channel = socket.GetStream();
            await channel.WriteAsync(new byte[] { 5, 1, 0 }, token);
            await channel.ReadExactlyAsync(new byte[2], token);
            var request = new byte[] { 5, 1, 0, 4 }.Concat(IPAddress.IPv6Loopback.GetAddressBytes())
                .Concat(new byte[] { (byte)(endpoint.Port >> 8), (byte)endpoint.Port }).ToArray();
            await channel.WriteAsync(request, token);
            var header = new byte[4];
            await channel.ReadExactlyAsync(header, token);
            if (header[1] != 0 || header[3] is not (1 or 4)) throw new IOException("IPv6 SOCKS failed.");
            await channel.ReadExactlyAsync(new byte[header[3] == 1 ? 6 : 18], token);
            var marker6 = new byte[1];
            await channel.ReadExactlyAsync(marker6, token);
            if (marker6[0] != 0x7f) throw new IOException("IPv6 route failed.");
            await serve;
            }
        }
        Console.WriteLine("PASS Xray local routes and IPv4 UDP");
        return 0;
    }
    catch (Exception ex) { Console.WriteLine($"FAIL Xray routing: {ex.GetType().Name}: {ex.Message}"); return 1; }
}

if (args.Length == 4 && args[0] == "--xray-rule-lifecycle-test")
{
    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
    var token = timeout.Token;
    using var target = new TcpListener(IPAddress.Loopback, 0);
    using var upstream = new TcpListener(IPAddress.Loopback, 0);
    target.Start(); upstream.Start();
    int targetPort = ((IPEndPoint)target.LocalEndpoint).Port;
    int upstreamPort = ((IPEndPoint)upstream.LocalEndpoint).Port;
    var server = XraySubscriptionImporter.FromLink($"vless://11111111-2222-4333-8444-555555555555@127.0.0.1:{upstreamPort}?security=none&type=tcp");
    var catalog = new SubscriptionCatalog();
    catalog.Replace([server]);
    var editor = RoutingRuleEditor.Parse("""{"proxyHosts":[]}""");
    editor.SetRelation("127.0.0.1", "127.0.0.2", true);
    var rules = editor.CreateRules();
    string stage = "initial evaluation";
    await using var client = new HeadlessClient(new XrayCoreFactory(args[1], args[2], args[3], rules),
        new ServerScanner(new FakeProfileProbe([server.Id])), new ServerSelectionPolicy(), (_, _) => Task.FromResult(true));
    async Task<TcpClient> OpenConnection(bool readReply)
    {
        var socket = new TcpClient();
        try
        {
            await socket.ConnectAsync(IPAddress.Loopback, client.Port!.Value, token);
            var stream = socket.GetStream();
            await stream.WriteAsync(new byte[] { 5, 1, 0 }, token);
            var greeting = new byte[2];
            await stream.ReadExactlyAsync(greeting, token);
            if (greeting[1] != 0) throw new IOException("SOCKS greeting failed.");
            await stream.WriteAsync(new byte[] { 5, 1, 0, 1, 127, 0, 0, 1,
                (byte)(targetPort >> 8), (byte)targetPort }, token);
            if (readReply)
            {
                var reply = new byte[10];
                await stream.ReadExactlyAsync(reply, token);
                if (reply[1] != 0) throw new IOException("SOCKS connect failed.");
            }
            return socket;
        }
        catch { socket.Dispose(); throw; }
    }
    try
    {
        var initial = await client.EvaluateAsync(catalog, token: token);
        if (initial.ActiveServerId is null) throw new IOException("Initial core unavailable.");
        int port = client.Port!.Value;
        stage = "initial direct connection";
        using var old = await OpenConnection(true);
        using var oldTarget = await target.AcceptTcpClientAsync(token);
        var now = DateTimeOffset.UtcNow.AddSeconds(-1);
        rules.Observe(new("127.0.0.1", now, false, true, true));
        rules.Observe(new("127.0.0.1", now.AddMilliseconds(1), false, true, true));
        stage = "proxy rule refresh";
        if (!await client.RefreshRoutingAsync(catalog, token) || client.Port != port)
            throw new IOException("Proxy rule refresh failed.");
        stage = "proxy connection";
        using (var proxied = await OpenConnection(false))
        using (var received = await upstream.AcceptTcpClientAsync(token))
            if (target.Pending()) throw new IOException("Proxy rule leaked to direct.");
        stage = "existing direct stream";
        await oldTarget.GetStream().WriteAsync(new byte[] { 42 }, token);
        var marker = new byte[1];
        await old.GetStream().ReadExactlyAsync(marker, token);
        if (marker[0] != 42) throw new IOException("Existing direct stream broke.");
        old.Dispose();
        oldTarget.Dispose();
        rules.Observe(new("127.0.0.1", now.AddMilliseconds(2), true, true, true));
        rules.Observe(new("127.0.0.1", now.AddMilliseconds(3), true, true, true));
        stage = "direct rule refresh";
        if (!await client.RefreshRoutingAsync(catalog, token) || client.Port != port)
            throw new IOException("Direct rule refresh failed.");
        stage = "restored direct connection";
        using var restored = await OpenConnection(true);
        using var restoredTarget = await target.AcceptTcpClientAsync(token);
        await restoredTarget.GetStream().WriteAsync(new byte[] { 43 }, token);
        await restored.GetStream().ReadExactlyAsync(marker, token);
        if (marker[0] != 43) throw new IOException("Restored direct stream failed.");
        restored.Dispose();
        restoredTarget.Dispose();
        stage = "manual related host";
        rules.SetOverride("127.0.0.2", true);
        if (!await client.RefreshRoutingAsync(catalog, token) || client.Port != port)
            throw new IOException("Related host refresh failed.");
        using (var related = await OpenConnection(false))
        using (var received = await upstream.AcceptTcpClientAsync(token))
            if (target.Pending()) throw new IOException("Related host went direct.");
        stage = "manual separation";
        rules.Separate("127.0.0.1", "127.0.0.2");
        if (rules.Decide("127.0.0.1", DateTimeOffset.UtcNow).UseProxy)
            throw new IOException("Separated host still classified as proxy.");
        bool refreshed = false;
        for (int attempt = 0; attempt < 30 && !refreshed; attempt++)
        {
            refreshed = await client.RefreshRoutingAsync(catalog, token);
            if (!refreshed) await Task.Delay(100, token);
        }
        if (!refreshed || client.Port != port)
            throw new IOException("Separation refresh failed.");
        using (var separated = await OpenConnection(true))
        using (var separatedTarget = await target.AcceptTcpClientAsync(token))
        {
            await separatedTarget.GetStream().WriteAsync(new byte[] { 44 }, token);
            await separated.GetStream().ReadExactlyAsync(marker, token);
            if (marker[0] != 44) throw new IOException("Separated host did not go direct.");
        }
        Console.WriteLine("PASS Xray automatic and manual rule lifecycle, stable relay and existing stream");
        return 0;
    }
    catch (Exception ex) { Console.WriteLine($"FAIL Xray rule lifecycle at {stage}: {ex.GetType().Name}"); return 1; }
}

var failures = 0;
void Test(string name, Action test)
{
    var filter = args.FirstOrDefault(a => a.StartsWith("--filter=", StringComparison.Ordinal))?["--filter=".Length..];
    if (filter is not null && !name.Contains(filter, StringComparison.OrdinalIgnoreCase)) return;
    var watch = args.Contains("--timings") ? Stopwatch.StartNew() : null;
    try { test(); Console.WriteLine($"PASS {name}"); }
    catch (Exception ex) { failures++; Console.WriteLine($"FAIL {name}: {ex}"); }
    finally { if (watch is not null) Console.WriteLine($"TIMING {watch.ElapsedMilliseconds}ms {name}"); }
}
void Require(bool condition)
{
    if (!condition) throw new InvalidOperationException();
}
Test("Committed Windows settings and MTU survive helper exit",()=>{
    int mtu=1500;
    string value="off";
    int pending=0;
    var lease=new SettingLease(_=>value,(_,v)=>value=v,rows=>pending=rows.Count);
    lease.Apply(new("ecn","off","on"));
    TemporaryMtu.Serve(new StringReader("1492\ncommit\n"),new StringWriter(),()=>mtu,v=>mtu=v,
        finish:lease.Rollback,commit:lease.Commit);
    if(value!="on" || mtu!=1492 || pending!=0)throw new Exception();
});
Test("Deep rejection availability and persistence",()=>{
    string? saved=null;
    var book=new DeepRejections {Save=(_,json)=>saved=json};
    var start=DateTimeOffset.UtcNow;
    void Ping(int minutes,LatencySample sample,bool online=true)=>book.Observe("a","s",3,start.AddMinutes(minutes),sample,null,null,online);
    for(int i=0;i<12;i++)Ping(i*10,new(null,6,0));
    Require(book.Get("a","s",3,start.AddMinutes(110))==null);
    Ping(120,new(null,6,0),false);
    Require(book.Get("a","s",3,start.AddHours(2))==null);
    Ping(120,new(null,6,0));
    book.Flush("a");
    book=new DeepRejections {Load=_=>saved};
    Require(book.Get("a","s",3,start.AddHours(2))?.Until==start.AddHours(8));
    Require(book.Get("a","s",3,start.AddHours(8))==null);
    Ping(480,new(null,6,0));
    Require(book.Get("a","s",3,start.AddHours(8))?.Until==start.AddHours(20));
    Ping(490,new(null,6,0,RawReplies:1));
    Require(book.Get("a","s",3,start.AddHours(9))==null);
});
Test("Deep rejection separate quality reasons",()=>{
    var book=new DeepRejections();
    var start=DateTimeOffset.UtcNow;
    var direct=new DirectNetworkBaseline(start,10,null,100,100);
    var slow=new ServerMeasurement("s",start,true,60,0,0,0,0,DownloadMbps:39,UploadMbps:24,SpeedMeasured:true);
    for(int i=0;i<12;i++)
    {
        var at=start.AddMinutes(i*40);
        foreach(int p in new[]{0,3})book.Observe("a","s"+p,p,at,new(240,5,5),slow,direct,true);
        book.Observe("a","unknown",0,at,new(null,5,0,RawReplies:1),slow with {SpeedMeasured=false},direct,true);
    }
    var now=start.AddHours(8);
    Require(book.Get("a","s0",0,now)?.Reason.Split(Environment.NewLine).Length==3);
    Require(book.Get("a","s0",3,now)==null && book.Get("a","s3",0,now)==null);
    Require(book.Get("a","unknown",0,now)==null && book.Get("b","s0",0,now)==null);
    book.Observe("a","s0",0,now,new(60,5,5),slow with { DownloadMbps=40 },direct,true);
    Require(book.Get("a","s0",0,now)?.Reason.StartsWith("Низкая отдача")==true);
    book.Reset("a","s0");
    Require(book.Get("a","s0",0,now)==null);
});
void Invalid(string link)
{
    try { ServerImporter.Parse(link); }
    catch (FormatException) { return; }
    throw new InvalidOperationException();
}
Test("System proxy lease restores previous settings without overwriting later changes", () =>
{
    var original = new UserProxySettings(9, null, null, null);
    var store = new TestProxySettingsStore(original);
    var lease = ProxySettingsLease.Acquire(store, 12345);
    if (store.Read().Server != "http=127.0.0.1:12345;https=127.0.0.1:12345")
        throw new Exception("Windows proxy does not point to the local HTTP endpoint.");
    if (!lease.Restore() || store.Read() != original)
        throw new Exception("Previous proxy settings were not restored.");
    lease = ProxySettingsLease.Acquire(store, 12345);
    var changed = new UserProxySettings(3, "other.example:8080", null, null);
    store.Write(changed);
    if (lease.Restore() || store.Read() != changed)
        throw new Exception("Another application's proxy settings were overwritten.");
});
const string id = "11111111-2222-4333-8444-555555555555";
Test("Catalog edits preserve manual profiles and removed profiles across refresh", () =>
{
    var first = XraySubscriptionImporter.FromLink($"vless://{id}@example.com:443?security=tls");
    var manual = $"vless://{id}@manual.example:443?security=tls";
    var catalog = new SubscriptionCatalog();
    catalog.SetSources([new("source", new Uri("https://subscription.example/"))]);
    catalog.Replace([first]);
    CatalogEditor.AddLink(catalog, manual);
    CatalogEditor.RemoveProfile(catalog, first.Id);
    using var http = new HttpClient(new SubscriptionFixtureHandler(
        new System.Text.Json.Nodes.JsonObject { ["outbounds"] = new System.Text.Json.Nodes.JsonArray(first.CreateXrayOutbound()) }.ToJsonString()));
    new SubscriptionRefreshService(new SubscriptionDownloader(http)).RefreshAsync(catalog).GetAwaiter().GetResult();
    Require(catalog.Servers.Count == 1 && catalog.Servers.Single().Id != first.Id);
    Require(catalog.ManualIds.Contains(catalog.Servers.Single().Id) && catalog.ExcludedIds.Contains(first.Id));
});
Test("Catalog editor removes a source without losing manual profiles", () =>
{
    var catalog = new SubscriptionCatalog();
    catalog.SetSources([new("source", new Uri("https://subscription.example/"))]);
    catalog.Replace([XraySubscriptionImporter.FromLink($"vless://{id}@example.com:443?security=tls")]);
    CatalogEditor.AddLink(catalog, $"vless://{id}@manual.example:443?security=tls");
    var edited = CatalogEditor.RemoveSource(catalog, "source");
    Require(edited.Sources.Count == 0 && edited.Servers.Count == 1 && edited.ManualIds.Count == 1);
    Require(catalog.Sources.Count == 1 && catalog.Servers.Count == 2);
});
Test("Removing a cached subscription works offline and preserves other sources", () =>
{
    var first = XraySubscriptionImporter.FromLink($"vless://{id}@first.example:443?security=tls");
    var second = XraySubscriptionImporter.FromLink($"vless://{id}@second.example:443?security=tls");
    string Payload(ImportedServer server) => new System.Text.Json.Nodes.JsonObject
        { ["outbounds"] = new System.Text.Json.Nodes.JsonArray(server.CreateXrayOutbound()) }.ToJsonString();
    using var both = new HttpClient(new SubscriptionMapHandler(new Dictionary<string, string>
        { ["first.example"] = Payload(first), ["second.example"] = Payload(second) }));
    var catalog = CatalogEditor.AddSourceAsync(new(), new Uri("https://first.example/"),
        new(new SubscriptionDownloader(both))).GetAwaiter().GetResult();
    using var newSourceOnly = new HttpClient(new SubscriptionMapHandler(new Dictionary<string, string>
        { ["second.example"] = Payload(second) }));
    catalog = CatalogEditor.AddSourceAsync(catalog, new Uri("https://second.example/"),
        new(new SubscriptionDownloader(newSourceOnly))).GetAwaiter().GetResult();
    var result = CatalogEditor.RemoveSource(catalog, catalog.Sources[0].Id);
    Require(result.Sources.Count == 1 && result.Servers.Single().Id == second.Id);
});
Test("Catalog edits survive protected storage", () =>
{
    if (!OperatingSystem.IsWindows()) return;
    string path = Path.Combine(Path.GetTempPath(), $"seeker-editor-{Guid.NewGuid():N}.bin");
    try
    {
        var catalog = new SubscriptionCatalog();
        CatalogEditor.AddLink(catalog, $"vless://{id}@manual.example:443?security=tls");
        var removed = XraySubscriptionImporter.FromLink($"vless://{id}@removed.example:443?security=tls");
        catalog.Replace(catalog.Servers.Append(removed));
        CatalogEditor.RemoveProfile(catalog, removed.Id);
        var remote = XraySubscriptionImporter.FromLink($"vless://{id}@remote.example:443?security=tls");
        string payload = new System.Text.Json.Nodes.JsonObject
            { ["outbounds"] = new System.Text.Json.Nodes.JsonArray(remote.CreateXrayOutbound()) }.ToJsonString();
        using var http = new HttpClient(new SubscriptionFixtureHandler(payload));
        catalog = CatalogEditor.AddSourceAsync(catalog, new Uri("https://source.example/"),
            new(new SubscriptionDownloader(http))).GetAwaiter().GetResult();
        var store = new CatalogStore(new WindowsUserProtector());
        store.Save(path, catalog, false);
        var loaded = store.Load(path);
        Require(loaded.ManualIds.SetEquals(catalog.ManualIds) && loaded.ExcludedIds.Contains(removed.Id));
        var withoutSource = CatalogEditor.RemoveSource(loaded, loaded.Sources.Single().Id);
        Require(withoutSource.Servers.Count == 1 && !withoutSource.Servers.Any(s => s.Id == remote.Id));
    }
    finally { if (File.Exists(path)) File.Delete(path); }
});
Test("Configured failure policy retains relay until profile is disabled", () =>
{
    var server = XraySubscriptionImporter.FromLink($"vless://{id}@example.com:443?security=tls");
    var catalog = new SubscriptionCatalog();
    catalog.Replace([server]);
    var probe = new FailingProfileProbe();
    var routing = new RoutingRules();
    var router = new SocksFailureRouter(new(SocksFailureMode.Direct, SocksFailureMode.Reject),
        host => routing.ClassifyFailureRoute(host, DateTimeOffset.UtcNow));
    var client = new HeadlessClient(new FakeCoreFactory(), new ServerScanner(probe), new ServerSelectionPolicy(),
        (_, _) => Task.FromResult(true), router);
    try
    {
        Require(client.EvaluateAsync(catalog).GetAwaiter().GetResult().ActiveServerId == server.Id);
        int? port = client.Port;
        probe.Failed = true;
        Require(client.EvaluateAsync(catalog).GetAwaiter().GetResult().ActiveServerId is null);
        Require(client.Port == port && !router.ProxyAvailable);
        catalog.SetPreferences(server.Id, new(false));
        client.EvaluateAsync(catalog).GetAwaiter().GetResult();
        Require(client.Port is null);
    }
    finally { client.DisposeAsync().AsTask().GetAwaiter().GetResult(); }
});
Test("Failed active server is stopped when no replacement exists", () =>
{
    var server = XraySubscriptionImporter.FromLink($"vless://{id}@example.com:443?security=tls");
    var catalog = new SubscriptionCatalog();
    catalog.Replace([server]);
    var factory = new FakeCoreFactory();
    var probe = new FailingProfileProbe();
    var client = new HeadlessClient(factory, new ServerScanner(probe), new ServerSelectionPolicy(),
        (_, _) => Task.FromResult(true));
    try
    {
        Require(client.EvaluateAsync(catalog).GetAwaiter().GetResult().ActiveServerId == server.Id);
        probe.Failed = true;
        var result = client.EvaluateAsync(catalog).GetAwaiter().GetResult();
        Require(result.ActiveServerId is null && result.Changed && factory.Cores[0].Disposed);
    }
    finally { client.DisposeAsync().AsTask().GetAwaiter().GetResult(); }
});
Test("Disabling the active profile stops its local connection", () =>
{
    var server = XraySubscriptionImporter.FromLink($"vless://{id}@example.com:443?security=tls");
    var catalog = new SubscriptionCatalog();
    catalog.Replace([server]);
    var factory = new FakeCoreFactory();
    var client = new HeadlessClient(factory, new ServerScanner(new FakeProfileProbe([server.Id])),
        new ServerSelectionPolicy(), (_, _) => Task.FromResult(true));
    try
    {
        Require(client.EvaluateAsync(catalog).GetAwaiter().GetResult().ActiveServerId == server.Id);
        catalog.SetPreferences(server.Id, new(false));
        var result = client.EvaluateAsync(catalog).GetAwaiter().GetResult();
        Require(result.ActiveServerId is null && result.Changed && client.Port is null && factory.Cores[0].Disposed);
    }
    finally { client.DisposeAsync().AsTask().GetAwaiter().GetResult(); }
});
Test("TUN preflight rejects ambiguous and conflicting interfaces", () =>
{
    var adapter = Guid.NewGuid();
    var snapshot = new NetworkStateSnapshot([new("0.0.0.0/0", "192.0.2.1", 4, 20)],
        [new(4, adapter.ToString(), "VPN", "IPv4", 10, "Disabled", "Disabled", "Disabled", "Enabled", "")]);
    var options = new TunCandidateOptions("SeekerTun", Guid.NewGuid(), "VPN", ["1.1.1.1"], RouteIpv6: false);
    var result = TunPreflight.Evaluate(snapshot, options);
    Require(result.Blockers.Count == 0 && result.Warnings.Count > 0);
    Require(TunPreflight.Evaluate(snapshot, options with { TunnelGuid = adapter }).Blockers.Count > 0);
    Require(TunPreflight.Evaluate(snapshot, options with { OutboundInterface = "missing" }).Blockers.Count > 0);
    var duplicate = snapshot with { Interfaces = [snapshot.Interfaces[0], snapshot.Interfaces[0] with { Index = 5, AdapterId = Guid.NewGuid().ToString() }] };
    Require(TunPreflight.Evaluate(duplicate, options).Blockers.Count > 0);
});
Test("Shared CDN addresses cannot exhaust candidate memory or create process groups", () =>
{
    var dns = Enumerable.Range(1, 100).Select(i => new DnsCacheEntry($"h{i}.example", $"h{i}.example", "A", "192.0.2.1")).ToArray();
    var tcp = Enumerable.Range(1, 100).Select(i => new TcpObservation("127.0.0.1", i, "192.0.2.1", 443, "Established", i)).ToArray();
    var processes = Enumerable.Range(1, 100).Select(i => new ProcessIdentity(i, "game", 50)).ToArray();
    var snapshot = new WindowsNetworkSnapshot(dns, tcp, [], true, true, true, processes, 100);
    bool limited = false;
    try { WindowsNetworkObserver.FindCandidates(snapshot); } catch (InvalidOperationException) { limited = true; }
    Require(limited);
    Require(WindowsNetworkObserver.FindProcessGroups(snapshot, new HashSet<string> { "game" }).Count == 0);
});
Test("Domain evidence distinguishes aliases from shared addresses", () =>
{
    var snapshot = new WindowsNetworkSnapshot(
        [new("a.example", "a.example", "CNAME", "b.example."),
         new("b.example", "b.example", "CNAME", "c.example."),
         new("c.example", "c.example", "A", "192.0.2.1"),
         new("other.example", "other.example", "A", "192.0.2.1")], [], [], true, true, true);
    Require(DomainEvidence.Evaluate(snapshot, "A.example.", "c.example").CnameLinked == true);
    var shared = DomainEvidence.Evaluate(snapshot, "c.example", "other.example");
    Require(shared.CnameLinked == false && shared.SharedAddress == true && shared.SameProcess is null);
    var siblings = snapshot with { Dns = [new("a.example", "a.example", "CNAME", "c.example"),
        new("b.example", "b.example", "CNAME", "c.example")] };
    Require(DomainEvidence.Evaluate(siblings, "a.example", "b.example").CnameLinked == false);
    var unavailable = DomainEvidence.Evaluate(snapshot with { DnsAvailable = false }, "a.example", "b.example");
    Require(unavailable.CnameLinked is null && unavailable.SharedAddress is null);
    var cycle = snapshot with { Dns = [new("a.example", "a.example", "CNAME", "b.example"),
        new("b.example", "b.example", "CNAME", "a.example")] };
    Require(DomainEvidence.Evaluate(cycle, "a.example", "b.example").CnameLinked is null);
});
Test("Domain evidence treats process matches as tentative and excludes ambiguous IPs", () =>
{
    var snapshot = new WindowsNetworkSnapshot(
        [new("a.example", "a.example", "A", "192.0.2.1"), new("b.example", "b.example", "A", "192.0.2.2")],
        [new("127.0.0.1", 1, "192.0.2.1", 443, "Established", 7),
         new("127.0.0.1", 2, "192.0.2.2", 443, "Established", 7)], [], true, true, true,
        [new(7, "game", 50)], 100);
    Require(DomainEvidence.Evaluate(snapshot, "a.example", "b.example").SameProcess == true);
    var ambiguous = snapshot with { Dns = [..snapshot.Dns, new("cdn.example", "cdn.example", "A", "192.0.2.1")] };
    Require(DomainEvidence.Evaluate(ambiguous, "a.example", "b.example").SameProcess == false);
    Require(DomainEvidence.Evaluate(snapshot with { CapturedBeforeTcpUtcTicks = 40 }, "a.example", "b.example").SameProcess == false);
    Require(DomainEvidence.Evaluate(snapshot with { TcpAvailable = false }, "a.example", "b.example").SameProcess is null);
});
Test("Routing editor preserves settings and edits symmetric links", () =>
{
    var editor = RoutingRuleEditor.Parse("""{"proxyHosts":["A.example"],"directHosts":[],"selection":{"maxLatencyMs":123},"relatedHosts":[["a.example","b.example"]]}""");
    editor.SetRelation("B.example.", "a.example", false);
    editor.SetOverride("a.example", false);
    using var doc = JsonDocument.Parse(editor.ToJson());
    var root = doc.RootElement;
    Require(root.GetProperty("selection").GetProperty("maxLatencyMs").GetInt32() == 123);
    Require(root.GetProperty("proxyHosts").GetArrayLength() == 0);
    Require(root.GetProperty("directHosts")[0].GetString() == "a.example");
    Require(root.GetProperty("relatedHosts").GetArrayLength() == 0);
    Require(root.GetProperty("separateHosts").GetArrayLength() == 1);
    editor.SetOverride("a.example", true);
    editor.SetRelation("a.example", "b.example", true);
    var rules = RoutingRuleEditor.Parse(editor.ToJson()).CreateRules();
    Require(rules.Decide("b.example", DateTimeOffset.UtcNow).UseProxy);
    editor.SetRelation("a.example", "b.example", false);
    editor.SetRelation("a.example", "b.example", null);
    editor.SetOverride("A.example", null);
    using var cleared = JsonDocument.Parse(editor.ListJson());
    Require(cleared.RootElement.GetProperty("separateHosts").GetArrayLength() == 0);
    Require(!cleared.RootElement.TryGetProperty("selection", out _));
});
Test("Routing editor rejects ambiguous and invalid rules", () =>
{
    static void Reject(Action action)
    {
        try { action(); } catch (Exception ex) when (ex is ArgumentException or FormatException or JsonException or IOException) { return; }
        throw new InvalidOperationException();
    }
    Reject(() => RoutingRuleEditor.Parse("""{"proxyHosts":["a.example"],"directHosts":["A.example."]}"""));
    Reject(() => RoutingRuleEditor.Parse("""{"proxyHosts":[],"proxyHosts":[]}"""));
    Reject(() => RoutingRuleEditor.Parse("""{"proxyHosts":[],"relatedHosts":[["a.example","b.example"]],"separateHosts":[["b.example","a.example"]]}"""));
    var editor = RoutingRuleEditor.Parse("""{"proxyHosts":[]}""");
    Reject(() => editor.SetRelation("a.example", "A.example.", true));
    Reject(() => editor.SetOverride("https://a.example/", true));
});
Test("TUN preflight requires an outbound interface for each routed address family", () =>
{
    var iface = new NetworkInterfaceState(4, Guid.NewGuid().ToString(), "VPN", "IPv4", 10,
        "Disabled", "Disabled", "Disabled", "Enabled", "");
    var snapshot = new NetworkStateSnapshot([], [iface]);
    var options = new TunCandidateOptions("SeekerTun", Guid.NewGuid(), "VPN", ["1.1.1.1"]);
    Require(TunPreflight.Evaluate(snapshot, options).Blockers.Contains("OutboundIpv6Unavailable"));
    Require(TunPreflight.Evaluate(snapshot, options with { RouteIpv6 = false }).Blockers.Count == 0);
    Require(TunPreflight.Evaluate(snapshot, options with { RouteIpv4 = false, RouteIpv6 = false })
        .Blockers.Contains("CandidateRoutesRequired"));
    var v6 = iface with { Family = "IPv6" };
    Require(TunPreflight.Evaluate(snapshot with { Interfaces = [iface, v6] }, options).Blockers.Count == 0);
});
Test("TUN preflight blocks outbound settings that can change or loop traffic", () =>
{
    var adapter = Guid.NewGuid().ToString();
    var iface = new NetworkInterfaceState(4, adapter, "VPN", "IPv4", 10,
        "Disabled", "Disabled", "Disabled", "Enabled", "");
    var snapshot = new NetworkStateSnapshot([], [iface]);
    var options = new TunCandidateOptions("SeekerTun", Guid.NewGuid(), "VPN", ["1.1.1.1"], true, false);
    Require(TunPreflight.Evaluate(snapshot, options).Blockers.Count == 0);
    Require(TunPreflight.Evaluate(snapshot with { Interfaces = [iface with { WeakHostSend = "Enabled" }] }, options)
        .Blockers.Contains("OutboundWeakHostSendWouldChange"));
    Require(TunPreflight.Evaluate(snapshot with { Interfaces = [iface with { Forwarding = "Enabled" }] }, options)
        .Blockers.Contains("OutboundForwardingMayLoop"));
    Require(TunPreflight.Evaluate(snapshot with { Interfaces = [iface with { WeakHostSend = "Unknown" }] }, options)
        .Blockers.Contains("OutboundInterfaceStateUnknown"));
    var unused = iface with { Family = "IPv6", WeakHostSend = "Enabled", Forwarding = "Enabled" };
    Require(TunPreflight.Evaluate(snapshot with { Interfaces = [iface, unused] }, options).Blockers.Count == 0);
    Require(TunPreflight.Evaluate(snapshot, options).Warnings.Contains("TunMayFlushDnsCache"));
});
Test("Route journal is protected and rejects tampering", () =>
{
    if (!OperatingSystem.IsWindows()) return;
    string file = Path.Combine(Path.GetTempPath(), $"seeker-route-test-{Guid.NewGuid():N}.bin");
    try
    {
        var journal = new RouteRecoveryJournal(1, Guid.NewGuid(),
            [new("203.0.113.0/24", "192.0.2.1", Guid.NewGuid().ToString(), null, 20, true)]);
        var store = new RouteJournalStore(new WindowsUserProtector());
        store.Save(file, journal);
        Require(store.Load(file).Changes.Single() == journal.Changes.Single());
        var bytes = File.ReadAllBytes(file);
        Require(!Encoding.UTF8.GetString(bytes).Contains("203.0.113.0"));
        bytes[^1] ^= 0x80;
        File.WriteAllBytes(file, bytes);
        try { store.Load(file); }
        catch (System.Security.Cryptography.CryptographicException) { return; }
        throw new InvalidOperationException();
    }
    finally { if (File.Exists(file)) File.Delete(file); }
});
Test("Recovery refuses ambiguous or externally modified routes", () =>
{
    var adapter = Guid.NewGuid().ToString();
    var snapshot = new NetworkStateSnapshot([new("203.0.113.0/24", "192.0.2.1", 4, 20)],
        [new(4, adapter, "VPN", "IPv4", 10, "Disabled", "Disabled", "Disabled", "Enabled", "")]);
    var change = new RouteChange("203.0.113.0/24", "192.0.2.1", adapter, null, 20, true);
    var journal = new RouteRecoveryJournal(1, Guid.NewGuid(), [change]);
    var plan = RouteRecovery.Plan(journal, snapshot);
    Require(plan.Actions.Count == 1 && plan.Actions[0].RestoreMetric is null && plan.Conflicts == 0);
    Require(RouteRecovery.Plan(journal with { Changes = [change with { Confirmed = false }] }, snapshot).Conflicts == 1);
    Require(RouteRecovery.Plan(journal, snapshot with { Routes = [snapshot.Routes[0] with { Metric = 99 }] }).Conflicts == 1);
    Require(RouteRecovery.Plan(journal, snapshot with { Routes = [] }).Actions.Count == 0);
});
Test("Recovery identifies equivalent IPv6 route addresses", () =>
{
    var adapter = Guid.NewGuid().ToString();
    var journal = new RouteRecoveryJournal(1, Guid.NewGuid(),
        [new("2001:db8::/32", "2001:0db8:0:0:0:0:0:1", adapter, null, 20, true)]);
    var snapshot = new NetworkStateSnapshot([new("2001:db8::/32", "2001:db8::1", 4, 20)],
        [new(4, adapter, "VPN", "IPv6", 10, "Disabled", "Disabled", "Disabled", "Enabled", "")]);
    var plan = RouteRecovery.Plan(journal, snapshot);
    Require(plan.Actions.Count == 1 && plan.Conflicts == 0 && plan.Actions[0].RestoreMetric is null);
    var duplicate = snapshot with { Routes = [snapshot.Routes[0], snapshot.Routes[0] with { NextHop = journal.Changes[0].NextHop }] };
    Require(RouteRecovery.Plan(journal, duplicate).Conflicts == 1);
});
Test("Route transaction restores confirmed changes after partial failure", () =>
{
    string adapter = Guid.NewGuid().ToString();
    var backend = new MemoryRouteBackend(adapter) { FailPrefix = "198.51.100.0/24" };
    var storage = new MemoryRouteStorage();
    var journal = new RouteRecoveryJournal(1, Guid.NewGuid(),
        [new("203.0.113.0/24", "192.0.2.1", adapter, null, 20, false),
         new("198.51.100.0/24", "192.0.2.1", adapter, null, 30, false)]);
    try { new RouteTransaction(backend, storage).ApplyAsync(journal).GetAwaiter().GetResult(); }
    catch (RouteTransactionException ex)
    {
        Require(ex.Recovery == new RouteTransactionRecovery(1, 0));
        Require(backend.Metrics.Count == 0 && storage.Load().Changes[0].Confirmed);
        return;
    }
    throw new InvalidOperationException();
});
Test("Route transaction preserves externally changed routes during rollback", () =>
{
    string adapter = Guid.NewGuid().ToString();
    var backend = new MemoryRouteBackend(adapter) { FailPrefix = "198.51.100.0/24", ChangeOnFailure = true };
    var storage = new MemoryRouteStorage();
    var journal = new RouteRecoveryJournal(1, Guid.NewGuid(),
        [new("203.0.113.0/24", "192.0.2.1", adapter, null, 20, false),
         new("198.51.100.0/24", "192.0.2.1", adapter, null, 30, false)]);
    try { new RouteTransaction(backend, storage).ApplyAsync(journal).GetAwaiter().GetResult(); }
    catch (RouteTransactionException ex)
    {
        Require(ex.Recovery == new RouteTransactionRecovery(0, 1));
        Require(backend.Metrics["203.0.113.0/24"] == 99);
        return;
    }
    throw new InvalidOperationException();
});
Test("Guarded routes start only after readiness and recover if the guard exits", () =>
{
    var adapter = Guid.NewGuid();
    var backend = new MemoryRouteBackend(adapter.ToString(), "0.0.0.0");
    var storage = new MemoryRouteStorage();
    var journal = new RouteRecoveryJournal(1, Guid.NewGuid(),
        [new("203.0.113.0/24", "0.0.0.0", adapter.ToString(), null, 20, false)]);
    var guard = new MemoryRecoveryGuard();
    var session = GuardedRouteTransaction.StartAsync(journal, adapter, backend, storage, _ =>
    {
        Require(backend.Metrics.Count == 0);
        return Task.FromResult<IRouteRecoveryGuard>(guard);
    }).GetAwaiter().GetResult();
    Require(backend.Metrics.Count == 1);
    guard.Crash();
    session.GuardMonitor.WaitAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();
    Require(backend.Metrics.Count == 0 && guard.Disarmed == true);
    Require(session.StopAsync().GetAwaiter().GetResult() == new RouteTransactionRecovery(1, 0));
});
Test("Guarded routes preserve the guard when recovery conflicts", () =>
{
    var adapter = Guid.NewGuid();
    var backend = new MemoryRouteBackend(adapter.ToString(), "0.0.0.0");
    var storage = new MemoryRouteStorage();
    var journal = new RouteRecoveryJournal(1, Guid.NewGuid(),
        [new("203.0.113.0/24", "0.0.0.0", adapter.ToString(), null, 20, false)]);
    var guard = new MemoryRecoveryGuard();
    var session = GuardedRouteTransaction.StartAsync(journal, adapter, backend, storage,
        _ => Task.FromResult<IRouteRecoveryGuard>(guard)).GetAwaiter().GetResult();
    backend.Metrics["203.0.113.0/24"] = 99;
    Require(session.StopAsync().GetAwaiter().GetResult() == new RouteTransactionRecovery(0, 1));
    Require(guard.Disarmed == false && backend.Metrics["203.0.113.0/24"] == 99);
});
Test("Guarded routes reject a missing or exited guard before writing", () =>
{
    var adapter = Guid.NewGuid();
    var backend = new MemoryRouteBackend(adapter.ToString(), "0.0.0.0");
    var storage = new MemoryRouteStorage();
    var journal = new RouteRecoveryJournal(1, Guid.NewGuid(),
        [new("203.0.113.0/24", "0.0.0.0", adapter.ToString(), null, 20, false)]);
    var guard = new MemoryRecoveryGuard();
    guard.Crash();
    static void Reject(Task<GuardedRouteTransaction> task)
    {
        try { task.GetAwaiter().GetResult(); } catch (IOException) { return; }
        throw new InvalidOperationException();
    }
    Reject(GuardedRouteTransaction.StartAsync(journal, adapter, backend, storage,
        _ => Task.FromException<IRouteRecoveryGuard>(new IOException("Not ready."))));
    Reject(GuardedRouteTransaction.StartAsync(journal, adapter, backend, storage,
        _ => Task.FromResult<IRouteRecoveryGuard>(guard)));
    Require(backend.Metrics.Count == 0 && guard.Disarmed == false);
    try { storage.Load(); throw new InvalidOperationException(); } catch (IOException) { }
});
Test("Guarded routes disarm after successful restoration", () =>
{
    var adapter = Guid.NewGuid();
    var backend = new MemoryRouteBackend(adapter.ToString(), "0.0.0.0");
    var storage = new MemoryRouteStorage();
    var journal = new RouteRecoveryJournal(1, Guid.NewGuid(),
        [new("203.0.113.0/24", "0.0.0.0", adapter.ToString(), null, 20, false)]);
    var guard = new MemoryRecoveryGuard();
    var session = GuardedRouteTransaction.StartAsync(journal, adapter, backend, storage,
        _ => Task.FromResult<IRouteRecoveryGuard>(guard)).GetAwaiter().GetResult();
    Require(session.StopAsync().GetAwaiter().GetResult() == new RouteTransactionRecovery(1, 0));
    session.GuardMonitor.WaitAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();
    Require(backend.Metrics.Count == 0 && guard.Disarmed == true);
});
Test("Windows route integration rejects missing approval before touching files or network", () =>
{
    var journal = new RouteRecoveryJournal(1, Guid.NewGuid(), []);
    try
    {
        GuardedRouteTransaction.StartWindowsAsync(false, journal, Guid.NewGuid(), "Test", "unused", "unused", new Dictionary<string, string>());
        throw new InvalidOperationException();
    }
    catch (UnauthorizedAccessException) { }
});
Test("Client restores guarded routes before disposing its core", () =>
{
    var server = XraySubscriptionImporter.FromLink($"vless://{id}@example.com:443?security=tls");
    var catalog = new SubscriptionCatalog(); catalog.Replace([server]);
    var cores = new FakeCoreFactory();
    var client = new HeadlessClient(cores, new ServerScanner(new FakeProfileProbe([server.Id])),
        new ServerSelectionPolicy(), (_, _) => Task.FromResult(true));
    var owned = Guid.NewGuid(); var outbound = Guid.NewGuid();
    var backend = new ClientRouteTestBackend(owned, outbound) { BeforeChange = () => Require(!cores.Cores[0].Disposed) };
    var request = new RouteSafetyRequest(owned, outbound, ["198.51.100.1"], [new("203.0.113.0/24", "0.0.0.0", 20)]);
    var guard = new MemoryRecoveryGuard();
    try
    {
        client.EvaluateAsync(catalog).GetAwaiter().GetResult();
        client.StartGuardedRoutesAsync(true, request, backend, new MemoryRouteStorage(),
            (_, _) => Task.FromResult<IRouteRecoveryGuard>(guard)).GetAwaiter().GetResult();
        Require(backend.Count == 1);
    }
    finally { client.DisposeAsync().AsTask().GetAwaiter().GetResult(); }
    Require(backend.Count == 0 && guard.Disarmed == true && cores.Cores[0].Disposed);
});
Test("Client rejects guarded routes without approval or a running core", () =>
{
    var owned = Guid.NewGuid(); var outbound = Guid.NewGuid();
    var backend = new ClientRouteTestBackend(owned, outbound);
    var request = new RouteSafetyRequest(owned, outbound, ["198.51.100.1"], [new("203.0.113.0/24", "0.0.0.0", 20)]);
    var client = new HeadlessClient(new FakeCoreFactory(), new ServerScanner(new FakeProfileProbe([])),
        new ServerSelectionPolicy(), (_, _) => Task.FromResult(true));
    int starts = 0;
    Task<IRouteRecoveryGuard> Guard(RouteRecoveryJournal _, CancellationToken token) { starts++; return Task.FromResult<IRouteRecoveryGuard>(new MemoryRecoveryGuard()); }
    try
    {
        try { client.StartGuardedRoutesAsync(false, request, backend, new MemoryRouteStorage(), Guard).GetAwaiter().GetResult(); throw new Exception(); }
        catch (UnauthorizedAccessException) { }
        try { client.StartGuardedRoutesAsync(true, request, backend, new MemoryRouteStorage(), Guard).GetAwaiter().GetResult(); throw new Exception(); }
        catch (InvalidOperationException) { }
        Require(starts == 0 && backend.Count == 0);
    }
    finally { client.DisposeAsync().AsTask().GetAwaiter().GetResult(); }
});
Test("Client withdraws guarded routes before replacing a failed core", () =>
{
    var server = XraySubscriptionImporter.FromLink($"vless://{id}@example.com:443?security=tls");
    var catalog = new SubscriptionCatalog(); catalog.Replace([server]);
    var cores = new FakeCoreFactory();
    var client = new HeadlessClient(cores, new ServerScanner(new FakeProfileProbe([server.Id])),
        new ServerSelectionPolicy(), (_, _) => Task.FromResult(true));
    var owned = Guid.NewGuid(); var outbound = Guid.NewGuid();
    var backend = new ClientRouteTestBackend(owned, outbound) { BeforeChange = () => Require(!cores.Cores[0].Disposed) };
    var request = new RouteSafetyRequest(owned, outbound, ["198.51.100.1"], [new("203.0.113.0/24", "0.0.0.0", 20)]);
    var guard = new MemoryRecoveryGuard();
    try
    {
        client.EvaluateAsync(catalog).GetAwaiter().GetResult();
        client.StartGuardedRoutesAsync(true, request, backend, new MemoryRouteStorage(),
            (_, _) => Task.FromResult<IRouteRecoveryGuard>(guard)).GetAwaiter().GetResult();
        cores.Cores[0].IsRunning = false;
        var result = client.EvaluateAsync(catalog).GetAwaiter().GetResult();
        Require(result.Changed && cores.Cores.Count == 2 && cores.Cores[0].Disposed);
        Require(backend.Count == 0 && guard.Disarmed == true);
    }
    finally { client.DisposeAsync().AsTask().GetAwaiter().GetResult(); }
});
Test("Client rejects unsafe routes before starting the guard", () =>
{
    var server = XraySubscriptionImporter.FromLink($"vless://{id}@example.com:443?security=tls");
    var catalog = new SubscriptionCatalog(); catalog.Replace([server]);
    var client = new HeadlessClient(new FakeCoreFactory(), new ServerScanner(new FakeProfileProbe([server.Id])),
        new ServerSelectionPolicy(), (_, _) => Task.FromResult(true));
    var owned = Guid.NewGuid(); var outbound = Guid.NewGuid();
    var backend = new ClientRouteTestBackend(owned, outbound);
    var request = new RouteSafetyRequest(owned, outbound, ["203.0.113.1"], [new("203.0.113.0/24", "0.0.0.0", 20)]);
    int starts = 0;
    try
    {
        client.EvaluateAsync(catalog).GetAwaiter().GetResult();
        try
        {
            client.StartGuardedRoutesAsync(true, request, backend, new MemoryRouteStorage(),
                (_, _) => { starts++; return Task.FromResult<IRouteRecoveryGuard>(new MemoryRecoveryGuard()); })
                .GetAwaiter().GetResult();
            throw new Exception();
        }
        catch (IOException) { }
        Require(starts == 0 && backend.Count == 0);
    }
    finally { client.DisposeAsync().AsTask().GetAwaiter().GetResult(); }
});
Test("Client withdraws guarded routes before routing refresh", () =>
{
    var server = XraySubscriptionImporter.FromLink($"vless://{id}@example.com:443?security=tls");
    var catalog = new SubscriptionCatalog(); catalog.Replace([server]);
    var cores = new FakeRoutingFactory();
    var client = new HeadlessClient(cores, new ServerScanner(new FakeProfileProbe([server.Id])),
        new ServerSelectionPolicy(), (_, _) => Task.FromResult(true));
    var owned = Guid.NewGuid(); var outbound = Guid.NewGuid();
    var backend = new ClientRouteTestBackend(owned, outbound);
    var request = new RouteSafetyRequest(owned, outbound, ["198.51.100.1"], [new("203.0.113.0/24", "0.0.0.0", 20)]);
    var guard = new MemoryRecoveryGuard();
    try
    {
        client.EvaluateAsync(catalog).GetAwaiter().GetResult();
        client.StartGuardedRoutesAsync(true, request, backend, new MemoryRouteStorage(),
            (_, _) => Task.FromResult<IRouteRecoveryGuard>(guard)).GetAwaiter().GetResult();
        cores.Refresh = true;
        Require(client.RefreshRoutingAsync(catalog).GetAwaiter().GetResult());
        Require(backend.Count == 0 && guard.Disarmed == true);
    }
    finally { client.DisposeAsync().AsTask().GetAwaiter().GetResult(); }
});
Test("Process exit watch binds to the original child identity", () =>
{
    string executable = Environment.ProcessPath ?? throw new IOException("No process path.");
    var info = new ProcessStartInfo(executable) { UseShellExecute = false, RedirectStandardInput = true, CreateNoWindow = true };
    if (Path.GetFileNameWithoutExtension(executable).Equals("dotnet", StringComparison.OrdinalIgnoreCase))
        info.ArgumentList.Add(typeof(MemoryRouteBackend).Assembly.Location);
    info.ArgumentList.Add("--watchdog-parent");
    using var child = Process.Start(info) ?? throw new IOException("Child failed to start.");
    try
    {
        long start = child.StartTime.ToUniversalTime().Ticks;
        try { using var wrong = ProcessExitWatch.Open(child.Id, start + 1); throw new InvalidOperationException(); }
        catch (IOException) { }
        using var watch = ProcessExitWatch.Open(child.Id, start);
        var exit = watch.WaitAsync();
        Require(!exit.IsCompleted);
        child.StandardInput.WriteLine("exit");
        child.StandardInput.Close();
        exit.WaitAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();
        Require(child.HasExited && child.ExitCode == 0);
    }
    finally { if (!child.HasExited) { child.Kill(); child.WaitForExit(); } }
});
Test("Recovery watchdog waits for exit and validates journal scope", () =>
{
    var adapter = Guid.NewGuid();
    var transactionId = Guid.NewGuid();
    var backend = new MemoryRouteBackend(adapter.ToString(), "0.0.0.0");
    backend.Metrics["203.0.113.0/24"] = 20;
    var storage = new MemoryRouteStorage();
    storage.Create(new(1, transactionId, [new("203.0.113.0/24", "0.0.0.0", adapter.ToString(), null, 20, true)]));
    var parent = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
    var recovery = RouteRecoveryWatchdog.RecoverAfterExitAsync(parent.Task, transactionId, adapter, backend, storage);
    Require(!recovery.IsCompleted && backend.Metrics.Count == 1);
    parent.SetResult();
    Require(recovery.GetAwaiter().GetResult() == new RouteTransactionRecovery(1, 0) && backend.Metrics.Count == 0);

    backend.Metrics["203.0.113.0/24"] = 20;
    static void Reject(Task<RouteTransactionRecovery> task)
    {
        try { task.GetAwaiter().GetResult(); } catch (IOException) { return; }
        throw new InvalidOperationException();
    }
    Reject(RouteRecoveryWatchdog.RecoverAfterExitAsync(Task.CompletedTask, Guid.NewGuid(), adapter, backend, storage));
    Reject(RouteRecoveryWatchdog.RecoverAfterExitAsync(Task.CompletedTask, transactionId, Guid.NewGuid(), backend, storage));
    Require(backend.Metrics.Count == 1);
});
Test("Cancelled recovery never reads or changes routes", () =>
{
    var adapter = Guid.NewGuid();
    var backend = new MemoryRouteBackend(adapter.ToString(), "0.0.0.0");
    backend.Metrics["203.0.113.0/24"] = 20;
    var storage = new MemoryRouteStorage();
    var parent = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
    using var cancellation = new CancellationTokenSource();
    var recovery = RouteRecoveryWatchdog.RecoverAfterExitAsync(parent.Task, Guid.NewGuid(), adapter,
        backend, storage, cancellation.Token);
    cancellation.Cancel();
    try { recovery.GetAwaiter().GetResult(); }
    catch (OperationCanceledException) { Require(backend.Metrics.Count == 1); return; }
    throw new InvalidOperationException();
});
Test("Recovery watchdog leaves unconfirmed and default routes untouched", () =>
{
    var adapter = Guid.NewGuid();
    var id = Guid.NewGuid();
    var backend = new MemoryRouteBackend(adapter.ToString(), "0.0.0.0");
    backend.Metrics["203.0.113.0/24"] = 20;
    var storage = new MemoryRouteStorage();
    storage.Create(new(1, id, [new("203.0.113.0/24", "0.0.0.0", adapter.ToString(), null, 20, false)]));
    Require(RouteRecoveryWatchdog.RecoverAfterExitAsync(Task.CompletedTask, id, adapter, backend, storage)
        .GetAwaiter().GetResult() == new RouteTransactionRecovery(0, 1));
    Require(backend.Metrics.Count == 1);
    var invalid = new MemoryRouteStorage();
    invalid.Create(new(1, id, [new("0.0.0.0/0", "0.0.0.0", adapter.ToString(), null, 20, true)]));
    try { RouteRecoveryWatchdog.RecoverAfterExitAsync(Task.CompletedTask, id, adapter, backend, invalid).GetAwaiter().GetResult(); }
    catch (IOException) { Require(backend.Metrics.Count == 1); return; }
    throw new InvalidOperationException();
});
Test("Route transaction recovers only confirmed changes", () =>
{
    string adapter = Guid.NewGuid().ToString();
    var backend = new MemoryRouteBackend(adapter);
    var storage = new MemoryRouteStorage();
    var journal = new RouteRecoveryJournal(1, Guid.NewGuid(),
        [new("203.0.113.0/24", "192.0.2.1", adapter, null, 20, false)]);
    var transaction = new RouteTransaction(backend, storage);
    transaction.ApplyAsync(journal).GetAwaiter().GetResult();
    Require(storage.Load().Changes[0].Confirmed && backend.Metrics["203.0.113.0/24"] == 20);
    Require(transaction.RecoverAsync().GetAwaiter().GetResult() == new RouteTransactionRecovery(1, 0));
    Require(transaction.RecoverAsync().GetAwaiter().GetResult() == new RouteTransactionRecovery(0, 0));
    Require(backend.Metrics.Count == 0);
});
Test("Route recovery leaves an unconfirmed write for manual review", () =>
{
    string adapter = Guid.NewGuid().ToString();
    var backend = new MemoryRouteBackend(adapter);
    backend.Metrics["203.0.113.0/24"] = 20;
    var storage = new MemoryRouteStorage();
    storage.Create(new(1, Guid.NewGuid(),
        [new("203.0.113.0/24", "192.0.2.1", adapter, null, 20, false)]));
    var result = new RouteTransaction(backend, storage).RecoverAsync().GetAwaiter().GetResult();
    Require(result == new RouteTransactionRecovery(0, 1) && backend.Metrics["203.0.113.0/24"] == 20);
});
Test("Existing route journal prevents a new transaction", () =>
{
    string adapter = Guid.NewGuid().ToString();
    var backend = new MemoryRouteBackend(adapter);
    var storage = new MemoryRouteStorage();
    var journal = new RouteRecoveryJournal(1, Guid.NewGuid(),
        [new("203.0.113.0/24", "192.0.2.1", adapter, null, 20, false)]);
    storage.Create(journal);
    try { new RouteTransaction(backend, storage).ApplyAsync(journal with { TransactionId = Guid.NewGuid() }).GetAwaiter().GetResult(); }
    catch (IOException)
    {
        Require(backend.Metrics.Count == 0 && storage.Load().TransactionId == journal.TransactionId);
        return;
    }
    throw new InvalidOperationException();
});
Test("File route storage refuses replacement by another transaction", () =>
{
    if (!OperatingSystem.IsWindows()) return;
    string path = Path.Combine(Path.GetTempPath(), $"seeker-transaction-test-{Guid.NewGuid():N}.bin");
    try
    {
        var storage = new FileRouteTransactionStorage(path, new WindowsUserProtector());
        var journal = new RouteRecoveryJournal(1, Guid.NewGuid(),
            [new("203.0.113.0/24", "192.0.2.1", Guid.NewGuid().ToString(), null, 20, false)]);
        storage.Create(journal);
        try { storage.Save(journal with { TransactionId = Guid.NewGuid() }); }
        catch (IOException) { Require(storage.Load().TransactionId == journal.TransactionId); return; }
        throw new InvalidOperationException();
    }
    finally { if (File.Exists(path)) File.Delete(path); }
});
Test("Windows route backend rejects another adapter before starting PowerShell", () =>
{
    var backend = new WindowsRouteBackend(Guid.NewGuid(), "Owned");
    var change = new RouteChange("203.0.113.0/24", "192.0.2.1", Guid.NewGuid().ToString(), null, 20, false);
    try { backend.TryChangeAsync(change, null, 20, CancellationToken.None).GetAwaiter().GetResult(); }
    catch (ArgumentException) { return; }
    throw new InvalidOperationException();
});
Test("Network state comparison detects route and interface changes", () =>
{
    var before = new NetworkStateSnapshot(
        [new("0.0.0.0/0", "192.0.2.1", 4, 25)],
        [new(4, "adapter", "VPN", "IPv4", 10, "Disabled", "Disabled", "Disabled", "Enabled", "192.0.2.53")]);
    var same = new NetworkStateSnapshot(before.Routes.ToArray(), before.Interfaces.ToArray());
    Require(NetworkStateComparison.Compare(before, same).IsUnchanged);
    var after = new NetworkStateSnapshot(
        [new("0.0.0.0/0", "192.0.2.1", 4, 30), new("203.0.113.0/24", "192.0.2.1", 4, 5)],
        [before.Interfaces[0] with { WeakHostSend = "Enabled" }]);
    var diff = NetworkStateComparison.Compare(before, after);
    Require(!diff.IsUnchanged && diff.AddedRoutes == 1 && diff.ChangedRoutes == 1 && diff.ChangedInterfaces == 1);
});
Test("SOCKS failure policy separates direct, proxy and unknown traffic", () =>
{
    Require(ExerciseFailureRoute(TrafficRouteClass.Direct, new(SocksFailureMode.Direct, SocksFailureMode.Reject))
        .GetAwaiter().GetResult() == (true, true));
    Require(ExerciseFailureRoute(TrafficRouteClass.Proxy, new(SocksFailureMode.Direct, SocksFailureMode.Reject))
        .GetAwaiter().GetResult() == (false, false));
    Require(ExerciseFailureRoute(TrafficRouteClass.Unknown, new(SocksFailureMode.Direct, SocksFailureMode.Direct))
        .GetAwaiter().GetResult() == (false, false));
    Require(ExerciseFailureRoute(TrafficRouteClass.Proxy, new(SocksFailureMode.Reject, SocksFailureMode.Direct))
        .GetAwaiter().GetResult() == (true, true));
    Require(ExerciseFailureRoute(TrafficRouteClass.Proxy, new(SocksFailureMode.Direct, SocksFailureMode.Direct), 2)
        .GetAwaiter().GetResult() == (false, false));
    Require(ExerciseFailureRoute(TrafficRouteClass.Proxy, new(SocksFailureMode.Direct, SocksFailureMode.Direct), 0)
        .GetAwaiter().GetResult() == (true, false));
    Require(ExerciseFailureRoute(TrafficRouteClass.Proxy, new(SocksFailureMode.Reject, SocksFailureMode.Direct),
        knownUnavailable: true).GetAwaiter().GetResult() == (true, true));
    Require(ExerciseFailureRoute(TrafficRouteClass.Proxy, new(SocksFailureMode.Direct, SocksFailureMode.Reject),
        knownUnavailable: true).GetAwaiter().GetResult() == (false, false));
    var rules = new RoutingRules();
    rules.SetOverride("direct.example", false);
    rules.SetOverride("proxy.example", true);
    var now = DateTimeOffset.UtcNow;
    Require(rules.ClassifyFailureRoute("direct.example", now) == TrafficRouteClass.Direct);
    Require(rules.ClassifyFailureRoute("proxy.example", now) == TrafficRouteClass.Proxy);
    Require(rules.ClassifyFailureRoute("unknown.example", now) == TrafficRouteClass.Unknown);
});
Test("SOCKS clients send domain names and IPv6 addresses to the proxy", () =>
{
    foreach (bool tlsProbe in new[] { false, true })
    {
        var domain = CaptureSocksRequest(new Uri("https://seeker-test.invalid/"), tlsProbe).GetAwaiter().GetResult();
        Require(domain.Type == 3 && domain.Host == "seeker-test.invalid" && domain.Port == 443);
        var ipv6 = CaptureSocksRequest(new Uri("https://[2001:db8::1]/"), tlsProbe).GetAwaiter().GetResult();
        Require(ipv6.Type == 4 && ipv6.Host == "2001:db8::1" && ipv6.Port == 443);
    }
});
Test("TLS latency probe rejects a failed SOCKS connection", () =>
{
    using var listener = new TcpListener(IPAddress.Loopback, 0);
    listener.Start();
    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
    var serving = Task.Run(async () =>
    {
        using var socket = await listener.AcceptTcpClientAsync(timeout.Token);
        var stream = socket.GetStream();
        await stream.ReadExactlyAsync(new byte[3], timeout.Token);
        await stream.WriteAsync(new byte[] { 5, 0xff }, timeout.Token);
    });
    var sample = SocksTlsProbe.MeasureAsync((IPEndPoint)listener.LocalEndpoint,
        new Uri("https://example.com/"), 1, timeout.Token).GetAwaiter().GetResult();
    serving.GetAwaiter().GetResult();
    Require(sample.Successes == 0 && sample.MedianMs is null);
});
Test("TUN candidate requires explicit interface binding and dual-stack routes", () =>
{
    var server = XraySubscriptionImporter.FromLink($"vless://{id}@example.com:443?security=none");
    var options = new TunCandidateOptions("SeekerTun", Guid.NewGuid(), "Existing VPN", ["1.1.1.1"]);
    var config = XrayTunCandidate.Build(server, ["example.com"], options);
    var settings = config["inbounds"]![0]!["settings"]!;
    Require(settings["autoOutboundsInterface"]!.GetValue<string>() == "Existing VPN");
    Require(settings["autoSystemRoutingTable"]!.AsArray().Count == 2);
    Require(settings["autoSystemWfpBlockLeak"]!.AsArray().Count == 2);
    try { XrayTunCandidate.Build(server, [], options with { OutboundInterface = "auto" }); }
    catch (ArgumentException) { return; }
    throw new InvalidOperationException();
});
Test("Scoped route planning protects the observed outbound path", () =>
{
    var owned = Guid.NewGuid(); var outbound = Guid.NewGuid();
    var state = new NetworkStateSnapshot(
        [new("0.0.0.0/0", "192.0.2.1", 4, 10)],
        [new(4, outbound.ToString(), "Existing", "IPv4", 10, "Disabled", "Disabled", "Disabled", "Enabled", ""),
         new(9, owned.ToString(), "Seeker", "IPv4", 20, "Disabled", "Disabled", "Disabled", "Disabled", "")]);
    var request = new RouteSafetyRequest(owned, outbound, ["198.51.100.10"],
        [new("203.0.113.0/24", "0.0.0.0", 30)]);
    var valid = RouteSafetyPlanner.Evaluate(state, request);
    Require(valid.Blockers.Count == 0 && valid.Journal?.Changes.Length == 1);
    Require(valid.Journal!.Changes[0].BeforeMetric is null && !valid.Journal.Changes[0].Confirmed);
    var overlap = RouteSafetyPlanner.Evaluate(state, request with { Routes = [new("198.51.100.0/24", "0.0.0.0", 30)] });
    Require(overlap.Journal is null && overlap.Blockers.Contains("ProtectedAddressCovered"));
    var defaults = RouteSafetyPlanner.Evaluate(state, request with { Routes = [new("0.0.0.0/0", "0.0.0.0", 30)] });
    Require(defaults.Journal is null && defaults.Blockers.Contains("DefaultRouteForbidden"));
    var wrongPath = RouteSafetyPlanner.Evaluate(state, request with { OutboundAdapterId = owned });
    Require(wrongPath.Journal is null && wrongPath.Blockers.Contains("DistinctAdaptersRequired"));
    var collision = RouteSafetyPlanner.Evaluate(state with { Routes = [.. state.Routes, new("203.0.113.0/24", "192.0.2.1", 4, 10)] }, request);
    Require(collision.Journal is null && collision.Blockers.Contains("ExistingRouteConflict"));
    var unknownPath = RouteSafetyPlanner.Evaluate(state with { Routes = [.. state.Routes, new("198.51.100.10/32", "0.0.0.0", 77, 1)] }, request);
    Require(unknownPath.Journal is null && unknownPath.Blockers.Contains("ProtectedPathUnknown"));
    var tiedPath = RouteSafetyPlanner.Evaluate(state with { Routes = [.. state.Routes, new("0.0.0.0/0", "0.0.0.0", 9, 0)] }, request);
    Require(tiedPath.Journal is null && tiedPath.Blockers.Contains("ProtectedPathNotExclusivelyOutbound"));
    var duplicate = RouteSafetyPlanner.Evaluate(state, request with { Routes = [.. request.Routes, .. request.Routes] });
    Require(duplicate.Journal is null && duplicate.Blockers.Contains("ProposedRoutesOverlap"));
});
Test("Scoped IPv6 route planning rejects special ranges and missing protection", () =>
{
    var owned = Guid.NewGuid(); var outbound = Guid.NewGuid();
    var state = new NetworkStateSnapshot([new("::/0", "2001:db8::1", 4, 10)],
        [new(4, outbound.ToString(), "Existing", "IPv6", 10, "Disabled", "Disabled", "Disabled", "Enabled", ""),
         new(9, owned.ToString(), "Seeker", "IPv6", 20, "Disabled", "Disabled", "Disabled", "Disabled", "")]);
    var request = new RouteSafetyRequest(owned, outbound, ["2001:db8:1::1"], [new("2001:db8:2::/48", "::", 30)]);
    Require(RouteSafetyPlanner.Evaluate(state, request).Journal?.Changes.Length == 1);
    Require(RouteSafetyPlanner.Evaluate(state, request with { Routes = [new("fe80::/10", "::", 30)] })
        .Blockers.Contains("SpecialUseRouteForbidden"));
    Require(RouteSafetyPlanner.Evaluate(state, request with { ProtectedAddresses = [] })
        .Blockers.Contains("ProtectedAddressesRequired"));
    Require(RouteSafetyPlanner.Evaluate(state, request with { ProtectedAddresses = ["::ffff:198.51.100.1"] })
        .Blockers.Contains("InvalidProtectedAddress"));
    Require(RouteSafetyPlanner.Evaluate(state, request with { Routes = [new("2001:db8:1::/48", "::", 30)] })
        .Blockers.Contains("ProtectedAddressCovered"));
});
Test("DNS UDP probe rejects mismatched and truncated responses", () =>
{
    byte[] query = UdpDnsProbe.CreateQuery();
    byte[] response = query.Concat(Convert.FromHexString("C00C000100010000003C0004C0000201")).ToArray();
    response[2] |= 0x80;
    response[7] = 1;
    Require(UdpDnsProbe.Matches(query, response));
    response[0] ^= 1;
    Require(!UdpDnsProbe.Matches(query, response));
    response[0] ^= 1;
    response[2] |= 0x02;
    Require(!UdpDnsProbe.Matches(query, response));
    Require(!UdpDnsProbe.Matches(query, response[..10]));
});
Test("UDP-required selection never chooses a server without UDP", () =>
{
    var now = DateTimeOffset.UtcNow;
    var tcpOnly = new ServerMeasurement("tcp", now, true, 10, 1, 100, 1, 0, UdpReachable: false);
    var udp = tcpOnly with { ServerId = "udp", LatencyMs = 20, UdpReachable = true };
    var policy = new ServerSelectionPolicy { RequireUdp = true };
    Require(policy.Select([tcpOnly, udp], null, now, null).ServerId == "udp");
    Require(policy.Select([tcpOnly], null, now, null).ServerId is null);
});
Test("Routing decisions respect evidence, aliases and explicit overrides", () =>
{
    var rules = new RoutingRules();
    var now = DateTimeOffset.UtcNow;
    rules.ConfirmAlias("api.example.com", "cdn.example.com");
    rules.Observe(new("api.example.com", now, false, true, true));
    Require(!rules.Decide("cdn.example.com", now).UseProxy);
    rules.Observe(new("api.example.com", now.AddSeconds(1), false, true, true));
    Require(rules.Decide("cdn.example.com", now.AddSeconds(1)).UseProxy);
    rules.SetOverride("cdn.example.com", false);
    Require(!rules.Decide("cdn.example.com", now.AddSeconds(1)).UseProxy);
    rules.Separate("api.example.com", "other.example.com");
    rules.ConfirmAlias("api.example.com", "other.example.com");
    Require(!rules.Decide("other.example.com", now.AddSeconds(1)).UseProxy);
    Require(rules.GetProxyHosts(now.AddSeconds(1)).SequenceEqual(new[] { "api.example.com" }));
    Require(rules.GetProxyHosts(now.AddMinutes(11)).Count == 0);
    rules.SetOverride("manual.example.com", true);
    rules.ConfirmAlias("manual.example.com", "related.example.com");
    Require(rules.GetProxyHosts(now.AddMinutes(11)).Contains("manual.example.com"));
    Require(rules.Decide("related.example.com", now.AddMinutes(11)).UseProxy);
    rules.SetOverride("manual.example.com", null);
    Require(!rules.Decide("manual.example.com", now.AddMinutes(11)).UseProxy);
});
Test("Xray routing compiles exact host rules before direct fallback", () =>
{
    var config = System.Text.Json.Nodes.JsonNode.Parse("""{"outbounds":[{"tag":"proxy","protocol":"vless"}]}""")!.AsObject();
    XrayRoutingConfiguration.Apply(config, ["Example.COM.", "192.0.2.1"]);
    var rules = config["routing"]!["rules"]!.AsArray();
    Require(rules.Count == 3);
    Require(rules[0]!["domain"]![0]!.GetValue<string>() == "full:example.com");
    Require(rules[1]!["ip"]![0]!.GetValue<string>() == "192.0.2.1");
    Require(rules[2]!["outboundTag"]!.GetValue<string>() == "direct");
    Require(config["outbounds"]![1]!["protocol"]!.GetValue<string>() == "freedom");
    var healthConfig = System.Text.Json.Nodes.JsonNode.Parse("""{"outbounds":[{"tag":"proxy","protocol":"vless"}]}""")!.AsObject();
    XrayRoutingConfiguration.Apply(healthConfig, [], "health");
    Require(healthConfig["routing"]!["rules"]![0]!["inboundTag"]![0]!.GetValue<string>() == "health");
    Require(healthConfig["routing"]!["rules"]![0]!["outboundTag"]!.GetValue<string>() == "proxy");
});
Test("TUN detects recent hostnames and prefers dual-stack recovery", () =>
{
    var window=new SystemTunSession.DomainWindow();
    window.Observe("[Info] [123] app/dispatcher: sniffed domain: site.example");
    window.Observe("outbound/direct[direct]: outbound connection to api.example:443");
    window.Observe("[TCP] 198.18.0.1:8000 --> media.example:443 using DIRECT");
    window.Observe("[TCP] 198.18.0.1:8000 --> 192.0.2.1:443 using DIRECT");

    Require(window.Names().Order().SequenceEqual(new[]{"api.example","media.example","site.example"}));
    window.Observe("from tcp:127.0.0.1:23456 accepted tcp:cdn.example:443 [tun -> proxy]");
    window.Observe("[TCP] 198.18.0.1:8000(browser.exe) --> asset.example:443 using DIRECT");
    window.Observe("from udp:127.0.0.1:23456 accepted udp:blocked.example:443 [tun -> block]");
    Require(window.Events() is [_,_,_,{Host:"cdn.example"},{Host:"asset.example",App:"browser.exe"},{Host:"blocked.example",Failed:true}]);
    var cfg=SystemTunSession.BuildConfig(new("Ethernet",Guid.NewGuid(),[]),Guid.NewGuid(),
        new System.Text.Json.Nodes.JsonObject { ["tag"]="proxy" },3000);
    Require((bool?)cfg["inbounds"]![0]!["sniffing"]!["routeOnly"]==false);
    Require((string?)cfg["outbounds"]![1]!["settings"]!["targetStrategy"]=="UseIPv4v6");
});
Test("HTTP relay tracks just the CONNECT hostname", () =>
{
    Require(TcpSwitchRelay.ConnectHost("CONNECT example.com:443 HTTP/1.1\r\n"u8)=="example.com");
    Require(TcpSwitchRelay.ConnectHost("GET / HTTP/1.1"u8)==null);
    Require(TcpSwitchRelay.ConnectHost("CONNECT 192.0.2.1:443 HTTP/1.1"u8)==null);
});
Test("Direct aliases respect separation and explicit proxy wins", () =>
{
    var rules=new RoutingRules();
    rules.SetOverride("site.example",false);
    rules.ObserveDnsAliases(new([new("site.example","site.example","CNAME","alias.example")],[],[],true,true,true),DateTimeOffset.UtcNow);
    Require(rules.DirectHosts.Contains("alias.example"));
    rules.Separate("site.example","alias.example");
    Require(!rules.DirectHosts.Contains("alias.example"));
    rules.Merge("site.example","alias.example");
    rules.SetOverride("alias.example",true);
    Require(!rules.DirectHosts.Contains("alias.example") && rules.DirectHosts.Contains("site.example"));
});
Test("Specific subdomain overrides parent on all TUN engines", () =>
{
    var settings=new SystemTunSettings("Ethernet",Guid.NewGuid(),[],DirectHosts:["ttg.club"]);
    var entries=SystemTunSession.SiteRoutes(settings,["5e14.ttg.club"]).ToArray();
    Require(entries.SequenceEqual(new[]{("5e14.ttg.club","proxy"),("ttg.club","direct")}));
});
Test("DNS aliases are temporary and manual separation can be reversed", () =>
{
    var rules = new RoutingRules();
    var now = DateTimeOffset.UtcNow;
    var snapshot = WindowsNetworkObserver.Parse("""
        {"Dns":[{"Entry":"alias.example","Name":"alias.example","Type":"CNAME","Data":"origin.example"},
                {"Entry":"other.example","Name":"","Type":"A","Data":"192.0.2.1"}],
         "Tcp":[],"Udp":[],"DnsAvailable":true,"TcpAvailable":true,"UdpAvailable":true}
        """);
    rules.SetOverride("origin.example", true);
    rules.ObserveDnsAliases(snapshot, now);
    Require(rules.Decide("alias.example", now).UseProxy);
    Require(!rules.Decide("other.example", now).UseProxy);
    Require(!rules.Decide("alias.example", now.AddMinutes(6)).UseProxy);
    rules.Separate("origin.example", "alias.example");
    Require(!rules.Decide("alias.example", now).UseProxy);
    rules.Merge("origin.example", "alias.example");
    Require(rules.Decide("alias.example", now.AddMinutes(6)).UseProxy);
});
Test("Reality gRPC", () =>
{
    var p = ServerImporter.Parse($"vless://{id}@example.com:443?type=grpc&security=reality&sni=example.org&pbk=public&sid=abcd&serviceName=my%2Fservice&fp=chrome#Test%20server");
    Require(p.Name == "Test server" && p.Host == "example.com" && p.Port == 443);
    Require(p.Transport == "grpc" && p.Security == "reality" && p.PublicKey == "public");
    Require(p.ServiceName == "my/service" && p.ShortId == "abcd");
});
Test("WebSocket TLS", () =>
{
    var p = ServerImporter.Parse($"vless://{id}@[2001:db8::1]:8443?type=ws&security=tls&sni=example.org&path=%2Fsocket#WS");
    Require(p.Host == "2001:db8::1" && p.Port == 8443 && p.Path == "/socket" && p.Transport == "ws");
});
Test("Reject invalid credentials and incomplete reality", () =>
{
    Invalid("vless://bad@example.com:443?security=tls");
    Invalid($"vless://{id}@example.com:443?security=reality");
    Invalid($"vless://{id}@example.com:70000?security=tls");
});
Test("Throne legacy import and deduplication", () =>
{
    var config = """
    {"remarks":"sample","outbounds":[{"protocol":"vless","settings":{"vnext":[
      {"address":"example.com","port":443,"users":[{"id":"11111111-2222-4333-8444-555555555555","encryption":"none"}]}
    ]},"streamSettings":{"network":"grpc","security":"reality","realitySettings":{"serverName":"example.org","publicKey":"key"}}}]}
    """;
    var result = XraySubscriptionImporter.Parse($"[{config},{config}]");
    Require(result.Servers.Count == 1 && result.Invalid == 0);
    var outbound = result.Servers[0].CreateXrayOutbound();
    Require(outbound["settings"]?["address"]?.GetValue<string>() == "example.com");
    Require(outbound["settings"]?["vnext"] is null);
    Require(!result.Servers[0].ToString().Contains(id));
});
Test("Reject malformed and unknown outbound", () =>
{
    var result = XraySubscriptionImporter.Parse("""{"outbounds":[{"protocol":"hysteria"},{"protocol":"vless","settings":{}}]}""");
    Require(result.Servers.Count == 0 && result.Unsupported == 1 && result.Invalid == 1);
});
Test("Share link produces a usable Xray outbound", () =>
{
    var server = XraySubscriptionImporter.FromLink($"vless://{id}@example.com:443?type=ws&security=tls&sni=example.org&host=cdn.example.org&path=%2Fsocket#WS");
    var outbound = server.CreateXrayOutbound();
    Require(outbound["streamSettings"]?["wsSettings"]?["path"]?.GetValue<string>() == "/socket");
    Require(outbound["streamSettings"]?["wsSettings"]?["headers"]?["Host"]?.GetValue<string>() == "cdn.example.org");
});
Test("Refresh retains preferences for unchanged connections", () =>
{
    var first = XraySubscriptionImporter.FromLink($"vless://{id}@example.com:443?security=tls#First");
    var renamed = XraySubscriptionImporter.FromLink($"vless://{id}@example.com:443?security=tls#Renamed");
    var changed = XraySubscriptionImporter.FromLink($"vless://{id}@example.com:8443?security=tls#Changed");
    var catalog = new SubscriptionCatalog();
    catalog.Replace([first]);
    catalog.SetPreferences(first.Id, new ServerPreferences(false, 7));
    catalog.Replace([renamed, changed]);
    Require(catalog.GetPreferences(renamed.Id) == new ServerPreferences(false, 7));
    Require(catalog.GetPreferences(changed.Id) == new ServerPreferences(true, 0));
});
Test("Subscription download follows HTTPS redirects and enforces size", () =>
{
    using var client = new HttpClient(new RedirectHandler());
    var downloader = new SubscriptionDownloader(client);
    var content = downloader.DownloadAsync(new Uri("https://example.org/start")).GetAwaiter().GetResult();
    Require(content == "{}");
    try { downloader.DownloadAsync(new Uri("https://example.org/large")).GetAwaiter().GetResult(); }
    catch (IOException) { return; }
    throw new InvalidOperationException();
});
Test("Switch affects new TCP connections and keeps existing streams", () =>
{
    SwitchTest().GetAwaiter().GetResult();
});
Test("Optimized relay retains live streams on switching to the default socket profile", () =>
{
    SwitchTest(true).GetAwaiter().GetResult();
});
Test("A long TCP download continues on the old upstream after switching", () =>
{
    LongDownloadSwitchTest().GetAwaiter().GetResult();
});
Test("SOCKS UDP frames reject fragmentation and preserve payload", () =>
{
    var frame = SocksUdpSession.Encode(new IPEndPoint(IPAddress.Parse("192.0.2.1"), 53), new byte[] { 1, 2, 3 });
    Require(frame.SequenceEqual(new byte[] { 0, 0, 0, 1, 192, 0, 2, 1, 0, 53, 1, 2, 3 }));
    Require(SocksUdpSession.Decode(frame).SequenceEqual(new byte[] { 1, 2, 3 }));
    frame[2] = 1;
    try { SocksUdpSession.Decode(frame); }
    catch (FormatException) { return; }
    throw new InvalidOperationException();
});
Test("Selection respects strict improvement threshold and failure", () =>
{
    var now = DateTimeOffset.UtcNow;
    var current = new ServerMeasurement("a", now, true, 70, 0.7, 30, 0.9, 0.1);
    var better = new ServerMeasurement("b", now, true, 50, 1, 100, 1, 0);
    var policy = new ServerSelectionPolicy();
    var decision = policy.Select([current, better], "a", now, now);
    Require(decision.ServerId == "a"); // cooldown prevents opportunistic switching
    decision = policy.Select([current, better], "a", now, now.AddMinutes(-5));
    Require(decision.ServerId == "b");
    decision = policy.Select([current with { Reachable = false }, better], "a", now, now);
    Require(decision.ServerId == "b" && decision.Reason == "CurrentFailed");
});
Test("Stale measurements are never selected", () =>
{
    var now = DateTimeOffset.UtcNow;
    var stale = new ServerMeasurement("old", now.AddMinutes(-11), true, 10, 1, 100, 1, 0);
    var decision = new ServerSelectionPolicy().Select([stale], null, now, null);
    Require(decision.ServerId is null);
});
Test("Selection handles exact threshold and fallback", () =>
{
    var now = DateTimeOffset.UtcNow;
    var a = new ServerMeasurement("a", now, true, 0, 0.5, 0, 0, 1);
    var b = a with { ServerId = "b", Mbps = 50 };
    var policy = new ServerSelectionPolicy { MaxLatencyMs = 80 };
    Require(ServerSelectionPolicy.Score(a) == 50 && ServerSelectionPolicy.Score(b) == 60);
    Require(policy.Select([a, b], "a", now, null).ServerId == "b");
    Require(policy.Select([a, b with { Mbps = 24.9 }], "a", now, null).ServerId == "a");
    Require(policy.Select([a, b with { Mbps = 25 }], "a", now, null).ServerId == "b");
    Require(policy.SelectCachedScores(new Dictionary<string, double> { ["a"] = 93.6, ["b"] = 100 },
        "a", now, null).ServerId == "b");
    var fallback = policy.Select([a with { LatencyMs = 400 }, b with { LatencyMs = 500 }], null, now, null);
    Require(!fallback.Fallback && fallback.ServerId is null);
});
Test("Selection score explains the contribution of every metric", () =>
{
    var sample = new ServerMeasurement("a", DateTimeOffset.UtcNow, true, 250, 0.5, 50, 0.5, 0.2);
    var parts = ServerSelectionPolicy.Explain(sample);
    Require(parts.Latency == 17.5 && parts.Stability == 15 && parts.Speed == 10 && parts.IpStability == 5 && parts.Errors == 4);
    Require(parts.Total == ServerSelectionPolicy.Score(sample) && parts.Total == 51.5);
});
Test("Selection normalization can be calibrated and rejects invalid scales", () =>
{
    var now = DateTimeOffset.UtcNow;
    var sample = new ServerMeasurement("a", now, true, 50, 1, 10, 1, 0);
    var policy = new ServerSelectionPolicy { LatencyScaleMs = 100, SpeedScaleMbps = 20 };
    var decision = policy.Select([sample], null, now, null);
    Require(decision.Scores["a"] == 72.5);
    try { new ServerSelectionPolicy { SpeedScaleMbps = 0 }.Select([sample], null, now, null); }
    catch (InvalidOperationException) { return; }
    throw new InvalidOperationException();
});
Test("Network measurements bound downloads and count attempts", () =>
{
    using var handler = new MeasurementHandler();
    using var client = new HttpClient(handler);
    var result = NetworkMeasurements.MeasureAsync(client, new Uri("https://example.org/"),
        [new Uri("https://example.org/data")], 3, 1024).GetAwaiter().GetResult();
    Require(result.Successes == 3 && result.Failures == 0);
    Require(result.Downloads.Single().Bytes == 1024);
    Require(handler.Requests == 4);
});
Test("Idle latency excludes connection warmup and takes five samples", () =>
{
    using var handler = new WarmupProbeHandler();
    using var client = new HttpClient(handler);
    var batch = NetworkMeasurements.MeasureIdleAsync(client, new Uri("https://example.org/")).GetAwaiter().GetResult();
    Require(handler.Requests == 6 && batch.Successes == 5 && batch.Failures == 0 && batch.MedianMs.HasValue);
});
Test("Latency slots refill without waiting for the slowest profile", () =>
{
    var servers=Enumerable.Range(1,4).Select(i=>XraySubscriptionImporter.FromLink(
        $"vless://11111111-2222-4333-8444-555555555555@host{i}.example:443?security=tls")).ToArray();
    var probe=new RollingLatencyProbe(servers[0].Id,servers[2].Id);
    var scan=new ServerScanner(probe){MaxConcurrency=2}.ScanDetailedAsync(servers,null);
    try { probe.ThirdStarted.Task.WaitAsync(TimeSpan.FromSeconds(3)).GetAwaiter().GetResult(); }
    finally { probe.Release.TrySetResult(); }
    scan.GetAwaiter().GetResult();
    Require(probe.Peak<=2 && probe.Calls==4);
});
Test("Sustained speed uses payload bits and elapsed seconds", () =>
{
    Require(SustainedSpeedTest.MegabitsPerSecond(125_000_000, TimeSpan.FromSeconds(1)) == 1000);
    Require(SustainedSpeedTest.MegabitsPerSecond(62_500_000, TimeSpan.FromSeconds(2)) == 250);
});
Test("Speed uploads use incompressible payloads", () =>
{
    using var handler = new EntropyUploadHandler();
    using var client = new HttpClient(handler);
    var result = SustainedSpeedTest.MeasureAsync(client, true, (_, _) => new Uri("https://example.org/upload"),
        new(Streams: 1, Seconds: 1, MaxBytes: 65536)).GetAwaiter().GetResult();
    Require(result.Bytes == 65536 && handler.NonzeroBytes > 60000);
});
Test("Loaded latency reports median and nearest-rank p95 only with enough samples", () =>
{
    var missing = NetworkSpeedSuite.Summarize([1, 2], 4);
    Require(missing.MedianMs is null && missing.P95Ms is null && missing.Successes == 2 && missing.Attempts == 4);
    var sample = NetworkSpeedSuite.Summarize(Enumerable.Range(1, 20).Select(i => (double)i).Reverse().ToArray(), 22);
    Require(sample.MedianMs == 10.5 && sample.P95Ms == 19 && sample.Successes == 20);
});
Test("Loaded latency samples while download and upload are in progress", () =>
{
    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(6));
    foreach (bool upload in new[] { false, true })
    {
        using var handler = new LoadedProbeHandler();
        using var client = new HttpClient(handler);
        var result = NetworkSpeedSuite.MeasurePhaseAsync(client, upload,
            (_, _) => new Uri("https://example.org/data"), new(Streams: 1, Seconds: 3, MaxBytes: 65536),
            new Uri("https://example.org/latency"), timeout.Token).GetAwaiter().GetResult();
        Require(result.Speed.Bytes == 65536 && result.Latency.Successes >= 3 &&
            result.Latency.MedianMs > 0 && result.Latency.P95Ms >= result.Latency.MedianMs);
    }
});
Test("Direct UDP check accepts matching DNS answers and rejects malformed replies", () =>
{
    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
    foreach (bool valid in new[] { true, false })
    {
        using var server = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var endpoint = (IPEndPoint)server.Client.LocalEndPoint!;
        var respond = Task.Run(async () =>
        {
            var request = await server.ReceiveAsync(timeout.Token);
            var reply = request.Buffer.Concat(new byte[] { 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1 }).ToArray();
            reply[2] = 0x81; reply[3] = 0x80; reply[7] = 1;
            if (!valid) reply[0] ^= 0xff;
            await server.SendAsync(reply, request.RemoteEndPoint, timeout.Token);
        }, timeout.Token);
        bool result = UdpDnsProbe.CheckDirectAsync(endpoint, timeout.Token).GetAwaiter().GetResult();
        respond.GetAwaiter().GetResult();
        Require(result == valid);
    }
});
Test("Sustained speed respects the configured aggregate rate ceiling", () =>
{
    using var client = new HttpClient(new SustainedTestHandler());
    var result = SustainedSpeedTest.MeasureAsync(client, false,
        (_, n) => new Uri($"https://example.org/?bytes={n}"), new(Streams: 4, Seconds: 1, MaxMbps: 8))
        .GetAwaiter().GetResult();
    Require(result.Bytes > 0 && result.Bytes <= 1_000_000 && result.Elapsed.TotalSeconds >= 0.8);
});
Test("Sustained speed bounds transfers and rejects incomplete downloads", () =>
{
    using var handler = new SustainedTestHandler();
    using var client = new HttpClient(handler);
    static Uri Endpoint(int _, int bytes) => new($"https://example.org/?bytes={bytes}");
    var options = new SustainedSpeedOptions(1, 1, 65536);
    var download = SustainedSpeedTest.MeasureAsync(client, false, Endpoint, options).GetAwaiter().GetResult();
    var upload = SustainedSpeedTest.MeasureAsync(client, true, Endpoint, options).GetAwaiter().GetResult();
    Require(download.Bytes == 65536 && download.BudgetLimited);
    Require(upload.Bytes == 65536 && upload.BudgetLimited && handler.UploadBytes == 65536);
    using var broken = new HttpClient(new SustainedTestHandler(truncate: true));
    bool rejected = false;
    try { SustainedSpeedTest.MeasureAsync(broken, false, Endpoint, options).GetAwaiter().GetResult(); }
    catch (IOException) { rejected = true; }
    Require(rejected);
});
Test("Speed endpoint refusal switches to a matching alternate without crediting the 403", () =>
{
    using var client = new HttpClient(new RefusedSpeedSite());
    Require(NetworkSpeedSuite.SpeedSiteDeniedAsync(client, default).GetAwaiter().GetResult());
    var options = new SustainedSpeedOptions(1,1,1048576);
    var down = NetworkSpeedSuite.TransferAsync(client, false, options, true, null, default).GetAwaiter().GetResult();
    Require(down.Bytes == 1048576);
    try
    {
        NetworkSpeedSuite.TransferAsync(client, true, options, true, null, default).GetAwaiter().GetResult();
        Require(false);
    }
    catch (HttpRequestException e) { Require(e.StatusCode == HttpStatusCode.Forbidden); }
});
Test("A failed final request retains completed transfers", () =>
{
    using var client = new HttpClient(new SustainedTestHandler(failSecond:true));
    var result = SustainedSpeedTest.MeasureAsync(client,false,(_,n)=>new Uri($"https://example.org/?bytes={n}"),
        new(1,1,131072)).GetAwaiter().GetResult();
    Require(result.Bytes == 65536);
});
Test("Incomplete direct measurements are never reused", () =>
{
    var reference = new DirectNetworkBaseline(DateTimeOffset.UtcNow, 12, null, 100, 50, HttpsAttempts: 5, HttpsSuccesses: 4);
    Require(reference.CanReuse && !(reference with { HttpsSuccesses = 2 }).CanReuse &&
        !(reference with { DownloadMbps = 0 }).CanReuse && !(reference with { UploadMbps = null }).CanReuse &&
        !(reference with { ComparableLatencyMs = null }).CanReuse);
});
Test("Configured streams begin before the first slow response", () =>
{
    using var client = new HttpClient(new SlowFirstSpeedHandler(delayEveryRequest: true));
    var watch = Stopwatch.StartNew();
    var starts = new System.Collections.Concurrent.ConcurrentDictionary<int,long>();
    var result = SustainedSpeedTest.MeasureAsync(client, false, (stream, n) =>
    {
        starts.TryAdd(stream, watch.ElapsedMilliseconds);
        return new Uri($"https://example.org/?bytes={n}");
    }, new(Streams: 4, Seconds: 1, MaxBytes: 4 * 65536)).GetAwaiter().GetResult();
    Require(starts.Count == 4 && starts.Values.Max() < 450 && result.Bytes == 4 * 65536);
});
Test("Slow tail does not extend an already sampled speed window", () =>
{
    using var client = new HttpClient(new SlowFirstSpeedHandler(delayEveryRequest: true));
    var result = SustainedSpeedTest.MeasureAsync(client, false, (_, n) =>
        new Uri($"https://example.org/?bytes={n}"), new(1,1,8*65536)).GetAwaiter().GetResult();
    Require(result.Elapsed <= TimeSpan.FromSeconds(1.05) && result.Bytes == 65536);
});
Test("Slow successful requests still activate configured speed streams", () =>
{
    using var client = new HttpClient(new SlowFirstSpeedHandler(delayEveryRequest: true));
    int second = 0;
    var result = SustainedSpeedTest.MeasureAsync(client, false, (stream, n) =>
    {
        if (stream == 1) Interlocked.Exchange(ref second, 1);
        return new Uri($"https://example.org/?bytes={n}");
    }, new(Streams: 2, Seconds: 2, MaxBytes: 8 * 65536)).GetAwaiter().GetResult();
    Require(second == 1 && result.Bytes <= 8 * 65536);
});
Test("Slow LibreSpeed responses retain the minimum server block size", () =>
{
    using var client = new HttpClient(new SlowFirstSpeedHandler());
    var result = SustainedSpeedTest.MeasureAsync(client, false,
        (_, n) => new Uri($"https://example.org/?bytes={n}"),
        new(Streams: 1, Seconds: 5, MaxBytes: 3 * 1048576, ChunkUnitBytes: 1048576)).GetAwaiter().GetResult();
    Require(result.Bytes == 3 * 1048576);
});
Test("Sustained speed uploads through a real HTTP connection", () =>
{
    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
    using var listener = new TcpListener(IPAddress.Loopback, 0);
    listener.Start();
    int port = ((IPEndPoint)listener.LocalEndpoint).Port;
    var serving = Task.Run(async () =>
    {
        using var socket = await listener.AcceptTcpClientAsync(timeout.Token);
        using var stream = socket.GetStream();
        var single = new byte[1];
        var header = new StringBuilder();
        while (!header.ToString().EndsWith("\r\n\r\n", StringComparison.Ordinal))
        {
            if (await stream.ReadAsync(single, timeout.Token) != 1) throw new IOException();
            header.Append((char)single[0]);
            if (header.Length > 8192) throw new IOException();
        }
        var body = new byte[65536];
        await stream.ReadExactlyAsync(body, timeout.Token);
        await stream.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"), timeout.Token);
        return body.Length;
    }, timeout.Token);
    using var client = new HttpClient(new SocketsHttpHandler { UseProxy = false });
    var result = SustainedSpeedTest.MeasureAsync(client, true, (_, _) => new Uri($"http://127.0.0.1:{port}/"),
        new(1, 1, 65536), token: timeout.Token).GetAwaiter().GetResult();
    Require(serving.GetAwaiter().GetResult() == result.Bytes && result.Bytes == 65536);
});
Test("Download calibration measures distinct bounded sample sizes", () =>
{
    using var handler = new MeasurementHandler(1048576);
    using var client = new HttpClient(handler);
    var samples = NetworkMeasurements.CalibrateDownloadAsync(client, new Uri("https://example.org/"),
        new Uri("https://example.org/data")).GetAwaiter().GetResult();
    Require(samples.Select(s => s.Bytes).SequenceEqual(new[] { 32768, 262144, 1048576 }));
    Require(samples.All(s => s.Success) && handler.Requests == 6);
});
Test("Expired automatic hosts release capacity while manual rules remain", () =>
{
    var rules = new RoutingRules { MaxHosts = 3 };
    var now = DateTimeOffset.UtcNow;
    rules.SetOverride("manual.example", true);
    rules.Observe(new("one.example", now, false, true, true));
    rules.ObserveTemporaryGroup("session", ["two.example", "one.example"], now, TimeSpan.FromMinutes(2));
    rules.Observe(new("new.example", now.AddMinutes(11), false, true, true));
    Require(rules.Decide("manual.example", now.AddMinutes(11)).UseProxy);
    Require(!rules.Decide("one.example", now.AddMinutes(11)).UseProxy);
});
Test("Manual redirect pair reaches TUN even with only the origin in the selected list",()=>{
    var links=RoutingRuleEditor.Parse("""{"proxyHosts":["origin.example"],"relatedHosts":[["origin.example","g.landing.example"]]}""");
    var settings=new SystemTunSettings("Ethernet",Guid.NewGuid(),[],DefaultDirect:true){SiteLinks=links};
    var rules=SystemTunSession.SiteRoutes(settings,["origin.example"]).ToDictionary(x=>x.Host,x=>x.Via);
    Require(rules["g.landing.example"]=="proxy");
    settings=settings with { DirectHosts=["g.landing.example"] };
    Require(SystemTunSession.SiteRoutes(settings,["origin.example"]).Single(x=>x.Host=="g.landing.example").Via=="direct");
});
Test("No vendor receives implicit host routes or a special probe", () =>
{
    var s=new SystemTunSettings("Ethernet",Guid.NewGuid(),[],DefaultDirect:true);
    var routes=SystemTunSession.PrepareRoutes(s,[],[("www.youtube.com",true),("chatgpt.com",true),("discord.com",true)]);
    foreach(string name in new[]{"googlevideo.com","ytimg.com","oaistatic.com","discordapp.net"})
        Require(!routes.ToJsonString().Contains(name));
    var f=new RouteFailures();
    foreach(var host in new[]{"www.youtube.com","chatgpt.com","discord.com","unknown.example"})
    {
        f.Observe($"[Info] [123] app/dispatcher: Hit route rule: [seeker-base] so taking detour [direct] for [tcp:{host}:443]");
        Require(!f.Reader.TryRead(out _));
    }
});
Test("Automatic service links respect manual routes, separate hosts and custom pairs", () =>
{
    var s=new SystemTunSettings("Ethernet",Guid.NewGuid(),[],DefaultDirect:true,DirectHosts:["ytimg.com"])
        {SiteLinks=RoutingRuleEditor.Parse("""{"proxyHosts":[],"relatedHosts":[["youtube.com","own.example"]],"separateHosts":[["youtube.com","googlevideo.com"]]}""")};
    var r=SystemTunSession.PrepareRoutes(s,[],[("www.youtube.com",true)])["rules"]!.AsArray();
    var domains=r.Where(x=>x!["outboundTag"]!.ToString()=="proxy").Select(x=>x!.ToJsonString()).ToArray();
    Require(domains.Any(x=>x.Contains("domain:own.example")) && !domains.Any(x=>x.Contains("googlevideo.com") || x.Contains("ytimg.com")));
});
Test("A browser challenge must arrive in full to prove route availability",()=>{
    foreach(bool complete in new[]{true,false})
    {
        using var client=new HttpClient(new ChallengeFixture(complete));
        Require(SystemTunSession.Check(client,"landing.example",default).GetAwaiter().GetResult()==complete);
    }
});
Test("Web checks reject an interrupted arbitrary page despite HTTP 200", () =>
{
    foreach(var (body,status,expected) in new[]{("",200,false),("",404,true),("",405,true),("blocked",403,false),("<html>ready</html>",200,true)})
    {
        using var client=new HttpClient(new WebProbeFixture(body,status));
        var check=SystemTunSession.Check(client,"arbitrary.example",CancellationToken.None);
        Require(check.GetAwaiter().GetResult()==expected);
    }
});
Test("Delayed browser resources need separate visits, isolate processes and exclude shared or separated hosts", () =>
{
    var b=new LearnedRoutes(Guid.Empty);
    var s=new SystemTunSettings("Ethernet",Guid.NewGuid(),[],DefaultDirect:true);
    b.Remember("first.example",0,false,true,null);
    b.Remember("second.example",0,false,true,null);
    void Visit(string host,long start)
    {
        void See(string h,long t,int pid=1)=>b.ObserveConnection(@"C:\Browser\chrome.exe",pid,new(h,443,true),start+t);
        See(host,0);
        See("wrong.example",10,2);
        See("player.cdn.example",50000);
        See("player.cdn.example",51000);
    }
    bool HasRule()=>SystemTunSession.PrepareRoutes(s,[],[("first.example",true)],b).ToJsonString().Contains("full:player.cdn.example");
    Visit("first.example",0);
    Require(b.Dependencies("first.example").Length==0 && !HasRule());
    Visit("first.example",60000);
    Require(b.Dependencies("first.example").Length==0 && !HasRule());
    var original=s;
    s=s with {SiteLinks=RoutingRuleEditor.Parse("""{"proxyHosts":[],"separateHosts":[["first.example","cdn.example"]]}""")};
    Require(!HasRule());
    s=original with{DirectHosts=["cdn.example"]};
    Require(!HasRule());
    s=original;
    Visit("second.example",120000);Visit("second.example",180000);
    Require(!HasRule() && b.Dependencies("second.example").Length==0);
});
Test("Verified alternate path links a site on first visit and encrypted dependencies survive reload", () =>
{
    if(!OperatingSystem.IsWindows())return;
    string name="TestAuto-"+Guid.NewGuid().ToString("N");
    using var reg=PortableRegistry.CurrentUser.CreateSubKey(@"Software\Seeker\Desktop");
    try
    {
        var b=new LearnedRoutes(name);
        string browser=@"C:\App\msedge.exe",game=@"C:\Game\game.exe";
        long t=Environment.TickCount64;
        b.Remember("portal.example",0,false,true,null);
        b.ObserveConnection(browser,1,new("portal.example",443,false),t-80000);
        b.ObserveConnection(browser,1,new("asset.example",443,false),t-500);
        b.NoteResources("portal.example",["asset.example"]);
        b.Remember("asset.example",0,false,true,null);
        b.ObserveConnection(game,5,new("auth.example",443,false),t-600);
        b.Remember("world.example",27015,true,true,game);
        b.ObserveConnection(game,6,new("8.8.8.8",27016,true),t);
        b.Detection.Enabled=false;
        b.ObserveConnection(game,6,new("disabled.example",443,false),t);
        b.FlushLinks();
        b=new LearnedRoutes(name);
        Require(b.Dependencies("portal.example").SequenceEqual(["asset.example"]));
        Require(b.Dependencies(game).Length==3 && b.Dependencies(game).Contains("UDP 8.8.8.8:27016"));
        Require(b.Programs(true).Single()==game);
        b.Forget(b.Snapshot().Where(r=>r.Web),[game]);
        b=new LearnedRoutes(name);
        Require(b.Dependencies(game).Length==0 && b.Dependencies("portal.example").Length==0);
    }
    finally {reg.DeleteValue(name,false);}
});
Test("A working page may have a failing resource without needing a global page route", () =>
{
    var b=new LearnedRoutes(Guid.Empty);
    var now=Environment.TickCount64;
    b.ObserveConnection(@"C:\Apps\chrome.exe",1,new("working.example",443,false),now-2000);
    b.ObserveConnection(@"C:\Apps\chrome.exe",1,new("resource.example",443,false),now-1000);
    b.Remember("resource.example",0,false,true,null);
    Require(b.Dependencies("working.example").Length==0);
    Require(b.Snapshot().Single().Host=="resource.example");
    Require(b.SitesUsing("resource.example").Length==0);
});
Test("First visit ties only observed browser requests to resource hosts from the probe", () =>
{
    var b=new LearnedRoutes(Guid.Empty);
    var now=Environment.TickCount64;
    const string browser=@"C:\App\chrome.exe";
    void See(string host,int pid=10)=>b.ObserveConnection(browser,pid,new(host,443,false),now);
    See("portal.example");
    See("img.cdn.example");
    See("unrelated.example");
    See("different.example",20);
    b.Remember("portal.example",0,false,true,null);
    using var client=new HttpClient(new WebProbeFixture("""
        <img src="https://img.cdn.example/img"><a href="https://unrelated.example/">nav</a>
        <script src="//different.example/code"></script><video src="https://late.example/video">
        <script src="https://never-observed.example/code"></script>
        """,200));
    Require(SystemTunSession.Check(client,"portal.example",default,false,
        hosts=>b.NoteResources("portal.example",hosts)).GetAwaiter().GetResult()==true);
    See("late.example");
    Require(b.Dependencies("portal.example").SequenceEqual(["img.cdn.example","late.example"]));
    Require(b.DomainReport().Contains("portal.example → img.cdn.example"));
});
Test("Unmatched concurrent dispatches never guess an executable", () =>
{
    if(!OperatingSystem.IsWindows())return;
    using var listener=new TcpListener(IPAddress.Loopback,0);listener.Start();
    using var client=new TcpClient(AddressFamily.InterNetwork);client.Connect((IPEndPoint)listener.LocalEndpoint);
    using var peer=listener.AcceptTcpClient();
    int port=((IPEndPoint)listener.LocalEndpoint).Port,src=((IPEndPoint)client.Client.LocalEndPoint!).Port;
    var flow=new FlowOwner();
    foreach(int i in new[]{1,2})flow.Observe($"[Info] [{i}] app/dispatcher: taking detour [direct] for [tcp:site{i}.example:{port}]");
    flow.Observe($"time from tcp:127.0.0.1:{src} accepted tcp:192.0.2.1:{port} [tun -> direct]");
    Require(flow.Lookup(new("site1.example",port,false),true)==null && flow.Lookup(new("site2.example",port,false),true)==null);
});
Test("Live routing keeps explicit rules and DNS ahead of automatic routes", () =>
{
    foreach(bool direct in new[]{true,false})
    {
        var settings=new SystemTunSettings("Ethernet",Guid.NewGuid(),["first.exe"],VpnApplications:["second.exe"],
            Policy:new TrafficPolicy(false,[new("domain","blocked.example","block")]),DefaultDirect:direct,
            DirectHosts:["manual.example"]);
        var r=SystemTunSession.PrepareRoutes(settings,["proxy.example"],
            [("a.manual.example",true),("a.proxy.example",false),("learned.example",direct)])["rules"]!.AsArray();
        Require(r[1]!["port"]!.ToString()=="53" && r[2]!["process"]!=null && r[3]!["outboundTag"]!.ToString()=="block");
        Require(r[^2]!["port"]==null && r[^2]!["network"]!.ToString()=="tcp,udp");
        Require(r[^2]!["domain"]![0]!.ToString()=="full:learned.example" && r[^1]!["ruleTag"]!.ToString()=="seeker-base");
        Require(r[^1]!["outboundTag"]!.ToString()==(direct?"direct":"proxy") && r.Count==9);
    }
});
Test("Domain decisions precede learned process defaults but respect manual processes", () =>
{
    const string app=@"C:\Apps\desktop.exe";
    foreach(bool via in new[]{false,true})
    {
        var book=new LearnedRoutes(Guid.Empty);
        book.Remember("other.example",0,false,!via,app);
        var settings=new SystemTunSettings("Ethernet",Guid.NewGuid(),[],DefaultDirect:true);
        foreach(bool manual in new[]{false,true})
        {
            var config=manual?settings with {DirectApplications=[app]}:settings;
            var r=SystemTunSession.PrepareRoutes(config,[],[("workspace.example",via)]);
            book.InsertPrograms(r,config);
            var rows=r["rules"]!.AsArray().Where(x=>x!["process"]!=null || x["domain"]!=null).ToArray();
            Require(rows.Length==2);
            Require(rows[manual?0:1]!["process"]!=null);
            Require(rows[manual?1:0]!["outboundTag"]!.ToString()==(via?"proxy":"direct"));
        }
    }
});
Test("Concurrent checks share only matching controls within the same confirmation round", () =>
{
    var window=new RouteProbeWindow();
    using var first=new CancellationTokenSource();
    using var second=new CancellationTokenSource();
    int calls=0;
    var ready=new TaskCompletionSource<bool?[]>();
    Task<bool?[]> Control(){calls++;return ready.Task;}
    for(int i=0;i<12;i++)window.Control("one.example",0,first.Token,Control);
    Require(calls==1);
    window.Control("one.example",1,first.Token,Control);
    window.Control("other.example",0,first.Token,Control);
    first.Cancel();
    window.Control("one.example",0,second.Token,Control);
    Require(calls==4);
    ready.SetResult([true,true]);
});
Test("Three distinct fast connections trigger one check without waiting for another retry", () =>
{
    var f=new RouteFailures();
    void Line(int id)=>f.Observe($"[Info] [{id}] app/dispatcher: Hit route rule: [seeker-base] so taking detour [direct] for [tcp:rapid.example:443]");
    Line(1);Line(1);Line(2);
    Require(!f.Reader.TryRead(out _));
    Line(3);Line(4);
    Require(f.Reader.TryRead(out var host) && host=="rapid.example" && !f.Reader.TryRead(out _));
});
Test("First connection burst keeps 128 distinct hosts and deduplicates retries", () =>
{
    var failures=new RouteFailures();
    for(int i=0;i<128;i++)
        for(int repeat=0;repeat<2;repeat++)failures.Request($"burst{i}.example");
    for(int i=0;i<128;i++)Require(failures.Reader.TryRead(out var h) && h==$"burst{i}.example");
    Require(!failures.Reader.TryRead(out _));
});
Test("Encrypted forecasts survive reload in either direction and confirmed routes replace them", () =>
{
    if(!OperatingSystem.IsWindows())return;
    using var reg=PortableRegistry.CurrentUser.CreateSubKey(@"Software\Seeker\Desktop");
    foreach(bool via in new[]{true,false})
    {
        string key="TestAuto-"+Guid.NewGuid().ToString("N");
        try
        {
            var b=new LearnedRoutes(key);
            var s=new SystemTunSettings("Ethernet",Guid.NewGuid(),[],DefaultDirect:via);
            const string root="site.example",child="images.cdn.example";
            b.Remember(root,0,false,via,null);
            long now=Environment.TickCount64;
            foreach(var h in new[]{root,child})b.ObserveConnection(@"C:\Apps\chrome.exe",1,new(h,443,false),now++);
            b.NoteResources(root,[child]);
            string Route()=>SystemTunSession.PrepareRoutes(s,[],[(root,via)],b)["rules"]!.AsArray()
                .Single(x=>x!.ToJsonString().Contains("full:"+child) && x["port"]==null && x["network"]!.ToString()=="tcp,udp")!["outboundTag"]!.ToString();
            Require(Route()==(via?"proxy":"direct"));
            b=new LearnedRoutes(key);
            Require(b.Snapshot().Any(x=>x.Host==child && x.Proxy==via && x.ForecastParent==root));
            b.BeginObservation();
            Require(Route()==(via?"proxy":"direct") && b.Predicted(child));
            Require(b.NextForecast([])==null);
            long start=Environment.TickCount64;
            b.Ticks=()=>start+120001;
            Require(b.NextForecast([])==(child,false));
            Require(b.Snapshot().Single(x=>x.Host==child).ForecastParent==root);
            b.Remember(child,0,false,!via,null,dependency:true);
            b=new LearnedRoutes(key);
            Require(b.Snapshot().Single(x=>x.Host==child) is {ForecastParent:null,Dependency:true} row && row.Proxy!=via);
        }
        finally {reg.DeleteValue(key,false);}
    }
});
Test("Unrelated failed hosts do not become site children from timing", () =>
{
    var b=new LearnedRoutes(Guid.Empty);
    var settings=new SystemTunSettings("Ethernet",Guid.NewGuid(),[],DefaultDirect:true);
    long t=Environment.TickCount64;
    void Visit(string h)=>b.ObserveConnection(@"C:\Apps\chrome.exe",1,new(h,443,false),t++);
    Visit("portal.example");Visit("asset.cdn.example");Visit("unrelated.example");
    b.MarkFailed("asset.cdn.example");
    var rules=SystemTunSession.PrepareRoutes(settings,[],[("portal.example",true)],b).ToJsonString();
    Require(!rules.Contains("full:asset.cdn.example") && b.Dependencies("portal.example").Length==0);
});
Test("Predictions try proxy first, retry without a hint on error or at two minutes, and cancel on disable", () =>
{
    long now=Environment.TickCount64;
    var b=new LearnedRoutes(Guid.Empty){Ticks=()=>now};
    var s=new SystemTunSettings("Ethernet",Guid.NewGuid(),[],DefaultDirect:true);
    void Visit(string host)=>b.ObserveConnection(@"C:\Apps\chrome.exe",1,new(host,443,false),now++);
    Visit("www.portal.example");Visit("img.portal.example");Visit("media.portal.example");
    string Rules()=>SystemTunSession.PrepareRoutes(s,[],[("www.portal.example",true)],b).ToJsonString();
    Require(Rules().Contains("full:img.portal.example"));
    Require(b.NextForecast([])==("img.portal.example",true));
    Require(b.NextForecast([])==("media.portal.example",true));
    Require(b.NextForecast([])==null);
    b.SuspendChecks(new RouteFailures(),["img.portal.example"],b.Detection.Token,null);
    now+=7L*86400000;
    b.BeginObservation();
    Require(b.ResumeChecks(null).Single()=="img.portal.example");
    Require(b.NextForecast([])==("img.portal.example",false));
    b.MarkFailed("media.portal.example");
    Require(b.NextForecast([])==("media.portal.example",false));
    b.Remember("media.portal.example",0,false,false,null,dependency:true);
    now+=120001;
    Require(b.NextForecast([])==("img.portal.example",false));
    b.Detection.Enabled=false;
    Require(!Rules().Contains("full:img.portal.example") && b.NextForecast([])==null);
});
Test("Overlapping slow rounds still require matching independent results", () =>
{
    var gate=new TaskCompletionSource<bool?[]>(TaskCreationOptions.RunContinuationsAsynchronously);
    int calls=0;
    Task<bool?[]> Round()
    {
        if(++calls==1)return gate.Task.WaitAsync(TimeSpan.FromSeconds(4));
        gate.SetResult([false,true,true,true]);
        return Task.FromResult<bool?[]>([true,false,true,true]);
    }
    Require(SystemTunSession.Confirm(false,Round,default).GetAwaiter().GetResult()==null && calls==2);
});
Test("Nested resources share the site group even when another page has forecasts", () =>
{
    long now=Environment.TickCount64;
    var book=new LearnedRoutes(Guid.Empty);
    void See(int pid,string host)=>book.ObserveConnection(@"C:\Apps\chrome.exe",pid,new(host,443,false),now++);
    See(1,"other.example");See(1,"img.other.example");
    See(2,"site.example");See(2,"media.site.example");
    See(3,"media.site.example");See(3,"cdn.media.site.example");
    var settings=new SystemTunSettings("Ethernet",Guid.NewGuid(),[],DefaultDirect:true);
    SystemTunSession.PrepareRoutes(settings,[],[("site.example",true),("other.example",true),("media.site.example",true)],book);
    Require(book.GroupFor("cdn.media.site.example")=="site.example");
    Require(book.NextForecast(["other.example"])==("cdn.media.site.example",true));
    Require(book.NextForecast(["cdn.media.site.example"])==("img.other.example",true));
    Require(book.NextForecast([])==null);
});
Test("Route queue serves simultaneous sites before draining a large site", () =>
{
    var work=new SiteWork();
    work.Add("pending","group");
    work.Add("failed","group");
    work.Prioritize("failed","group");
    Require(work.Take()=="failed" && work.Take()=="pending" && work.Take()==null);
    work.Clear();
    work.Add("site","site");
    for(int i=0;i<80;i++)work.Add("asset"+i,"site");
    work.Add("other","other");
    Require(work.Take()=="site" && work.Take()=="other");
    Require(work.Take()=="asset0");
    work.Add("late","other");
    Require(work.Take()=="late");
    work.Add("third","third");
    Require(work.Take()=="third");
    for(int i=1;i<80;i++)Require(work.Take()=="asset"+i);
    Require(work.Take()==null);
});
Test("Rotating media nodes require two observed siblings and respect direct and unrelated hosts", () =>
{
    long now=Environment.TickCount64;
    var book=new LearnedRoutes(Guid.Empty){Ticks=()=>now};
    var settings=new SystemTunSettings("Ethernet",Guid.NewGuid(),[],DefaultDirect:true);
    void See(string host)=>book.ObserveConnection(@"C:\Apps\chrome.exe",14,new(host,443,true),now++);
    const string site="film.example", a="rr1---az-123.cdn.example", b="rr2---az-456.cdn.example", c="rr3---az-789.cdn.example";
    void Refresh()=>SystemTunSession.PrepareRoutes(settings,[],[(site,true)],book);
    book.Remember(site,0,false,true,null);
    See(site);See(a);book.NoteResources(site,[a]);
    now+=300000;See(c);Refresh();Require(!book.Predicted(c));
    See(site);See(b);book.NoteResources(site,[a,b]);
    now+=300000;See(c);See("login.cdn.example");Refresh();
    Require(!book.Predicted(c) && !book.Predicted("login.cdn.example"));
    settings=settings with {DirectHosts=[c]};Refresh();Require(!book.Predicted(c));
});
Test("Same browser can load a late video subdomain after a second site opens", () =>
{
    long now=Environment.TickCount64;
    var book=new LearnedRoutes(Guid.Empty){Ticks=()=>now};
    void See(string host)=>book.ObserveConnection(@"C:\Apps\chrome.exe",14,new(host,443,false),now++);
    book.Remember("www.video.example",0,false,true,null);
    book.Remember("other.example",0,false,true,null);
    See("www.video.example");
    now+=300000;
    See("other.example");
    See("stream.video.example");
    See("img.other.example");
    See("unknown.cdn.example");
    book.MarkFailed("unknown.cdn.example");
    var settings=new SystemTunSettings("Ethernet",Guid.NewGuid(),[],DefaultDirect:true);
    SystemTunSession.PrepareRoutes(settings,[],[("www.video.example",true),("other.example",true)],book);
    Require(book.GroupFor("stream.video.example")=="www.video.example" && book.Predicted("stream.video.example"));
    Require(book.GroupFor("img.other.example")=="other.example" && book.Predicted("img.other.example"));
    Require(!book.Predicted("unknown.cdn.example") && book.GroupFor("unknown.cdn.example")=="unknown.cdn.example");
    book.Remember("unknown.cdn.example",0,false,true,null);
    Require(book.SitesUsing("unknown.cdn.example").Length==0);
});
Test("Week-long server change retains pending work, visit and application trials", () =>
{
    long now=Environment.TickCount64;
    var book=new LearnedRoutes(Guid.Empty){Ticks=()=>now};
    var old=new RouteFailures{Detection=book.Detection};
    var relay=new ApplicationRelay(false,1,1){Book=book};
    var udp=new ApplicationRelay.Target("game.example",27015,true);
    var tcp=new ApplicationRelay.Target("chat.example",5222,false);
    relay.Record(udp,false,false);
    relay.Record(tcp,false,false);
    const string browser=@"C:\Apps\chrome.exe";
    book.ObserveConnection(browser,1,new("portal.example",443,false),now-1000);
    book.ObserveConnection(browser,1,new("asset.example",443,false),now);
    old.Request("waiting.example");
    book.SuspendChecks(old,["asset.example"],book.Detection.Token,null);
    now+=7L*86400000;
    book.BeginObservation();
    Require(book.ResumeChecks(null).SequenceEqual(["asset.example","waiting.example"]));
    book.Remember("asset.example",0,false,true,null);
    Require(!book.Dependencies("portal.example").Contains("asset.example"));
    var next=new ApplicationRelay(false,1,1){Book=book};
    next.Restore();
    Require(next.Select(udp) && next.Select(tcp));
    book.Detection.Enabled=false;
    Require(!next.Select(udp) && !next.Select(tcp));
});
Test("Server switch preserves browser context and confirmed application and UDP routes", () =>
{
    var book=new LearnedRoutes(Guid.Empty);
    var now=Environment.TickCount64;
    const string game=@"C:\Games\game.exe", browser=@"C:\Apps\chrome.exe";
    book.Remember("game.example",27015,true,true,game);
    book.Remember("portal.example",0,false,true,null);
    book.ObserveConnection(browser,1,new("portal.example",443,false),now-1000);
    book.ObserveConnection(browser,1,new("asset.example",443,false),now);
    book.SuspendChecks(new RouteFailures(),["asset.example"],book.Detection.Token,null);
    book.BeginObservation();
    Require(book.ResumeChecks(null).Single()=="asset.example");
    book.Remember("asset.example",0,false,true,null);
    Require(!book.Dependencies("portal.example").Contains("asset.example"));
    var next=new ApplicationRelay(false,1,1){Book=book};
    next.Restore();
    Require(next.Select(new("game.example",27015,true)) && book.Programs(true).Contains(game));
});
Test("Server switch retries interrupted and queued checks once on the same adapter", () =>
{
    var book=new LearnedRoutes(Guid.Empty);
    var old=new RouteFailures{Detection=book.Detection};
    old.Request("waiting.example");
    book.SuspendChecks(old,["running.example"],book.Detection.Token,null);
    Require(new LearnedRoutes(Guid.Empty).ResumeChecks(null).Count==0);
    Require(book.ResumeChecks(null).SequenceEqual(["running.example","waiting.example"]));
    Require(book.ResumeChecks(null).Count==0);
    book.SuspendChecks(old,["cancel.example"],book.Detection.Token,null);
    book.Detection.Enabled=false;
    book.Detection.Enabled=true;
    Require(book.ResumeChecks(null).Count==0);
});
Test("Detection switch pauses HTTPS retries and clears stale failures", () =>
{
    var gate=new RouteDetection();
    var f=new RouteFailures{Detection=gate};
    void Request()
    {
        const string prefix="[Info] [2037339825] ";
        f.Observe(prefix+"app/dispatcher: Hit route rule: [seeker-base] so taking detour [direct] for [tcp:www.youtube.com:443]");
        for(int i=0;i<3;i++)f.Observe(prefix+"transport/internet/raw: dialing TCP to tcp:127.0.0.1:65169");
    }
    Request();
    var before=gate.Token;
    gate.Enabled=false;
    Request();
    Require(before.IsCancellationRequested && !f.Reader.TryRead(out _));
    gate.Enabled=true;
    Request();
    Require(f.Reader.TryRead(out var result) && result=="www.youtube.com");
});
Test("Detection toggle keeps saved routes, cancels TCP and UDP trials and resumes", () =>
{
    var book=new LearnedRoutes(Guid.Empty);
    var relay=new ApplicationRelay(false,1,1){Book=book};
    try
    {
        foreach(bool udp in new[]{true,false})
        {
            var key=new ApplicationRelay.Target("game.example",27015,udp);
            relay.Record(key,false,false);
            Require(relay.Select(key));
            book.Detection.Enabled=false;
            Require(!relay.Select(key));
            relay.Record(key,false,false);
            Require(!relay.Select(key));
            book.Detection.Enabled=true;
            Require(!relay.Select(key));
            relay.Record(key,false,false);
            relay.Record(key,true,true);
            book.Detection.Enabled=false;
            relay.Record(key,true,false);
            Require(relay.Select(key) && book.Snapshot().Any(x=>x.Udp==udp && x.Proxy));
            book.Detection.Enabled=true;
        }
    }
    finally {relay.DisposeAsync().AsTask().GetAwaiter().GetResult();}
});
Test("Discovery signals immediately and releases inconclusive events early",()=>{
    long now=50000;
    var f=new RouteFailures{Clock=()=>now};
    var pending=f.WaitAsync(1000,default);
    f.Discover("active.example");
    Require(pending.GetAwaiter().GetResult() && f.Discovery.TryRead(out _));
    f.RetrySoon("active.example");
    now+=1999;f.Discover("active.example");Require(!f.Discovery.TryRead(out _));
    now++;f.Discover("active.example");Require(f.Discovery.TryRead(out _));
    f.WaitAsync(0,default).GetAwaiter().GetResult();
    f.Request("failed.example");Require(f.WaitAsync(0,default).GetAwaiter().GetResult());
});
Test("Discovery reserved slots admit only urgent work even in a busy group",()=>{
    var q=new SiteWork();
    q.Add("active","site");Require(q.Take()=="active");
    q.Add("other","idle");Require(q.Take(null,true)==null);
    q.Prioritize("error","site");Require(q.Take(null,true)=="error");
    Require(q.Take()=="other");
});
Test("Discovery busy retry cannot block a fresh event",()=>{
    var q=new SiteWork();
    q.Prioritize("retry","site");
    q.Add("fresh","other");
    Require(q.Take(h=>h=="retry")=="fresh");
    Require(q.Take(h=>h=="retry")==null && q.Take()=="retry");
});
Test("Discovery sweep starts immediately, prioritizes activity and bounds concurrency",()=>{
    var q=new SystemTunSession.Sweep();
    (string Host,bool Proxy)[] roots=[("a.example",true),("b.example",false),("c.example",true),("d.example",false)];
    long Seen(string h)=>h=="b.example"?99:0;
    Require(q.Take(roots,Seen,0)==("b.example",false));
    Require(q.Take(roots,Seen,349)==null);
    Require(q.Take(roots,Seen,350)?.Host=="a.example");
    Require(q.Take(roots,Seen,700)?.Host=="c.example");
    Require(q.Take(roots,Seen,1050)==null);
    q.Complete("a.example",true,1050);
    Require(q.Take(roots,Seen,1050)?.Host=="d.example");
    q.Complete("b.example",false,1050);
    Require(q.Take(roots,Seen,61049)==null);
    Require(q.Take(roots,Seen,61050)?.Host=="b.example");
});
Test("Discovery tracks repeated TCP and UDP events on every port",()=>{
    var f=new RouteFailures();
    foreach(var p in new[]{1,53,80,443,8443,65535})
    foreach(var udp in new[]{false,true})
    {
        string wire=udp?"udp":"tcp";
        for(int i=1;i<=2;i++)
            f.Observe($"[Info] [{i}] app/dispatcher: taking detour [adaptive] for [{wire}:service.example:{p}]");
        Require(f.CountFor(new("service.example",p,udp))==2);
    }
});
Test("Discovery keeps failures on the exact endpoint and does not invent HTTPS",()=>{
    var f=new RouteFailures();
    var failed=new List<ApplicationRelay.Target>();
    f.OnFailure=failed.Add;
    f.Observe("[Info] [56] app/dispatcher: taking detour [adaptive] for [udp:service.example:4123]");
    f.Observe("[Info] [56] app/proxyman/outbound: failed to process outbound traffic");
    Require(failed.Single()==new ApplicationRelay.Target("service.example",4123,true));
    Require(!f.Reader.TryRead(out _));
});
Test("Discovery uses separate failed visits for a temporary VPN trial only",()=>{
    long now=Environment.TickCount64;
    var b=new LearnedRoutes(Guid.Empty){Ticks=()=>now};
    var s=new SystemTunSettings("Ethernet",Guid.NewGuid(),[],DefaultDirect:true);
    b.Remember("main.example",0,false,true,null);
    var key=new ApplicationRelay.Target("api.external.test",8443,false);
    void Visit(){
        b.ObserveConnection(@"C:\Apps\browser.exe",1,new("main.example",443,false),now++);
        b.ObserveConnection(@"C:\Apps\browser.exe",1,key,now++);
        b.ObserveFailure(key);
    }
    void Refresh()=>SystemTunSession.PrepareRoutes(s,[],[("main.example",true)],b);
    Visit();b.ObserveFailure(key);Refresh();Require(!b.Predicted(key.Host));
    now+=10000;Visit();Refresh();Require(b.Predicted(key.Host));
    Require(b.Dependencies("main.example").Length==0);
    now+=121000;b.ExpireHints();Refresh();Require(!b.Predicted(key.Host));
});
Test("Discovery prepares corroborated resources without waiting for browser activity",()=>{
    var b=new LearnedRoutes(Guid.Empty);
    var s=new SystemTunSettings("Ethernet",Guid.NewGuid(),[],DefaultDirect:true);
    b.Remember("parent.example",0,false,true,null);
    b.PrepareDeclared("parent.example",["api.assets.example","unrelated.example"],["*.assets.example"]);
    SystemTunSession.PrepareRoutes(s,[],[("parent.example",true)],b);
    Require(b.Predicted("api.assets.example") && !b.Predicted("unrelated.example"));
    Require(b.NextForecast([])==null && b.Dependencies("parent.example").Length==0);
});
Test("Discovery extracts cross-origin resources without navigation or signed paths",()=>{
    var html=new string('x',24000)+"""
        <a href="https://unused.example/">link</a><script>fetch('https://api.external.example:8443/path?token=redacted');
        new WebSocket("wss://stream.external.example:9443/ws")</script><img src="//cdn.external.example/img">
        """;
    Require(SystemTunSession.ExtractResources(html).Order().SequenceEqual(["api.external.example","cdn.external.example","stream.external.example"]));
});
Test("Discovery forecasts exact observed policy hosts and respects explicit routes",()=>{
    var book=new LearnedRoutes(Guid.Empty);
    var now=Environment.TickCount64;
    const string site="portal.example",child="upload.storage.example";
    book.Remember(site,0,false,true,null);
    var policy=SystemTunSession.PolicyHosts(["connect-src 'self' https://*.storage.example:*; frame-ancestors https://ignore.example"]);
    Require(policy.SequenceEqual(["*.storage.example"]));
    book.NotePolicy(site,policy);
    var s=new SystemTunSettings("Ethernet",Guid.NewGuid(),[],DefaultDirect:true);
    void Refresh()=>SystemTunSession.PrepareRoutes(s,[],[(site,true)],book);
    Refresh();Require(!book.Predicted(child));
    book.ObserveConnection(@"C:\Apps\browser.exe",2,new(site,443,false),now);
    book.ObserveConnection(@"C:\Apps\browser.exe",2,new(child,8443,true),now+2);
    Refresh();Require(book.Predicted(child) && !book.Predicted("other.storage.example"));
    s=s with {DirectHosts=["storage.example"]};Refresh();Require(!book.Predicted(child));
});
Test("Only eligible failed TUN connections trigger automatic checks", () =>
{
    var f=new RouteFailures();
    void Line(string msg)=>f.Observe("[Info] [123] "+msg);
    void Fail()=>Line("app/proxyman/outbound: failed to process outbound traffic");
    Line("app/dispatcher: taking detour [proxy] for [tcp:fixed.example:443]");Fail();
    Require(!f.Reader.TryRead(out _));
    foreach(var tag in new[]{"seeker-base","seeker-auto-4"})
    {
        string host=tag+".example";
        string line=$"app/dispatcher: Hit route rule: [{tag}] so taking detour [direct] for [tcp:{host}:443]";
        Line(line);Fail();Require(f.Reader.TryRead(out var result) && result==host);
        Line(line);Fail();Require(!f.Reader.TryRead(out _));
    }
});
Test("Legacy application decisions survive age, address eviction and reload", () =>
{
    if(!OperatingSystem.IsWindows())return;
    string name="TestAuto-"+Guid.NewGuid().ToString("N");
    const string path=@"C:\Games\Legacy.exe";
    using var reg=PortableRegistry.CurrentUser.CreateSubKey(@"Software\Seeker\Desktop");
    try
    {
        LearnedRoute[] old=[new("a.example",1,true,true,path,DateTimeOffset.UtcNow.AddDays(-400))];
        reg.SetValue(name,new WindowsUserProtector().Protect(JsonSerializer.SerializeToUtf8Bytes(old)));
        var book=new LearnedRoutes(name);
        Require(book.Programs(true).Single()==path);
        book.Forget(old,[]);
        book=new LearnedRoutes(name);
        Require(book.Snapshot().Length==0 && book.Programs(true).Single()==path);
        book.ProgramReply(path,true,false);
        Require(book.Programs(false).Single()==path);
        book.ProgramReply(path,true,true);
        Require(book.Programs(false).Single()==path);
        book.ProgramReply(path,false,true);
        Require(new LearnedRoutes(name).Programs(true).Single()==path);
    }
    finally {reg.DeleteValue(name,false);}
});
Test("Browsers learn individual destinations only", () =>
{
    foreach(var exe in new[]{"Chrome","browser","msedge","firefox","brave","opera","vivaldi"})
    {
        var b=new LearnedRoutes(Guid.Empty);
        string path=$@"C:\Apps\{exe}.exe";
        b.Remember("a.example",0,false,true,path);
        b.Remember("b.example",443,true,false,path);
        Require(b.Snapshot().Length==2 && b.Snapshot().All(r=>r.Program==null));
        Require(b.Programs(true).Length==0 && b.Programs(false).Length==0);
    }
});
Test("Identified native HTTPS clients get a program decision without a global site rule", () =>
{
    var book=new LearnedRoutes(Guid.Empty);
    var app=@"C:\App\Discord.exe";
    book.Remember("discord.com",0,false,true,app);
    Require(book.Programs(true).Single()==app && book.Snapshot().Length==0);
    book.Remember("discord.com",0,false,true,@"C:\Browser\chrome.exe");
    Require(book.Snapshot().Single().Host=="discord.com" && book.Programs(true).Single()==app);
});
Test("One game server can select and reverse the application route", () =>
{
    const string path=@"C:\Games\sample.exe";
    foreach(bool via in new[]{false,true})
    {
        var b=new LearnedRoutes(Guid.Empty);
        b.Remember("game.example",27015,true,via,path);
        Require(b.Programs(via).Single()==path);
        Require(!b.ProgramReply(path,via,!via,"UDP other.example:9999","other.example"));
        Require(b.ProgramReply(path,via,!via));
        Require(b.Programs(!via).Single()==path && b.Programs(via).Length==0);
        Require(b.ProgramReply(path,!via,via));
        Require(b.Programs(via).Single()==path);
        b.Forget([],[path]);
        Require(!b.ProgramReply(path,via,!via));
        Require(b.Programs(!via).Length==0);
    }
});
Test("TUN bridge releases a reset stream and preserves a half-close",()=>{
    async Task Run(bool reset)
    {
        using var limit=new CancellationTokenSource(5000);
        var ct=limit.Token;
        using var listener=new TcpListener(IPAddress.Loopback,0);
        listener.Start();
        using var app=new TcpClient();
        using var peer=new TcpClient();
        await app.ConnectAsync((IPEndPoint)listener.LocalEndpoint,ct);
        using var left=await listener.AcceptTcpClientAsync(ct);
        await peer.ConnectAsync((IPEndPoint)listener.LocalEndpoint,ct);
        using var right=await listener.AcceptTcpClientAsync(ct);
        var bridge=TcpSwitchRelay.BridgeAsync(left,right,ct,new ProxyTraffic());
        if(reset)
        {
            peer.LingerState=new LingerOption(true,0);
            peer.Client.Close(0);
            try { await bridge.WaitAsync(TimeSpan.FromSeconds(2)); }
            catch(IOException) { return; }
            throw new Exception("Reset not propagated");
        }
        var appStream=app.GetStream();
        app.Client.Shutdown(SocketShutdown.Send);
        var data=new byte[1];
        Require(await peer.GetStream().ReadAsync(data,ct)==0);
        await peer.GetStream().WriteAsync(new byte[]{42},ct);
        peer.Client.Shutdown(SocketShutdown.Send);
        await appStream.ReadExactlyAsync(data,ct);
        Require(data[0]==42);
        await bridge;
    }
    Run(true).GetAwaiter().GetResult();
    Run(false).GetAwaiter().GetResult();
});
Test("TUN DNS retries rejected UDP and truncated replies over TCP",()=>{
    async Task RunDns(bool truncated)
    {
        using var limit=new CancellationTokenSource(6000);
        var ct=limit.Token;
        using var listener=new TcpListener(IPAddress.Loopback,0);
        listener.Start();
        var dns=new IPEndPoint(IPAddress.Parse("192.0.2.1"),53);
        var query=UdpDnsProbe.CreateQuery();
        async Task Serve()
        {
            foreach(byte method in new byte[]{3,1})
            {
                using var client=await listener.AcceptTcpClientAsync(ct);
                var stream=client.GetStream();
                await stream.ReadExactlyAsync(new byte[3],ct);
                await stream.WriteAsync(new byte[]{5,0},ct);
                var request=await SocksFailureRouter.ReadMessageAsync(stream,ct);
                Require(request[1]==method);
                if(method==3 && truncated)
                {
                    using var udp=new UdpClient(new IPEndPoint(IPAddress.Loopback,0));
                    var ack=SocksUdpSession.Encode((IPEndPoint)udp.Client.LocalEndPoint!,[]);
                    ack[0]=5;
                    await stream.WriteAsync(ack,ct);
                    var incoming=await udp.ReceiveAsync(ct);
                    incoming.Buffer[12]|=0x82;
                    await udp.SendAsync(incoming.Buffer,incoming.RemoteEndPoint,ct);
                    continue;
                }
                await stream.WriteAsync(new byte[]{5,(byte)(method==3?7:0),0,1,127,0,0,1,1,1},ct);
                if(method==3)continue;
                Require(request.Skip(3).SequenceEqual(SocksUdpSession.Encode(dns,[]).Skip(3)));
                var data=new byte[query.Length+2];
                await stream.ReadExactlyAsync(data,ct);
                Require(data[1]==query.Length && data.Skip(2).SequenceEqual(query));
                data[4]|=128;
                await stream.WriteAsync(data,ct);
            }
        }
        var serve=Serve();
        await using var bridge=new TunSwitch(((IPEndPoint)listener.LocalEndpoint).Port);
        using var local=await SocksUdpSession.OpenAsync(new(IPAddress.Loopback,bridge.Port),ct);
        var reply=await local.ExchangeAsync(dns,query,ct);
        await serve;
        Require(reply.Length==query.Length && reply[0]==query[0] && reply[1]==query[1] && (reply[2]&128)!=0);
    }
    RunDns(false).GetAwaiter().GetResult();
    RunDns(true).GetAwaiter().GetResult();
});
Test("First visit on proxy and browser observation share a single detection",()=>{
    var f=new RouteFailures();
    f.Observe("[Info] [123] app/dispatcher: Hit route rule: [seeker-base] so taking detour [proxy] for [udp:site.example:443]");
    f.Discover("site.example");
    f.Discover("private.local");
    Require(f.Discovery.TryRead(out var value) && value=="site.example" && !f.Discovery.TryRead(out _));
});
Test("A failed endpoint survives until fallback answers and manual pin wins",()=>{
    var book=new LearnedRoutes(Guid.Empty);
    var key=new ApplicationRelay.Target("host.example",80,false);
    var relay=new ApplicationRelay(false,0,0){Book=book};
    book.Remember(key.Host,80,false,true,null);
    relay.Restore();
    relay.Record(key,true,false);
    Require(book.Snapshot().Single().Proxy && !relay.Select(key));
    relay.Record(key,false,true);
    Require(!book.Snapshot().Single().Proxy);
    book.PinEndpoint(book.Snapshot().Single() with {Proxy=true});
    relay.Restore();relay.Record(key,true,false);
    Require(relay.Select(key) && book.Snapshot().Single().Pinned);
});
Test("Endpoint capacity cannot evict an application decision", () =>
{
    var b=new LearnedRoutes(Guid.Empty);
    b.Remember("one.example",10,true,false,@"C:\Games\sample.exe");
    for(int i=0;i<520;i++)b.Remember($"h{i}.example",20,false,true,null);
    Require(b.Snapshot().Length==521 && b.Snapshot()[0].Host=="one.example" && b.Programs(false).Length==1);
});
Test("Learned addresses and programs survive encrypted reload, manual removal and conflicts", () =>
{
    if(!OperatingSystem.IsWindows())return;
    string name="TestAuto-"+Guid.NewGuid().ToString("N");
    const string program=@"C:\Games\Sample.exe";
    try
    {
        var b=new LearnedRoutes(name);
        b.Remember("web.example",0,false,true,null);
        b.Remember("game.example",27015,true,true,program);
        Require(b.Programs(true).Single()==program);
        b.LinkApplications([new(1,0,@"C:\Games\Launcher.exe",1),new(2,1,program,2)]);
        b.FlushLinks();
        var restored=new LearnedRoutes(name);
        Require(restored.DisplayParents()[program]==@"C:\Games\Launcher.exe");
        Require(!restored.StorageError && restored.Snapshot().Length==2 && restored.Programs(true).Single()==program);
        var relay=new ApplicationRelay(false,1,1){Book=restored};
        relay.Restore();
        Require(relay.Select(new("game.example",27015,true)) && !relay.Select(new("game.example",27015,false)));
        relay.DisposeAsync().AsTask().GetAwaiter().GetResult();
        restored.ProgramReply(program,true,false);
        restored=new LearnedRoutes(name);
        Require(restored.Programs(false).Single()==program && restored.Programs(true).Length==0);
        restored.Forget(restored.Snapshot().Where(x=>x.Web),[program]);
        var final=new LearnedRoutes(name);
        Require(final.Programs(false).Length==0 && final.Snapshot().Length==1 && final.Snapshot().All(x=>x.Program==null && !x.Web));
    }
    finally
    {
        using var reg=PortableRegistry.CurrentUser.OpenSubKey(@"Software\Seeker\Desktop");
        reg?.DeleteValue(name,false);
    }
});
Test("TCP and UDP ownership uses the local port and rejects ambiguity", () =>
{
    if(!OperatingSystem.IsWindows())return;
    using var listener=new TcpListener(IPAddress.Loopback,0);listener.Start();
    using var c=new TcpClient(AddressFamily.InterNetwork);c.Connect((IPEndPoint)listener.LocalEndpoint);
    using var peer=listener.AcceptTcpClient();
    using var udp=new UdpClient(new IPEndPoint(IPAddress.Loopback,0));
    foreach(bool datagram in new[]{true,false})
    {
        var owner=new FlowOwner();
        string net=datagram?"udp":"tcp";
        int port=((IPEndPoint)listener.LocalEndpoint).Port;
        int source=((IPEndPoint)(datagram?udp.Client:c.Client).LocalEndPoint!).Port;
        var key=new ApplicationRelay.Target("game.example",port,datagram);
        void Event(int s)=>owner.Observe($"time from {net}:127.0.0.1:{s} accepted {net}:game.example:{port} [tun -> adaptive]");
        Event(source);Require(owner.Lookup(key,true)==Environment.ProcessPath);
        using var c2=new TcpClient(AddressFamily.InterNetwork);
        c2.Connect((IPEndPoint)listener.LocalEndpoint);
        using var udp2=new UdpClient(new IPEndPoint(IPAddress.Loopback,0));
        Event(((IPEndPoint)(datagram?udp2.Client:c2.Client).LocalEndPoint!).Port);
        Require(owner.Lookup(key,true)==Environment.ProcessPath);
        c2.Dispose();udp2.Dispose();
        Require(owner.Lookup(key,true)==Environment.ProcessPath);
        Event(0);Require(owner.Lookup(key,true)==null);
    }
});
Test("Steady one-way UDP stays put, retries and explicit errors can change paths", () =>
{
    foreach(int period in new[]{30,500,2000})
    {
        var pattern=new UdpPattern();
        for(int i=0;i<150;i++)Require(!pattern.Retry(i,i*period,i*period+(i%3),false));
        Require(pattern.Retry(150,150*period+1000,150*period+1000,true));
    }
    var retries=new UdpPattern();
    Require(!retries.Retry(0,0,0,false) && !retries.Retry(1,100,100,false) && retries.Retry(2,2100,2100,false));
    var relay=new ApplicationRelay(false,1,1);
    var key=new ApplicationRelay.Target("game.example",1234,true);
    relay.Record(key,false,false);Require(relay.Select(key));
    relay.Record(key,true,false);relay.Record(key,false,false);
    Require(!relay.Select(key) && relay.Learned(true).Length==0);
    relay.DisposeAsync().AsTask().GetAwaiter().GetResult();
});
Test("Game trials require a reply, roll back on silence and isolate transport and port", () =>
{
    foreach(bool baseline in new[]{true,false})
    {
        var relay=new ApplicationRelay(baseline,1,1);
        try
        {
            var game=new ApplicationRelay.Target("1.1.1.1",27015,true);
            relay.Record(game,baseline,false);
            Require(relay.Select(game)!=baseline && relay.Learned(!baseline).Length==0);
            Require(relay.Select(game with {Port=27016})==baseline && relay.Select(game with {Udp=false})==baseline);
            relay.Record(game,!baseline,false);
            Require(relay.Select(game)==baseline && relay.Learned(!baseline).Length==0);
            relay.Record(game,baseline,false);
            Require(relay.Select(game)==baseline);
            game=game with {Port=27017};
            relay.Record(game,baseline,false);
            relay.Record(game,!baseline,true);
            Require(relay.Select(game)!=baseline && relay.Learned(!baseline).Length==1);
            var lan=game with {Host="192.168.1.2"};
            relay.Record(lan,baseline,false);Require(relay.Select(lan)==baseline);
        }
        finally {relay.DisposeAsync().AsTask().GetAwaiter().GetResult();}
    }
});
Test("Automatic direct probes exclude local and private targets", () =>
{
    foreach(var address in new[]{"127.0.0.1","10.1.1.1","192.168.0.1","169.254.169.254","::1","fc00::1","::ffff:127.0.0.1"})
        Require(!SystemTunSession.PublicTarget(IPAddress.Parse(address)));
    Require(SystemTunSession.PublicTarget(IPAddress.Parse("1.1.1.1")));
});
Test("Two matching rounds switch either way and recovery restores the configured route", () =>
{
    bool? Confirm(bool via,params bool?[][] rounds)
    {
        var queue=new Queue<bool?[]>(rounds);
        return SystemTunSession.Confirm(via,()=>Task.FromResult(queue.Dequeue()),default).GetAwaiter().GetResult();
    }
    bool?[] vpn=[false,true,true,true],direct=[true,false,true,true],both=[true,true,true,true];
    Require(Confirm(false,both,vpn)==true && Confirm(false,vpn,both)==true);
    Require(Confirm(true,both,direct)==null && Confirm(false,both,[false,true,false,true])==null);
    Require(Confirm(false,vpn,vpn)==true && Confirm(true,direct,direct)==false);
    Require(Confirm(false,vpn,direct)==null && Confirm(true,direct,[true,false,true,false])==null);
    Require(Confirm(false,both,both)==false && Confirm(true,both,both)==true);
});
Test("Automatic decisions are symmetric and reject ambiguous evidence", () =>
{
    Require(SystemTunSession.Decide(false,true,true)==true && SystemTunSession.Decide(true,false,true)==false);
    Require(SystemTunSession.Decide(false,false,true)==null && SystemTunSession.Decide(true,true,true)==null);
    Require(SystemTunSession.Decide(null,true,true)==null && SystemTunSession.Decide(true,false,false)==null);
});
Test("Automatic proxy rules require repeated differential evidence and recover", () =>
{
    var detector = new ProxyNeedDetector();
    var now = DateTimeOffset.UtcNow;
    var failed = new ProxyObservation("example.org", now, false, true, true);
    Require(!detector.Observe(failed).UseProxy);
    Require(!detector.Observe(failed with { At = now.AddSeconds(1), ControlReachable = false }).UseProxy);
    Require(!detector.Observe(failed with { At = now.AddSeconds(2) }).UseProxy);
    Require(detector.Observe(failed with { At = now.AddSeconds(3) }).UseProxy);
    var recovered = failed with { DirectReachable = true };
    Require(detector.Observe(recovered with { At = now.AddSeconds(4) }).UseProxy);
    Require(!detector.Observe(recovered with { At = now.AddSeconds(5) }).UseProxy);
});
Test("Domain groups require evidence and respect manual separation", () =>
{
    var groups = new DomainRelationships();
    groups.ObserveSharedAddress("one.example", "two.example");
    Require(!groups.AreRelated("one.example", "two.example"));
    groups.ConfirmAlias("one.example", "alias.example");
    Require(groups.AreRelated("one.example", "alias.example"));
    groups.Separate("one.example", "alias.example");
    Require(!groups.AreRelated("one.example", "alias.example"));
});
Test("Core integrity rejects modified executables", () =>
{
    var file = Path.GetTempFileName();
    try
    {
        File.WriteAllText(file, "sample");
        var hash = CoreIntegrity.Hash(file);
        Require(CoreIntegrity.Verify(file, hash));
        File.WriteAllText(file, "changed");
        Require(!CoreIntegrity.Verify(file, hash));
    }
    finally { File.Delete(file); }
});
Test("Encrypted catalog survives restart and rejects tampering", () =>
{
    if (!OperatingSystem.IsWindows()) return;
    var file = Path.Combine(Path.GetTempPath(), $"seeker-test-{Guid.NewGuid():N}.bin");
    try
    {
        var catalog = new SubscriptionCatalog();
        var server = XraySubscriptionImporter.FromLink($"vless://{id}@example.com:443?security=tls#Test");
        catalog.Replace([server]);
        catalog.SetPreferences(server.Id, new(false, 4));
        catalog.SetSources([new SubscriptionSource("source", new Uri("https://example.org/private-test"))]);
        var store = new CatalogStore(new WindowsUserProtector());
        store.Save(file, catalog);
        Require(File.ReadAllBytes(file).AsSpan().IndexOf(Encoding.UTF8.GetBytes(id)) < 0);
        Require(File.ReadAllBytes(file).AsSpan().IndexOf(Encoding.UTF8.GetBytes("private-test")) < 0);
        var restored = store.Load(file);
        Require(restored.Servers.Count == 1 && restored.GetPreferences(server.Id) == new ServerPreferences(false, 4));
        Require(restored.Sources.Single().Url.AbsolutePath == "/private-test");
        var bytes = File.ReadAllBytes(file);
        bytes[^1] ^= 0x80;
        File.WriteAllBytes(file, bytes);
        try { store.Load(file); }
        catch (System.Security.Cryptography.CryptographicException) { return; }
        throw new InvalidOperationException();
    }
    finally { if (File.Exists(file)) File.Delete(file); }
});
Test("Catalog backup validates data and never overwrites an existing destination", () =>
{
    if (!OperatingSystem.IsWindows()) return;
    var stem = Path.Combine(Path.GetTempPath(), $"seeker-backup-{Guid.NewGuid():N}");
    var source = stem + ".source"; var backup = stem + ".backup"; var restored = stem + ".restored";
    try
    {
        var catalog = new SubscriptionCatalog();
        var server = XraySubscriptionImporter.FromLink($"vless://{id}@example.com:443?security=tls");
        catalog.Replace([server]);
        catalog.SetPreferences(server.Id, new(false, 7));
        var store = new CatalogStore(new WindowsUserProtector());
        store.Save(source, catalog);
        store.CopyValidated(source, backup);
        Require(File.ReadAllBytes(source).SequenceEqual(File.ReadAllBytes(backup)));
        store.CopyValidated(backup, restored);
        Require(store.Load(restored).GetPreferences(server.Id) == new ServerPreferences(false, 7));
        var before = File.ReadAllBytes(restored);
        try { store.CopyValidated(source, restored); throw new InvalidOperationException("Overwrite accepted."); }
        catch (IOException) { }
        Require(before.SequenceEqual(File.ReadAllBytes(restored)));
        try { store.Save(restored, catalog, overwrite: false); throw new InvalidOperationException("Overwrite accepted."); }
        catch (IOException) { }
        Require(before.SequenceEqual(File.ReadAllBytes(restored)));
        var corrupt = File.ReadAllBytes(backup); corrupt[^1] ^= 0x80; File.WriteAllBytes(backup, corrupt);
        try { store.CopyValidated(backup, stem + ".bad"); throw new InvalidOperationException("Corruption accepted."); }
        catch (System.Security.Cryptography.CryptographicException) { }
        Require(!File.Exists(stem + ".bad"));
    }
    finally
    {
        foreach (var path in new[] { source, backup, restored, stem + ".bad" })
            if (File.Exists(path)) File.Delete(path);
    }
});
Test("Portable catalog protection rejects wrong passwords and modified data", () =>
{
    using var first = new PasswordProtector("test-only-passphrase-one".AsSpan());
    using var same = new PasswordProtector("test-only-passphrase-one".AsSpan());
    using var wrong = new PasswordProtector("test-only-passphrase-two".AsSpan());
    var plaintext = Encoding.UTF8.GetBytes("synthetic catalog data");
    var encrypted = first.Protect(plaintext);
    Require(!encrypted.SequenceEqual(first.Protect(plaintext)));
    Require(same.Unprotect(encrypted).SequenceEqual(plaintext));
    try { wrong.Unprotect(encrypted); throw new InvalidOperationException("Wrong password accepted."); }
    catch (System.Security.Cryptography.CryptographicException) { }
    foreach (int index in new[] { 0, 5, 20, 32, encrypted.Length - 1 })
    {
        var damaged = encrypted.ToArray(); damaged[index] ^= 1;
        try { same.Unprotect(damaged); throw new InvalidOperationException("Tampering accepted."); }
        catch (System.Security.Cryptography.CryptographicException) { }
    }
});
Test("Portable protection rejects short passwords and malformed input", () =>
{
    try { using var invalid = new PasswordProtector("short".AsSpan()); throw new InvalidOperationException(); }
    catch (ArgumentException) { }
    using var protector = new PasswordProtector("test-only-passphrase".AsSpan());
    try { protector.Unprotect(new byte[12]); throw new InvalidOperationException(); }
    catch (System.Security.Cryptography.CryptographicException) { }
});
Test("Portable catalog preserves preferences and sources across protectors", () =>
{
    if (!OperatingSystem.IsWindows()) return;
    var stem = Path.Combine(Path.GetTempPath(), $"seeker-portable-{Guid.NewGuid():N}");
    var localFile = stem + ".local"; var portableFile = stem + ".portable"; var restoredFile = stem + ".restored";
    try
    {
        var catalog = new SubscriptionCatalog();
        var server = XraySubscriptionImporter.FromLink($"vless://{id}@example.com:443?security=tls");
        catalog.Replace([server]);
        catalog.SetPreferences(server.Id, new(false, 7));
        catalog.SetSources([new SubscriptionSource("source", new Uri("https://example.org/private-test"))]);
        var local = new CatalogStore(new WindowsUserProtector());
        using var protection = new PasswordProtector("test-only-passphrase".AsSpan());
        var portable = new CatalogStore(protection);
        local.Save(localFile, catalog, overwrite: false);
        portable.Save(portableFile, local.Load(localFile), overwrite: false);
        Require(File.ReadAllBytes(portableFile).AsSpan().IndexOf(Encoding.UTF8.GetBytes("private-test")) < 0);
        local.Save(restoredFile, portable.Load(portableFile), overwrite: false);
        var restored = local.Load(restoredFile);
        Require(restored.GetPreferences(server.Id) == new ServerPreferences(false, 7));
        Require(restored.Sources.Single().Url.AbsolutePath == "/private-test");
    }
    finally { foreach (var path in new[] { localFile, portableFile, restoredFile }) if (File.Exists(path)) File.Delete(path); }
});
Test("Windows verifies the owner of the actual loopback connection", () =>
{
    if (!OperatingSystem.IsWindows()) return;
    using var listener = new TcpListener(IPAddress.Loopback, 0);
    listener.Start();
    using var client = new TcpClient();
    client.Connect((IPEndPoint)listener.LocalEndpoint);
    using var accepted = listener.AcceptTcpClient();
    var server = (IPEndPoint)accepted.Client.LocalEndPoint!;
    var peer = (IPEndPoint)accepted.Client.RemoteEndPoint!;
    Require(WindowsTcpOwnership.OwnsConnection(Environment.ProcessId, server, peer));
    Require(!WindowsTcpOwnership.OwnsConnection(int.MaxValue, server, peer));
    Require(!WindowsTcpOwnership.OwnsConnection(Environment.ProcessId, server,
        new IPEndPoint(IPAddress.Loopback, peer.Port == 65535 ? 1 : peer.Port + 1)));
});
Test("System TUN health recognizes its IPv4 SOCKS listener owner", () =>
{
    if (!OperatingSystem.IsWindows()) return;
    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
    using var listener = new TcpListener(IPAddress.Loopback, 0);
    listener.Start();
    int port = ((IPEndPoint)listener.LocalEndpoint).Port;
    var serving = Task.Run(async () =>
    {
        using var ownerCheck = await listener.AcceptTcpClientAsync(timeout.Token);
        for (int i = 0; i < 2; i++)
        {
            using var probe = await listener.AcceptTcpClientAsync(timeout.Token);
            var hello = new byte[3];
            await probe.GetStream().ReadExactlyAsync(hello, timeout.Token);
            await probe.GetStream().WriteAsync(new byte[] { 5, 255 }, timeout.Token);
        }
    });
    try
    {
        using var process = Process.GetCurrentProcess();
        var health = typeof(SystemTunSession).GetMethod("HealthAsync", System.Reflection.BindingFlags.NonPublic |
            System.Reflection.BindingFlags.Static)!;
        var result = (Task<TunStartupStage>)health.Invoke(null, [process, port, timeout.Token])!;
        Require(result.GetAwaiter().GetResult() == TunStartupStage.Proxy);
    }
    finally
    {
        timeout.Cancel();
        try { serving.GetAwaiter().GetResult(); }
        catch (OperationCanceledException) { }
    }
});
Test("Severe latency uses the same direct-reference threshold for every profile", () =>
{
    var baseline = new DirectNetworkBaseline(DateTimeOffset.UtcNow, 73, null, 500, 100);
    var sample = new LatencySample(183, 5, 5, 5);
    Require(ProfileQuality.SevereLatencyLimit(baseline) == 182.5);
    Require(ProfileQuality.RejectLatency(sample, baseline, double.MaxValue, softQuality: true) is not null);
    Require(ProfileQuality.RejectLatency(sample with { MedianMs = 182.5 }, baseline, double.MaxValue, softQuality: true) is null);
    Require(ProfileQuality.RejectLatency(sample with { ConfirmationLatencyMs = 183 }, baseline, double.MaxValue, softQuality: true) is not null);
    Require(double.IsPositiveInfinity(ProfileQuality.SevereLatencyLimit(null)));
});
Test("Selection score cache reuses only fresh scores for the same enabled profiles", () =>
{
    var cache = new SelectionScoreCache();
    var now = DateTimeOffset.UtcNow;
    cache.Store(["a", "b"], new Dictionary<string, double> { ["a"] = 97.1, ["b"] = 79.3 }, now);
    Require(cache.TryGet(["b", "a"], now.AddMinutes(9), out var scores));
    Require(scores.Count == 2 && scores["a"] == 97.1 && scores["b"] == 79.3);
    Require(!cache.TryGet(["a", "b"], now.AddMinutes(10), out _));
    Require(!cache.TryGet(["a", "c"], now.AddSeconds(1), out _));
    Require(!cache.TryGet(["a", "b"], now.AddSeconds(-1), out _));
});
Test("Full test cache preserves rejected measurements, latency and per-engine reports", () =>
{
    var now = DateTimeOffset.UtcNow;
    var rejected = new ServerMeasurement("a", now, false, 0, 0, 0, 0, 1, RejectionReason: "No response");
    var latency = new Dictionary<string, LatencySample> { ["a"] = new(null, 3, 0) };
    var raw = new ScanReport([rejected], latency);
    var report = raw with { EngineReports = new Dictionary<EngineKind, ScanReport> { [EngineKind.Xray] = raw } };
    var cache = new SelectionScoreCache();
    cache.StoreReport(["a"], new Dictionary<string, double>(), report, now);
    latency.Clear();
    Require(cache.TryGetReport(["a"], now.AddMinutes(9), out var saved));
    Require(saved!.Report.Measurements[0].RejectionReason == "No response");
    Require(saved.Report.Latencies["a"].Attempts == 3 && saved.Report.EngineReports!.ContainsKey(EngineKind.Xray));
    Require(!cache.TryGetReport(["a"], now.AddMinutes(10), out _));
    Require(!cache.TryGetReport(["b"], now.AddMinutes(1), out _));
});
Test("Default Xray gRPC options can be translated without losing non-default options", () =>
{
    var config = XraySubscriptionImporter.FromLink("vless://11111111-2222-4333-8444-555555555555@example.com:443?security=tls&type=grpc&serviceName=test").CreateXrayOutbound();
    config["streamSettings"]!["grpcSettings"]!["authority"] = "";
    config["streamSettings"]!["grpcSettings"]!["multiMode"] = false;
    var parsed = XraySubscriptionImporter.Parse(new System.Text.Json.Nodes.JsonObject
        { ["outbounds"] = new System.Text.Json.Nodes.JsonArray(config.DeepClone()) }.ToJsonString()).Servers.Single();
    Require(parsed.CompatibleEngines.Count == 3);
    config["streamSettings"]!["grpcSettings"]!["multiMode"] = true;
    parsed = XraySubscriptionImporter.Parse(new System.Text.Json.Nodes.JsonObject
        { ["outbounds"] = new System.Text.Json.Nodes.JsonArray(config) }.ToJsonString()).Servers.Single();
    Require(parsed.CompatibleEngines.SequenceEqual([EngineKind.Xray]));
});
Test("Engine selection tries the next engine below 70 and stops at 70 or higher", () =>
{
    var server = XraySubscriptionImporter.FromLink("vless://11111111-2222-4333-8444-555555555555@example.com:443?security=tls");
    var calls = new List<EngineKind>();
    var factory = new EngineCoreFactory(new Dictionary<EngineKind, EngineDefinition>());
    var selection = new MultiEngineSelection(factory, [EngineKind.Xray, EngineKind.SingBox, EngineKind.Mihomo], kind =>
    {
        calls.Add(kind);
        return new ServerScanner(new EngineThresholdProbe(kind != EngineKind.Xray));
    }, new ServerSelectionPolicy());
    var report = selection.ScanAsync([server], null, null, default, null).GetAwaiter().GetResult();
    Require(calls.SequenceEqual([EngineKind.Xray, EngineKind.SingBox]));
    Require(selection.Selected == EngineKind.SingBox && report.Measurements.Count == 1);
    Require(server.CompatibleEngines.Contains(EngineKind.SingBox) && server.CompatibleEngines.Contains(EngineKind.Mihomo));
});
Test("Optimize compares remaining engines after a qualifying result", () =>
{
    var server = XraySubscriptionImporter.FromLink("vless://11111111-2222-4333-8444-555555555555@example.com:443?security=tls");
    var calls = new List<EngineKind>();
    var factory = new EngineCoreFactory(new Dictionary<EngineKind, EngineDefinition>());
    var selection = new MultiEngineSelection(factory, [EngineKind.Xray, EngineKind.SingBox, EngineKind.Mihomo], kind =>
    {
        calls.Add(kind);
        return new ServerScanner(new EngineThresholdProbe(kind != EngineKind.Xray));
    }, new ServerSelectionPolicy(), exhaustive: true);
    var report = selection.ScanAsync([server], null, null, default, null).GetAwaiter().GetResult();
    Require(calls.SequenceEqual([EngineKind.Xray, EngineKind.SingBox, EngineKind.Mihomo]));
    Require(selection.Selected == EngineKind.SingBox && report.Measurements.Count == 1);
    Require(server.CompatibleEngines.Contains(EngineKind.SingBox) && server.CompatibleEngines.Contains(EngineKind.Mihomo));
});
Test("Interrupted setting session rolls back both adapter and global settings", () =>
{
    int mtu=1500;
    string tcp="A";
    var lease=new SettingLease(_=>tcp,(_,v)=>tcp=v,_=>{});
    try
    {
        TemporaryMtu.Serve(new StringReader("1492\nopt:on:0\nopt:invalid\n"),new StringWriter(),()=>mtu,v=>mtu=v,
            cmd=>cmd=="on:0" && lease.Apply(new("tcp","A","B")) ? "ok" : throw new IOException(),lease.Rollback);
        throw new Exception();
    }
    catch(IOException) { Require(tcp=="A" && mtu==1500); }
});
Test("Power loss recovery ignores later external values and retries failed rollbacks", () =>
{
    var data=new Dictionary<string,string>{{"a","external"},{"b","test"}};
    SettingTrial[] journal=[new("a","old","test"),new("b","old","test")];
    var lease=new SettingLease(k=>data[k],(k,v)=>throw new IOException(),list=>journal=list.ToArray());
    try { lease.Recover(journal); throw new Exception(); } catch(AggregateException) { }
    Require(data["a"]=="external" && journal.Single().Key=="b");
    new SettingLease(k=>data[k],(k,v)=>data[k]=v,list=>journal=list.ToArray()).Recover(journal);
    Require(journal.Length==0 && data["b"]=="old");
});
Test("Mux stays scoped to Xray and cannot overwrite Vision or explicit settings", () =>
{
    var s=XraySubscriptionImporter.FromLink("vless://11111111-2222-4333-8444-555555555555@example.com:443?security=tls");
    var m=s.WithMux();
    Require(m.Id==s.Id && (int?)m.CreateXrayOutbound()["settings"]?["multiplex"]?["maxInnerConns"]==4 && !m.CanTryMux);
    Require(s.CreateXrayOutbound()["settings"]?["multiplex"]==null);
    Require(m.CompatibleEngines.SequenceEqual([EngineKind.Xray]));
    var vision=XraySubscriptionImporter.FromLink("vless://11111111-2222-4333-8444-555555555555@example.com:443?security=tls&flow=xtls-rprx-vision");
    Require(!vision.CanTryMux);
});
Test("Core failure labels do not contain personal configuration", () =>
{
    Require(XrayProcess.FailureLabel("authentication failed secret")=="Ошибка авторизации");
    Require(XrayProcess.FailureLabel("x509: secret")=="Ошибка сертификата TLS");
    Require(XrayProcess.FailureLabel("secret")==null);
});
Test("TUN tuning respects manual MTU, engine support and later settings edits", () =>
{
    var t=new SystemTunSettings("test",Guid.NewGuid(),[]);
    var c=TunChoice.Candidates(t,EngineKind.Xray).First();
    Require(c.Apply(t,EngineKind.Xray).Mtu==1420);
    Require(c.Apply(t with {Mtu=1400},EngineKind.Xray).Mtu==1400);
    Require(!TunChoice.Candidates(t with {Mtu=1400},EngineKind.Xray).Any());
    Require(TunChoice.Candidates(t,EngineKind.SingBox).All(x=>x.Stack=="mixed"));
    Require((c with {Mtu=100}).Apply(t,EngineKind.Xray)==t);
});
Test("Verified versions use their pinned executable and reject arbitrary preferences", () =>
{
    foreach (var d in EngineVersions.Installed(Path.GetFullPath("vendor")))
    {
        var builds=EngineVersions.Options(d).ToArray();
        Require(builds.Length==2 && builds[0]==d && builds[1].Kind==d.Kind);
        Require(EngineVersions.Resolve(d,builds[1].Sha256)==builds[1]);
        Require(EngineVersions.Resolve(d,"../unknown.exe")==d);
        Require(EngineVersions.Resolve(d with { Executable=Path.Combine(Path.GetTempPath(),Guid.NewGuid()+".exe") },builds[1].Sha256).Executable!=builds[1].Executable);
    }
});
Test("Damaged alternate binary cannot be selected from a saved server profile", () =>
{
    var dir=Directory.CreateTempSubdirectory("Seeker-version-");
    try
    {
        var primary=EngineVersions.Installed(Path.GetFullPath("vendor")).Single(b=>b.Kind==EngineKind.Xray);
        var alternate=EngineVersions.Options(primary).Last();
        var copy=primary with { Executable=Path.Combine(dir.FullName,"xray.exe") };
        File.WriteAllText(Path.Combine(dir.FullName,Path.GetFileName(alternate.Executable)),"invalid build");
        Require(EngineVersions.Resolve(copy,alternate.Sha256)==copy);
    }
    finally { dir.Delete(true); }
});
Test("MSS and build survive saving but never migrate to a different engine", () =>
{
    var server=XraySubscriptionImporter.FromLink("vless://11111111-2222-4333-8444-555555555555@example.org:443?security=tls");
    var saved=new ServerTuning(ConnectionOptimizer.Network,EngineKind.SingBox,null,false,BuildHash:"digest",Mss:1400);
    var restored=JsonSerializer.Deserialize<ServerTuning>(JsonSerializer.Serialize(saved));
    Require(restored==saved);
    ServerTuning.Set(server.Id,restored);
    try
    {
        Require(ServerTuning.ForConnectionAsync(server,EngineKind.SingBox,default).GetAwaiter().GetResult().Mss==1400);
        Require(ServerTuning.ForConnectionAsync(server,EngineKind.Mihomo,default).GetAwaiter().GetResult().Mss==0);
        Require(ServerTuning.ForConnectionAsync(server.OriginalEndpoint(),EngineKind.SingBox,default).GetAwaiter().GetResult().Mss==0);
    }
    finally { ServerTuning.Set(server.Id,null); }
    Require(ServerTuning.ForConnectionAsync(server,EngineKind.SingBox,default).GetAwaiter().GetResult().Mss==0);
});
Test("MSS applies only to compatible TCP profiles and supported values", () =>
{
    var s=XraySubscriptionImporter.FromLink("vless://11111111-2222-4333-8444-555555555555@example.com:443?security=tls");
    var trial=s.WithMss(1360);
    Require(trial.Id==s.Id && trial.Mss==1360 && s.Mss==0 && s.WithMss(9999).Mss==0);
    Require(!s.WithFastOpen().CanTryMss);
});
Test("MSS is measured from the real Windows TCP connection", () =>
{
    if (!OperatingSystem.IsWindows()) return;
    using var listener=new TcpListener(IPAddress.Loopback,0);
    listener.Start();
    foreach (var mss in MssBridge.Sizes)
    {
        using var s=new Socket(AddressFamily.InterNetwork,SocketType.Stream,ProtocolType.Tcp);
        MssBridge.Limit(s,mss);
        s.Connect(listener.LocalEndpoint);
        using var p=listener.AcceptSocket();
        Require(MssBridge.ReadMss(s)==mss);
    }
});
Test("Missing MTU still permits optional tuning with no MTU writes", () =>
{
    var output=new StringWriter();
    TemporaryMtu.Serve(new StringReader("opt:list\ncheck\nstop\n"),output,()=>0,_=>throw new Exception(),_=>"options");
    Require(output.ToString().Contains("options") && output.ToString().Contains("active"));
    Require(!TemporaryMtu.Candidates(0,1500).Any());
});
Test("Missing or stale options skip only their own trials", () =>
{
    var state="custom";
    var lease=new SettingLease(k=>k=="missing" ? throw new IOException() : state,(_,v)=>state=v,_=>{});
    Require(!lease.Apply(new("missing","before","after")));
    Require(!lease.Apply(new("available","stale","after")));
    Require(lease.Apply(new("available","custom","after")));
    lease.Rollback();
    Require(state=="custom");
});
Test("System optimizer restores in reverse order without overwriting an outside edit", () =>
{
    var current = new Dictionary<string,string>{{"a","1"},{"b","2"},{"c","3"}};
    var log = new List<string>();
    var changes = new SettingLease(k=>current[k], (k,v)=>{log.Add(k+v);current[k]=v;}, _=>{});
    Require(changes.Apply(new("a","1","4")));
    Require(changes.Apply(new("b","2","5")));
    Require(changes.Apply(new("c","3","6")));
    current["b"]="9";
    changes.Rollback();
    Require(current["b"]=="9" && log.SequenceEqual(["a4","b5","c6","c3","a1"]));
});
Test("Failed write cannot leave a setting applied without a rollback record", () =>
{
    string setting="normal";
    string? saved=null;
    var changes=new SettingLease(_=>setting,(_,v)=>{setting=v;if(v=="bad")throw new IOException();},
        list=>saved=list.FirstOrDefault()?.Original);
    Require(!changes.Apply(new("tcp","normal","bad")));
    Require(setting=="normal" && saved==null);
});
Test("Speed gains cannot conceal a latency spike during traffic", () =>
{
    var a = new DirectTrial(45,100,100,70);
    var b = new DirectTrial(45,150,150,280);
    Require(!DirectTrial.Choose(a,b,b,a));
    var fast=a with { Loaded=42 };
    Require(DirectTrial.Choose(a,fast,fast,a));
});
Test("System tuning rolls back after a broken pipe and respects external changes", () =>
{
    int mtu=1500;
    using var output=new StringWriter();
    TemporaryMtu.Serve(new StringReader("1492\n1492\n"), output, ()=>mtu, v=>mtu=v);
    Require(mtu==1500 && output.ToString().Contains("1492"));
    try
    {
        TemporaryMtu.Serve(new StringReader("1460\n"), output, ()=>mtu, v=>{mtu=v;if(v==1460)throw new IOException();});
        throw new InvalidOperationException();
    }
    catch(IOException) { Require(mtu==1500); }
    TemporaryMtu.Serve(new StringReader("1400\nstop\n"), output, ()=>mtu,v=>mtu=1440);
    Require(mtu==1440);
});
Test("MTU trials can go up to the link limit and always restore the observed value", () =>
{
    Require(TemporaryMtu.Candidates(1492,1500).Contains(1500));
    Require(!TemporaryMtu.Candidates(1492,1492).Contains(1500));
    Require(!TemporaryMtu.Candidates(0,1500).Any());
    int mtu=1492;
    var output=new StringWriter();
    TemporaryMtu.Serve(new StringReader("1500\n1460\nstop\n"),output,()=>mtu,v=>{
        if(v==1500) throw new IOException();
        mtu=v;
    },linkMtu:1500);
    Require(mtu==1492 && output.ToString().Contains("skip") && output.ToString().Contains("restored"));
});
Test("Warmup stays inside the transfer budget and outside measured payload", () =>
{
    using var client=new HttpClient(new SustainedTestHandler());
    var result=NetworkSpeedSuite.TransferAsync(client,false,new(4,4,32L*1048576),SpeedSite.Cloudflare,null,default).GetAwaiter().GetResult();
    Require(result.Bytes==28L*1048576);
});
Test("System tuning restores only the active MTU owned by this session", () =>
{
    Require(TemporaryMtu.Candidates(1500).SequenceEqual([1492, 1460, 1400]));
    Require(TemporaryMtu.Candidates(1420).SequenceEqual([1400]));
    Require(!TemporaryMtu.Candidates(1280).Any());
    Require(TemporaryMtu.Restore(1500,1460,1460) == 1500);
    Require(TemporaryMtu.Restore(1500,1460,1440) == null);
});
Test("TCP Fast Open is applied only to the matching Xray profile and can be reset", () =>
{
    var s = XraySubscriptionImporter.FromLink("vless://11111111-2222-4333-8444-555555555555@example.com:443?security=tls");
    var network = ConnectionOptimizer.Network;
    ServerTuning.Set(s.Id,new(network,EngineKind.Xray,null,false,FastOpen:true));
    try
    {
        var tuned = ServerTuning.ForConnectionAsync(s,EngineKind.Xray,default).GetAwaiter().GetResult();
        Require((bool?)tuned.CreateXrayOutbound()["streamSettings"]?["sockopt"]?["tcpFastOpen"] == true);
        Require(s.CreateXrayOutbound()["streamSettings"]?["sockopt"] == null);
        Require(ServerTuning.ForConnectionAsync(s,EngineKind.SingBox,default).GetAwaiter().GetResult()==s);
    }
    finally { ServerTuning.Set(s.Id,null); }
    Require(ServerTuning.ForConnectionAsync(s,EngineKind.Xray,default).GetAwaiter().GetResult()==s);
});
Test("Endpoint recovery keeps the profile ID, TLS hostname and original subscription", () =>
{
    var s = XraySubscriptionImporter.FromLink("vless://11111111-2222-4333-8444-555555555555@example.com:443?security=tls");
    var v = s.AtAddress(IPAddress.Parse("192.0.2.1"));
    Require(v.Id==s.Id && (string?)s.CreateXrayOutbound()["settings"]?["address"]=="example.com");
    Require((string?)v.CreateXrayOutbound()["settings"]?["address"]=="192.0.2.1");
    Require((string?)v.CreateXrayOutbound()["streamSettings"]?["tlsSettings"]?["serverName"]=="example.com");
});
Test("A saved server address must still be in current DNS and on the same network", () =>
{
    var a = IPAddress.Parse("192.0.2.5");
    var p = new ServerTuning("network",EngineKind.Xray,ServerTuning.Fingerprint(a),true);
    Require(p.Resolve("network",[IPAddress.Loopback,a])?.Equals(a)==true);
    Require(p.Resolve("other",[a])==null && p.Resolve("network",[IPAddress.Loopback])==null);
});
Test("Optimize scopes the relay to one network, engine and profile", () =>
{
    var old = ServerTuning.Get("alpha");
    try
    {
        ServerTuning.Set("alpha", new(ConnectionOptimizer.Network,EngineKind.Xray,null,true));
        Require(ConnectionOptimizer.UseRelay("alpha",EngineKind.Xray));
        Require(!ConnectionOptimizer.UseRelay("beta",EngineKind.Xray));
        Require(!ConnectionOptimizer.UseRelay("alpha",EngineKind.Mihomo));
        ServerTuning.Set("alpha", new("other",EngineKind.Xray,null,true));
        Require(!ConnectionOptimizer.UseRelay("alpha",EngineKind.Xray));
    }
    finally { ServerTuning.Set("alpha",old); }
});
Test("Optimize restarts both pairs when a speed service fails midway", () =>
{
    var a = new DirectTrial(45,100,100);
    var b = new DirectTrial(45,150,110);
    var result = ConnectionOptimizer.CompareAsync([SpeedSite.Cloudflare, SpeedSite.Moscow],
        (site,i) => Task.FromResult<DirectTrial?>(site == SpeedSite.Cloudflare ? i==3 ? null : a : i==0 || i==3 ? a : b),
        default).GetAwaiter().GetResult();
    Require(result != null && result.Site == SpeedSite.Moscow && result.Tuned && result.Runs[1] == b);
});
Test("Optimize never accepts incomplete or cancelled comparisons", () =>
{
    var missing = ConnectionOptimizer.CompareAsync([SpeedSite.Cloudflare], (_,_) => Task.FromResult<DirectTrial?>(null),
        default).GetAwaiter().GetResult();
    Require(missing == null);
    try
    {
        ConnectionOptimizer.CompareAsync([SpeedSite.Moscow], (_,_) => Task.FromResult<DirectTrial?>(null),
            new CancellationToken(true)).GetAwaiter().GetResult();
        throw new InvalidOperationException();
    }
    catch(OperationCanceledException) { }
});
Test("Optimize accepts lower latency only when both transfers stay healthy", () =>
{
    var a = new DirectTrial(100, 50, 20);
    var b = new DirectTrial(77, 50, 20);
    Require(DirectTrial.Choose(a,b,b,a));
    Require(!DirectTrial.Choose(a,b,b with { Download = 30 },a));
});
Test("Optimize requires two consistent gains without sacrificing latency or upload", () =>
{
    var a = new DirectTrial(40,100,100);
    var b = new DirectTrial(40,135,105);
    Require(DirectTrial.Choose(a,b,b,a));
    Require(!DirectTrial.Choose(a,b,a,a));
    Require(!DirectTrial.Choose(a,b,b with { Ping = 90 },a));
    Require(!DirectTrial.Choose(a,b,b with { Upload = 50 },a));
    Require(!DirectTrial.Choose(a,null,b,a));
});
Test("Engine translation rejects Xray-only fragmentation instead of dropping it", () =>
{
    var config = XraySubscriptionImporter.FromLink("vless://11111111-2222-4333-8444-555555555555@example.com:443?security=tls").CreateXrayOutbound();
    config["streamSettings"]!["finalmask"] = System.Text.Json.Nodes.JsonNode.Parse("""{"tcp":[{"type":"fragment","settings":{"packets":"tlshello"}}]}""");
    var parsed = XraySubscriptionImporter.Parse(new System.Text.Json.Nodes.JsonObject
        { ["outbounds"] = new System.Text.Json.Nodes.JsonArray(config) }.ToJsonString()).Servers.Single();
    Require(parsed.CompatibleEngines.SequenceEqual([EngineKind.Xray]));
});
Test("Alternative engines bind their remote sockets to the requested interface", () =>
{
    var server = XraySubscriptionImporter.FromLink("vless://11111111-2222-4333-8444-555555555555@example.com:443?security=tls");
    var sing = EngineConfiguration.Build(EngineKind.SingBox, server.CreateXrayOutbound(), 10001, 10002, null, null, "Ethernet");
    var mi = EngineConfiguration.Build(EngineKind.Mihomo, server.CreateXrayOutbound(), 10001, 10002, null, null, "Ethernet");
    Require((string?)sing["outbounds"]![0]!["bind_interface"] == "Ethernet");
    Require((string?)mi["proxies"]![0]!["interface-name"] == "Ethernet");
});
Test("TUN bridge keeps local SOCKS unbound and binds direct traffic", () =>
{
    var settings = new SystemTunSettings("Ethernet", Guid.NewGuid(), []);
    var outbound = System.Text.Json.Nodes.JsonNode.Parse("""{"tag":"proxy","protocol":"socks","settings":{"address":"127.0.0.1","port":12345}}""")!.AsObject();
    var config = SystemTunSession.BuildConfig(settings, Guid.NewGuid(), outbound, 12346, bridge: true);
    Require(config["inbounds"]![0]!["settings"]!["autoOutboundsInterface"] is null);
    Require((string?)config["outbounds"]![1]!["streamSettings"]!["sockopt"]!["interface"] == "Ethernet");
    Require((string?)config["outbounds"]![0]!["settings"]!["address"] == "127.0.0.1");
});
Test("A new client reuses scores without repeating probes", () =>
{
    var server = XraySubscriptionImporter.FromLink("vless://11111111-2222-4333-8444-555555555555@example.com:443?security=tls");
    var catalog = new SubscriptionCatalog();
    catalog.Replace([server]);
    var probe = new FakeProfileProbe([server.Id]);
    var cache = new SelectionScoreCache();
    HeadlessClient Create() => new(new FakeCoreFactory(), new ServerScanner(probe), new ServerSelectionPolicy(),
        (_, _) => Task.FromResult(true), scoreCache: cache);
    async Task Run()
    {
        await using (var first = Create())
        {
            var result = await first.EvaluateAsync(catalog);
            Require(!result.FromScoreCache && result.ActiveServerId == server.Id);
        }
        int count = probe.FullIds.Count;
        Require(count > 0);
        await using var second = Create();
        var cached = await second.EvaluateAsync(catalog);
        Require(cached.FromScoreCache && cached.ActiveServerId == server.Id && probe.FullIds.Count == count);
    }
    Run().GetAwaiter().GetResult();
});
Test("Plain and base64 subscription lists import and deduplicate share links", () =>
{
    string link = "vless://11111111-2222-4333-8444-555555555555@example.com:443?security=tls#Test";
    string list = link + "\n" + link + "\n";
    string encoded = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(list));
    Require(XraySubscriptionImporter.Parse(list).Servers.Count == 1);
    Require(XraySubscriptionImporter.Parse(encoded).Servers.Count == 1);
});
Test("Common share links retain protocol credentials and survive catalog import", () =>
{
    var trojan = XraySubscriptionImporter.FromLink("trojan://secret@example.com:443?sni=example.org#T");
    var ss = XraySubscriptionImporter.FromLink("ss://YWVzLTEyOC1nY206c2VjcmV0@example.com:8388#S");
    Require((string?)trojan.CreateXrayOutbound()["protocol"] == "trojan");
    Require((string?)trojan.CreateXrayOutbound()["settings"]?["password"] == "secret");
    Require((string?)ss.CreateXrayOutbound()["settings"]?["method"] == "aes-128-gcm");
    string legacy = Convert.ToBase64String(Encoding.UTF8.GetBytes("aes-128-gcm:secret@example.com:8388"));
    var legacySs = XraySubscriptionImporter.FromLink("ss://" + legacy + "#S");
    Require(legacySs.Id == ss.Id);
    var config = new System.Text.Json.Nodes.JsonObject
    {
        ["outbounds"] = new System.Text.Json.Nodes.JsonArray(trojan.CreateXrayOutbound(), ss.CreateXrayOutbound())
    };
    Require(XraySubscriptionImporter.Parse(config.ToJsonString()).Servers.Count == 2);
});
Test("VMess JSON share links preserve transport and reject legacy alter IDs", () =>
{
    string Encode(string json) => Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(json));
    string json = """{"v":"2","ps":"Test","add":"example.com","port":"443","id":"11111111-2222-4333-8444-555555555555","aid":"0","scy":"auto","net":"ws","type":"none","host":"cdn.example.org","path":"/socket","tls":"tls","sni":"example.org"}""";
    var server = XraySubscriptionImporter.FromLink("vmess://" + Encode(json));
    var outbound = server.CreateXrayOutbound();
    Require((string?)outbound["protocol"] == "vmess");
    Require((string?)outbound["streamSettings"]?["wsSettings"]?["path"] == "/socket");
    Require(XraySubscriptionImporter.Parse(new System.Text.Json.Nodes.JsonObject
    {
        ["outbounds"] = new System.Text.Json.Nodes.JsonArray(outbound)
    }.ToJsonString()).Servers.Count == 1);
    bool rejected = false;
    try { XraySubscriptionImporter.FromLink("vmess://" + Encode(json.Replace("\"aid\":\"0\"", "\"aid\":\"2\""))); }
    catch (FormatException) { rejected = true; }
    Require(rejected);
});
Test("Speed budget includes the active profile and the best alternative", () =>
{
    var servers = Enumerable.Range(1, 3).Select(i =>
        XraySubscriptionImporter.FromLink($"vless://11111111-2222-4333-8444-555555555555@example.com:{460 + i}?security=tls"))
        .OrderBy(s => s.Id, StringComparer.Ordinal).ToArray();
    var probe = new RotationSpeedProbe();
    var scanner = new ServerScanner(probe) { MaxSpeedPayloadBytesPerScan = 200 };
    var report = scanner.ScanDetailedAsync(servers, servers[2].Id).GetAwaiter().GetResult();
    Require(probe.SpeedIds.Contains(servers[2].Id));
    Require(probe.SpeedIds.Contains(servers[0].Id));
    Require(report.Measurements.Count(m => m.SpeedMeasured) == 2);
});
Test("Initial selection ignores rejected and preliminary profiles and picks the highest final score", () =>
{
    var now = DateTimeOffset.UtcNow;
    var baseline = new DirectNetworkBaseline(now, 40, null, 400, 100);
    var best = new ServerMeasurement("sweden", now, true, 41, 1, 200, 1, 0,
        DownloadMbps: 390, UploadMbps: 100, UdpReachable: true, SpeedMeasured: true);
    var second = best with { ServerId = "sweden-xray", LatencyMs = 48, DownloadMbps = 370 };
    var rejected = best with { ServerId = "latvia-2", RejectionReason = "Скорость загрузки ниже порога" };
    var preliminary = best with { ServerId = "other", Complete = false, SpeedMeasured = false,
        PreliminaryScore = 100 };
    var decision = new ServerSelectionPolicy { SoftQuality = true }.Select(
        [rejected, preliminary, second, best], null, now, null, baseline: baseline);
    Require(decision.ServerId == best.ServerId);
    Require(!decision.Scores.ContainsKey(rejected.ServerId) && !decision.Scores.ContainsKey(preliminary.ServerId));
    Require(decision.Scores[best.ServerId] > decision.Scores[second.ServerId]);
});
Test("Selection replaces an ineligible current profile with a fully measured candidate", () =>
{
    var now = DateTimeOffset.UtcNow;
    var baseline = new DirectNetworkBaseline(now, 40, null, 400, 100);
    var good = new ServerMeasurement("good", now, true, 42, 1, 200, 1, 0,
        DownloadMbps: 350, UploadMbps: 80, UdpReachable: true, SpeedMeasured: true);
    var rejected = good with { ServerId = "old", Complete = false, SpeedMeasured = false,
        RejectionReason = "Недостаточно бюджета для подтверждения скорости" };
    var decision = new ServerSelectionPolicy { SoftQuality = true }.Select([rejected, good], "old", now, now, baseline: baseline);
    Require(decision.ServerId == "good");
});
Test("Latency median gives equal weight to healthy sites and ignores individual outliers",()=>
{
    var sites=LatencySites.Targets(NetworkMeasurements.DefaultPing);
    Require(sites.Length==4 && LatencySites.Targets(sites[1]).Length==3);
    Require(LatencySites.Representative([42,43,64,161])==43);
    Require(LatencySites.Representative([999,64,43,42])==43);
    Require(LatencySites.Representative([42,43,999])==43);
    Require(LatencySites.Representative([42,44])==43);
    Require(LatencySites.Representative([])==null);
    Require(LatencySites.Median([32,57,71,169])==64);
    Require(LatencySites.Median([32,57,71,5000])==64);
    Require(LatencySites.Median([double.NaN,0,-1])==null);
});
Test("VPN latency, rejection and scoring compare identical successful sites",()=>
{
    var sites=LatencySites.Targets(NetworkMeasurements.DefaultPing);
    var direct=new Dictionary<Uri,double>{{sites[0],250},{sites[1],20},{sites[2],40},{sites[3],500}};
    var samples=new Dictionary<Uri,MeasurementBatch>{
        [sites[0]]=new([1,2],3,[]),[sites[1]]=new([71,72,73,74,75],0,[]),
        [sites[2]]=new([85,87,98],2,[]),[sites[3]]=new([],5,[])};
    var pair=LatencySites.Pair(samples,direct);
    Require(pair.SiteCount==2 && pair.PairedDirectMs==30 && pair.MedianMs==80 && pair.Reliable);
    var baseline=new DirectNetworkBaseline(DateTimeOffset.UtcNow,145,500,500,500){Latencies=direct};
    Require(ProfileQuality.RejectLatency(pair,baseline,500,softQuality:true)=="Задержка выше порога");
    var m=new ServerMeasurement("s",DateTimeOffset.UtcNow,true,80,1,100,1,0,PairedDirectMs:pair.PairedDirectMs);
    Require(ProfileQuality.Explain(m,baseline,true).Latency==0);
    Require(ProfileQuality.RejectReason(m,baseline,500,true)=="Задержка выше порога");
    Require(!LatencySites.Pair(samples,new Dictionary<Uri,double>{{sites[0],45}}).Reliable);
});
Test("Only repeated successful original connections confirm a stale tune",()=>
{
    var t=DateTimeOffset.UtcNow;
    var clear=new TuningOutcome(0,DateTimeOffset.MinValue);
    Require(clear.Observe(false,false,t)==clear);
    var first=clear.Observe(false,true,t);
    Require(first.Losses==1 && first.RetryAfter==t.AddMinutes(10));
    Require(first.Observe(false,false,t.AddMinutes(11))==first);
    Require(first.Observe(true,false,t.AddMinutes(11))==clear);
    var second=first.Observe(false,true,t.AddMinutes(11));
    Require(second.Losses==2 && second.RetryAfter==t.AddMinutes(41));
});
Test("Optimized and ordinary profiles are isolated by physical network",()=>
{
    string Key(string route,string mode)=>ConnectionOptimizer.ScopeKey(route,mode);
    var normal=Key("home","normal");
    try
    {
        ConnectionOptimizer.SetProfileScope(normal);
        ServerTuning.Set("profile-test",new(normal,EngineKind.Xray,null,false));
        Require(ServerTuning.Get("profile-test")!=null);
        ConnectionOptimizer.SetProfileScope(Key("home","optimized"));
        Require(ServerTuning.Get("profile-test")==null);
        ConnectionOptimizer.SetProfileScope(Key("work","normal"));
        Require(ServerTuning.Get("profile-test")==null);
        ConnectionOptimizer.SetProfileScope(normal);
        Require(ServerTuning.Get("profile-test")!=null);
        TuningHistory.Observe(normal,"profile-test",false,true);
        Require(ServerTuning.Get("profile-test")==null && ServerTuning.Stored("profile-test")!=null);
    }
    finally {ServerTuning.Set("profile-test",null);ConnectionOptimizer.SetProfileScope(null);}
});
Test("IP confirmation requires both services on both connections", () =>
{
    var a=System.Net.IPAddress.Parse("192.0.2.1");
    var b=System.Net.IPAddress.Parse("192.0.2.2");
    Require(ExternalIpStability.Consensus([a,a,a,a],2)==true);
    Require(ExternalIpStability.Consensus([a,b,a,b],2)==false);
    Require(ExternalIpStability.Consensus([a,null,a,null],2)==null);
    Require(ExternalIpStability.Consensus([a,a,a,b],2)==false);
});
Test("Complete speed results outweigh small latency differences in Seeker dashboard example", () =>
{
    var time=DateTimeOffset.UtcNow;
    var baseline=new DirectNetworkBaseline(time,34,null,491,526.4);
    double Score(double ping,double down,double up)=>ProfileQuality.Explain(
        new ServerMeasurement("s",time,true,ping,1,(down+up)/2,1,0,DownloadMbps:down,UploadMbps:up,
            UdpReachable:true,SpeedMeasured:true),baseline,true).Total;
    Require(Score(34,491,526.4)==100);
    Require(Score(52,434,717)>Score(52,429,635) && Score(52,429,635)>Score(46,404,211));
    Require(Score(46,404,211)>Score(47,352,189));
});
Test("Agreed quality limits and score use the direct baseline", () =>
{
    var baseline = new DirectNetworkBaseline(DateTimeOffset.UtcNow, 40, null, 400, 100);
    var m = new ServerMeasurement("a", DateTimeOffset.UtcNow, true, 70, 1, 150, 1, 0,
        DownloadMbps: 240, UploadMbps: 60, UdpReachable: true, SpeedMeasured: true);
    Require(ProfileQuality.SevereLatencyLimit(baseline) == 100);
    Require(Math.Abs(ProfileQuality.Explain(m, baseline, true).Total - 63.5) < 0.0001);
    Require(ProfileQuality.Explain(m with { LatencyMs = 100 }, baseline, false).Latency == 0);
    var low = m with { DownloadMbps = 159, UploadMbps = 25 };
    Require(ProfileQuality.ConfirmedSpeedRejection(low, low, baseline) == "Скорость загрузки ниже порога");
    Require(ProfileQuality.ConfirmedSpeedRejection(low, m, baseline) is null);
    Require(ProfileQuality.ConfirmedSpeedRejection(low, low with { DownloadMbps = null }, baseline) is null);
    var half=low with { DownloadMbps=160 };
    Require(!ProfileQuality.NeedsSpeedConfirmation(half,baseline));
    Require(ProfileQuality.ConfirmedSpeedRejection(half,half,baseline) is null);
    var poorUpload=half with { UploadMbps=24.99 };
    Require(ProfileQuality.NeedsSpeedConfirmation(poorUpload,baseline));
    Require(ProfileQuality.ConfirmedSpeedRejection(poorUpload,poorUpload,baseline)=="Скорость отдачи ниже порога");
    Require(ProfileQuality.ConfirmedSpeedRejection(poorUpload,half,baseline) is null);
});
Test("Speed rejection requires two low measurements of the same direction", () =>
{
    var server = XraySubscriptionImporter.FromLink($"vless://{id}@example.com:540?security=tls");
    var baseline = new DirectNetworkBaseline(DateTimeOffset.UtcNow, 40, null, 100, 100);
    var low = new ConfirmSpeedProbe(39, 39);
    var rejected = new ServerScanner(low) { SoftQuality = true, BaselineProbe = new FixedBaselineProbe(baseline) }
        .ScanDetailedAsync([server], null).GetAwaiter().GetResult().Measurements.Single();
    Require(low.Calls == 2 && rejected.RejectionReason == "Скорость загрузки ниже порога");
    var recovered = new ConfirmSpeedProbe(39, 40);
    var accepted = new ServerScanner(recovered) { SoftQuality = true, BaselineProbe = new FixedBaselineProbe(baseline) }
        .ScanDetailedAsync([server], null).GetAwaiter().GetResult().Measurements.Single();
    Require(recovered.Calls == 2 && accepted.SpeedMeasured && accepted.RejectionReason is null);
    var boundary = new ConfirmSpeedProbe(40, 40);
    new ServerScanner(boundary) { SoftQuality = true, BaselineProbe = new FixedBaselineProbe(baseline) }
        .ScanDetailedAsync([server], null).GetAwaiter().GetResult();
    Require(boundary.Calls == 1);
});
Test("Soft quality keeps slow reachable profiles and still rejects broken connections", () =>
{
    var baseline = new DirectNetworkBaseline(DateTimeOffset.UtcNow, 10, null, 500, 100, LatencySpreadMs: 1);
    var latency = new LatencySample(150, 5, 5, 100);
    Require(ProfileQuality.RejectLatency(latency, baseline, double.MaxValue, softQuality: true) is not null);
    Require(ProfileQuality.RejectLatency(latency with { MedianMs = 20 }, baseline, double.MaxValue, softQuality: true) is null);
    var measurement = new ServerMeasurement("slow", DateTimeOffset.UtcNow, true, 150, 0.5, 20, 1, 0,
        DownloadMbps: 30, UploadMbps: 10, SpeedMeasured: true, LatencySpreadMs: 100);
    Require(ProfileQuality.RejectReason(measurement, baseline, double.MaxValue, true) is not null);
    measurement = measurement with { LatencyMs = 20 };
    Require(ProfileQuality.RejectReason(measurement, baseline, double.MaxValue, true) is null);
    Require(ProfileQuality.RejectReason(measurement with { Reachable = false }, baseline, double.MaxValue, true) is not null);
    Require(new ServerSelectionPolicy { SoftQuality = true }.Select([measurement], null, DateTimeOffset.UtcNow,
        null, baseline: baseline).ServerId == "slow");
});
Test("Download rejection skips upload and confirmation only repeats download", () =>
{
    var calls = new List<bool>();
    var rates = new Queue<int>([39, 39]);
    Task<SpeedPhase> Measure(bool upload)
    {
        calls.Add(upload);
        int rate = rates.Dequeue();
        return Task.FromResult(new SpeedPhase(new(rate * 125000L, TimeSpan.FromSeconds(1), false), new(null, null, 0, 0)));
    }
    var result = NetworkSpeedSuite.MeasureDirectionsAsync(Measure, 100*ProfileQuality.MinimumDownloadRatio, true).GetAwaiter().GetResult();
    Require(result.Upload is null && calls.SequenceEqual(new[] { false, false }));
    calls.Clear(); rates.Enqueue(10); rates.Enqueue(10);
    result = NetworkSpeedSuite.MeasureDirectionsAsync(Measure,418.4*ProfileQuality.MinimumDownloadRatio,true).GetAwaiter().GetResult();
    Require(result.Upload==null && calls.SequenceEqual(new[]{false,false}));
    calls.Clear(); rates.Enqueue(39); rates.Enqueue(40); rates.Enqueue(80);
    result = NetworkSpeedSuite.MeasureDirectionsAsync(Measure, 100*ProfileQuality.MinimumDownloadRatio, true).GetAwaiter().GetResult();
    Require(result.Upload is not null && calls.SequenceEqual(new[] { false, false, true }));
});
Test("Secondary speed is diagnostic and does not lower the primary result", () =>
{
    var phase = new SpeedPhase(new(100_000_000, TimeSpan.FromSeconds(2), false), new(10, 20, 5, 5));
    var result = new SpeedSuiteResult(phase, phase, 10, 20, true);
    Require(result.DownloadMbps == 400 && result.UploadMbps == 400 && result.SecondaryComplete);
});
Test("Profile table cycles sorting and keeps missing values last", () =>
{
    var rows = new (string Name, double? Score)[] { ("a", 10), ("b", null), ("c", 30) };
    var sort = ProfileTableSort.Default;
    Require(sort.Apply(rows, r => r.Score).Select(r => r.Name).SequenceEqual(new[] { "c", "a", "b" }));
    sort = sort.Click(9);
    Require(sort.Apply(rows, r => r.Score).Select(r => r.Name).SequenceEqual(new[] { "a", "c", "b" }));
    sort = sort.Click(9);
    Require(sort.Direction == ProfileSortDirection.None && sort.Apply(rows, r => r.Score).SequenceEqual(rows));
    Require(sort.Click(9).Direction == ProfileSortDirection.Descending);
    Require(sort.Click(0).Direction == ProfileSortDirection.Descending);
});
Test("Low direct latency and one failed request do not reject usable profiles", () =>
{
    var baseline = new DirectNetworkBaseline(DateTimeOffset.UtcNow, 10, 15, 100, 40,
        LatencySpreadMs: 2, HttpsAttempts: 5, HttpsSuccesses: 5, TlsHandshakeMs: 20, TlsAttempts: 3, TlsSuccesses: 3);
    var sample = new LatencySample(35, 5, 4, 15, 50, 3, 3, 40);
    Require(ProfileQuality.RejectLatency(sample, baseline, ProfileQuality.UnlimitedLatency, true) is null);
    Require(ProfileQuality.RejectLatency(sample with { MedianMs = 41 }, baseline, ProfileQuality.UnlimitedLatency, true) is not null);
});
Test("External IP stability compares repeated samples of the same service and family", () =>
{
    var a = System.Net.IPAddress.Parse("192.0.2.1");
    var b = System.Net.IPAddress.Parse("192.0.2.2");
    var v6 = System.Net.IPAddress.Parse("2001:db8::1");
    Require(ExternalIpStability.Evaluate([a, b, a, b], 2) == true);
    Require(ExternalIpStability.Evaluate([a, b, b, b], 2) == false);
    Require(ExternalIpStability.Evaluate([a, null, v6, null], 2) is null);
});
Test("New catalog has no bundled subscriptions or servers", () =>
{
    var catalog = new SubscriptionCatalog();
    Require(catalog.Sources.Count == 0 && catalog.Servers.Count == 0);
});
Test("Subscription headers are decoded and server groups retain membership", () =>
{
    var catalog=new SubscriptionCatalog();
    catalog.SetSources([new("one",new Uri("https://example.org/one")),new("two",new Uri("https://example.org/two"))]);
    using var http=new HttpClient(new GroupFixture());
    new SubscriptionRefreshService(new SubscriptionDownloader(http)).RefreshAsync(catalog).GetAwaiter().GetResult();
    var groups=catalog.Groups().ToArray();
    Require(groups.Length==2 && groups[0].Name=="Первая" && groups[1].Name=="Second");
    Require(groups[0].Ids.Length==2 && groups[1].Ids.Length==1 && catalog.Servers.Count==3);
});
Test("Manual Test scans beyond 20 eligible servers and bounds latency concurrency", () =>
{
    var servers=Enumerable.Range(1,32).Select(i=>XraySubscriptionImporter.FromLink($"vless://{id}@example.com:{600+i}?security=tls")).ToArray();
    var ping=new SerialLatencyProbe();
    new ServerScanner(ping){ManualFull=true,MaxConcurrency=3,MaxDuration=TimeSpan.FromMilliseconds(10)}.ScanDetailedAsync(servers,null).GetAwaiter().GetResult();
    Require(ping.Calls==32 && ping.Peak is >1 and <=3);
    var speed=new ReferenceStageProbe(servers.Select(s=>s.Id).ToArray());
    var baseline=new DirectNetworkBaseline(DateTimeOffset.UtcNow,100,null,100,40,LatencySpreadMs:10);
    var report=new ServerScanner(speed){ManualFull=true,MaxConcurrency=1,BaselineProbe=new FixedBaselineProbe(baseline)}
        .ScanDetailedAsync(servers,null).GetAwaiter().GetResult();
    Require(report.Latencies.Count==32 && speed.SpeedIds.Distinct().Count()==31);
});
Test("Direct baseline rejects at each stage before selecting a speed-tested survivor", () =>
{
    var servers = Enumerable.Range(1, 3).Select(i =>
        XraySubscriptionImporter.FromLink($"vless://{id}@example.com:{520 + i}?security=tls")).ToArray();
    var baseline = new DirectNetworkBaseline(DateTimeOffset.UtcNow, 100, null, 100, 40, LatencySpreadMs: 10);
    var probe = new ReferenceStageProbe(servers.Select(s => s.Id).ToArray());
    var report = new ServerScanner(probe) { BaselineProbe = new FixedBaselineProbe(baseline), MaxConcurrency = 1 }
        .ScanDetailedAsync(servers, null).GetAwaiter().GetResult();
    Require(probe.FullIds.SequenceEqual(new[] { servers[0].Id, servers[2].Id }));
    Require(probe.SpeedIds.SequenceEqual(new[] { servers[0].Id, servers[2].Id }));
    Require(report.Measurements[1].RejectionReason == "Задержка выше порога");
    Require(report.Measurements[2].RejectionReason == "Скорость загрузки ниже порога");
    Require(new ServerSelectionPolicy().Select(report.Measurements, null, DateTimeOffset.UtcNow, null,
        baseline: report.Baseline).ServerId == servers[0].Id);
});
Test("Missing direct latency prevents further probes and selection", () =>
{
    var server = XraySubscriptionImporter.FromLink($"vless://{id}@example.com:530?security=tls");
    var probe = new ReferenceStageProbe([server.Id]);
    var baseline = new DirectNetworkBaseline(DateTimeOffset.UtcNow, null, null, 100, 40);
    var report = new ServerScanner(probe) { BaselineProbe = new FixedBaselineProbe(baseline) }
        .ScanDetailedAsync([server], null).GetAwaiter().GetResult();
    Require(probe.FullIds.Count == 0 && probe.SpeedIds.Count == 0);
    Require(report.Measurements.Single().RejectionReason == "Нет прямого эталона задержки");
    Require(new ServerSelectionPolicy().Select(report.Measurements, null, DateTimeOffset.UtcNow, null,
        baseline: report.Baseline).ServerId is null);
});
Test("Direct reference sets latency boundary without an absolute ceiling", () =>
{
    var now = DateTimeOffset.UtcNow;
    var baseline = new DirectNetworkBaseline(now, 50, null, 400, 40);
    var sample = new ServerMeasurement("a", now, true, 80, 1, 0, 1, 0);
    Require(ProfileQuality.RejectReason(sample, baseline, ProfileQuality.UnlimitedLatency) is null);
    Require(ProfileQuality.RejectReason(sample with { LatencyMs = 80.1 }, baseline, ProfileQuality.UnlimitedLatency) is not null);
    Require(ProfileQuality.RejectReason(sample with { LatencyMs = 135 },
        baseline with { ComparableLatencyMs = 100 }, ProfileQuality.UnlimitedLatency) is null);
    Require(ProfileQuality.RejectReason(sample with { LatencyMs = 135.1 },
        baseline with { ComparableLatencyMs = 100 }, ProfileQuality.UnlimitedLatency) is not null);
    Require(ProfileQuality.RejectReason(sample with { LatencyMs = 675 },
        baseline with { ComparableLatencyMs = 500 }, ProfileQuality.UnlimitedLatency) is null);
    Require(ProfileQuality.RejectReason(sample, baseline with { ComparableLatencyMs = null },
        ProfileQuality.UnlimitedLatency) is not null);
});
Test("Spread, TLS, secondary latency and errors use direct reference", () =>
{
    var baseline = new DirectNetworkBaseline(DateTimeOffset.UtcNow, 100, 40, 100, 40,
        LatencySpreadMs: 10, HttpsAttempts: 5, HttpsSuccesses: 5, TlsHandshakeMs: 20,
        TlsAttempts: 3, TlsSuccesses: 3);
    var sample = new LatencySample(130, 5, 5, 13.5, 27, 3, 3, 54);
    Require(ProfileQuality.RejectLatency(sample, baseline, ProfileQuality.UnlimitedLatency, true) is null);
    Require(ProfileQuality.RejectLatency(sample with { SpreadMs = 30.1 }, baseline, ProfileQuality.UnlimitedLatency) is not null);
    Require(ProfileQuality.RejectLatency(sample with { TlsHandshakeMs = 70.1 }, baseline, ProfileQuality.UnlimitedLatency) is not null);
    Require(ProfileQuality.RejectLatency(sample with { SecondaryLatencyMs = 70.1 }, baseline, ProfileQuality.UnlimitedLatency, true) is not null);
    Require(ProfileQuality.RejectLatency(sample with { SecondaryLatencyMs = null }, baseline, ProfileQuality.UnlimitedLatency, true) is null);
    Require(ProfileQuality.RejectLatency(sample with { Successes = 3 }, baseline, ProfileQuality.UnlimitedLatency) is not null);
});
Test("Measured speed and loaded latency are checked against direct values", () =>
{
    var now = DateTimeOffset.UtcNow;
    var baseline = new DirectNetworkBaseline(now, 10, null, 400, 40,
        DownloadLoaded: new(10, 20, 10, 10));
    var sample = new ServerMeasurement("a", now, true, 10, 1, 200, 1, 0,
        DownloadMbps: 260, UploadMbps: 26, SpeedMeasured: true, DownloadLoaded: new(12, 27, 10, 10));
    Require(ProfileQuality.RejectReason(sample, baseline, ProfileQuality.UnlimitedLatency) is null);
    Require(ProfileQuality.RejectReason(sample with { UploadMbps = 9.9 }, baseline, ProfileQuality.UnlimitedLatency) is not null);
    Require(ProfileQuality.RejectReason(sample with { DownloadLoaded = new(12, 70.1, 10, 10) }, baseline, ProfileQuality.UnlimitedLatency) is not null);
    Require(ProfileQuality.RejectReason(sample with { SpeedMeasured = false, UploadMbps = 1 }, baseline, ProfileQuality.UnlimitedLatency) is null);
});
Test("Explicit latency boundary rejects before full checks, including current", () =>
{
    var servers = Enumerable.Range(1, 3).Select(i =>
        XraySubscriptionImporter.FromLink($"vless://{id}@example.com:{480 + i}?security=tls")).ToArray();
    var probe = new QualityOrderProbe(servers.Select(s => s.Id).ToArray());
    var report = new ServerScanner(probe) { MaxConcurrency = 1, MaxLatencyMs = 80 }.ScanDetailedAsync(servers, servers[1].Id).GetAwaiter().GetResult();
    Require(probe.FullIds.Contains(servers[0].Id) && !probe.FullIds.Contains(servers[1].Id));
    Require(!probe.SpeedIds.Contains(servers[1].Id) && report.Latencies[servers[1].Id].MedianMs == 81);
});
Test("Speed tests follow preliminary quality and reject unstable IP", () =>
{
    var servers = Enumerable.Range(1, 4).Select(i =>
        XraySubscriptionImporter.FromLink($"vless://{id}@example.com:{490 + i}?security=tls")).ToArray();
    var probe = new QualityOrderProbe(servers.Select(s => s.Id).ToArray());
    new ServerScanner(probe) { MaxConcurrency = 1 }.ScanDetailedAsync(servers, null).GetAwaiter().GetResult();
    Require(probe.SpeedIds.SequenceEqual(new[] { servers[2].Id, servers[0].Id, servers[1].Id }));
    Require(probe.FullIds.Contains(servers[3].Id) && !probe.SpeedIds.Contains(servers[3].Id));
});
Test("Reference score treats download and upload independently", () =>
{
    var now = DateTimeOffset.UtcNow;
    var baseline = new DirectNetworkBaseline(now, 10, null, 400, 40, LatencySpreadMs: 2);
    var sample = new ServerMeasurement("a", now, true, 10, 1, 110, 1, 0,
        DownloadMbps: 260, UploadMbps: 40, SpeedMeasured: true, LatencySpreadMs: 2);
    var score = new ServerSelectionPolicy().Select([sample], null, now, null, baseline: baseline).Scores["a"];
    Require(Math.Abs(score - 84.5) < .001);
    Require(NetworkSpeedSuite.ReferenceBudget(new(), 400).MaxBytes == 250_000_000);
    Require(NetworkSpeedSuite.ReferenceBudget(new(), 40).MaxBytes == 25_000_000);
});
Test("A failed TLS stage skips full and speed probes", () =>
{
    var servers = Enumerable.Range(1, 2).Select(i =>
        XraySubscriptionImporter.FromLink($"vless://{id}@example.com:{510 + i}?security=tls")).ToArray();
    var probe = new QualityOrderProbe(servers.Select(s => s.Id).ToArray()) { FailTlsId = servers[0].Id };
    var report = new ServerScanner(probe) { MaxConcurrency = 1 }.ScanDetailedAsync(servers, null).GetAwaiter().GetResult();
    Require(!probe.FullIds.Contains(servers[0].Id) && !probe.SpeedIds.Contains(servers[0].Id));
    Require(report.Measurements.Single(m => m.ServerId == servers[0].Id).RejectionReason == "Ошибки TLS");
});
Test("Sustained speed runs only after latency and other checks pass", () =>
{
    var servers = Enumerable.Range(1, 3).Select(i =>
        XraySubscriptionImporter.FromLink($"vless://{id}@example.com:{440 + i}?security=tls#Server{i}")).ToArray();
    var probe = new SurvivorSpeedProbe(servers.Select(s => s.Id).ToArray());
    var scanner = new ServerScanner(probe) { MaxConcurrency = 1, MaxLatencyMs = 100 };
    var report = scanner.ScanDetailedAsync(servers, null).GetAwaiter().GetResult();
    Require(probe.SpeedIds.SequenceEqual(new[] { servers[0].Id }));
    Require(report.Measurements.Single(m => m.ServerId == servers[0].Id) is { SpeedMeasured: true, Mbps: 750 });
    Require(report.Measurements.Where(m => m.ServerId != servers[0].Id).All(m => !m.SpeedMeasured));
});
Test("A failed secondary speed site keeps all profiles on the same primary comparison", () =>
{
    var servers = Enumerable.Range(0, 2).Select(i =>
        XraySubscriptionImporter.FromLink($"vless://{id}@example.com:{450 + i}?security=tls")).ToArray();
    var scanner = new ServerScanner(new PartialSecondarySpeedProbe(servers[0].Id));
    var report = scanner.ScanDetailedAsync(servers, null).GetAwaiter().GetResult();
    Require(report.Measurements.All(m => m.SpeedMeasured && m.Complete && m.Mbps == 150));
    Require(report.Measurements.Single(m => m.ServerId == servers[1].Id).DownloadDirectionsMbps![1] is null);
});
Test("Sustained speed budget tests highest ranked profiles first on each cycle", () =>
{
    var servers = Enumerable.Range(1, 4).Select(i =>
        XraySubscriptionImporter.FromLink($"vless://{id}@example.com:{440 + i}?security=tls#Server{i}")).ToArray();
    var probe = new RotationSpeedProbe();
    var scanner = new ServerScanner(probe) { MaxSpeedPayloadBytesPerScan = 200 };
    var first = scanner.ScanAsync(servers, servers[0].Id).GetAwaiter().GetResult();
    var second = scanner.ScanAsync(servers, servers[0].Id).GetAwaiter().GetResult();
    Require(probe.SpeedIds.Count == 4 && probe.SpeedIds.Take(2).SequenceEqual(probe.SpeedIds.Skip(2)));
    Require(first.Count(m => m.SpeedMeasured && m.Complete) == 2 && second.Count(m => m.SpeedMeasured && m.Complete) == 2);
});
Test("Scan measures every latency before full checks", () =>
{
    var servers = Enumerable.Range(1, 7).Select(i =>
        XraySubscriptionImporter.FromLink($"vless://{id}@example.com:{440 + i}?security=tls#Server{i}")).ToArray();
    var probe = new FakeProfileProbe(servers.Select(s => s.Id).ToArray());
    var scanner = new ServerScanner(probe) { MaxConcurrency = 2, MaxLatencyMs = 100 };
    var result = scanner.ScanAsync(servers, servers[6].Id).GetAwaiter().GetResult();
    Require(probe.LatencyIds.Count == 7 && probe.FullIds.Count == 7);
    Require(probe.FullIds.Contains(servers[6].Id) && result.Count == 7);
    Require(probe.FullStartedAfterAllLatency);
});
Test("IP retry is selective and bounded", () =>
{
    var uri=new Uri("https://example.org/");
    foreach(int failures in new[]{0,1,2})
    {
        int calls=0;
        var reply=ExternalIpStability.ReadWithRetryAsync(uri,(_,_)=>Task.FromResult<System.Net.IPAddress?>(
            ++calls<=failures ? null : System.Net.IPAddress.Loopback),default).GetAwaiter().GetResult();
        Require(calls==Math.Min(2,failures+1));
        Require((reply.Address==null)==(failures==2) && (reply.Error!=null)==(failures==2));
    }
});
Test("Scan publishes each profile result before the next phase completes", () =>
{
    var servers = Enumerable.Range(1, 3).Select(i =>
        XraySubscriptionImporter.FromLink($"vless://{id}@example.com:{440 + i}?security=tls#Server{i}")).ToArray();
    var updates = new InlineScanUpdates();
    var scanner = new ServerScanner(new FakeProfileProbe(servers.Select(s => s.Id).ToArray()))
        { MaxConcurrency = 1, MaxLatencyMs = 1000 };
    scanner.ScanDetailedAsync(servers, null, updates: updates).GetAwaiter().GetResult();
    Require(updates.Items.Count == 12);
    foreach(var server in servers)
        Require(updates.Items.Where(u=>u.ServerId==server.Id).Select(u=>u.Step)
            .SequenceEqual(new[]{ProbeStep.Ping,ProbeStep.None,ProbeStep.Ip,ProbeStep.None}));
    var completed=updates.Items.Where(u=>u.Step==ProbeStep.None).ToArray();
    Require(completed.Take(3).All(u => u.Latency is not null && u.Measurement is null));
    Require(completed.Skip(3).All(u => u.Measurement is not null));
    Require(updates.Items.Select(u => u.ServerId).Distinct().Count() == 3);
});
Test("Detailed scan retains latency for profiles deferred from full testing", () =>
{
    var servers = Enumerable.Range(1, 7).Select(i =>
        XraySubscriptionImporter.FromLink($"vless://{id}@example.com:{440 + i}?security=tls#Server{i}")).ToArray();
    var scanner = new ServerScanner(new BudgetProfileProbe()) { MaxLatencyMs = 100, MaxPayloadBytesPerScan = 200 };
    var report = scanner.ScanDetailedAsync(servers, null).GetAwaiter().GetResult();
    Require(report.Latencies.Count == 7 && report.Measurements.Count == 2);
    Require(report.Latencies[servers[6].Id].MedianMs == 10);
    Require(!report.Measurements.Any(m => m.ServerId == servers[6].Id));
});
Test("Scan reports both phases and final counts without exposing server data", () =>
{
    var servers = Enumerable.Range(1, 3).Select(i =>
        XraySubscriptionImporter.FromLink($"vless://{id}@example.com:{440 + i}?security=tls#Server{i}")).ToArray();
    var progress = new InlineScanProgress();
    new ServerScanner(new FakeProfileProbe(servers.Select(s => s.Id).ToArray())) { MaxLatencyMs = 1000 }
        .ScanAsync(servers, null, progress).GetAwaiter().GetResult();
    foreach (string phase in new[] { "latency", "full" })
    {
        var reports = progress.Reports.Where(p => p.Phase == phase).ToArray();
        Require(reports.Any(p => p.Completed == 3 && p.Total == 3));
        Require(reports.All(p => p.Completed >= 0 && p.Completed <= p.Total));
    }
});
Test("Priority adds five points per level to measured and cached scores", () =>
{
    var now = DateTimeOffset.UtcNow;
    var first = new ServerMeasurement("a", now, true, 10, 1, 50, 1, 0);
    var second = first with { ServerId = "b" };
    var priorities = new Dictionary<string, int> { ["a"] = 0, ["b"] = 10 };
    var policy = new ServerSelectionPolicy();
    Require(policy.Select([first, second], null, now, null, priorities: priorities).ServerId == "b");
    Require(policy.Select([first, second with { LatencyMs = 100 }], null, now, null, priorities: priorities).ServerId == "b");
    Require(policy.Select([first, second], "a", now, null, priorities: priorities).ServerId == "b");
    Require(policy.Select([first with { Complete = false }, second with { Complete = false }], null, now, null,
        priorities: priorities).ServerId == "b");
    var example = policy.SelectCachedScores(new Dictionary<string, double> { ["a"] = 90, ["b"] = 65 },
        "a", now, null, new Dictionary<string, int> { ["b"] = 6 });
    Require(example.Scores["b"] == 95 && example.ServerId == "b" && example.MeasuredScores!["b"] == 65);
});
Test("Priority three bypasses quality rejection but never unavailability", () =>
{
    var now = DateTimeOffset.UtcNow;
    var good = new ServerMeasurement("a", now, true, 10, 1, 50, 1, 0);
    var poor = new ServerMeasurement("b", now, true, 900, 0, 0, 0, 1, Complete: false,
        IpStabilityAvailable: false, RejectionReason: "Задержка выше порога");
    var policy = new ServerSelectionPolicy { MaxLatencyMs = 100 };
    Require(!policy.Select([good, poor], null, now, null, priorities: new Dictionary<string, int> { ["b"] = 2 }).Scores.ContainsKey("b"));
    var priorities = new Dictionary<string, int> { ["b"] = 3 };
    Require(policy.Select([good, poor], null, now, null, priorities: priorities).Scores.ContainsKey("b"));
    Require(!policy.Select([good, poor with { Reachable = false }], null, now, null, priorities: priorities).Scores.ContainsKey("b"));
});
Test("Scanner measures reachable high-priority profiles even above the latency limit", () =>
{
    var servers = Enumerable.Range(1, 3).Select(i =>
        XraySubscriptionImporter.FromLink($"vless://{id}@example.com:{490 + i}?security=tls")).ToArray();
    var probe = new SurvivorSpeedProbe(servers.Select(s => s.Id).ToArray());
    var scanner = new ServerScanner(probe) { MaxLatencyMs = 100, SoftQuality = true };
    var priorities = new Dictionary<string, int> { [servers[2].Id] = 3 };
    var report = scanner.ScanDetailedAsync(servers, null, priorities: priorities).GetAwaiter().GetResult();
    var protectedResult = report.Measurements.Single(m => m.ServerId == servers[2].Id);
    Require(protectedResult.Reachable && protectedResult.RejectionReason is null);
    Require(probe.SpeedIds.Contains(servers[2].Id));
    Require(new ServerSelectionPolicy { MaxLatencyMs = 100, SoftQuality = true }
        .Select(report.Measurements, null, DateTimeOffset.UtcNow, null, priorities: priorities).Scores.ContainsKey(servers[2].Id));
});
Test("Dashboard distinguishes disabled, untested, rejected, working and active servers", () =>
{
    Require(Seeker.Desktop.DashboardPresentation.State(false, true, true, true) == Seeker.Desktop.ServerDisplayState.Disabled);
    Require(Seeker.Desktop.DashboardPresentation.State(true, false, false, false) == Seeker.Desktop.ServerDisplayState.Untested);
    Require(Seeker.Desktop.DashboardPresentation.State(true, false, true, true) == Seeker.Desktop.ServerDisplayState.Rejected);
    Require(Seeker.Desktop.DashboardPresentation.State(true, false, true, false) == Seeker.Desktop.ServerDisplayState.Working);
    Require(Seeker.Desktop.DashboardPresentation.State(true, true, true, false) == Seeker.Desktop.ServerDisplayState.Active);
});
Test("Dashboard priority accepts zero through ten and a disabled dash", () =>
{
    Require(Seeker.Desktop.DashboardPresentation.TryPriority("0", out bool enabled, out int priority) && enabled && priority == 0);
    Require(Seeker.Desktop.DashboardPresentation.TryPriority("10", out enabled, out priority) && enabled && priority == 10);
    Require(Seeker.Desktop.DashboardPresentation.TryPriority("–", out enabled, out _) && !enabled);
    Require(!Seeker.Desktop.DashboardPresentation.TryPriority("11", out _, out _));
    Require(!Seeker.Desktop.DashboardPresentation.TryPriority("-1", out _, out _));
});
Test("Priority changes invalidate cached reports and do not compound bonuses", () =>
{
    var cache = new SelectionScoreCache();
    var now = DateTimeOffset.UtcNow;
    var p = new Dictionary<string, int> { ["a"] = 6 };
    var raw = new Dictionary<string, double> { ["a"] = 65 };
    cache.StoreReport(["a"], raw, new([], new Dictionary<string, LatencySample>()), now, priorities: p);
    Require(cache.TryGetReport(["a"], now, out var saved, p));
    Require(new ServerSelectionPolicy().SelectCachedScores(saved!.Scores, null, now, null, p).Scores["a"] == 95);
    Require(!cache.TryGetReport(["a"], now, out _, new Dictionary<string, int> { ["a"] = 3 }));
});
Test("Headless selection uses saved server priority", () =>
{
    var servers = Enumerable.Range(1, 2).Select(i =>
        XraySubscriptionImporter.FromLink($"vless://{id}@example.com:{470 + i}?security=tls")).ToArray();
    var catalog = new SubscriptionCatalog(); catalog.Replace(servers);
    var preferred = servers.OrderBy(s => s.Id, StringComparer.Ordinal).Last();
    catalog.SetPreferences(preferred.Id, new(true, 10));
    var client = new HeadlessClient(new FakeCoreFactory(), new ServerScanner(new FakeProfileProbe(servers.Select(s => s.Id).ToArray()))
        { MaxLatencyMs = 1000 }, new ServerSelectionPolicy { MaxLatencyMs = 1000, LatencyScaleMs = 1 },
        (_, _) => Task.FromResult(true));
    try { Require(client.EvaluateAsync(catalog).GetAwaiter().GetResult().ActiveServerId == preferred.Id); }
    finally { client.DisposeAsync().AsTask().GetAwaiter().GetResult(); }
});
Test("Payload budget prioritizes current and rotates remaining full probes", () =>
{
    var servers = Enumerable.Range(1, 5).Select(i =>
        XraySubscriptionImporter.FromLink($"vless://{id}@example.com:{450 + i}?security=tls")).ToArray();
    var probe = new BudgetProfileProbe();
    var scanner = new ServerScanner(probe) { MaxPayloadBytesPerScan = 200, MaxLatencyMs = 100 };
    var first = scanner.ScanAsync(servers, servers[4].Id).GetAwaiter().GetResult();
    var second = scanner.ScanAsync(servers, servers[4].Id).GetAwaiter().GetResult();
    Require(first.Count == 2 && second.Count == 2);
    Require(first.Any(m => m.ServerId == servers[4].Id) && second.Any(m => m.ServerId == servers[4].Id));
    Require(first.Single(m => m.ServerId != servers[4].Id).ServerId !=
        second.Single(m => m.ServerId != servers[4].Id).ServerId);
    Require(probe.FullCount == 4);
});
Test("Payload budget rejects limits smaller than one full probe", () =>
{
    var scanner = new ServerScanner(new BudgetProfileProbe()) { MaxPayloadBytesPerScan = 99 };
    try { scanner.ScanAsync([], null).GetAwaiter().GetResult(); }
    catch (InvalidOperationException) { return; }
    throw new InvalidOperationException();
});
Test("Payload budget requires room for an alternative when a current server exists", () =>
{
    var servers = Enumerable.Range(1, 2).Select(i =>
        XraySubscriptionImporter.FromLink($"vless://{id}@example.com:{460 + i}?security=tls")).ToArray();
    var scanner = new ServerScanner(new BudgetProfileProbe()) { MaxPayloadBytesPerScan = 100, MaxLatencyMs = 100 };
    try { scanner.ScanAsync(servers, servers[0].Id).GetAwaiter().GetResult(); }
    catch (InvalidOperationException) { return; }
    throw new InvalidOperationException();
});
Test("Xray payload reservation includes every configured HTTP body", () =>
{
    var target = new Uri("https://example.org/");
    var probe = new XrayProfileProbe("unused", "unused", "unused",
        new(target, [target, target], [target, new Uri("https://example.net/")], [target, new Uri("https://example.net/post")], 32768));
    Require(probe.MaximumFullPayloadBytes == 2 * 32768 + 2 * 16384 + 8 * 129);
});
Test("Upload measurements cover each direction and preserve individual failures", () =>
{
    using var handler = new UploadSequenceHandler();
    using var client = new HttpClient(handler);
    var meter = new ProbePayloadMeter();
    var samples = NetworkMeasurements.MeasureUploadsAsync(client,
        [new Uri("https://example.org/post"), new Uri("https://example.net/post")], 512, meter: meter)
        .GetAwaiter().GetResult();
    Require(samples.Count == 2 && !samples[0].Success && samples[1].Success);
    Require(samples[1].Mbps > 0 && handler.Requests == 2 && meter.UploadSubmittedBytes == 1024);
});
Test("Invalid upload destinations are rejected before any request", () =>
{
    using var handler = new UploadSequenceHandler();
    using var client = new HttpClient(handler);
    try
    {
        NetworkMeasurements.MeasureUploadsAsync(client, [new Uri("https://example.org/post"),
            new Uri("http://example.net/post")], 512).GetAwaiter().GetResult();
    }
    catch (ArgumentException) { Require(handler.Requests == 0); return; }
    throw new InvalidOperationException();
});
Test("Upload calibration uses bounded increasing payloads", () =>
{
    using var handler = new MeasurementHandler();
    using var client = new HttpClient(handler);
    var meter = new ProbePayloadMeter();
    var samples = NetworkMeasurements.CalibrateUploadAsync(client, new Uri("https://example.org/post"), meter: meter)
        .GetAwaiter().GetResult();
    Require(samples.Select(s => s.SubmittedBytes).SequenceEqual(new[] { 4096, 16384, 65536 }));
    Require(samples.All(s => s.Success) && meter.UploadSubmittedBytes == 86016 && handler.Requests == 3);
});
Test("Upload calibration submits complete bodies to the HTTP handler", () =>
{
    using var handler = new RecordingUploadHandler();
    using var client = new HttpClient(handler);
    var samples = NetworkMeasurements.CalibrateUploadAsync(client, new Uri("https://example.org/post"))
        .GetAwaiter().GetResult();
    Require(handler.Lengths.SequenceEqual(new[] { 4096, 16384, 65536 }));
    Require(handler.AllZero && samples.All(s => s.Success));
});
Test("Scan duration limit is distinct from caller cancellation", () =>
{
    var server = XraySubscriptionImporter.FromLink($"vless://{id}@example.com:443?security=tls");
    var scanner = new ServerScanner(new SlowProfileProbe()) { MaxDuration = TimeSpan.FromMilliseconds(30) };
    try { scanner.ScanAsync([server], null).GetAwaiter().GetResult(); }
    catch (TimeoutException)
    {
        using var canceled = new CancellationTokenSource();
        canceled.Cancel();
        try { scanner.ScanAsync([server], null, token: canceled.Token).GetAwaiter().GetResult(); }
        catch (OperationCanceledException) { return; }
    }
    throw new InvalidOperationException();
});
Test("HTTP payload meter counts bounded reads and submitted uploads", () =>
{
    using var client = new HttpClient(new MeasurementHandler(8192));
    var meter = new ProbePayloadMeter();
    NetworkMeasurements.MeasureAsync(client, new Uri("https://example.org/"),
        [new Uri("https://example.org/data")], 1, 1024, meter: meter).GetAwaiter().GetResult();
    NetworkMeasurements.MeasureUploadAsync(client, new Uri("https://example.org/upload"), 512,
        meter: meter).GetAwaiter().GetResult();
    NetworkMeasurements.ReadExternalIpAsync(client, new Uri("https://example.org/ip"), default, meter)
        .GetAwaiter().GetResult();
    Require(meter.DownloadBytes == 1153 && meter.UploadSubmittedBytes == 512);
});
Test("A request timeout does not cancel the rest of the measurement batch", () =>
{
    using var client = new HttpClient(new HeadTimeoutHandler());
    var batch = NetworkMeasurements.MeasureAsync(client, new Uri("https://example.org/"),
        [new Uri("https://example.org/data")], 2, 1024).GetAwaiter().GetResult();
    Require(batch.Failures == 2 && batch.Downloads.Single().Bytes == 1024);
});
Test("Full probe failure does not invalidate a successful latency observation", () =>
{
    var server = XraySubscriptionImporter.FromLink($"vless://{id}@example.com:443?security=tls");
    var result = new ServerScanner(new FailingFullProbe()).ScanAsync([server], server.Id)
        .GetAwaiter().GetResult().Single();
    Require(result.Reachable && !result.Complete && result.LatencyMs == 25);
    var now = DateTimeOffset.UtcNow;
    var alternative = new ServerMeasurement("alternative", now, true, 10, 1, 100, 1, 0);
    Require(new ServerSelectionPolicy().Select([result, alternative], server.Id, now, null).ServerId == server.Id);
});
Test("Incomplete measurements cannot trigger an automatic switch", () =>
{
    var now = DateTimeOffset.UtcNow;
    var a = new ServerMeasurement("a", now, true, 200, 0.5, 10, 0.5, 0.1);
    var b = new ServerMeasurement("b", now, true, 10, 1, 100, 1, 0, Complete: false);
    Require(new ServerSelectionPolicy().Select([a, b], "a", now, null).ServerId == "a");
});
Test("Selection uses a labeled incomplete fallback only for startup or confirmed failure", () =>
{
    var now = DateTimeOffset.UtcNow;
    var policy = new ServerSelectionPolicy();
    var failed = new ServerMeasurement("failed", now, false, 40, 0, 0, 0, 1, Complete: false);
    var reachable = new ServerMeasurement("reachable", now, true, 80, 0, 0, 0, 0, Complete: false);
    var slower = reachable with { ServerId = "slower", LatencyMs = 120 };
    var startup = policy.Select([slower, reachable], null, now, null);
    Require(startup.ServerId == "reachable" && startup.Fallback && startup.Reason == "IncompleteFallback");
    var recovery = policy.Select([failed, reachable], "failed", now, null);
    Require(recovery.ServerId == "reachable" && recovery.Fallback);
    var healthy = reachable with { ServerId = "current", LatencyMs = 200 };
    Require(policy.Select([healthy, reachable], "current", now, null).ServerId == "current");
    Require(new ServerSelectionPolicy { RequireUdp = true }.Select([reachable], null, now, null).ServerId is null);
});
Test("Incomplete fallback rejects missing or stale latency evidence", () =>
{
    var now = DateTimeOffset.UtcNow;
    var missing = new ServerMeasurement("missing", now, true, 0, 0, 0, 0, 1, Complete: false, LatencyAvailable: false);
    var stale = missing with { ServerId = "stale", LatencyAvailable = true, MeasuredAt = now.AddMinutes(-11) };
    Require(new ServerSelectionPolicy().Select([missing, stale], null, now, null).ServerId is null);
});
Test("Failed subscription refresh preserves the existing catalog", () =>
{
    var catalog = new SubscriptionCatalog();
    var server = XraySubscriptionImporter.FromLink($"vless://{id}@example.com:443?security=tls");
    catalog.Replace([server]);
    catalog.SetPreferences(server.Id, new(false, 3));
    catalog.SetSources([new SubscriptionSource("source", new Uri("https://example.org/fail"))]);
    using var client = new HttpClient(new FailureHandler());
    var refresh = new SubscriptionRefreshService(new SubscriptionDownloader(client));
    try { refresh.RefreshAsync(catalog).GetAwaiter().GetResult(); }
    catch (IOException)
    {
        Require(catalog.Servers.Count == 1 && catalog.GetPreferences(server.Id) == new ServerPreferences(false, 3));
        return;
    }
    throw new InvalidOperationException();
});
Test("Automatic refresh updates available sources and preserves failed source profiles", () =>
{
    var first = XraySubscriptionImporter.FromLink($"vless://{id}@first.example:443?security=tls");
    var second = XraySubscriptionImporter.FromLink($"vless://{id}@second.example:443?security=tls");
    var replacement = XraySubscriptionImporter.FromLink($"vless://{id}@new.example:443?security=tls");
    string Payload(ImportedServer s) => new System.Text.Json.Nodes.JsonObject
        { ["outbounds"] = new System.Text.Json.Nodes.JsonArray(s.CreateXrayOutbound()) }.ToJsonString();
    using var initial = new HttpClient(new SubscriptionMapHandler(new Dictionary<string, string>
        { ["first.example"] = Payload(first), ["second.example"] = Payload(second) }));
    var catalog = new SubscriptionCatalog();
    catalog.SetSources([new("a", new Uri("https://first.example/")), new("b", new Uri("https://second.example/"))]);
    new SubscriptionRefreshService(new(initial)).RefreshAsync(catalog).GetAwaiter().GetResult();
    catalog.SetPreferences(second.Id, new(false, 7));
    using var partial = new HttpClient(new SubscriptionMapHandler(new Dictionary<string, string>
        { ["first.example"] = Payload(replacement) }));
    var result = new SubscriptionRefreshService(new(partial)).RefreshAvailableAsync(catalog).GetAwaiter().GetResult();
    Require(result.FailedSources == 1 && catalog.Servers.Any(s => s.Id == replacement.Id));
    Require(catalog.Servers.Any(s => s.Id == second.Id) && catalog.GetPreferences(second.Id).Priority == 7);
});
Test("Subscription failures expose status without disclosing the URL", () =>
{
    using var client = new HttpClient(new StatusHandler(System.Net.HttpStatusCode.Forbidden));
    try { new SubscriptionDownloader(client).DownloadAsync(new Uri("https://example.org/private-token")).GetAwaiter().GetResult(); }
    catch (SubscriptionDownloadException ex)
    {
        Require(ex.HttpStatus == 403 && ex.RedirectHop == 0 && !ex.Message.Contains("private-token", StringComparison.Ordinal));
        return;
    }
    throw new InvalidOperationException();
});
Test("Proxy observations distinguish policy errors from network failures", () =>
{
    using var direct = new HttpClient(new StatusHandler(System.Net.HttpStatusCode.Forbidden));
    using var proxy = new HttpClient(new StatusHandler(System.Net.HttpStatusCode.OK));
    var collector = new ProxyObservationCollector(direct, proxy);
    var observation = collector.CollectAsync(new Uri("https://example.org/"),
        new Uri("https://example.net/")).GetAwaiter().GetResult();
    Require(observation.DirectReachable);
    using var blocked = new HttpClient(new StatusHandler(System.Net.HttpStatusCode.UnavailableForLegalReasons));
    observation = new ProxyObservationCollector(blocked, proxy).CollectAsync(new Uri("https://example.org/"),
        new Uri("https://example.net/")).GetAwaiter().GetResult();
    Require(!observation.DirectReachable && observation.ProxyReachable);
});
Test("Probe evidence distinguishes DNS, TLS and connection failures", () =>
{
    using var proxy = new HttpClient(new StatusHandler(System.Net.HttpStatusCode.OK));
    foreach (var (error, expected) in new[]
    {
        (HttpRequestError.NameResolutionError, ProbeFailure.Dns),
        (HttpRequestError.ConnectionError, ProbeFailure.Connection),
        (HttpRequestError.SecureConnectionError, ProbeFailure.Tls)
    })
    {
        using var direct = new HttpClient(new ProbeFailureHandler(error));
        var result = new ProxyObservationCollector(direct, proxy).CollectAsync(
            new Uri("https://target.example/"), new Uri("https://control.example/")).GetAwaiter().GetResult();
        Require(result.DirectEvidence?.Failure == expected && result.ProxyEvidence?.Reachable == true);
        Require(!result.ControlReachable && !result.DirectReachable);
    }
});
Test("Supervisor retains the current core when candidate health fails", () =>
{
    var factory = new FakeCoreFactory();
    var first = XraySubscriptionImporter.FromLink($"vless://{id}@example.com:443?security=tls");
    var second = XraySubscriptionImporter.FromLink($"vless://{id}@example.net:443?security=tls");
    var supervisor = ConnectionSupervisor.StartAsync(factory, first, (_, _) => Task.FromResult(true))
        .GetAwaiter().GetResult();
    try
    {
        Require(!supervisor.SwitchAsync(second, (_, _) => Task.FromResult(false)).GetAwaiter().GetResult());
        Require(supervisor.CurrentId == first.Id && !factory.Cores[0].Disposed && factory.Cores[1].Disposed);
        Require(supervisor.SwitchAsync(second, (_, _) => Task.FromResult(true)).GetAwaiter().GetResult());
        Require(supervisor.CurrentId == second.Id && !factory.Cores[2].Disposed);
    }
    finally { supervisor.DisposeAsync().AsTask().GetAwaiter().GetResult(); }
    Require(factory.Cores.All(core => core.Disposed));
});
Test("Network snapshots produce weak candidates without confirming shared IPs", () =>
{
    var snapshot = WindowsNetworkObserver.Parse("""
        {"Dns":[{"Entry":"one.example","Name":"","Type":"A","Data":"192.0.2.1"},
                {"Entry":"two.example","Name":"","Type":"A","Data":"192.0.2.1"}],
         "Tcp":[{"LocalAddress":"127.0.0.1","LocalPort":1,"RemoteAddress":"192.0.2.1",
                 "RemotePort":443,"State":"Established","OwningProcess":42}],
         "Udp":[],"DnsAvailable":true,"TcpAvailable":true,"UdpAvailable":true}
        """);
    var candidates = WindowsNetworkObserver.FindCandidates(snapshot);
    Require(candidates.Count == 2 && candidates.All(c => c.ProcessId == 42));
    var relationships = new DomainRelationships();
    foreach (var candidate in candidates) relationships.ObserveSharedAddress(candidate.Host, candidate.RemoteAddress);
    Require(!relationships.AreRelated("one.example", "two.example"));
});
Test("Only repeated site errors count, and unmeasured destinations are skipped", () =>
{
    using var handler = new SiteCheckHandler();
    using var client = new HttpClient(handler);
    var baseline = new DirectNetworkBaseline(DateTimeOffset.UtcNow,50,100,100,50,PingTarget:NetworkMeasurements.DefaultPing)
        { LocalLatencyMs = 10, MoscowLatencyMs = 20 };
    var measurement = new ServerMeasurement("s",DateTimeOffset.UtcNow,true,60,1,80,1,0);
    var result = XrayProfileProbe.VerifySitesAsync(client,measurement,baseline,default).GetAwaiter().GetResult();
    Require(result.FailedSites == CheckSites.Moscow && result.Reachable && result.RejectionReason == null);
    Require(handler.Attempts[DirectBaselineProbe.LocalTarget] == 2 && handler.Attempts[DirectBaselineProbe.MoscowTarget] == 2);
    result = XrayProfileProbe.VerifySitesAsync(client,measurement,baseline with { MoscowLatencyMs = null },default).GetAwaiter().GetResult();
    Require(result.TestedSites == (CheckSites.Google | CheckSites.Yandex) && result.FailedSites == CheckSites.None &&
        handler.Attempts[DirectBaselineProbe.MoscowTarget] == 2);
});
Test("AUTO prefers fully reachable sites without overriding priority or inventing a rejection", () =>
{
    var first = XraySubscriptionImporter.FromLink($"vless://{id}@example.com:443?security=tls");
    var second = XraySubscriptionImporter.FromLink($"vless://{id}@example.net:443?security=tls");
    var catalog = new SubscriptionCatalog();
    catalog.Replace([first,second]);
    foreach (var mode in new[]{"complete","unmeasured","priority","bothLimited"})
    {
        catalog.SetPreferences(first.Id,new(true,mode=="priority"?1:0));
        var priorities=catalog.Servers.ToDictionary(s=>s.Id,s=>catalog.GetPreferences(s.Id).Priority);
        var now = DateTimeOffset.UtcNow;
        var tests = CheckSites.Google | CheckSites.Yandex | CheckSites.Moscow;
        var a = new ServerMeasurement(first.Id,now,true,70,1,80,1,0,SpeedMeasured:true,
            TestedSites:tests,FailedSites:CheckSites.Moscow);
        var b = a with { ServerId=second.Id,TestedSites=mode=="unmeasured"?CheckSites.None:tests,
            FailedSites=mode=="bothLimited"?CheckSites.Moscow:CheckSites.None };
        var cache = new SelectionScoreCache();
        cache.StoreReport([first.Id,second.Id], new Dictionary<string,double>{{first.Id,90},{second.Id,80}},
            new([a,b],new Dictionary<string,LatencySample>()),now, priorities:priorities);
        var client = new HeadlessClient(new FakeCoreFactory(),new ServerScanner(new FakeProfileProbe([])),
            new ServerSelectionPolicy{SoftQuality=true},(_,_)=>Task.FromResult(true),scoreCache:cache);
        try
        {
            var result=client.EvaluateAsync(catalog).GetAwaiter().GetResult();
            Require(result.ActiveServerId == (mode=="complete"?second.Id:first.Id) && result.Decision.Scores.Count==2);
        }
        finally { client.DisposeAsync().AsTask().GetAwaiter().GetResult(); }
    }
});
Test("AUTO refreshes an empty cached decision and invalidates scores after a network change", () =>
{
    string network = "ethernet";
    var cache = new SelectionScoreCache(() => network);
    var first = XraySubscriptionImporter.FromLink($"vless://{id}@example.com:443?security=tls");
    var catalog = new SubscriptionCatalog();
    catalog.Replace([first]);
    cache.StoreReport([first.Id], new Dictionary<string,double>(), new([],new Dictionary<string,LatencySample>()), DateTimeOffset.UtcNow);
    var factory = new FakeCoreFactory();
    var client = new HeadlessClient(factory, new ServerScanner(new FakeProfileProbe([first.Id])),
        new ServerSelectionPolicy(), (_,_) => Task.FromResult(true), scoreCache:cache);
    try
    {
        var result = client.EvaluateAsync(catalog).GetAwaiter().GetResult();
        Require(result.ActiveServerId == first.Id && !result.FromScoreCache);
        Require(cache.TryGetReport([first.Id],DateTimeOffset.UtcNow,out _));
        network = "tunnel";
        Require(!cache.TryGetReport([first.Id],DateTimeOffset.UtcNow,out _));
    }
    finally { client.DisposeAsync().AsTask().GetAwaiter().GetResult(); }
});
Test("Completed speed tests survive a scan deadline but cancellation still propagates", () =>
{
    var first = XraySubscriptionImporter.FromLink($"vless://{id}@example.com:443?security=tls");
    var second = XraySubscriptionImporter.FromLink($"vless://{id}@example.net:443?security=tls");
    var scanner = new ServerScanner(new DeadlineSpeedProbe()) { MaxDuration = TimeSpan.FromMilliseconds(350) };
    var report = scanner.ScanDetailedAsync([first,second], null, null).GetAwaiter().GetResult();
    Require(report.Measurements.Count(m => m.SpeedMeasured && m.Complete) == 1);
    using var cancel = new CancellationTokenSource(100);
    try
    {
        new ServerScanner(new DeadlineSpeedProbe()).ScanDetailedAsync([first,second],null,null,cancel.Token).GetAwaiter().GetResult();
        Require(false);
    }
    catch (OperationCanceledException) when (cancel.IsCancellationRequested) { }
});
Test("AUTO tries the next qualified server when startup health fails", () =>
{
    var first = XraySubscriptionImporter.FromLink($"vless://{id}@example.com:443?security=tls");
    var second = XraySubscriptionImporter.FromLink($"vless://{id}@example.net:443?security=tls");
    var catalog = new SubscriptionCatalog();
    catalog.Replace([first,second]);
    var factory = new FakeCoreFactory();
    int checks = 0;
    var client = new HeadlessClient(factory, new ServerScanner(new FakeProfileProbe([first.Id,second.Id])),
        new ServerSelectionPolicy(), (_,_) => Task.FromResult(++checks > 1));
    try
    {
        var result = client.EvaluateAsync(catalog).GetAwaiter().GetResult();
        Require(checks == 2 && result.ActiveServerId == second.Id && result.Decision.ServerId == second.Id);
        Require(factory.Cores.Count == 2 && factory.Cores[0].Disposed && !factory.Cores[1].Disposed);
    }
    finally { client.DisposeAsync().AsTask().GetAwaiter().GetResult(); }
});
Test("Regional scan repeats the whole batch only after total rejection", () =>
{
    var servers=Enumerable.Range(1,2).Select(i=>XraySubscriptionImporter.FromLink($"vless://{id}@example.com:{450+i}?security=tls")).ToArray();
    foreach(var limit in new[]{40,39})
    {
        var probe=new FakeProfileProbe(servers.Select(x=>x.Id).ToArray());
        var reference=new CountingDirect();
        var report=new ServerScanner(probe){RetryRejectedBatch=true,SoftQuality=true,ManualFull=true,MaxLatencyMs=limit,
            BaselineProbe=reference}.ScanDetailedAsync(servers,null).GetAwaiter().GetResult();
        Require(probe.LatencyIds.Count==(limit==40?2:4));
        Require(reference.Calls==(limit==40?1:2));
        Require(report.Measurements.Count==2);
    }
});
Test("Quick speed samples both directions on a slow server without trying four working sites", () =>
{
    var probe=new XrayProfileProbe("","","",new XrayProbeOptions(NetworkMeasurements.DefaultPing,[],[],RegionalTests:true)){QuickSpeed=true};
    using var handler=new RegionHandler();
    using var client=new HttpClient(handler);
    var seed=new ServerMeasurement("slow",DateTimeOffset.UtcNow,true,650,1,0,1,0);
    var result=probe.RegionalSpeedAsync(client,seed,null,new(Streams:1,Seconds:1,MaxBytes:4194304),_=>{},default).GetAwaiter().GetResult();
    Require(result.SpeedMeasured && handler.Down.Count==1 && handler.Up.Count==1);
});
Test("Known programs recheck their service independently from auxiliary domains", () =>
{
    const string path=@"C:\Apps\Desktop.exe";
    var b=new LearnedRoutes(Guid.Empty);
    b.Remember("workspace.example",0,false,false,path);
    Require(b.NeedsOwnerCheck("workspace.example",path) && b.NeedsOwnerCheck("updates.example",path));
    Require(!b.RecheckProgram(path,"updates.example",true) && b.Programs(false).Contains(path));
    Require(b.EvidenceOwner("workspace.example")==path && b.RecheckProgram(path,"workspace.example",true));
    Require(b.Programs(true).Contains(path) && b.ProgramReason(path)!.Contains("workspace.example"));
    Require(!b.ProgramReply(path,true,false,"updates.example:443","updates.example"));
    Require(b.RecheckProgram(path,"workspace.example",false) && b.Programs(false).Contains(path));
    b.ConfigureLinks(new SystemTunSettings("Ethernet",Guid.NewGuid(),[path]),[]);
    Require(!b.NeedsOwnerCheck("workspace.example",path) && !b.RecheckProgram(path,"workspace.example",true));
});
Test("Repeated native connections and idle checks trigger without retry storms", () =>
{
    long now=0;
    var q=new RouteFailures{Clock=()=>now};
    q.ObserveApp("active.example");
    Require(q.Reader.TryRead(out var first) && first=="active.example");
    q.ObserveApp("active.example");
    Require(!q.Reader.TryRead(out _) && q.IdleApp([])==null);
    now=120001;
    Require(q.IdleApp(["active.example"])==null && q.IdleApp([])=="active.example" && q.IdleApp([])==null);
    for(int i=0;i<3;i++)q.Observe($"[Info] [{i}] app/dispatcher: taking detour [app-direct] for [tcp:retry.example:443]");
    Require(q.Reader.TryRead(out var retry) && retry=="retry.example");
    now=400000;
    Require(q.IdleApp([])==null);
});
Test("Related processes get independent checks without inheriting proxy", () =>
{
    const string child=@"C:\Apps\Product\resources\agent.exe",parent=@"C:\Apps\Product\Desktop.exe";
    var book=new LearnedRoutes(Guid.Empty);
    book.Remember("service.example",0,false,true,child);
    void Link(string path,long born=10)=>book.LinkApplications([new(1,0,path,born),new(2,1,child,20)]);
    Link(@"C:\Apps\Product\chrome.exe");Link(@"C:\Apps\Other\Desktop.exe");Link(parent,30);
    Require(book.Programs(true).Length==1);
    Link(parent);
    Require(!book.Programs(true).Contains(parent));
    Require(book.NeedsOwnerCheck("voice.example",parent));
    const string sibling=@"C:\Apps\Product\bin\game.exe";
    book.LinkApplications([new(1,0,parent,10),new(2,1,child,20),new(3,1,sibling,30)]);
    Require(book.NeedsOwnerCheck("game.example",sibling));
    book.Remember("game.example",0,false,false,sibling);
    Require(book.Programs(false).Contains(sibling) && book.Programs(true).SequenceEqual([child]));
    Link(parent,30);
    Require(!book.NeedsOwnerCheck("voice.example",parent));
    book.Forget([], [child]);
    Require(book.Programs(true).Length==0 && book.Programs(false).Contains(sibling));
});
Test("Proxy traffic skips active checks, detects silence and never confirms a send alone", () =>
{
    var t=new ProxyTraffic(1000);
    Require(!t.Due(3999) && t.Due(4000));
    for(long now=4000;now<64000;now+=250)
    {
        t.Received(now);
        Require(!t.Due(now));
    }
    Require(!t.Due(65000) && t.Due(66000));
    t.Received(67000);
    t.Sent(67100);
    t.Sent(67500);
    Require(!t.Due(67600) && t.Due(67900));
    t.Checked(67900);
    t.Sent(67901);
    Require(!t.Due(69000) && t.Due(70900));
    t.Received(71000);
    Require(!t.Due(71000));
    var http=new ProxyTraffic(1000);
    var flow=new HttpTunnelTraffic(http);
    flow.Reply("HTTP/1.1 200 Connection established\r\n"u8,4100);
    flow.Reply("\r\n"u8,4101);
    Require(http.Due(4200));
    flow.Reply("data"u8,4201);
    Require(!http.Due(4300));
});
Test("Active response suppresses requests on this core only", () =>
{
    var servers=Enumerable.Range(1,2).Select(i=>XraySubscriptionImporter.FromLink($"vless://{id}@example.com:{590+i}?security=tls")).ToArray();
    int checks=0;
    var owner=ConnectionSupervisor.StartAsync(new FakeCoreFactory(),servers[0],(_,_)=>Task.FromResult(++checks==1)).GetAwaiter().GetResult();
    try
    {
        var old=owner.Traffic;
        old.Received(Environment.TickCount64);
        Require(owner.ResponsiveAsync(default).GetAwaiter().GetResult() && checks==1);
        Require(owner.SwitchAsync(servers[1],(_,_)=>Task.FromResult(true)).GetAwaiter().GetResult());
        old.Received(Environment.TickCount64);
        Require(!owner.ResponsiveAsync(default).GetAwaiter().GetResult() && checks==3);
    }
    finally {owner.DisposeAsync().AsTask().GetAwaiter().GetResult();}
});
Test("Backup probe runs only on failure or silence", () =>
{
    int backups=0;
    Task<bool> Backup(CancellationToken ct){backups++;return Task.FromResult(true);}
    bool Check(Func<CancellationToken,Task<bool>> primary)=>
        ProxyTraffic.CheckTargetsAsync(primary,Backup,default).GetAwaiter().GetResult();
    Require(Check(_=>Task.FromResult(true)) && backups==0);
    Require(Check(_=>Task.FromResult(false)) && backups==1);
    Require(Check(async ct=>{await Task.Delay(Timeout.Infinite,ct);return false;}) && backups==2);
});
Test("Traffic silence triggers failover without probing an active stream", () =>
{
    var servers=Enumerable.Range(1,2).Select(i=>XraySubscriptionImporter.FromLink($"vless://{id}@example.com:{610+i}?security=tls")).ToArray();
    var catalog=new SubscriptionCatalog();
    catalog.Replace(servers);
    var ids=servers.Select(s=>s.Id).ToArray();
    var cache=new SelectionScoreCache(()=>"test");
    cache.StoreReport(ids,new Dictionary<string,double>{{ids[0],95},{ids[1],80}},
        new ScanReport([],new Dictionary<string,LatencySample>()),DateTimeOffset.UtcNow);
    var factory=new FakeCoreFactory();
    int checks=0;
    async Task<bool> Health(IConnectionCore core,CancellationToken ct)
    {
        if(core==factory.Cores[0] && Interlocked.Increment(ref checks)>1)await Task.Delay(Timeout.Infinite,ct);
        return true;
    }
    var client=new HeadlessClient(factory,new ServerScanner(new FakeProfileProbe(ids)){Adaptive=true},
        new ServerSelectionPolicy{Adaptive=true},Health,scoreCache:cache);
    using var timeout=new CancellationTokenSource(14000);
    string? winner=null;
    var ready=new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
    var run=client.RunMonitorAsync(catalog,TimeSpan.FromMinutes(5),cycle=>
    {
        if(!ready.TrySetResult()){winner=cycle.ActiveServerId;timeout.Cancel();}
    },timeout.Token);
    try
    {
        ready.Task.WaitAsync(timeout.Token).GetAwaiter().GetResult();
        var traffic=client.Traffic!;
        for(int i=0;i<18;i++)
        {
            traffic.Received(Environment.TickCount64);
            Thread.Sleep(250);
        }
        Require(checks==1);
        var elapsed=System.Diagnostics.Stopwatch.StartNew();
        traffic.Sent(Environment.TickCount64);
        try {run.GetAwaiter().GetResult();}
        catch(OperationCanceledException) when(timeout.IsCancellationRequested){}
        Console.WriteLine($"SILENCE_MS={elapsed.ElapsedMilliseconds} activeProbes=0 checks={checks-1}");
        Require(winner==ids[1] && checks==3 && elapsed.ElapsedMilliseconds<8000);
    }
    finally {timeout.Cancel();client.DisposeAsync().AsTask().GetAwaiter().GetResult();}
});
Test("AUTO uses a two-day-old score after two timeouts without rerunning the benchmark", () =>
{
    var servers=Enumerable.Range(1,4).Select(i=>XraySubscriptionImporter.FromLink($"vless://{id}@example.com:{540+i}?security=tls")).ToArray();
    var catalog=new SubscriptionCatalog();
    catalog.Replace(servers);
    var ids=servers.Select(s=>s.Id).ToArray();
    var cache=new SelectionScoreCache(()=>"network");
    var scores=new Dictionary<string,double>{{ids[0],100},{ids[1],40},{ids[2],95},{ids[3],88}};
    var report=new ScanReport([],new Dictionary<string,LatencySample>());
    cache.StoreReport(ids,scores,report,DateTimeOffset.UtcNow);
    var factory=new FakeCoreFactory();
    var probe=new FakeProfileProbe(ids);
    var elapsed=new System.Diagnostics.Stopwatch();
    int checks=0;
    async Task<bool> Health(IConnectionCore core,CancellationToken token)
    {
        if(!elapsed.IsRunning)return true;
        if(core==factory.Cores[0])
        {
            checks++;
            await Task.Delay(Timeout.Infinite,token);
        }
        await Task.Delay(100,token);
        return true;
    }
    var client=new HeadlessClient(factory,new ServerScanner(probe){Adaptive=true},new ServerSelectionPolicy{Adaptive=true},
        Health,scoreCache:cache);
    using var timeout=new CancellationTokenSource(10000);
    string? winner=null;
    try
    {
        client.RunMonitorAsync(catalog,TimeSpan.FromMinutes(5),cycle=>
        {
            if(!elapsed.IsRunning)
            {
                Require(cycle.ActiveServerId==ids[0]);
                cache.StoreReport(ids,scores,report,DateTimeOffset.UtcNow.AddDays(-2));
                elapsed.Start();
            }
            else
            {
                elapsed.Stop();
                winner=cycle.ActiveServerId;
                timeout.Cancel();
            }
        },timeout.Token).GetAwaiter().GetResult();
    }
    catch(OperationCanceledException) when(timeout.IsCancellationRequested){}
    finally {client.DisposeAsync().AsTask().GetAwaiter().GetResult();}
    Console.WriteLine($"FAILOVER_MS={elapsed.ElapsedMilliseconds} checks={checks} benchmarks={probe.LatencyIds.Count}");
    Require(winner==ids[2] && checks==2 && probe.LatencyIds.IsEmpty && elapsed.ElapsedMilliseconds is >=3000 and <=8000);
});
Test("Emergency ranking survives report expiry, invalidation and restart within its network", () =>
{
    var network="home";
    var saved=new Dictionary<string,IReadOnlyDictionary<string,double>>();
    SelectionScoreCache Cache()=>new(()=>network){SaveRanking=(n,v)=>saved[n]=v,LoadRanking=n=>saved.GetValueOrDefault(n)};
    var cache=Cache();
    var servers=Enumerable.Range(1,5).Select(i=>XraySubscriptionImporter.FromLink($"vless://{id}@example.com:{520+i}?security=tls")).ToArray();
    var ids=servers.Select(s=>s.Id).ToArray();
    var scores=new Dictionary<string,double>{{ids[0],100},{ids[1],40},{ids[2],95},{ids[3],88},{ids[4],80}};
    cache.Store(ids,scores,DateTimeOffset.UtcNow.AddDays(-2));
    Require(!cache.TryGet(ids,DateTimeOffset.UtcNow,out _));
    cache.Clear();
    var priority=new Dictionary<string,int>{{ids[1],1}};
    var order=Cache().RecoveryOrder(servers,ids[0],priority);
    Require(order.Select(s=>s.Id).SequenceEqual(new[]{ids[2],ids[3],ids[4],ids[1],ids[0]}));
    network="other";
    Require(cache.RecoveryOrder(servers,ids[0],priority)[0].Id==ids[1]);
    network="home";
    var factory=new FakeCoreFactory();
    int concurrent=0,peak=0;
    async Task<bool> Health(IConnectionCore core,CancellationToken ct)
    {
        if(factory.Cores[0]==core)return true;
        peak=Math.Max(peak,Interlocked.Increment(ref concurrent));
        try
        {
            await Task.Delay(core==factory.Cores[1]?150:40,ct);
            return true;
        }
        finally {Interlocked.Decrement(ref concurrent);}
    }
    var owner=ConnectionSupervisor.StartAsync(factory,servers[0],Health).GetAwaiter().GetResult();
    try
    {
        var port=owner.Port;
        var chosen=owner.RecoverAsync(order,default).GetAwaiter().GetResult();
        Require(chosen?.Id==ids[2] && owner.Port==port && peak==3 && factory.Cores.Count==4);
        Require(factory.Cores.Count(c=>!c.Disposed)==1 && !factory.Cores[1].Disposed);
    }
    finally {owner.DisposeAsync().AsTask().GetAwaiter().GetResult();}
});
Test("Tariff limits preserve measured values below the plan and use separate thresholds", () =>
{
    var direct=new DirectNetworkBaseline(DateTimeOffset.UtcNow,40,null,480,800);
    var capped=direct.WithTariff(500,100);
    Require(capped.DownloadMbps==480 && capped.UploadMbps==100 && direct.UploadMbps==800);
    Require(direct.WithTariff(0,0)==direct);
    var low=new ServerMeasurement("s",DateTimeOffset.UtcNow,true,40,1,0,1,0,
        DownloadMbps:191,UploadMbps:24,SpeedMeasured:true);
    Require(ProfileQuality.ConfirmedSpeedRejection(low,low,capped)=="Скорость загрузки ниже порога");
    low=low with {DownloadMbps=192};
    Require(ProfileQuality.ConfirmedSpeedRejection(low,low,capped)=="Скорость отдачи ниже порога");
    low=low with {UploadMbps=25};
    Require(ProfileQuality.ConfirmedSpeedRejection(low,low,capped)==null);
});
Test("AUTO restore tries last then ranked backup before scanning",()=>{
    var servers=Enumerable.Range(1,3).Select(i=>XraySubscriptionImporter.FromLink($"vless://{id}@example.com:{460+i}?security=tls")).ToArray();
    var catalog=new SubscriptionCatalog();
    catalog.Replace(servers);
    var probe=new AdaptiveProbe(servers[0].Id,true);
    var scores=new SelectionScoreCache(()=>"test"){LoadRanking=_=>new Dictionary<string,double>{{servers[1].Id,10},{servers[2].Id,80}}};
    int checks=0;
    var client=new HeadlessClient(new FakeCoreFactory(),new ServerScanner(probe),new ServerSelectionPolicy{Adaptive=true},
        (_,_)=>Task.FromResult(++checks>1),null,scores);
    using var stop=new CancellationTokenSource(5000);
    ClientCycleResult? result=null;
    try{client.RunMonitorAsync(catalog,TimeSpan.FromMinutes(2),r=>{result=r;stop.Cancel();},stop.Token,restoreServer:servers[0].Id).GetAwaiter().GetResult();}
    catch(OperationCanceledException) when(stop.IsCancellationRequested){}
    finally{client.DisposeAsync().AsTask().GetAwaiter().GetResult();}
    Require(result?.ActiveServerId==servers[2].Id && checks==2 && probe.SpeedCalls==0);
});
Test("AUTO waits for all latency probes before connecting or measuring speed", () =>
{
    var servers=Enumerable.Range(1,2).Select(i=>XraySubscriptionImporter.FromLink($"vless://{id}@example.com:{450+i}?security=tls")).ToArray();
    var probe=new AdaptiveProbe(servers[0].Id);
    var scanner=new ServerScanner(probe){Adaptive=true,SoftQuality=true,
        BaselineProbe=new FixedBaselineProbe(new(DateTimeOffset.UtcNow,5,null,null,null))};
    int early=0;
    var scan=scanner.ScanDetailedAsync(servers,null,early:(_,_,_)=>{Interlocked.Increment(ref early);return Task.CompletedTask;});
    Thread.Sleep(100);
    Require(!scan.IsCompleted && probe.SpeedCalls==0 && early==0);
    probe.Release.TrySetResult();
    var report=scan.GetAwaiter().GetResult();
    Require(report.Latencies.Count==2 && probe.SpeedCalls==1 && early==0);
});
Test("Adaptive AUTO and quick sample different numbers of sites and forced full allows high ping", () =>
{
    foreach(var (auto,quick,force,count) in new[]{(true,false,false,2),(false,true,false,1),(false,false,true,4),(false,false,false,0)})
    {
        var probe=new XrayProfileProbe("","","",new XrayProbeOptions(NetworkMeasurements.DefaultPing,[],[],RegionalTests:true))
            { Adaptive=true,Automatic=auto,QuickSpeed=quick,ForceSpeed=force };
        using var handler=new RegionHandler();
        using var client=new HttpClient(handler);
        var seed=new ServerMeasurement("test",DateTimeOffset.UtcNow,true,auto||quick?150:230,1,0,1,0);
        var m=probe.RegionalSpeedAsync(client,seed,null,new(Streams:1,Seconds:1,MaxBytes:4194304),_=>{},default).GetAwaiter().GetResult();
        Require(handler.Down.Count==count && handler.Up.Count==count && m.SpeedMeasured==(count>0));
    }
});
Test("Adaptive transfer thresholds and retries", () =>
{
    foreach(var (ms,first,duration,retry) in new[]{(50d,2000,3000,true),(50.1,1500,2000,true),(100,1500,2000,true),
        (101,1200,1500,false),(150,1200,1500,false),(151,1000,1000,false),(200,1000,1000,false)})
        Require(TransferWindow.For(ms)==new TransferWindow(first,duration,retry));
    Require(TransferWindow.For(201)==null && TransferWindow.For(201,true) is { Retry:false });
});
Test("Normal recovery detects a missing adapter but never skips a live interface", () =>
{
    var nic=System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces().First(x=>Guid.TryParse(x.Id,out _));
    var m=new SystemTunManifest(1,Guid.NewGuid(),1,1,false);
    Require(SystemTunRecovery.AdapterGone(m));
    Require(!SystemTunRecovery.AdapterGone(m with {AdapterId=Guid.Parse(nic.Id)}));
    Require(!SystemTunRecovery.AdapterGone(m with {AdapterId=Guid.Empty}));
});
Test("Server speed can measure both directions without a direct reference", () =>
{
    var probe=new XrayProfileProbe("","","",new XrayProbeOptions(NetworkMeasurements.DefaultPing,[],[],RegionalTests:true));
    using var handler=new RegionHandler();
    using var client=new HttpClient(handler);
    var seed=new ServerMeasurement("server",DateTimeOffset.UtcNow,true,40,1,0,1,0);
    var m=probe.RegionalSpeedAsync(client,seed,null,new(Streams:1,Seconds:1,MaxBytes:4194304),_=>{},default).GetAwaiter().GetResult();
    var vpn=TestRegions.Vpn.Select(x=>TestRegions.Ping(x).Host);
    Require(m.SpeedMeasured && m.RejectionReason==null && handler.Down.SetEquals(vpn) && handler.Up.SetEquals(vpn));
});
Test("Regional VPN checks four distinct foreign sites before rejecting download", () =>
{
    Require(TestRegions.Direct.Count==4 && TestRegions.Vpn.Count==4);
    var hosts=TestRegions.Direct.Concat(TestRegions.Vpn).Select(x=>TestRegions.Ping(x).Host).ToArray();
    Require(hosts.Select(host=>string.Join(".",host.Split('.').TakeLast(2))).Distinct().Count()==8);
    Require(TestRegions.Direct.Contains(SpeedSite.TenGCom) && TestRegions.Vpn.Contains(SpeedSite.Cesnet) && TestRegions.Vpn.Contains(SpeedSite.Sox));
    var seed=new ServerMeasurement("test",DateTimeOffset.UtcNow,true,40,1,0,1,0);
    var opts=new XrayProbeOptions(NetworkMeasurements.DefaultPing,[],[],RegionalTests:true);
    var probe=new XrayProfileProbe("","","",opts);
    foreach(var limit in new[]{1d,1e12})
    {
        using var handler=new RegionHandler();
        using var client=new HttpClient(handler);
        var baseline=new DirectNetworkBaseline(DateTimeOffset.UtcNow,42,null,limit,1);
        var m=probe.RegionalSpeedAsync(client,seed,baseline,new(Streams:1,Seconds:1,MaxBytes:4194304),_=>{},default).GetAwaiter().GetResult();
        Require(handler.Down.SetEquals(TestRegions.Vpn.Select(x=>TestRegions.Ping(x).Host)));
        Require(handler.Up.Count==4);
        Require(m.SpeedMeasured && m.MeasuredSite==m.UploadSite && (m.RejectionReason==null)==(limit==1));
    }
});
Test("Single IP service requires two comparable replies", () =>
{
    var a=IPAddress.Loopback;
    Require(ExternalIpStability.ComparePair([a,a])==true);
    Require(ExternalIpStability.ComparePair([a,a.MapToIPv6()])==true);
    Require(ExternalIpStability.ComparePair([a,IPAddress.Parse("127.0.0.2")])==false);
    Require(ExternalIpStability.ComparePair([a,null])==null);
    Require(ExternalIpStability.ComparePair([a,IPAddress.IPv6Loopback])==null);
});
Test("Physical UDP checks STUN transaction, response type and size", () =>
{
    var q=Convert.FromHexString("000100002112A442000000000000000000000001");
    var r=q.ToArray();r[0]=1;
    Require(UdpDnsProbe.MatchesStun(q,r));
    Require(!UdpDnsProbe.MatchesStun(q,q) && !UdpDnsProbe.MatchesStun(q,r[..19]));
    r[19]++;
    Require(!UdpDnsProbe.MatchesStun(q,r));
});
Test("VPN IP retries share three seconds and respect caller cancellation", () =>
{
    int calls=0;
    async Task<IPAddress?> Stall(Uri uri,CancellationToken ct)
    {
        Interlocked.Increment(ref calls);
        await Task.Delay(Timeout.Infinite,ct);
        return null;
    }
    var watch=Stopwatch.StartNew();
    var result=ExternalIpStability.SampleServiceAsync(new("https://example.org"),Stall,default).GetAwaiter().GetResult();
    Require(XrayProfileProbe.IpUdpTimeoutMs==3000 && calls==4 && result.Error!=null &&
        watch.Elapsed.TotalSeconds is >2.8 and <3.6);
    using var cancel=new CancellationTokenSource(50);
    try { ExternalIpStability.SampleServiceAsync(new("https://example.org"),Stall,cancel.Token).GetAwaiter().GetResult();Require(false); }
    catch(OperationCanceledException) when(cancel.IsCancellationRequested){}
});
Test("IP confirmation overlaps slow responses and retries only a failed read", () =>
{
    var gate=new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
    int calls=0;
    async Task<IPAddress?> Read(Uri uri,CancellationToken ct)
    {
        int n=Interlocked.Increment(ref calls);
        if(n==1)await gate.Task.WaitAsync(ct);
        if(n==2){gate.SetResult();throw new IOException();}
        return IPAddress.Loopback;
    }
    var r=ExternalIpStability.SampleServiceAsync(new("https://example.org"),Read,default).GetAwaiter().GetResult();
    Require(calls==3 && r.Error==null && r.Addresses.All(a=>a!.Equals(IPAddress.Loopback)));
});
Test("UDP pair ignores duplicate and retries only the missing transaction", () =>
{
    var replies=System.Threading.Channels.Channel.CreateUnbounded<byte[]>();
    var sent=new List<byte[]>();
    Task Send(byte[] q,CancellationToken ct)
    {
        sent.Add(q);
        if(sent.Count==1)return Task.CompletedTask;
        var r=q.Concat(new byte[16]).ToArray();
        r[2]=0x81;r[3]=0x80;r[7]=1;
        replies.Writer.TryWrite(r);replies.Writer.TryWrite(r);
        return Task.CompletedTask;
    }
    using var deadline=new CancellationTokenSource(2000);
    var result=UdpDnsProbe.VerifyPairAsync(Send,ct=>replies.Reader.ReadAsync(ct).AsTask(),100,_=>{},deadline.Token).GetAwaiter().GetResult();
    Require(result.Value==true && sent.Count==3 && sent[2]==sent[0]);
});
Test("Regional transfer retries upload and retains download after later failures", () =>
{
    foreach(int failures in new[]{1,20})
    {
        var probe=new XrayProfileProbe("","","",new(NetworkMeasurements.DefaultPing,[],[],RegionalTests:true)){Adaptive=true};
        using var client=new HttpClient(new RegionHandler(failures));
        var seed=new ServerMeasurement("retry",DateTimeOffset.UtcNow,true,160,1,0,1,0);
        var m=probe.RegionalSpeedAsync(client,seed,null,new(1,1,4194304),_=>{},default).GetAwaiter().GetResult();
        Require(m.DownloadMbps>0 && (failures==1 ? m.SpeedMeasured && m.UploadMbps>0 :
            !m.SpeedMeasured && m.UploadMbps==null && m.SpeedIssue!.Contains("503")));
    }
});
Test("Fresh completed stages are reused across overlapping scans", () =>
{
    var probe=new CacheStageProbe();
    var server=XraySubscriptionImporter.FromLink("vless://11111111-2222-4333-8444-555555555555@example.com:443?security=tls");
    var scanner=new ServerScanner(probe){CacheScope="test-"+Guid.NewGuid(),Adaptive=true};
    scanner.ScanDetailedAsync([server],null).GetAwaiter().GetResult();
    scanner.ScanDetailedAsync([server],null).GetAwaiter().GetResult();
    Require(probe.Pings==1 && probe.Fulls==1 && probe.Speeds==1);
    ServerScanner.ForgetResults([server.Id]);
    scanner.ScanDetailedAsync([server],null).GetAwaiter().GetResult();
    Require(probe.Pings==2 && probe.Fulls==2 && probe.Speeds==2);
});
Test("Completed rejected probes are reused and forced scans bypass the cache", () =>
{
    var probe=new RejectedStageProbe();
    var server=XraySubscriptionImporter.FromLink("vless://11111111-2222-4333-8444-555555555555@example.com:443?security=tls");
    string scope="reject-"+Guid.NewGuid();
    var scanner=new ServerScanner(probe){CacheScope=scope,Adaptive=true};
    var first=scanner.ScanDetailedAsync([server],null).GetAwaiter().GetResult();
    var second=scanner.ScanDetailedAsync([server],null).GetAwaiter().GetResult();
    Require(probe.Pings==1 && first.Measurements[0].RejectionReason!=null &&
        second.Measurements[0].MeasuredAt==first.Measurements[0].MeasuredAt);
    new ServerScanner(probe){CacheScope=scope,Adaptive=true,ForceSpeed=true}
        .ScanDetailedAsync([server],null).GetAwaiter().GetResult();
    Require(probe.Pings==2);
});
Test("Reports expire from the oldest measurement without renewing reused results", () =>
{
    var now=DateTimeOffset.UtcNow;
    var cache=new SelectionScoreCache(()=>"expiry");
    var m=new ServerMeasurement("a",now-TimeSpan.FromMinutes(9),true,20,1,10,1,0);
    cache.StoreReport(["a"],new Dictionary<string,double>{{"a",80}},
        new ScanReport([m],new Dictionary<string,LatencySample>()),now);
    Require(cache.TryGetReport(["a"],now,out _));
    Require(!cache.TryGetReport(["a"],now+TimeSpan.FromMinutes(1),out _));
});
Test("Fresh reports survive restart and removing excluded servers", () =>
{
    StoredSelectionReport? disk=null;
    var first=new SelectionScoreCache(()=>"network"){SaveRecent=r=>disk=r};
    first.UseContext("scope");
    var now=DateTimeOffset.UtcNow;
    var a=new ServerMeasurement("a",now,true,20,1,10,1,0,ExternalIp:"192.0.2.1");
    var b=a with {ServerId="b"};
    first.StoreReport(["a","b"],new Dictionary<string,double>{{"a",80},{"b",70}},
        new ScanReport([a,b],new Dictionary<string,LatencySample>()),now);
    Require(disk!=null && disk.Report.Measurements.All(m=>m.ExternalIp==null));
    var reopened=new SelectionScoreCache(()=>"network"){LoadRecent=()=>disk};
    reopened.UseContext("scope");
    Require(reopened.TryGetReport(["a"],now,out var result) && result!.Report.Measurements.Count==1 &&
        result.Scores.Count==1 && result.MeasuredAt==now);
    Require(!reopened.TryGetReport(["a"],now,out _,new Dictionary<string,int>{{"a",3}}));
    var other=new SelectionScoreCache(()=>"network"){LoadRecent=()=>disk};
    other.UseContext("other-scope");
    Require(!other.TryGetReport(["a"],now,out _));
    first.Clear(); reopened.Clear(); other.Clear();
});
Test("Changing direct reference timestamps does not repeat fresh server probes", () =>
{
    var probe=new CacheStageProbe();
    var direct=new CountingDirect();
    var server=XraySubscriptionImporter.FromLink("vless://11111111-2222-4333-8444-555555555555@example.com:443?security=tls");
    var scanner=new ServerScanner(probe){CacheScope="reference-"+Guid.NewGuid(),Adaptive=true,BaselineProbe=direct};
    scanner.ScanDetailedAsync([server],null).GetAwaiter().GetResult();
    scanner.ScanDetailedAsync([server],null).GetAwaiter().GetResult();
    Require(direct.Calls==1 && probe.Pings==1 && probe.Fulls==1 && probe.Speeds==1);
});
Test("Persisted reports restore per-server stages for partial tests", () =>
{
    var probe=new CacheStageProbe();
    var direct=new CountingDirect();
    var server=XraySubscriptionImporter.FromLink("vless://11111111-2222-4333-8444-555555555555@example.com:443?security=tls");
    string scope="restart-"+Guid.NewGuid();
    var scanner=new ServerScanner(probe){CacheScope=scope,Adaptive=true,BaselineProbe=direct};
    var report=scanner.ScanDetailedAsync([server],null).GetAwaiter().GetResult();
    report=report with {Baseline=report.Baseline! with
    {
        ExternalIp="192.0.2.1",
        Latencies=new Dictionary<Uri,double>{{new Uri("https://example.com/"),40}}
    }};
    StoredSelectionReport? disk=null;
    var cache=new SelectionScoreCache(()=>"network"){SaveRecent=r=>disk=
        System.Text.Json.JsonSerializer.Deserialize<StoredSelectionReport>(System.Text.Json.JsonSerializer.Serialize(r))};
    cache.UseContext(scope);
    cache.StoreReport([server.Id],new Dictionary<string,double>{{server.Id,80}},report,DateTimeOffset.UtcNow);
    Require(disk!=null);
    ServerScanner.ForgetResults([server.Id]);
    var reopened=new SelectionScoreCache(()=>"network"){LoadRecent=()=>disk};
    reopened.UseContext(scope);
    scanner.ScanDetailedAsync([server],null).GetAwaiter().GetResult();
    Require(probe.Pings==1 && probe.Fulls==1 && probe.Speeds==1 && direct.Calls==1);
    cache.Clear(); reopened.Clear();
});
Test("Paired site scoring balances directions and uses stability for close scores", () =>
{
    static SustainedSpeedResult Rate(double mbps,double? variation=null) =>
        new((long)(mbps*125000),TimeSpan.FromSeconds(1),false,Variation:variation);
    SiteSpeed[] sites=[new(SpeedSite.Clouvider,Rate(150),Rate(50)),
        new(SpeedSite.Cesnet,Rate(100,.2),Rate(100,.2)),
        new(SpeedSite.Sox,Rate(60),Rate(80))];
    Require(SpeedSiteSelection.Choose(sites,100,100)?.Site==SpeedSite.Cesnet);
    sites=[new(SpeedSite.Clouvider,Rate(100,.4),Rate(100,.4)),
        new(SpeedSite.Cesnet,Rate(97,.05),Rate(97,.05))];
    Require(SpeedSiteSelection.Choose(sites,100,100)?.Site==SpeedSite.Cesnet);
    Require(SpeedSiteSelection.Choose([new(SpeedSite.Sox,Rate(100),null)])==null);
    Require(SpeedSiteSelection.Choose([new(SpeedSite.Sox,Rate(100),Rate(20)),
        new(SpeedSite.Cesnet,Rate(80),Rate(80))],100,100)?.Site==SpeedSite.Cesnet);
});
Test("Site history is persistent and scoped to server network and engine", () =>
{
    var disk=new Dictionary<string,string>();
    var first=new SpeedSiteHistory {Save=(k,v)=>disk[k]=v};
    string? key=SpeedSiteHistory.Key("network","engine","server1");
    first.Set(key,SpeedSite.Cesnet);
    var reopened=new SpeedSiteHistory {Load=k=>disk.GetValueOrDefault(k)};
    Require(reopened.Get(key)==SpeedSite.Cesnet);
    Require(reopened.Get(SpeedSiteHistory.Key("network","engine","server2"))==null);
    Require(reopened.Get(SpeedSiteHistory.Key("other","engine","server1"))==null);
    Require(reopened.Get(SpeedSiteHistory.Key("network","other","server1"))==null);
    Require(SpeedSiteHistory.Key("","engine","server1")==null);
});
Test("Global speed reference chooses best direction independently", () =>
{
    static SustainedSpeedResult Rate(double mbps)=>new((long)(mbps*125000),TimeSpan.FromSeconds(1),false);
    SiteSpeed[] sites=[new(SpeedSite.Cloudflare,Rate(307),Rate(.883)),new(SpeedSite.Moscow,Rate(418),Rate(309.7)),new(SpeedSite.Clouvider,Rate(50.6),Rate(35))];
    Require(DirectNetworkBaseline.Best(sites,false)?.Site==SpeedSite.Moscow);
    Require(DirectNetworkBaseline.Best(sites,true)?.Site==SpeedSite.Moscow);
    sites[0]=sites[0] with { Upload=Rate(500) };
    Require(DirectNetworkBaseline.Best(sites,true)?.Site==SpeedSite.Cloudflare);
    Require(DirectNetworkBaseline.Best(sites.Reverse(),false)?.Site==SpeedSite.Moscow);
    var baseline=new DirectNetworkBaseline(DateTimeOffset.UtcNow,62,null,418,309.7){Sites=sites};
    var m=new ServerMeasurement("test",DateTimeOffset.UtcNow,true,70,1,400,0,0,
        DownloadMbps:400,UploadMbps:300,UdpReachable:false,SpeedMeasured:true,MeasuredSite:SpeedSite.Clouvider);
    Require(ProfileQuality.RejectReason(m,baseline,500,true)==null);
    Require(new ServerSelectionPolicy{SoftQuality=true}.Select([m],null,DateTimeOffset.UtcNow,null,baseline:baseline).ServerId=="test");
    var slow=m with {DownloadMbps=10};
    Require(ProfileQuality.ConfirmedSpeedRejection(slow,slow,baseline)=="Скорость загрузки ниже порога");
});
Test("Regional fallback keeps global speed and paired latency for scoring", () =>
{
    var baseline = new DirectNetworkBaseline(DateTimeOffset.UtcNow, 10, 100, 500, 300)
    {
        Sites = [new(SpeedSite.Moscow, new(1250000,TimeSpan.FromSeconds(1),false), new(1250000,TimeSpan.FromSeconds(1),false))]
    };
    var sample = new ServerMeasurement("test", DateTimeOffset.UtcNow, true, 100, 1, 10, 1, 0,
        DownloadMbps:10, UploadMbps:10, SpeedMeasured:true, MeasuredSite:SpeedSite.Moscow,
        PingTarget:DirectBaselineProbe.SecondaryLatencyTarget);
    Require(ProfileQuality.RejectReason(sample,baseline,500,true) == null);
    Require(ProfileQuality.NeedsSpeedConfirmation(sample,baseline));
    Require(ProfileQuality.Explain(sample,baseline,true).Speed < 2);
    Require(ProfileQuality.RejectReason(sample with { PingTarget = null },baseline,500,true) != null);
    Require(ProfileQuality.NeedsSpeedConfirmation(sample with { MeasuredSite = null },baseline));
});
Test("Headless evaluation respects enabled profiles and keeps a healthy core", () =>
{
    var first = XraySubscriptionImporter.FromLink($"vless://{id}@example.com:443?security=tls");
    var second = XraySubscriptionImporter.FromLink($"vless://{id}@example.net:443?security=tls");
    var catalog = new SubscriptionCatalog();
    catalog.Replace([first, second]);
    catalog.SetPreferences(first.Id, new(false));
    var factory = new FakeCoreFactory();
    var client = new HeadlessClient(factory, new ServerScanner(new FakeProfileProbe([first.Id, second.Id])),
        new ServerSelectionPolicy(), (_, _) => Task.FromResult(true));
    try
    {
        var result = client.EvaluateAsync(catalog).GetAwaiter().GetResult();
        Require(result.Changed && result.ActiveServerId == second.Id && result.Measurements.Count == 1);
        result = client.EvaluateAsync(catalog).GetAwaiter().GetResult();
        Require(!result.Changed && factory.Cores.Count == 1);
    }
    finally { client.DisposeAsync().AsTask().GetAwaiter().GetResult(); }
    Require(factory.Cores.All(c => c.Disposed));
});
Test("Headless recovery does not adopt a rejected incomplete profile", () =>
{
    var first = XraySubscriptionImporter.FromLink($"vless://{id}@example.com:443?security=tls");
    var second = XraySubscriptionImporter.FromLink($"vless://{id}@example.net:443?security=tls");
    var catalog = new SubscriptionCatalog(); catalog.Replace([first, second]);
    var probe = new FallbackProfileProbe(first.Id);
    var factory = new FakeCoreFactory();
    var client = new HeadlessClient(factory, new ServerScanner(probe), new ServerSelectionPolicy(), (_, _) => Task.FromResult(true));
    try
    {
        var initial = client.EvaluateAsync(catalog).GetAwaiter().GetResult();
        Require(initial.ActiveServerId == first.Id);
        probe.Failed = true;
        var recovery = client.EvaluateAsync(catalog).GetAwaiter().GetResult();
        Require(recovery.Changed && recovery.ActiveServerId is null && !recovery.Decision.Fallback);
        Require(factory.Cores.Count == 1 && factory.Cores[0].Disposed);
    }
    finally { client.DisposeAsync().AsTask().GetAwaiter().GetResult(); }
});
Test("Routing refresh retains the relay and rejects unhealthy candidates", () =>
{
    var server = XraySubscriptionImporter.FromLink($"vless://{id}@example.com:443?security=tls");
    var catalog = new SubscriptionCatalog();
    catalog.Replace([server]);
    var factory = new FakeRoutingFactory();
    bool healthy = true;
    var client = new HeadlessClient(factory, new ServerScanner(new FakeProfileProbe([server.Id])),
        new ServerSelectionPolicy(), (_, _) => Task.FromResult(healthy));
    try
    {
        client.EvaluateAsync(catalog).GetAwaiter().GetResult();
        int? port = client.Port;
        Require(!client.RefreshRoutingAsync(catalog).GetAwaiter().GetResult());
        factory.Refresh = true;
        healthy = false;
        Require(!client.RefreshRoutingAsync(catalog).GetAwaiter().GetResult());
        Require(factory.Inner.Cores[1].Disposed && !factory.Inner.Cores[0].Disposed);
        factory.Refresh = true;
        healthy = true;
        Require(client.RefreshRoutingAsync(catalog).GetAwaiter().GetResult());
        Require(client.Port == port);
    }
    finally { client.DisposeAsync().AsTask().GetAwaiter().GetResult(); }
});
Test("Monitor applies changed routes without changing the relay", () =>
{
    var server = XraySubscriptionImporter.FromLink($"vless://{id}@example.com:443?security=tls");
    var catalog = new SubscriptionCatalog();
    catalog.Replace([server]);
    var factory = new FakeRoutingFactory();
    var client = new HeadlessClient(factory, new ServerScanner(new FakeProfileProbe([server.Id])),
        new ServerSelectionPolicy(), (_, _) => Task.FromResult(true));
    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(8));
    int? port = null;
    try
    {
        var monitor = client.RunMonitorAsync(catalog, TimeSpan.FromMinutes(5), _ =>
        {
            port = client.Port;
            factory.Refresh = true;
        }, timeout.Token, healthInterval: TimeSpan.FromSeconds(1));
        while (factory.Inner.Cores.Count < 2 && !timeout.IsCancellationRequested)
            Thread.Sleep(20);
        timeout.Cancel();
        try { monitor.GetAwaiter().GetResult(); }
        catch (OperationCanceledException) when (timeout.IsCancellationRequested) { }
        Require(factory.Inner.Cores.Count == 2 && port == client.Port);
    }
    finally { client.DisposeAsync().AsTask().GetAwaiter().GetResult(); }
});
Test("Headless selection switches away from a profile above the latency limit", () =>
{
    var first = XraySubscriptionImporter.FromLink($"vless://{id}@example.com:443?security=tls");
    var second = XraySubscriptionImporter.FromLink($"vless://{id}@example.net:443?security=tls");
    var catalog = new SubscriptionCatalog();
    catalog.Replace([first, second]);
    var probe = new ThresholdProfileProbe(first.Id);
    var factory = new FakeCoreFactory();
    var client = new HeadlessClient(factory, new ServerScanner(probe) { MaxLatencyMs = 80 }, new ServerSelectionPolicy { MaxLatencyMs = 80 },
        (_, _) => Task.FromResult(true));
    try
    {
        Require(client.EvaluateAsync(catalog).GetAwaiter().GetResult().ActiveServerId == first.Id);
        probe.Degraded = true;
        var next = client.EvaluateAsync(catalog).GetAwaiter().GetResult();
        Require(next.Changed && next.ActiveServerId == second.Id && next.Decision.Reason == "CurrentLatencyRejected");
    }
    finally { client.DisposeAsync().AsTask().GetAwaiter().GetResult(); }
});
Test("Owned child exits when its controller terminates", () =>
{
    using var controller = Process.Start(new ProcessStartInfo(Environment.ProcessPath!)
    {
        UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true,
        ArgumentList = { "--job-crash-child" }
    }) ?? throw new IOException("Controller failed to start.");
    var line = controller.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(10)).GetAwaiter().GetResult();
    Require(int.TryParse(line, out int pid));
    Process? child = null;
    try { child = Process.GetProcessById(pid); }
    catch (ArgumentException) { }
    try
    {
        Require(controller.WaitForExit(10000) && controller.ExitCode == 37);
        if (child is not null) Require(child.WaitForExit(5000));
    }
    finally
    {
        if (child is not null)
        {
            if (!child.HasExited) child.Kill();
            child.Dispose();
        }
        if (!controller.HasExited) controller.Kill();
    }
});
Test("Headless client replaces a crashed core on the next evaluation", () =>
{
    var server = XraySubscriptionImporter.FromLink($"vless://{id}@example.com:443?security=tls");
    var catalog = new SubscriptionCatalog();
    catalog.Replace([server]);
    var factory = new FakeCoreFactory();
    var client = new HeadlessClient(factory, new ServerScanner(new FakeProfileProbe([server.Id])),
        new ServerSelectionPolicy(), (_, _) => Task.FromResult(true));
    try
    {
        client.EvaluateAsync(catalog).GetAwaiter().GetResult();
        factory.Cores[0].IsRunning = false;
        var result = client.EvaluateAsync(catalog).GetAwaiter().GetResult();
        Require(result.Changed && factory.Cores.Count == 2 && factory.Cores[0].Disposed);
    }
    finally { client.DisposeAsync().AsTask().GetAwaiter().GetResult(); }
});
Test("Monitor recovers a crashed core before the next scheduled scan", () =>
{
    var server = XraySubscriptionImporter.FromLink($"vless://{id}@example.com:443?security=tls");
    var catalog = new SubscriptionCatalog();
    catalog.Replace([server]);
    var factory = new FakeCoreFactory();
    var client = new HeadlessClient(factory, new ServerScanner(new FakeProfileProbe([server.Id])),
        new ServerSelectionPolicy(), (_, _) => Task.FromResult(true));
    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(8));
    int cycles = 0;
    var progress = new InlineScanProgress();
    try
    {
        try
        {
            client.RunMonitorAsync(catalog, TimeSpan.FromMinutes(5), result =>
            {
                if (++cycles == 1) factory.Cores[0].IsRunning = false;
                else timeout.Cancel();
            }, timeout.Token, progress: progress).GetAwaiter().GetResult();
        }
        catch (OperationCanceledException) when (timeout.IsCancellationRequested) { }
        Require(cycles == 2 && factory.Cores.Count == 2);
        Require(progress.Reports.Count(p => p.Phase == "full" && p.Completed == p.Total && p.Total == 1) == 2);
    }
    finally { client.DisposeAsync().AsTask().GetAwaiter().GetResult(); }
});
Test("Monitor replaces an unresponsive core without changing the relay port", () =>
{
    var server = XraySubscriptionImporter.FromLink($"vless://{id}@example.com:443?security=tls");
    var catalog = new SubscriptionCatalog();
    catalog.Replace([server]);
    var factory = new FakeCoreFactory();
    bool checkedFirst = false;
    var client = new HeadlessClient(factory, new ServerScanner(new FakeProfileProbe([server.Id])),
        new ServerSelectionPolicy(), (core, _) => Task.FromResult(
            factory.Cores.Count == 0 || !ReferenceEquals(core, factory.Cores[0]) || !checkedFirst));
    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
    int cycles = 0;
    int? firstPort = null;
    try
    {
        try
        {
            client.RunMonitorAsync(catalog, TimeSpan.FromMinutes(5), _ =>
            {
                if (++cycles == 1) { firstPort = client.Port; checkedFirst = true; }
                else { Require(client.Port == firstPort); timeout.Cancel(); }
            }, timeout.Token, healthInterval: TimeSpan.FromSeconds(1)).GetAwaiter().GetResult();
        }
        catch (OperationCanceledException) when (timeout.IsCancellationRequested) { }
        Require(cycles == 2 && factory.Cores.Count == 2);
    }
    finally { client.DisposeAsync().AsTask().GetAwaiter().GetResult(); }
});
Test("Temporary domain sessions expire and respect manual separation", () =>
{
    var groups = new DomainRelationships();
    var now = DateTimeOffset.UtcNow;
    groups.ObserveTemporaryGroup("game-session", ["login.example", "cdn.example"], now, TimeSpan.FromMinutes(5));
    Require(groups.AreRelatedAt("login.example", "cdn.example", now.AddMinutes(1)));
    Require(!groups.AreRelatedAt("login.example", "cdn.example", now.AddMinutes(6)));
    groups.Separate("login.example", "cdn.example");
    Require(!groups.AreRelatedAt("login.example", "cdn.example", now.AddMinutes(1)));
});
Test("DNS aliases remain temporary and address records do not merge domains", () =>
{
    var groups = new DomainRelationships();
    var now = DateTimeOffset.UtcNow;
    var snapshot = new WindowsNetworkSnapshot(
        [new("alias.example", "", "CNAME", "target.example."),
         new("other.example", "", "A", "192.0.2.1")], [], [], true, true, true);
    WindowsNetworkObserver.ObserveAliases(snapshot, groups, now);
    Require(groups.AreRelatedAt("alias.example", "target.example", now));
    Require(!groups.AreRelatedAt("alias.example", "target.example", now.AddMinutes(6)));
    Require(!groups.AreRelatedAt("other.example", "192.0.2.1", now));
});
Test("Process groups require explicit names, stable identities and unambiguous addresses", () =>
{
    var snapshot = new WindowsNetworkSnapshot(
        [new("login.example", "", "A", "192.0.2.1"),
         new("cdn.example", "", "A", "192.0.2.2"),
         new("shared-a.example", "", "A", "192.0.2.3"),
         new("shared-b.example", "", "A", "192.0.2.3")],
        [new("127.0.0.1", 1, "192.0.2.1", 443, "Established", 42),
         new("127.0.0.1", 2, "192.0.2.2", 443, "Established", 42),
         new("127.0.0.1", 3, "192.0.2.3", 443, "Established", 42)],
        [], true, true, true, [new(42, "Game", 100)], 200);
    var allowed = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "game" };
    var groups = WindowsNetworkObserver.FindProcessGroups(snapshot, allowed);
    Require(groups.Count == 1 && groups[0].Hosts.Length == 2);
    Require(!groups[0].Hosts.Any(h => h.StartsWith("shared-")));
    Require(WindowsNetworkObserver.FindProcessGroups(snapshot, new HashSet<string>()).Count == 0);
    Require(WindowsNetworkObserver.FindProcessGroups(snapshot with { CapturedBeforeTcpUtcTicks = 99 }, allowed).Count == 0);
    Require(WindowsNetworkObserver.FindProcessGroups(snapshot with { TcpAvailable = false }, allowed).Count == 0);
    var rules = new RoutingRules();
    var now = DateTimeOffset.UtcNow;
    rules.SetOverride("login.example", true);
    rules.ObserveProcessSessions(snapshot, allowed, now);
    Require(rules.Decide("cdn.example", now).UseProxy);
    Require(!rules.Decide("cdn.example", now.AddMinutes(3)).UseProxy);
    rules.Separate("login.example", "cdn.example");
    Require(!rules.Decide("cdn.example", now).UseProxy);
});
Test("Confirmed domain links take precedence over temporary groups", () =>
{
    var groups = new DomainRelationships();
    var now = DateTimeOffset.UtcNow;
    groups.ConfirmAlias("b.example", "z.example");
    groups.Separate("a.example", "z.example");
    groups.ObserveTemporaryGroup("session", ["a.example", "b.example"], now, TimeSpan.FromMinutes(5));
    Require(groups.AreRelatedAt("b.example", "z.example", now));
    Require(!groups.AreRelatedAt("a.example", "z.example", now));
});
Test("Managed TUN excludes automatic system routing, DNS and WFP", () =>
{
    var server = XraySubscriptionImporter.FromLink($"vless://{id}@example.com:443?security=tls&sni=example.com");
    var options = new TunCandidateOptions("Seeker", Guid.NewGuid(), "Ethernet", [], true, false);
    var config = ManagedTunSession.BuildConfig(server, options, 12345);
    var settings = config["inbounds"]![0]!["settings"]!.AsObject();
    Require(!settings.ContainsKey("dns") && !settings.ContainsKey("autoSystemRoutingTable") &&
        !settings.ContainsKey("autoSystemWfpBlockLeak"));
    Require((string?)settings["autoOutboundsInterface"] == "Ethernet");
    Require(config["outbounds"]!.AsArray().Count == 1 && config["inbounds"]!.AsArray().Count == 2);
    var outbound = config["outbounds"]![0]!.AsObject();
    ManagedTunSession.PinEndpoint(outbound, "example.com", IPAddress.Parse("192.0.2.1"));
    Require((string?)outbound["settings"]!["address"] == "192.0.2.1");
    Require((string?)outbound["streamSettings"]!["tlsSettings"]!["serverName"] == "example.com");
});
Test("Managed TUN requires explicit network approval before any work", () =>
{
    var server = XraySubscriptionImporter.FromLink($"vless://{id}@example.com:443?security=tls");
    var request = new ManagedTunRequest("Ethernet", Guid.NewGuid(), ["192.0.2.1"],
        [new("203.0.113.1/32", "0.0.0.0", 30)], new("https://example.com/"));
    bool blocked = false;
    try { ManagedTunSession.StartAsync(false, server, "missing", "missing", request, "missing", "missing",
        new Dictionary<string, string>()).GetAwaiter().GetResult(); }
    catch (UnauthorizedAccessException) { blocked = true; }
    Require(blocked);
});
Test("Scan publishes partial latency and speed before final values", () =>
{
    var server = XraySubscriptionImporter.FromLink($"vless://{id}@example.com:443?security=tls");
    var updates = new InlineScanUpdates();
    var report = new ServerScanner(new StreamingTestProbe()) { MaxConcurrency = 1 }
        .ScanDetailedAsync([server], null, updates: updates).GetAwaiter().GetResult();
    Require(updates.Items.Any(u => u.Latency is { Attempts: 1 }));
    Require(updates.Items.Any(u => u.Measurement is { SpeedMeasured: false, DownloadMbps: 12 }));
    Require(report.Measurements.Single().SpeedMeasured);
});
Test("Managed TUN preflight does not require DNS changes", () =>
{
    var iface = new NetworkInterfaceState(4, Guid.NewGuid().ToString(), "Ethernet", "IPv4", 10,
        "Disabled", "Disabled", "Disabled", "Enabled", "");
    var options = new TunCandidateOptions("Seeker", Guid.NewGuid(), "Ethernet", [], true, false);
    var result = TunPreflight.Evaluate(new([], [iface]), options, managedRoutes: true);
    Require(result.Blockers.Count == 0 && result.Warnings.Contains("DnsNotManaged"));
});
Test("Rolling speed responds to increasing and decreasing transfer rates", () =>
{
    var meter = new RollingSpeedMeter();
    Require(Math.Abs(meter.Sample(125000, TimeSpan.FromMilliseconds(200)) - 5) < .001);
    Require(Math.Abs(meter.Sample(1250000, TimeSpan.FromSeconds(1)) - 10) < .001);
    Require(meter.Sample(1250000, TimeSpan.FromMilliseconds(1400)) < 10);
    Require(meter.Sample(1250000, TimeSpan.FromSeconds(3)) == 0);
});
Test("A timed download retains a substantial unfinished first block", () =>
{
    using var client = new HttpClient(new InterruptedBlockHandler());
    var options = new SustainedSpeedOptions(1, 1, 4194304, InitialBytes: 1048576)
        { Window = new TransferWindow(2000, 1000, false) };
    var result = SustainedSpeedTest.MeasureAsync(client, false, (_, _) => new("https://example.org/"), options)
        .GetAwaiter().GetResult();
    Require(result.Bytes == 65536 && result.Partial && result.Elapsed.TotalSeconds >= .8);
});
Test("Explicit cancellation never returns a partial speed result", () =>
{
    using var client = new HttpClient(new InterruptedBlockHandler());
    using var cancel = new CancellationTokenSource(TimeSpan.FromMilliseconds(200));
    bool cancelled = false;
    try
    {
        SustainedSpeedTest.MeasureAsync(client, false, (_, _) => new("https://example.org/"),
            new(1, 1, 4194304, InitialBytes: 1048576), token: cancel.Token).GetAwaiter().GetResult();
    }
    catch (OperationCanceledException) { cancelled = true; }
    Require(cancelled);
});
Test("Live speed is reported during an unfinished transfer", () =>
{
    using var client = new HttpClient(new SlowLiveSpeedHandler());
    var samples = new List<SustainedSpeedProgress>();
    var progress = new InlineProgress<SustainedSpeedProgress>(s => { lock (samples) samples.Add(s); });
    var result = SustainedSpeedTest.MeasureAsync(client, false, (_, _) => new("https://example.org/"),
        new(Streams: 1, Seconds: 1, MaxBytes: 65536), progress).GetAwaiter().GetResult();
    Require(result.Bytes == 65536 && samples.Any(s => !s.Finished) &&
        samples[^1] is { Finished: true, Bytes: 65536 });
});
Test("Preflight detects an existing tunnel with split routes beyond /1", () =>
{
    var ethernet = new NetworkInterfaceState(14, Guid.NewGuid().ToString(), "Ethernet", "IPv4", 10,
        "Disabled", "Disabled", "Disabled", "Enabled", "");
    var other = new NetworkInterfaceState(26, Guid.NewGuid().ToString(), "throne-tun", "IPv4", 5,
        "Disabled", "Disabled", "Enabled", "Disabled", "");
    var snapshot = new NetworkStateSnapshot([new("0.0.0.0/5", "172.19.0.2", 26, 0)], [ethernet, other]);
    var options = new TunCandidateOptions("Seeker-test", Guid.NewGuid(), "Ethernet", ["1.1.1.1"], true, false);
    Require(TunPreflight.Evaluate(snapshot, options).Blockers.Contains("ConflictingTunnelRoutes"));
});
Test("System TUN cannot start without explicit approval", () =>
{
    bool rejected = false;
    try { SystemTunSession.StartAsync(false, new("Ethernet", Guid.NewGuid(), []), new(EngineKind.Xray, "missing", "missing"),
        null!, null, "missing", new Dictionary<string, string>()).GetAwaiter().GetResult(); }
    catch (UnauthorizedAccessException) { rejected = true; }
    Require(rejected);
});
Test("Traffic rules keep order and ports through export and import", () =>
{
    var policy = new TrafficPolicy(true, [new("suffix","*.Example.ORG","block","443","tcp","Sites"),
        new("domain","www.example.org","proxy"),new("any","","block",Enabled:false)]);
    var saved = TrafficPolicy.Import(JsonSerializer.Serialize(policy));
    var all = saved.Ordered().ToArray();
    Require(all[0].Matches("www.example.org",443,"tcp") && all[0].Via == "block");
    Require(!all[0].Matches("badexample.org",443,"tcp") && !all[0].Matches("example.org",443,"udp"));
    Require(all.First(x=>x.Matches("www.example.org",80,"tcp")).Via == "proxy");
    Require(all.First(x=>x.Matches("192.168.10.5",80,"tcp")).Via == "direct");
    Require(!all.Any(x => x.Matches("8.8.8.8",53,"udp")));
});
Test("Traffic policy rejects invalid groups, networks and port ranges", () =>
{
    foreach (var invalid in new TrafficRule[] { new("ip","not-a-subnet","proxy"), new("any","","block","8000-20"),
        new("domain","https://example.org","direct"),new("geoip","../invalid","proxy"),new("any","","direct","65536"),
        new("suffix","x.example","bad"), new("any","","proxy",Group:"a\nb") })
    {
        try { invalid.Checked(); throw new InvalidOperationException("Bad rule accepted"); } catch (FormatException) { }
    }
});
Test("No direct fallback for full proxy with additional rules", () =>
{
    var config = new System.Text.Json.Nodes.JsonObject { ["outbounds"] = new System.Text.Json.Nodes.JsonArray(
        new System.Text.Json.Nodes.JsonObject { ["tag"]="proxy" }) };
    XrayRoutingConfiguration.Apply(config, [], "health");
    new TrafficPolicy(true,[new("domain","example.org","block")]).ApplyProxy(config, EngineKind.Xray, true);
    var routes = config["routing"]!["rules"]!.AsArray();
    Require((string?)routes[0]!["outboundTag"] == "proxy" && (string?)routes[1]!["outboundTag"] == "block");
    Require((string?)routes.Last()!["outboundTag"] == "proxy");
});
Test("TUN applies saved MTU, backup DNS, app allowlist and ordered routes", () =>
{
    var t = System.Text.Json.JsonSerializer.Deserialize<SystemTunSettings>("""
        {"OutboundInterface":"Ethernet","DirectApplications":[],"Mtu":1420,"BackupDns":"9.9.9.9","OnlyApps":true,"VpnApplications":["browser.exe"],"Policy":{"Lan":true,"Rules":[{"Kind":"suffix","Value":"example.org","Via":"block","Ports":"443","Network":"tcp"}]}}
        """)!;
    var cfg = SystemTunSession.BuildConfig(t, Guid.NewGuid(), new System.Text.Json.Nodes.JsonObject { ["tag"]="proxy" }, 1188);
    var tun = cfg["inbounds"]![0]!["settings"]!;
    Require((int?)tun["mtu"] == 1420 && tun["dns"]!.AsArray().Count == 2);
    var rules = cfg["routing"]!["rules"]!.AsArray();
    Require(rules.Any(x => (string?)x!["domain"]?[0] == "domain:example.org" && (string?)x["outboundTag"] == "block"));
    Require(rules.Any(x => (string?)x!["process"]?[0] == "browser.exe" && (string?)x["outboundTag"] == "proxy"));
    Require((string?)rules.Last()!["outboundTag"] == "direct");
});
Test("System TUN config separates direct apps and proxy DNS", () =>
{
    var settings = new SystemTunSettings("Ethernet", Guid.NewGuid(), ["sample", @"C:\Apps\game.exe"]);
    var server = XraySubscriptionImporter.FromLink("vless://11111111-2222-4333-8444-555555555555@example.com:443?security=tls");
    var config = SystemTunSession.BuildConfig(settings, Guid.NewGuid(), server.CreateXrayOutbound(), 1235);
    var tun = config["inbounds"]![0]!["settings"]!;
    Require(tun["autoSystemRoutingTable"]!.AsArray().Count == 2);
    Require(tun["autoSystemWfpBlockLeak"]!.AsArray().Count == 2);
    var rules = config["routing"]!["rules"]!.AsArray();
    Require((string?)rules[1]!["outboundTag"] == "proxy");
    Require(rules.Count==3 && (string?)rules[2]!["outboundTag"] == "direct");
    Require((string?)rules[2]!["process"]![1] == "C:/Apps/game.exe");
    Require((string?)config["outbounds"]![0]!["protocol"] == "vless");
    Require((string?)config["outbounds"]![0]!["settings"]!["address"] == "example.com");
});
Test("Native TUN ownership rejects pre-existing or ambiguous devices", () =>
{
    var id=Guid.NewGuid();
    var nic=new NetworkInterfaceState(42,id.ToString(),"Seeker-sample","IPv4",1,"Disabled","Disabled","Disabled","Enabled","");
    Require(NativeTun.Discover(nic.Alias,new([],[]),new([],[nic,nic with { Family="IPv6" }]))==id);
    Require(NativeTun.Discover("Seeker-other",new([],[]),new([],[nic]))==null);
    foreach(var previous in new[]{nic,nic with { Alias="Other" },nic with { AdapterId=Guid.NewGuid().ToString() }})
    {
        try { NativeTun.Discover(nic.Alias,new([],[previous]),new([],[nic])); throw new InvalidOperationException(); }
        catch(SystemTunException) { }
    }
    try { NativeTun.Discover(nic.Alias,new([],[]),new([],[nic,nic with { Index=43 }])); throw new InvalidOperationException(); }
    catch(SystemTunException) { }
});
Test("Native TUN has a real outbound and no SOCKS bridge for either alternative engine", () =>
{
    var id=Guid.NewGuid();
    var server=XraySubscriptionImporter.FromLink("vless://11111111-2222-4333-8444-555555555555@example.org:443?security=tls");
    var settings=new SystemTunSettings("Ethernet",Guid.NewGuid(),[@"C:\Apps\game.exe"],Stack:"gvisor");
    foreach(var engine in new[]{EngineKind.SingBox,EngineKind.Mihomo})
    {
        var c=NativeTun.Build(engine,settings,id,server.CreateXrayOutbound(),50000,["example.net"]);
        bool sing=engine==EngineKind.SingBox;
        var tun=sing ? c["inbounds"]![1]! : c["tun"]!;
        var remote=c[sing?"outbounds":"proxies"]![0]!;
        Require((string?)remote["server"]=="example.org" && (string?)remote["type"]=="vless");
        Require((string?)tun[sing?"interface_name":"device"]=="Seeker-"+id.ToString("N"));
        Require((bool?)tun[sing?"strict_route":"strict-route"]==true && (string?)tun["stack"]=="gvisor");
        var rules=sing ? c["route"]!["rules"]! : c["rules"]!;
        Require(rules.ToJsonString().Contains("game.exe"));
        Require(sing ? (string?)c["route"]!["final"]=="direct" : rules.AsArray().Last()!.GetValue<string>()=="MATCH,DIRECT");
        var alternate=NativeTun.Build(engine,settings with { DefaultDirect=false, DirectHosts=["direct.example"],VpnApplications=["browser.exe"] },
            id,server.CreateXrayOutbound(),50000,["vpn.example"]);
        var entries=sing ? alternate["route"]!["rules"]! : alternate["rules"]!;
        Require(entries.ToJsonString().Contains("direct.example") && entries.ToJsonString().Contains("browser.exe"));
        Require(sing ? (string?)alternate["route"]!["final"]=="proxy" : entries.AsArray().Last()!.GetValue<string>()=="MATCH,proxy");
    }
});
Test("Native recovery name remains stable after adapter identity confirmation", () =>
{
    var nonce=Guid.NewGuid();
    var m=new SystemTunManifest(2,Guid.Empty,1,1,true,nonce);
    Require(m.Alias=="Seeker-"+nonce.ToString("N") && (m with { AdapterId=Guid.NewGuid() }).Alias==m.Alias);
});
Test("Native TUN accepts only complete split default routes on its own index", () =>
{
    var id = Guid.NewGuid();
    var nic = new NetworkInterfaceState(42,id.ToString(),"Seeker-test","IPv4",1,"Disabled","Disabled","Disabled","Enabled","");
    Require(TunStartupReadiness.Evaluate(new([new("0.0.0.0/1","0.0.0.0",42,1),new("128.0.0.0/1","0.0.0.0",7,1)],[nic]),id)==TunStartupStage.Route);
    Require(TunStartupReadiness.Evaluate(new([new("0.0.0.0/1","0.0.0.0",42,1),new("128.0.0.0/1","0.0.0.0",42,1)],[nic]),id)==TunStartupStage.Proxy);
});
Test("TUN readiness identifies adapter and route by GUID and index", () =>
{
    var id = Guid.NewGuid();
    var adapter = new NetworkInterfaceState(42, id.ToString(), "renamed", "IPv4", 1,
        "Disabled", "Disabled", "Disabled", "Enabled", "");
    Require(TunStartupReadiness.Evaluate(new([], []), id) == TunStartupStage.Adapter);
    Require(TunStartupReadiness.Evaluate(new([new("0.0.0.0/0", "0.0.0.0", 7, 1)], [adapter]), id) == TunStartupStage.Route);
    Require(TunStartupReadiness.Evaluate(new([new("0.0.0.0/0", "0.0.0.0", 42, 1)], [adapter]), id) == TunStartupStage.Proxy);
    Require(TunStartupReadiness.Evaluate(new([new("0.0.0.0/0", "0.0.0.0", 42, 1)],
        [adapter with { Family = "IPv6" }]), id) == TunStartupStage.Route);
    Require(TunStartupReadiness.Evaluate(new([new("0.0.0.0/0", "0.0.0.0", 42, 1)], [adapter]), id, true)
        == TunStartupStage.Route);
    Require(TunStartupReadiness.Evaluate(new([new("0.0.0.0/0", "0.0.0.0", 42, 1), new("::/0", "::", 42, 1)],
        [adapter, adapter with { Family = "IPv6" }]), id, true) == TunStartupStage.Proxy);
});
Test("System TUN routes configured hosts through the selected outbound", () =>
{
    var server = XraySubscriptionImporter.FromLink("vless://11111111-2222-4333-8444-555555555555@example.com:443?security=tls");
    var outbound = server.CreateXrayOutbound();
    var config = SystemTunSession.BuildConfig(new("Ethernet", Guid.NewGuid(), []), Guid.NewGuid(), outbound, 1235,
        ["example.org", "192.0.2.1"]);
    var rules = config["routing"]!["rules"]!.AsArray();
    Require((string?)rules[2]!["domain"]![0] == "domain:example.org");
    Require((string?)rules[3]!["ip"]![0] == "192.0.2.1");
    Require((string?)rules[4]!["outboundTag"] == "direct");
    Require(outbound.Parent is null && (string?)config["outbounds"]![0]!["protocol"] == "vless");
});
Test("TUN supports both application lists and direct sites with proxy default", () =>
{
    var config = SystemTunSession.BuildConfig(new("Ethernet", Guid.NewGuid(), ["game"],
        VpnApplications:["browser.exe"], DefaultDirect:false, DirectHosts:["direct.example"]),
        Guid.NewGuid(), new System.Text.Json.Nodes.JsonObject { ["tag"]="proxy" }, 1235, ["vpn.example"]);
    var rules = config["routing"]!["rules"]!.AsArray();
    Require(rules.Count==6 && (string?)rules[2]!["outboundTag"]=="direct" && (string?)rules[3]!["outboundTag"]=="proxy");
    Require((string?)rules[4]!["domain"]![0]=="domain:direct.example" && (string?)rules[5]!["outboundTag"]=="proxy");
});
Test("TUN traffic checks distinguish owned sources, DNS and HTTPS failures", () =>
{
    var addresses = new[] { System.Net.IPAddress.Parse("198.18.0.1") };
    Require(TunTrafficProbe.OwnsAddress(addresses, System.Net.IPAddress.Parse("198.18.0.1")));
    Require(!TunTrafficProbe.OwnsAddress(addresses, System.Net.IPAddress.Parse("192.0.2.1")));
    Require(TunTrafficProbe.ToStartupStage(TunTrafficResult.Dns) == TunStartupStage.TrafficDns);
    Require(TunTrafficProbe.ToStartupStage(TunTrafficResult.SystemDns) == TunStartupStage.TrafficDns);
    Require(TunTrafficProbe.ToStartupStage(TunTrafficResult.DnsRoute) == TunStartupStage.TrafficRoute);
    Require(TunTrafficProbe.ToStartupStage(TunTrafficResult.Https) == TunStartupStage.TrafficHttps);
    Require(TunTrafficProbe.ToStartupStage(TunTrafficResult.Ready) == TunStartupStage.Ready);
    Require(TunTrafficProbe.CheckAsync(Guid.Empty, System.Net.IPAddress.Loopback, default).GetAwaiter().GetResult()
        == TunTrafficResult.Adapter);
});
Test("TUN endpoint pinning preserves TLS identity and prefers usable IPv4", () =>
{
    var server = XraySubscriptionImporter.FromLink("vless://11111111-2222-4333-8444-555555555555@vpn.example:443?security=tls&type=ws");
    var outbound = server.CreateXrayOutbound();
    SystemTunBootstrap.PinResolvedEndpoint(outbound, "vpn.example", [
        System.Net.IPAddress.Parse("::1"), System.Net.IPAddress.Parse("2001:db8::1"),
        System.Net.IPAddress.Parse("192.0.2.10")]);
    Require((string?)outbound["settings"]!["address"] == "192.0.2.10");
    Require((string?)outbound["streamSettings"]!["tlsSettings"]!["serverName"] == "vpn.example");
    Require((string?)outbound["streamSettings"]!["wsSettings"]!["headers"]!["Host"] == "vpn.example");
    Require((string?)server.CreateXrayOutbound()["settings"]!["address"] == "vpn.example");
});
Test("Canceling an automatic scan preserves the active connection and monitor", () =>
{
    var server = XraySubscriptionImporter.FromLink($"vless://{id}@example.com:443?security=tls");
    var catalog = new SubscriptionCatalog(); catalog.Replace([server]);
    var probe = new BlockingScanProbe(server.Id);
    var client = new HeadlessClient(new FakeCoreFactory(), new ServerScanner(probe),
        new ServerSelectionPolicy(), (_, _) => Task.FromResult(true));
    using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(8));
    Task? monitor = null;
    try
    {
        client.EvaluateAsync(catalog, token: stop.Token).GetAwaiter().GetResult();
        int? port = client.Port;
        Require(port.HasValue);
        probe.Block = true;
        var canceled = new TaskCompletionSource<Type>(TaskCreationOptions.RunContinuationsAsynchronously);
        monitor = client.RunMonitorAsync(catalog, TimeSpan.FromMinutes(5), null, stop.Token,
            error => canceled.TrySetResult(error));
        probe.Started.Task.WaitAsync(stop.Token).GetAwaiter().GetResult();
        client.CancelCurrentScan();
        Require(canceled.Task.WaitAsync(stop.Token).GetAwaiter().GetResult() == typeof(ScanCanceledException));
        Require(client.Port == port && client.CurrentServerId == server.Id && !monitor.IsCompleted);
    }
    finally
    {
        stop.Cancel();
        if (monitor is not null)
            try { monitor.GetAwaiter().GetResult(); } catch (OperationCanceledException) { }
        client.DisposeAsync().AsTask().GetAwaiter().GetResult();
    }
});
Test("Automatic monitoring publishes scan updates before the cycle completes", () =>
{
    var server = XraySubscriptionImporter.FromLink($"vless://{id}@example.com:443?security=tls");
    var catalog = new SubscriptionCatalog(); catalog.Replace([server]);
    var updates = new InlineScanUpdates();
    var client = new HeadlessClient(new FakeCoreFactory(), new ServerScanner(new StreamingTestProbe()),
        new ServerSelectionPolicy(), (_, _) => Task.FromResult(true));
    using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(10));
    bool sawPartial = false;
    try
    {
        var monitor = client.RunMonitorAsync(catalog, TimeSpan.FromMinutes(5), _ =>
        {
            sawPartial = updates.Items.Any(u => u.Latency is { Attempts: 1 }) &&
                updates.Items.Any(u => u.Measurement is { SpeedMeasured: false, DownloadMbps: 12 });
            stop.Cancel();
        }, stop.Token, updates: updates);
        try { monitor.GetAwaiter().GetResult(); }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        Require(sawPartial);
    }
    finally { client.DisposeAsync().AsTask().GetAwaiter().GetResult(); }
});
return failures == 0 ? 0 : 1;

async Task<(bool Success, bool Reached)> ExerciseFailureRoute(TrafficRouteClass route, SocksFailurePolicy policy,
    byte upstreamReply = 5, bool knownUnavailable = false)
{
    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(8));
    var token = timeout.Token;
    using var destination = new TcpListener(IPAddress.Loopback, 0);
    using var upstream = new TcpListener(IPAddress.Loopback, 0);
    using var gateway = new TcpListener(IPAddress.Loopback, 0);
    destination.Start(); upstream.Start(); gateway.Start();
    var destinationEndpoint = (IPEndPoint)destination.LocalEndpoint;
    var upstreamEndpoint = (IPEndPoint)upstream.LocalEndpoint;
    bool reached = false;
    async Task Echo()
    {
        try
        {
            using var socket = await destination.AcceptTcpClientAsync(token);
            reached = true;
            var data = new byte[1];
            await socket.GetStream().ReadExactlyAsync(data, token);
            await socket.GetStream().WriteAsync(data, token);
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
    }
    async Task FailUpstream()
    {
        using var socket = await upstream.AcceptTcpClientAsync(token);
        var stream = socket.GetStream();
        await stream.ReadExactlyAsync(new byte[3], token);
        await stream.WriteAsync(new byte[] { 5, 0 }, token);
        await stream.ReadExactlyAsync(new byte[10], token);
        await stream.WriteAsync(new byte[] { 5, upstreamReply, 0, 1, 0, 0, 0, 0, 0, 0 }, token);
        if (upstreamReply == 0)
        {
            var data = new byte[1];
            await stream.ReadExactlyAsync(data, token);
            await stream.WriteAsync(data, token);
        }
    }
    async Task Serve()
    {
        var socket = await gateway.AcceptTcpClientAsync(token);
        var router = new SocksFailureRouter(policy, _ => route);
        if (knownUnavailable) router.SetProxyAvailable(false);
        await router.ForwardAsync(socket, upstreamEndpoint, token);
    }
    var echo = Echo(); var failing = knownUnavailable ? Task.CompletedTask : FailUpstream(); var serving = Serve();
    using var client = new TcpClient();
    await client.ConnectAsync((IPEndPoint)gateway.LocalEndpoint, token);
    var stream = client.GetStream();
    await stream.WriteAsync(new byte[] { 5, 1, 0 }, token);
    await stream.ReadExactlyAsync(new byte[2], token);
    var request = new byte[] { 5, 1, 0, 1, 127, 0, 0, 1, 0, 0 };
    request[8] = (byte)(destinationEndpoint.Port >> 8); request[9] = (byte)destinationEndpoint.Port;
    await stream.WriteAsync(request, token);
    var reply = new byte[10];
    await stream.ReadExactlyAsync(reply, token);
    bool success = reply[1] == 0;
    if (success)
    {
        await stream.WriteAsync(new byte[] { 42 }, token);
        var marker = new byte[1];
        await stream.ReadExactlyAsync(marker, token);
        Require(marker[0] == 42);
    }
    client.Dispose();
    await Task.WhenAll(failing, serving);
    timeout.Cancel();
    await echo;
    return (success, reached);
}

async Task<(byte Type, string Host, int Port)> CaptureSocksRequest(Uri target, bool tlsProbe)
{
    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(8));
    var token = timeout.Token;
    using var listener = new TcpListener(IPAddress.Loopback, 0);
    listener.Start();
    var endpoint = (IPEndPoint)listener.LocalEndpoint;
    async Task<(byte Type, string Host, int Port)> Serve()
    {
        using var socket = await listener.AcceptTcpClientAsync(token);
        var stream = socket.GetStream();
        var greeting = new byte[2];
        await stream.ReadExactlyAsync(greeting, token);
        Require(greeting[0] == 5 && greeting[1] > 0);
        await stream.ReadExactlyAsync(new byte[greeting[1]], token);
        await stream.WriteAsync(new byte[] { 5, 0 }, token);
        var header = new byte[4];
        await stream.ReadExactlyAsync(header, token);
        Require(header[0] == 5 && header[1] == 1 && header[2] == 0);
        int length = header[3] switch
        {
            1 => 4, 4 => 16, 3 => -1, _ => throw new InvalidOperationException()
        };
        if (length < 0)
        {
            var size = new byte[1];
            await stream.ReadExactlyAsync(size, token);
            length = size[0];
        }
        var address = new byte[length];
        await stream.ReadExactlyAsync(address, token);
        var port = new byte[2];
        await stream.ReadExactlyAsync(port, token);
        await stream.WriteAsync(new byte[] { 5, 4, 0, 1, 0, 0, 0, 0, 0, 0 }, token);
        return (header[3], header[3] == 3 ? Encoding.ASCII.GetString(address) : new IPAddress(address).ToString(),
            (port[0] << 8) | port[1]);
    }
    var server = Serve();
    if (tlsProbe)
    {
        var sample = await SocksTlsProbe.MeasureAsync(endpoint, target, 1, token);
        Require(sample.Successes == 0);
    }
    else
    {
        using var client = new HttpClient(new SocketsHttpHandler
        {
            UseProxy = true, Proxy = new WebProxy(new Uri($"socks5://127.0.0.1:{endpoint.Port}")),
            AllowAutoRedirect = false
        });
        try { using var response = await client.GetAsync(target, token); throw new InvalidOperationException(); }
        catch (HttpRequestException) { }
    }
    return await server;
}

async Task SwitchTest(bool tuned = false)
{
    using var first = new TcpListener(IPAddress.Loopback, 0);
    using var second = new TcpListener(IPAddress.Loopback, 0);
    first.Start(); second.Start();
    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
    var token = timeout.Token;
    async Task Serve(TcpListener listener, byte marker)
    {
        using var client = await listener.AcceptTcpClientAsync(token);
        var stream = client.GetStream();
        var buffer = new byte[1];
        while (await stream.ReadAsync(buffer, token) != 0)
            await stream.WriteAsync(new byte[] { marker }, token);
    }
    var serveFirst = Serve(first, 1);
    var serveSecond = Serve(second, 2);
    await using var relay = new TcpSwitchRelay((IPEndPoint)first.LocalEndpoint, tuned:tuned);
    using var a = new TcpClient();
    await a.ConnectAsync(IPAddress.Loopback, relay.Port, token);
    async Task<byte> Exchange(TcpClient client)
    {
        var stream = client.GetStream();
        await stream.WriteAsync(new byte[] { 0 }, token);
        var buffer = new byte[1];
        await stream.ReadExactlyAsync(buffer, token);
        return buffer[0];
    }
    Require(await Exchange(a) == 1);
    Require(relay.ActiveSessions((IPEndPoint)first.LocalEndpoint) == 1);
    relay.Switch((IPEndPoint)second.LocalEndpoint);
    using var b = new TcpClient();
    await b.ConnectAsync(IPAddress.Loopback, relay.Port, token);
    Require(await Exchange(b) == 2);
    Require(await Exchange(a) == 1);
    a.Dispose(); b.Dispose();
    await Task.WhenAll(serveFirst, serveSecond);
}

async Task LongDownloadSwitchTest()
{
    using var first = new TcpListener(IPAddress.Loopback, 0);
    using var second = new TcpListener(IPAddress.Loopback, 0);
    first.Start(); second.Start();
    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
    var token = timeout.Token;
    var payload = Enumerable.Range(0, 2 * 1024 * 1024).Select(i => (byte)(i % 251)).ToArray();
    async Task ServeDownload()
    {
        using var connection = await first.AcceptTcpClientAsync(token);
        var stream = connection.GetStream();
        var signal = new byte[1];
        await stream.ReadExactlyAsync(signal, token);
        for (int offset = 0; offset < payload.Length; offset += 16384)
            await stream.WriteAsync(payload.AsMemory(offset, Math.Min(16384, payload.Length - offset)), token);
    }
    async Task ServeNewConnection()
    {
        using var connection = await second.AcceptTcpClientAsync(token);
        await connection.GetStream().WriteAsync(new byte[] { 0x7f }, token);
    }
    var oldServer = ServeDownload();
    var newServer = ServeNewConnection();
    await using var relay = new TcpSwitchRelay((IPEndPoint)first.LocalEndpoint);
    using var oldClient = new TcpClient();
    await oldClient.ConnectAsync(IPAddress.Loopback, relay.Port, token);
    // The old upstream must have accepted the connection before the switch.
    while (relay.ActiveSessions((IPEndPoint)first.LocalEndpoint) == 0)
        await Task.Delay(10, token);
    relay.Switch((IPEndPoint)second.LocalEndpoint);
    using var newClient = new TcpClient();
    await newClient.ConnectAsync(IPAddress.Loopback, relay.Port, token);
    var marker = new byte[1];
    await newClient.GetStream().ReadExactlyAsync(marker, token);
    Require(marker[0] == 0x7f);
    await oldClient.GetStream().WriteAsync(new byte[] { 1 }, token);
    var downloaded = new byte[payload.Length];
    await oldClient.GetStream().ReadExactlyAsync(downloaded, token);
    Require(downloaded.AsSpan().SequenceEqual(payload));
    oldClient.Dispose(); newClient.Dispose();
    await Task.WhenAll(oldServer, newServer);
}

sealed class ChallengeFixture(bool complete):HttpMessageHandler
{
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,CancellationToken token)
    {
        var result=new HttpResponseMessage(HttpStatusCode.Forbidden){Content=new StringContent("challenge")};
        result.Headers.Add("Cf-Mitigated","challenge");
        if(!complete)result.Content.Headers.ContentLength=1000;
        return Task.FromResult(result);
    }
}
sealed class WebProbeFixture(string body,int status) : HttpMessageHandler
{
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,CancellationToken token) =>
        Task.FromResult(new HttpResponseMessage((System.Net.HttpStatusCode)status){Content=new StringContent(body)});
}

sealed class RedirectHandler : HttpMessageHandler
{
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var response = new HttpResponseMessage();
        if (request.RequestUri!.AbsolutePath == "/start")
        {
            response.StatusCode = System.Net.HttpStatusCode.Redirect;
            response.Headers.Location = new Uri("/end", UriKind.Relative);
        }
        else response.Content = new StringContent(request.RequestUri.AbsolutePath == "/large" ? new string('x', 8_000_001) : "{}");
        return Task.FromResult(response);
    }
}

sealed class MeasurementHandler(int responseBytes = 8192) : HttpMessageHandler
{
    public int Requests;
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        Requests++;
        return Task.FromResult(new HttpResponseMessage(System.Net.HttpStatusCode.OK)
        {
            Content = new ByteArrayContent(new byte[responseBytes])
        });
    }
}

sealed class HeadTimeoutHandler : HttpMessageHandler
{
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token) =>
        request.Method == HttpMethod.Head ? Task.FromException<HttpResponseMessage>(new TaskCanceledException()) :
        Task.FromResult(new HttpResponseMessage(System.Net.HttpStatusCode.OK) { Content = new ByteArrayContent(new byte[2048]) });
}

sealed class UploadSequenceHandler : HttpMessageHandler
{
    public int Requests;
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
    {
        Requests++;
        return Task.FromResult(new HttpResponseMessage(Requests == 1
            ? System.Net.HttpStatusCode.ServiceUnavailable : System.Net.HttpStatusCode.OK));
    }
}

sealed class RecordingUploadHandler : HttpMessageHandler
{
    public readonly List<int> Lengths = new();
    public bool AllZero = true;
    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
    {
        if (request.Method != HttpMethod.Post || request.Content is null) throw new InvalidOperationException();
        var bytes = await request.Content.ReadAsByteArrayAsync(token);
        Lengths.Add(bytes.Length);
        AllZero &= bytes.All(b => b == 0);
        return new(HttpStatusCode.OK);
    }
}

sealed class FallbackProfileProbe(string firstId) : IProfileProbe
{
    public bool Failed { get; set; }
    public Task<LatencySample> LatencyAsync(ImportedServer server, CancellationToken token) =>
        Task.FromResult(new LatencySample(20, 3, 3, 1));
    public Task<ServerMeasurement> FullAsync(ImportedServer server, LatencySample latency, CancellationToken token)
    {
        bool first = server.Id == firstId;
        return Task.FromResult(new ServerMeasurement(server.Id, DateTimeOffset.UtcNow, !Failed || !first,
            20, first ? 1 : 0.1, first ? 100 : 1, 1, 0, Complete: !Failed));
    }
}

sealed class BudgetProfileProbe : IProfileProbe, IBudgetedProfileProbe
{
    public long MaximumFullPayloadBytes => 100;
    public int FullCount;
    public Task<LatencySample> LatencyAsync(ImportedServer server, CancellationToken token) =>
        Task.FromResult(new LatencySample(10, 3, 3, 1));
    public Task<ServerMeasurement> FullAsync(ImportedServer server, LatencySample latency, CancellationToken token)
    {
        Interlocked.Increment(ref FullCount);
        return Task.FromResult(new ServerMeasurement(server.Id, DateTimeOffset.UtcNow, true, 10, 1, 10, 1, 0));
    }
}
sealed class AdaptiveProbe(string fast,bool challenger=false) : ISustainedProfileProbe
{
    public readonly TaskCompletionSource Release=new(TaskCreationOptions.RunContinuationsAsynchronously);
    public long MaximumSpeedPayloadBytes=>100;
    public int SpeedCalls;
    public async Task<LatencySample> LatencyAsync(ImportedServer server,CancellationToken token)
    {
        if(server.Id!=fast)await Release.Task.WaitAsync(token);
        return new(server.Id==fast?120:challenger?115:260,3,3,1);
    }
    public Task<ServerMeasurement> FullAsync(ImportedServer server,LatencySample latency,CancellationToken token)=>
        Task.FromResult(new ServerMeasurement(server.Id,DateTimeOffset.UtcNow,true,latency.MedianMs!.Value,1,0,1,0,UdpReachable:true));
    public Task<ServerMeasurement> SpeedAsync(ImportedServer server,ServerMeasurement m,CancellationToken token)
    {
        SpeedCalls++;
        return Task.FromResult(m with {SpeedMeasured=true,Mbps=100,DownloadMbps=100,UploadMbps=100});
    }
}
sealed class SurvivorSpeedProbe(string[] ids) : ISustainedProfileProbe
{
    public long MaximumSpeedPayloadBytes => 100;
    public readonly List<string> SpeedIds = [];
    public Task<LatencySample> LatencyAsync(ImportedServer server, CancellationToken token) =>
        Task.FromResult(new LatencySample(server.Id == ids[2] ? 500 : 10, 3, 3, 1));
    public Task<ServerMeasurement> FullAsync(ImportedServer server, LatencySample latency, CancellationToken token) =>
        Task.FromResult(new ServerMeasurement(server.Id, DateTimeOffset.UtcNow, true, latency.MedianMs!.Value,
            1, 0, 1, 0, Complete: server.Id != ids[1]));
    public Task<ServerMeasurement> SpeedAsync(ImportedServer server, ServerMeasurement measurement, CancellationToken token)
    {
        SpeedIds.Add(server.Id);
        return Task.FromResult(measurement with { SpeedMeasured = true, Mbps = 750, DownloadMbps = 800, UploadMbps = 700 });
    }
}
sealed class QualityOrderProbe(string[] ids) : ISustainedProfileProbe
{
    public long MaximumSpeedPayloadBytes => 100;
    public readonly List<string> FullIds = [], SpeedIds = [];
    public string? FailTlsId { get; init; }
    public Task<LatencySample> LatencyAsync(ImportedServer server, CancellationToken token) =>
        Task.FromResult(new LatencySample(server.Id == ids[0] ? 80 : server.Id == ids[1] ? 81 :
            ids.Length > 2 && server.Id == ids[2] ? 20 : 10, 5, 5, 2, 15, 3, server.Id == FailTlsId ? 0 : 3));
    public Task<ServerMeasurement> FullAsync(ImportedServer server, LatencySample latency, CancellationToken token)
    {
        FullIds.Add(server.Id);
        return Task.FromResult(new ServerMeasurement(server.Id, DateTimeOffset.UtcNow, true,
            latency.MedianMs!.Value, 1, 0, ids.Length > 3 && server.Id == ids[3] ? 0 : 1, 0,
            UdpReachable: true, TlsAttempts: 3, TlsSuccesses: 3));
    }
    public Task<ServerMeasurement> SpeedAsync(ImportedServer server, ServerMeasurement measurement, CancellationToken token)
    {
        SpeedIds.Add(server.Id);
        return Task.FromResult(measurement with { SpeedMeasured = true, Mbps = 100 });
    }
}
sealed class RotationSpeedProbe : ISustainedProfileProbe
{
    public long MaximumSpeedPayloadBytes => 100;
    public readonly List<string> SpeedIds = [];
    public Task<LatencySample> LatencyAsync(ImportedServer server, CancellationToken token) =>
        Task.FromResult(new LatencySample(10, 3, 3, 1));
    public Task<ServerMeasurement> FullAsync(ImportedServer server, LatencySample latency, CancellationToken token) =>
        Task.FromResult(new ServerMeasurement(server.Id, DateTimeOffset.UtcNow, true, 10, 1, 0, 1, 0));
    public Task<ServerMeasurement> SpeedAsync(ImportedServer server, ServerMeasurement measurement, CancellationToken token)
    {
        SpeedIds.Add(server.Id);
        return Task.FromResult(measurement with { SpeedMeasured = true, Mbps = 100, DownloadMbps = 100, UploadMbps = 100 });
    }
}
sealed class EngineThresholdProbe(bool good) : IProfileProbe
{
    public Task<LatencySample> LatencyAsync(ImportedServer server, CancellationToken token) =>
        Task.FromResult(new LatencySample(10, 5, 5));
    public Task<ServerMeasurement> FullAsync(ImportedServer server, LatencySample latency, CancellationToken token) =>
        Task.FromResult(new ServerMeasurement(server.Id, DateTimeOffset.UtcNow, true, 10,
            good ? 1 : 0.1, good ? 100 : 0, good ? 1 : 0.1, good ? 0 : 0.9));
}
sealed class PartialSecondarySpeedProbe(string completeId) : ISustainedProfileProbe
{
    public long MaximumSpeedPayloadBytes => 100;
    public Task<LatencySample> LatencyAsync(ImportedServer server, CancellationToken token) =>
        Task.FromResult(new LatencySample(10, 3, 3, 1));
    public Task<ServerMeasurement> FullAsync(ImportedServer server, LatencySample latency, CancellationToken token) =>
        Task.FromResult(new ServerMeasurement(server.Id, DateTimeOffset.UtcNow, true, 10, 1, 0, 1, 0));
    public Task<ServerMeasurement> SpeedAsync(ImportedServer server, ServerMeasurement measurement, CancellationToken token) =>
        Task.FromResult(measurement with { SpeedMeasured = true,
            DownloadMbps = server.Id == completeId ? 200 : 100, UploadMbps = server.Id == completeId ? 200 : 200,
            Mbps = server.Id == completeId ? 200 : 150,
            DownloadDirectionsMbps = [100, server.Id == completeId ? 300 : null],
            UploadDirectionsMbps = [200, 200] });
}

sealed class SlowProfileProbe : IProfileProbe
{
    public async Task<LatencySample> LatencyAsync(ImportedServer server, CancellationToken token)
    {
        await Task.Delay(Timeout.InfiniteTimeSpan, token);
        return new(null, 0, 0);
    }
    public Task<ServerMeasurement> FullAsync(ImportedServer server, LatencySample latency, CancellationToken token) =>
        throw new InvalidOperationException();
}

sealed class BlockingScanProbe(string id) : IProfileProbe
{
    private readonly FakeProfileProbe inner = new([id]);
    public volatile bool Block;
    public TaskCompletionSource Started { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    public async Task<LatencySample> LatencyAsync(ImportedServer server, CancellationToken token)
    {
        if (Block)
        {
            Started.TrySetResult();
            await Task.Delay(Timeout.InfiniteTimeSpan, token);
        }
        return await inner.LatencyAsync(server, token);
    }
    public Task<ServerMeasurement> FullAsync(ImportedServer server, LatencySample latency, CancellationToken token) =>
        inner.FullAsync(server, latency, token);
}

sealed class FakeProfileProbe(string[] ids) : IProfileProbe
{
    public readonly System.Collections.Concurrent.ConcurrentBag<string> LatencyIds = new();
    public readonly System.Collections.Concurrent.ConcurrentBag<string> FullIds = new();
    public bool FullStartedAfterAllLatency = true;
    public Task<LatencySample> LatencyAsync(ImportedServer server, CancellationToken token)
    {
        LatencyIds.Add(server.Id);
        return Task.FromResult(new LatencySample(40 + Array.IndexOf(ids, server.Id), 1, 1, 0));
    }
    public Task<ServerMeasurement> FullAsync(ImportedServer server, LatencySample latency, CancellationToken token)
    {
        if (LatencyIds.Count != ids.Length) FullStartedAfterAllLatency = false;
        FullIds.Add(server.Id);
        return Task.FromResult(new ServerMeasurement(server.Id, DateTimeOffset.UtcNow, true,
            latency.MedianMs ?? 0, 1, 0, 1, 0));
    }
}

sealed class InlineScanProgress : IProgress<ScanProgress>
{
    public readonly System.Collections.Concurrent.ConcurrentBag<ScanProgress> Reports = new();
    public void Report(ScanProgress value) => Reports.Add(value);
}

sealed class InlineScanUpdates : IProgress<ScanUpdate>
{
    public readonly List<ScanUpdate> Items = [];
    public void Report(ScanUpdate value) => Items.Add(value);
}

sealed class ThresholdProfileProbe(string firstId) : IProfileProbe
{
    public bool Degraded { get; set; }
    public Task<LatencySample> LatencyAsync(ImportedServer server, CancellationToken token) =>
        Task.FromResult(new LatencySample(server.Id == firstId ? (Degraded ? 81 : 10) : 79, 3, 3, 0));
    public Task<ServerMeasurement> FullAsync(ImportedServer server, LatencySample latency, CancellationToken token) =>
        Task.FromResult(new ServerMeasurement(server.Id, DateTimeOffset.UtcNow, true, latency.MedianMs!.Value,
            server.Id == firstId ? 1 : 0.2, server.Id == firstId ? 100 : 0, 1, 0));
}

sealed class SubscriptionFixtureHandler(string json) : HttpMessageHandler
{
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token) =>
        Task.FromResult(new HttpResponseMessage(System.Net.HttpStatusCode.OK) { Content = new StringContent(json) });
}

sealed class SubscriptionMapHandler(Dictionary<string, string> payloads) : HttpMessageHandler
{
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token) =>
        Task.FromResult(payloads.TryGetValue(request.RequestUri!.Host, out var payload)
            ? new HttpResponseMessage(System.Net.HttpStatusCode.OK) { Content = new StringContent(payload) }
            : new HttpResponseMessage(System.Net.HttpStatusCode.ServiceUnavailable));
}

sealed class FailureHandler : HttpMessageHandler
{
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token) =>
        Task.FromResult(new HttpResponseMessage(System.Net.HttpStatusCode.ServiceUnavailable));
}
sealed class FailingFullProbe : IProfileProbe
{
    public Task<LatencySample> LatencyAsync(ImportedServer server, CancellationToken token) =>
        Task.FromResult(new LatencySample(25, 3, 3, 2));
    public Task<ServerMeasurement> FullAsync(ImportedServer server, LatencySample latency, CancellationToken token) =>
        Task.FromException<ServerMeasurement>(new IOException("Full probe failed."));
}
sealed class StatusHandler(System.Net.HttpStatusCode status) : HttpMessageHandler
{
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token) =>
        Task.FromResult(new HttpResponseMessage(status));
}
sealed class ProbeFailureHandler(HttpRequestError error) : HttpMessageHandler
{
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token) =>
        Task.FromException<HttpResponseMessage>(new HttpRequestException(error, "Probe failed."));
}
sealed class MemoryRecoveryGuard : IRouteRecoveryGuard
{
    private readonly TaskCompletionSource exited = new(TaskCreationOptions.RunContinuationsAsynchronously);
    public Task Exited => exited.Task;
    public bool? Disarmed { get; private set; }
    public void Crash() => exited.TrySetResult();
    public Task ReleaseAsync(bool disarm)
    {
        Disarmed = disarm;
        if (disarm) exited.TrySetResult();
        return Task.CompletedTask;
    }
}
sealed class MemoryRouteStorage : IRouteTransactionStorage
{
    private RouteRecoveryJournal? journal;
    public void Create(RouteRecoveryJournal value)
    {
        if (journal is not null) throw new IOException("Journal exists.");
        journal = value;
    }
    public void Save(RouteRecoveryJournal value) => journal = value;
    public RouteRecoveryJournal Load() => journal ?? throw new IOException("No journal.");
}
sealed class ClientRouteTestBackend(Guid owned, Guid outbound) : IRouteStateBackend
{
    private readonly MemoryRouteBackend inner = new(owned.ToString(), "0.0.0.0");
    public Action? BeforeChange { get; init; }
    public int Count => inner.Metrics.Count;
    public async Task<NetworkStateSnapshot> CaptureAsync(CancellationToken token)
    {
        var state = await inner.CaptureAsync(token);
        return state with
        {
            Routes = [.. state.Routes, new("0.0.0.0/0", "192.0.2.1", 5, 10)],
            Interfaces = [.. state.Interfaces, new(5, outbound.ToString(), "Outbound", "IPv4", 10,
                "Disabled", "Disabled", "Disabled", "Enabled", "")]
        };
    }
    public Task<bool> TryChangeAsync(RouteChange change, int? expected, int? desired, CancellationToken token)
    {
        BeforeChange?.Invoke();
        return inner.TryChangeAsync(change, expected, desired, token);
    }
}
sealed class MemoryRouteBackend(string adapter, string nextHop = "192.0.2.1") : IRouteStateBackend
{
    public readonly Dictionary<string, int> Metrics = new();
    public string? FailPrefix { get; init; }
    public bool ChangeOnFailure { get; init; }
    public Task<NetworkStateSnapshot> CaptureAsync(CancellationToken token) => Task.FromResult(
        new NetworkStateSnapshot(Metrics.Select(p => new NetworkRouteState(p.Key, nextHop, 4, p.Value)).ToArray(),
            [new(4, adapter, "Test", "IPv4", 10, "Disabled", "Disabled", "Disabled", "Enabled", "")]));
    public Task<bool> TryChangeAsync(RouteChange change, int? expected, int? desired, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (change.AdapterId != adapter || (Metrics.TryGetValue(change.Prefix, out var value) ? value : (int?)null) != expected)
            return Task.FromResult(false);
        if (change.Prefix == FailPrefix && desired == change.AppliedMetric)
        {
            if (ChangeOnFailure) Metrics["203.0.113.0/24"] = 99;
            return Task.FromResult(false);
        }
        if (desired is { } metric) Metrics[change.Prefix] = metric;
        else Metrics.Remove(change.Prefix);
        return Task.FromResult(true);
    }
}
sealed class TestProxySettingsStore(UserProxySettings initial) : IUserProxySettingsStore
{
    private UserProxySettings settings = initial;
    public UserProxySettings Read() => settings;
    public void Write(UserProxySettings value) => settings = value;
}
sealed class RefusedSpeedSite : HttpMessageHandler
{
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
    {
        if (request.RequestUri!.Host == "ams.speedtest.clouvider.net" && request.RequestUri.Query == "?ckSize=1")
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(new byte[1048576]) });
        return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Forbidden));
    }
}
sealed class SustainedTestHandler(bool truncate = false, bool failSecond = false) : HttpMessageHandler
{
    private int calls;
    public int UploadBytes { get; private set; }
    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
    {
        int count = int.Parse(request.RequestUri!.Query.Split('=')[1]);
        if (failSecond && ++calls == 2) throw new HttpRequestException();
        if (request.Method == HttpMethod.Post)
            UploadBytes += (await request.Content!.ReadAsByteArrayAsync(token)).Length;
        return new(HttpStatusCode.OK)
        {
            Content = new ByteArrayContent(new byte[request.Method == HttpMethod.Post ? 0 : count - (truncate ? 1 : 0)])
        };
    }
}
sealed class SlowFirstSpeedHandler(bool delayEveryRequest = false) : HttpMessageHandler
{
    private int requests;
    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
    {
        if (delayEveryRequest) await Task.Delay(550, token);
        else if (Interlocked.Increment(ref requests) == 1) await Task.Delay(TimeSpan.FromMilliseconds(2100), token);
        int count = int.Parse(request.RequestUri!.Query.Split('=')[1]);
        return new(HttpStatusCode.OK) { Content = new ByteArrayContent(new byte[count]) };
    }
}
sealed class EntropyUploadHandler : HttpMessageHandler
{
    public int NonzeroBytes { get; private set; }
    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
    {
        var data = await request.Content!.ReadAsByteArrayAsync(token);
        NonzeroBytes += data.Count(b => b != 0);
        return new(HttpStatusCode.OK) { Content = new ByteArrayContent([]) };
    }
}
sealed class LoadedProbeHandler : HttpMessageHandler
{
    private int heads;
    private readonly TaskCompletionSource ready = new(TaskCreationOptions.RunContinuationsAsynchronously);
    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
    {
        if (request.Method == HttpMethod.Head)
        {
            if (Interlocked.Increment(ref heads) >= 4) ready.TrySetResult();
            return new(HttpStatusCode.OK) { Content = new ByteArrayContent([]) };
        }
        await ready.Task.WaitAsync(token);
        if (request.Content is not null) await request.Content.CopyToAsync(Stream.Null, token);
        return new(HttpStatusCode.OK) { Content = new ByteArrayContent(new byte[65536]) };
    }
}
sealed class WarmupProbeHandler : HttpMessageHandler
{
    public int Requests { get; private set; }
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
    {
        Requests++;
        return Task.FromResult(new HttpResponseMessage(Requests == 1 ? HttpStatusCode.ServiceUnavailable : HttpStatusCode.OK));
    }
}
sealed class SerialLatencyProbe : IProfileProbe
{
    private int active;
    public int Peak, Calls;
    public async Task<LatencySample> LatencyAsync(ImportedServer server, CancellationToken token)
    {
        int current = Interlocked.Increment(ref active);
        lock (this) { Peak = Math.Max(Peak, current); Calls++; }
        try { await Task.Delay(30, token); return new(20, 5, 5); }
        finally { Interlocked.Decrement(ref active); }
    }
    public Task<ServerMeasurement> FullAsync(ImportedServer server, LatencySample latency, CancellationToken token) =>
        Task.FromResult(new ServerMeasurement(server.Id, DateTimeOffset.UtcNow, true, 20, 1, 10, 1, 0));
}

sealed class CountingDirect : IDirectBaselineProbe
{
    internal int Calls;
    public Task<DirectNetworkBaseline> MeasureAsync(CancellationToken token)
    {
        Calls++;
        return Task.FromResult(new DirectNetworkBaseline(DateTimeOffset.UtcNow,40,null,100,100));
    }
}
sealed class RegionHandler(int failures=0) : HttpMessageHandler
{
    public readonly HashSet<string> Down=new(),Up=new();
    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,CancellationToken token)
    {
        bool upload=request.Method==HttpMethod.Post;
        (upload?Up:Down).Add(request.RequestUri!.Host);
        if(failures>0 && (upload || Up.Count>0)){failures--;return new(HttpStatusCode.ServiceUnavailable);}
        if(upload)await request.Content!.CopyToAsync(Stream.Null,token);
        return new(HttpStatusCode.OK){Content=new ByteArrayContent(new byte[upload?0:1048576])};
    }
}
sealed class FixedBaselineProbe(DirectNetworkBaseline baseline) : IDirectBaselineProbe
{
    public Task<DirectNetworkBaseline> MeasureAsync(CancellationToken token) => Task.FromResult(baseline);
}

sealed class ReferenceStageProbe(string[] ids) : ISustainedProfileProbe
{
    public long MaximumSpeedPayloadBytes => 100;
    public readonly List<string> FullIds = [], SpeedIds = [];
    public Task<LatencySample> LatencyAsync(ImportedServer server, CancellationToken token) =>
        Task.FromResult(new LatencySample(server.Id == ids[0] ? 110 : server.Id == ids[1] ? 136 : 120, 5, 5, 10));
    public Task<ServerMeasurement> FullAsync(ImportedServer server, LatencySample latency, CancellationToken token)
    {
        FullIds.Add(server.Id);
        return Task.FromResult(new ServerMeasurement(server.Id, DateTimeOffset.UtcNow, true,
            latency.MedianMs!.Value, 1, 0, 1, 0));
    }
    public Task<ServerMeasurement> SpeedAsync(ImportedServer server, ServerMeasurement measurement, CancellationToken token)
    {
        SpeedIds.Add(server.Id);
        return Task.FromResult(measurement with { SpeedMeasured = true, DownloadMbps = server.Id == ids[2] ? 34 : 90,
            UploadMbps = 40, Mbps = 65 });
    }
}

sealed class SiteCheckHandler : HttpMessageHandler
{
    internal readonly System.Collections.Concurrent.ConcurrentDictionary<Uri,int> Attempts = new();
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,CancellationToken token)
    {
        var address = request.RequestUri!;
        int attempt = Attempts.AddOrUpdate(address,1,(_,n)=>n+1);
        return Task.FromResult(new HttpResponseMessage(address == DirectBaselineProbe.MoscowTarget ||
            address == DirectBaselineProbe.LocalTarget && attempt == 1 ? HttpStatusCode.Forbidden : HttpStatusCode.OK));
    }
}

sealed class DeadlineSpeedProbe : ISustainedProfileProbe
{
    private int calls;
    public long MaximumSpeedPayloadBytes => 100;
    public Task<LatencySample> LatencyAsync(ImportedServer server, CancellationToken token) =>
        Task.FromResult(new LatencySample(40,5,5,1));
    public Task<ServerMeasurement> FullAsync(ImportedServer server, LatencySample latency, CancellationToken token) =>
        Task.FromResult(new ServerMeasurement(server.Id, DateTimeOffset.UtcNow, true, 40, 1, 0, 1, 0));
    public async Task<ServerMeasurement> SpeedAsync(ImportedServer server, ServerMeasurement measurement, CancellationToken token)
    {
        if (++calls > 1) await Task.Delay(TimeSpan.FromSeconds(4), token);
        return measurement with { SpeedMeasured = true, Complete = true, DownloadMbps = 10, UploadMbps = 10, Mbps = 10 };
    }
}

sealed class ConfirmSpeedProbe(double first, double second) : ISustainedProfileProbe
{
    public int Calls;
    public long MaximumSpeedPayloadBytes => 100;
    public Task<LatencySample> LatencyAsync(ImportedServer server, CancellationToken token) =>
        Task.FromResult(new LatencySample(40, 5, 5, 1));
    public Task<ServerMeasurement> FullAsync(ImportedServer server, LatencySample latency, CancellationToken token) =>
        Task.FromResult(new ServerMeasurement(server.Id, DateTimeOffset.UtcNow, true, 40, 1, 0, 1, 0));
    public Task<ServerMeasurement> SpeedAsync(ImportedServer server, ServerMeasurement measurement, CancellationToken token) =>
        Task.FromResult(measurement with { SpeedMeasured = true, Complete = true,
            DownloadMbps = ++Calls == 1 ? first : second, UploadMbps = 100, Mbps = 50 });
}

sealed class StreamingTestProbe : IStreamingLatencyProfileProbe, IStreamingSpeedProfileProbe
{
    public long MaximumSpeedPayloadBytes => 100;
    public Task<LatencySample> LatencyAsync(ImportedServer server, CancellationToken token) =>
        Task.FromResult(new LatencySample(40, 5, 5));
    public Task<LatencySample> LatencyAsync(ImportedServer server, DirectNetworkBaseline? baseline, double max,
        Action<LatencySample> publish, CancellationToken token)
    {
        publish(new(42, 1, 1));
        return LatencyAsync(server, token);
    }
    public Task<ServerMeasurement> FullAsync(ImportedServer server, LatencySample latency, CancellationToken token) =>
        Task.FromResult(new ServerMeasurement(server.Id, DateTimeOffset.UtcNow, true, 40, 1, 0, 1, 0));
    public Task<ServerMeasurement> SpeedAsync(ImportedServer server, ServerMeasurement measurement, CancellationToken token) =>
        Task.FromResult(measurement with { SpeedMeasured = true, Complete = true, DownloadMbps = 20, UploadMbps = 10 });
    public Task<ServerMeasurement> SpeedAsync(ImportedServer server, ServerMeasurement measurement,
        DirectNetworkBaseline? baseline, Action<ServerMeasurement> publish, CancellationToken token)
    {
        publish(measurement with { SpeedMeasured = false, Complete = false, DownloadMbps = 12 });
        return SpeedAsync(server, measurement, token);
    }
}

sealed class SlowLiveSpeedHandler : HttpMessageHandler
{
    private sealed class SlowStream() : MemoryStream(new byte[65536])
    {
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken token = default)
        {
            await Task.Delay(350, token);
            return await base.ReadAsync(buffer, token);
        }
    }
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token) =>
        Task.FromResult(new HttpResponseMessage(System.Net.HttpStatusCode.OK) { Content = new StreamContent(new SlowStream()) });
}

sealed class GroupFixture : HttpMessageHandler
{
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage req,CancellationToken token)
    {
        bool one=req.RequestUri!.AbsolutePath=="/one";
        string Link(int n)=>$"vless://11111111-2222-4333-8444-555555555555@host{n}.example:443?security=tls";
        var response=new HttpResponseMessage(HttpStatusCode.OK){Content=new StringContent(Link(1)+"\n"+Link(one?2:3))};
        response.Headers.TryAddWithoutValidation("profile-title",one ? "base64:"+Convert.ToBase64String(Encoding.UTF8.GetBytes("Первая")) : "Second");
        return Task.FromResult(response);
    }
}


sealed class RollingLatencyProbe(string slow,string third) : IProfileProbe
{
    public readonly TaskCompletionSource Release=new(TaskCreationOptions.RunContinuationsAsynchronously);
    public readonly TaskCompletionSource ThirdStarted=new(TaskCreationOptions.RunContinuationsAsynchronously);
    int active;
    public int Peak,Calls;
    public async Task<LatencySample> LatencyAsync(ImportedServer server,CancellationToken token)
    {
        int current=Interlocked.Increment(ref active);
        lock(this){Peak=Math.Max(Peak,current);Calls++;}
        try
        {
            if(server.Id==third)ThirdStarted.TrySetResult();
            if(server.Id==slow)await Release.Task.WaitAsync(token);
            else await Task.Delay(20,token);
            return new(20,5,5);
        }
        finally{Interlocked.Decrement(ref active);}
    }
    public Task<ServerMeasurement> FullAsync(ImportedServer server,LatencySample latency,CancellationToken token)=>
        Task.FromResult(new ServerMeasurement(server.Id,DateTimeOffset.UtcNow,true,20,1,10,1,0));
}

sealed class InterruptedBlockHandler : HttpMessageHandler
{
    private sealed class InterruptedStream : Stream
    {
        private bool sent;
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken token = default)
        {
            if (!sent) { sent = true; int count = Math.Min(65536, buffer.Length); buffer.Span[..count].Clear(); return count; }
            await Task.Delay(Timeout.Infinite, token);
            return 0;
        }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override void Flush() => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token) =>
        Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StreamContent(new InterruptedStream()) });
}

sealed class CacheStageProbe : ISustainedProfileProbe
{
    public int Pings,Fulls,Speeds;
    public long MaximumSpeedPayloadBytes=>100;
    public Task<LatencySample> LatencyAsync(ImportedServer s,CancellationToken t)
    { Pings++; return Task.FromResult(new LatencySample(40,5,5,1)); }
    public Task<ServerMeasurement> FullAsync(ImportedServer s,LatencySample l,CancellationToken t)
    { Fulls++; return Task.FromResult(new ServerMeasurement(s.Id,DateTimeOffset.UtcNow,true,40,1,0,1,0)); }
    public Task<ServerMeasurement> SpeedAsync(ImportedServer s,ServerMeasurement m,CancellationToken t)
    { Speeds++; return Task.FromResult(m with {Complete=true,SpeedMeasured=true,DownloadMbps=20,UploadMbps=10}); }
}
sealed class RejectedStageProbe : IProfileProbe
{
    public int Pings;
    public Task<LatencySample> LatencyAsync(ImportedServer server,CancellationToken token)
    { Pings++; return Task.FromResult(new LatencySample(null,5,0,Failure:"unreachable")); }
    public Task<ServerMeasurement> FullAsync(ImportedServer server,LatencySample latency,CancellationToken token)
        => throw new InvalidOperationException("Unexpected full probe");
}
