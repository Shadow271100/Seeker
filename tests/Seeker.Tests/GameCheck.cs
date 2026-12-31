using Seeker.Core;
using System.Net;
using System.Net.Sockets;
using System.Diagnostics;
using System.Text.Json.Nodes;

internal static class GameCheck
{
    static int Port(){using var l=new TcpListener(IPAddress.Loopback,0);l.Start();return ((IPEndPoint)l.LocalEndpoint).Port;}
    sealed class LocalFactory(params int[] ports):IConnectionCoreFactory
    {
        public readonly List<FakeCore> Cores=[];
        public Task<IConnectionCore> StartAsync(ImportedServer server,CancellationToken token)
        {
            var core=new FakeCore(ports[Cores.Count]);
            Cores.Add(core);
            return Task.FromResult<IConnectionCore>(core);
        }
    }

    static (TcpListener,UdpClient) BindPair()
    {
        for(int i=0;;i++)
        {
            var listener=new TcpListener(IPAddress.Loopback,Random.Shared.Next(20000,48000));
            try { listener.Start();return (listener,new UdpClient((IPEndPoint)listener.LocalEndpoint)); }
            catch(SocketException e) when(i<15 && e.SocketErrorCode is SocketError.AccessDenied or SocketError.AddressAlreadyInUse)
            { listener.Dispose(); }
            catch { listener.Dispose(); throw; }
        }
    }
    static async Task SwitchCheck(EngineDefinition x)
    {
        using var limit=new CancellationTokenSource(15000);
        var ct=limit.Token;
        var pair=BindPair();
        using var first=pair.Item1;
        using var a=pair.Item2;
        pair=BindPair();
        using var second=pair.Item1;
        using var b=pair.Item2;
        var children=new List<Process>();
        async Task<int> Start(JsonObject outbound)
        {
            int port=Port();
            var cfg=JsonNode.Parse("""{"inbounds":[{"protocol":"socks","listen":"127.0.0.1","settings":{"udp":true}}],"outbounds":[]}""")!;
            cfg["inbounds"]![0]!["port"]=port;
            cfg["outbounds"]!.AsArray().Add(outbound);
            var p=Process.Start(new ProcessStartInfo(x.Executable,"run -format json -config stdin:")
                {UseShellExecute=false,CreateNoWindow=true,RedirectStandardInput=true})!;
            children.Add(p);
            await p.StandardInput.WriteAsync(cfg.ToJsonString());p.StandardInput.Close();
            for(;;)
            {
                ct.ThrowIfCancellationRequested();
                if(p.HasExited)throw new IOException("switch fixture exited");
                try{using var c=new TcpClient();await c.ConnectAsync(IPAddress.Loopback,port,ct);return port;}
                catch(SocketException){await Task.Delay(50,ct);}
            }
        }
        try
        {
            Task<int> Backend(TcpListener target)=>Start(new JsonObject{["protocol"]="freedom",
                ["settings"]=new JsonObject{["redirect"]=target.LocalEndpoint.ToString()}});
            int old=await Backend(first),next=await Backend(second);
            var factory=new LocalFactory(old,next);
            ImportedServer Profile(int port)=>XraySubscriptionImporter.FromLink($"vless://{Guid.NewGuid()}@example.com:{port}?security=tls");
            await using var supervisor=await ConnectionSupervisor.StartAsync(factory,Profile(old),(_,_)=>Task.FromResult(true),ct);
            await using var gateway=new TunSwitch(supervisor.Port);
            int front=await Start(SystemTunSession.LocalProxy(gateway.Port));
            var endpoint=new IPEndPoint(IPAddress.Loopback,front);
            var dest=new IPEndPoint(IPAddress.Loopback,Port());
            async Task<TcpClient> Connect()
            {
                var c=new TcpClient();await c.ConnectAsync(endpoint,ct);
                var stream=c.GetStream();
                await stream.WriteAsync(new byte[]{5,1,0},ct);await stream.ReadExactlyAsync(new byte[2],ct);
                var frame=SocksUdpSession.Encode(dest,[1]);frame[0]=5;frame[1]=1;
                await stream.WriteAsync(frame,ct);await stream.ReadExactlyAsync(new byte[10],ct);
                return c;
            }
            async Task Datagram(SocksUdpSession session,UdpClient receiver,byte n)
            {
                await session.SendFrame(SocksUdpSession.Encode(dest,[n]),ct);
                var packet=await receiver.ReceiveAsync(ct);
                if(!packet.Buffer.SequenceEqual(new byte[]{n}))throw new IOException("Wrong UDP route");
                await receiver.SendAsync(packet.Buffer,packet.RemoteEndPoint,ct);
                if(!SocksUdpSession.Decode((await session.ReceiveFrame(ct)).Buffer).SequenceEqual(packet.Buffer))
                    throw new IOException("Lost UDP reply");
            }
            using var tcp=await Connect();
            using var peer=await first.AcceptTcpClientAsync(ct);
            using var udp=await SocksUdpSession.OpenAsync(endpoint,ct);
            await Datagram(udp,a,11);
            if(!gateway.Traffic.HasReplies)throw new IOException("Missing UDP traffic");
            var replacement=Profile(next);
            if(await supervisor.RecoverAsync([replacement],ct)!=replacement)
                throw new IOException("Ranked recovery failed");
            gateway.Switch(supervisor.Port);
            if(!factory.Cores[0].Disposed)throw new IOException("Previous core retained");
            async Task Closed(TcpClient socket)
            {
                try
                {
                    var initial=new byte[1];
                    await socket.GetStream().ReadExactlyAsync(initial,ct);
                    if(initial[0]!=1)throw new InvalidOperationException("Unexpected first byte");
                    if(await socket.GetStream().ReadAsync(new byte[1],ct)==0)return;
                }
                catch(IOException){return;}
                throw new IOException("Old stream still active");
            }
            await Closed(peer);
            using var fresh=await Connect();
            using var peer2=await second.AcceptTcpClientAsync(ct);
            using var udp2=await SocksUdpSession.OpenAsync(endpoint,ct);
            await Datagram(udp2,b,22);
            await Datagram(udp,b,33);
            await using var manual=new TcpSwitchRelay(new IPEndPoint(IPAddress.Loopback,old));
            gateway.Switch(manual.Port);
            await Closed(peer2);
            using var udp3=await SocksUdpSession.OpenAsync(endpoint,ct);
            await Datagram(udp3,a,55);
            await Datagram(udp2,a,66);
            await Datagram(udp,a,77);
            gateway.Switch(manual.Port);
            if(gateway.Traffic.HasReplies)throw new IOException("Stale traffic");
            using var final=await Connect();
            using var peer3=await first.AcceptTcpClientAsync(ct);
            await peer3.GetStream().WriteAsync(new byte[]{73},ct);
            var data=new byte[1];await final.GetStream().ReadExactlyAsync(data,ct);
            if(!gateway.Traffic.HasReplies)throw new IOException("Missing TCP traffic");
            if(data[0]!=73)throw new IOException("New TCP route failed");
            Console.WriteLine("SWITCH OK "+Path.GetFileName(x.Executable));
        }
        finally
        {
            foreach(var p in children){if(!p.HasExited)p.Kill();await p.WaitForExitAsync();p.Dispose();}
        }
    }

    internal static async Task Run()
    {
        foreach(var x in EngineVersions.Installed(Path.GetFullPath("vendor")).Where(d=>d.Kind==EngineKind.Xray).SelectMany(EngineVersions.Options))
        foreach(bool via in new[]{false,true})
        {
            if(!via){await SwitchCheck(x);await SniffCheck.Run(x.Executable,Port());}
            using var timeout=new CancellationTokenSource(22000);
            var ct=timeout.Token;
            var input=Port();var health=Port();
            var pair=BindPair();
            using var server=pair.Item1;
            using var sharedUdp=pair.Item2;
            using var otherUdp=new UdpClient(new IPEndPoint(IPAddress.Loopback,0));
            var a=via?sharedUdp:otherUdp;
            var b=via?otherUdp:sharedUdp;
            var dest=(IPEndPoint)a.Client.LocalEndPoint!;
            var redirect=(IPEndPoint)b.Client.LocalEndPoint!;
            var settings=new SystemTunSettings("Ethernet",Guid.NewGuid(),["app.exe"],DefaultDirect:!via);
            var cfg=SystemTunSession.BuildConfig(settings,Guid.NewGuid(),
                JsonNode.Parse("""{"protocol":"freedom","tag":"proxy","settings":{}}""")!.AsObject(),health);
            cfg["routing"]=SystemTunSession.PrepareRoutes(settings,[],[]);
            await using var relay=new ApplicationRelay(via,health,0);
            relay.Book=new LearnedRoutes(Guid.Empty);
            relay.Configure(cfg);
            var api=new LiveRouting(x.Executable,x.Sha256,Port());
            api.Configure(cfg);
            if(!await XrayTunCandidate.ValidateAsync(x.Executable,x.Sha256,cfg,ct))throw new IOException("config");
            cfg["inbounds"]![0]=JsonNode.Parse("""{"protocol":"socks","tag":"tun","listen":"127.0.0.1","settings":{"udp":true}}""");
            cfg["inbounds"]![0]!["port"]=input;
            foreach(var o in cfg["outbounds"]!.AsArray())o!.AsObject().Remove("streamSettings");
            cfg["outbounds"]![0]!["settings"]!["redirect"]=redirect.ToString();
            cfg["outbounds"]!.AsArray().Add(JsonNode.Parse("""{"protocol":"blackhole","tag":"web-test-stop"}"""));
            using var p=Process.Start(new ProcessStartInfo(x.Executable,"run -format json -config stdin:"){UseShellExecute=false,CreateNoWindow=true,RedirectStandardInput=true})!;
            try
            {
                relay.Start(p.Id);
                await p.StandardInput.WriteAsync(cfg.ToJsonString());p.StandardInput.Close();
                await Task.Delay(500,ct);
                var sample=new LearnedRoutes(Guid.Empty);
                sample.Remember("portal.example",0,false,true,null);
                string[] resources=["images.example","late.stream.example","files.example"];
                foreach(long start in new long[]{0,80000})
                {
                    sample.ObserveConnection(@"C:\Apps\chrome.exe",21,new("portal.example",443,false),start);
                    for(int i=0;i<resources.Length;i++)
                        sample.ObserveConnection(@"C:\Apps\chrome.exe",21,new(resources[i],443,i==1),start+1000+i*30000);
                }
                var refreshed=SystemTunSession.PrepareRoutes(settings,[],[("portal.example",true)],sample);
                // Unmatched domain traffic must not leave the loopback test.
                var rules=refreshed["rules"]!.AsArray();
                rules.Insert(rules.Count-1,JsonNode.Parse("""{"type":"field","inboundTag":["tun"],"domain":["regexp:.+"],"outboundTag":"web-test-stop"}"""));
                sample.Remember("game.example",1111,true,!via,@"C:\Games\sample.exe");
                sample.InsertPrograms(refreshed,settings);
                ApplicationRelay.Insert(refreshed);
                if(!await api.Replace(refreshed,p.Id,ct))throw new IOException("live update failed");
                using var udp=await SocksUdpSession.OpenAsync(new(IPAddress.Loopback,input),ct);
                for(byte i=0;i<6;i++)
                {
                    // A periodic stream must not switch just because 1.8 s passed.
                    if(i is 1 or 2 or 3)await Task.Delay(700,ct);
                    if(i==4)await Task.Delay(1700,ct);
                    await udp.SendFrame(SocksUdpSession.Encode(dest,[i]),ct);
                    var receiver=(i<4)==via?b:a;
                    var got=await receiver.ReceiveAsync(ct);
                    if(!got.Buffer.SequenceEqual(new byte[]{i}))throw new IOException("replay");
                    if(i>=4)
                    {
                        await receiver.SendAsync(new byte[]{42},got.RemoteEndPoint,ct);
                        if(SocksUdpSession.Decode((await udp.ReceiveFrame(ct)).Buffer) is not [42])throw new IOException("reply");
                    }
                }
                if(a.Available!=0 || b.Available!=0 || relay.Learned(!via).Length!=1)throw new IOException("UDP decision");
                async Task<TcpClient> Connect(string? host=null)
                {
                    var c=new TcpClient(AddressFamily.InterNetwork);await c.ConnectAsync(IPAddress.Loopback,input,ct);
                    var s=c.GetStream();await s.WriteAsync(new byte[]{5,1,0},ct);await s.ReadExactlyAsync(new byte[2],ct);
                    var msg=SocksUdpSession.Encode(dest,[9]);msg[0]=5;msg[1]=1;
                    if(host!=null)msg=[5,1,0,3,(byte)host.Length,..System.Text.Encoding.ASCII.GetBytes(host),1,187,9];
                    await s.WriteAsync(msg,ct);
                    await s.ReadExactlyAsync(new byte[10],ct);return c;
                }
                if(!via)
                {
                    foreach(var name in resources)
                    {
                        using var web=await Connect(name);
                        using var local=await server.AcceptTcpClientAsync(ct);
                        byte[] marker=new byte[1];
                        await local.GetStream().ReadExactlyAsync(marker,ct);
                        if(marker[0]!=9)throw new IOException("wrong web proxy data");
                    }
                    Console.WriteLine("WEB OK "+EngineVersions.Version(x));
                }
                if(via)
                {
                    using var failed=await Connect();
                    try{if(await failed.GetStream().ReadAsync(new byte[1],ct)!=0)throw new InvalidOperationException("Unexpected TCP data");}catch(IOException){}
                    await Task.Delay(200,ct);
                }
                using var client=await Connect();
                using var peer=await server.AcceptTcpClientAsync(ct);
                var buf=new byte[1];await peer.GetStream().ReadExactlyAsync(buf,ct);
                if(buf[0]!=9)throw new IOException();
                await peer.GetStream().WriteAsync(new byte[]{10},ct);
                await client.GetStream().ReadExactlyAsync(buf,ct);
                if(buf[0]!=10 || relay.Learned(!via).Length!=2)throw new IOException("TCP decision");
                if(relay.Book.Snapshot().Length!=2)throw new IOException("missing learned destinations");
                Console.WriteLine($"GAME OK {EngineVersions.Version(x)} defaultProxy={via}");
            }
            finally{if(!p.HasExited)p.Kill();await p.WaitForExitAsync();}
        }
    }
}
