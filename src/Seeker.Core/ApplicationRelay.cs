using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text.Json.Nodes;

namespace Seeker.Core;

public sealed partial class LearnedRoutes
{
    // Keep trial decisions per adapter and relay role, never sockets or payloads.
    internal readonly ConcurrentDictionary<(bool Program,bool DefaultProxy),ApplicationRelay.RouteState> RelayStates=new();
}

// The TUN calls this listener only for unmatched public destinations. No application
// bytes are replayed. A trial uses a new TCP connection or the next UDP datagram.
internal sealed class ApplicationRelay(bool defaultProxy,int healthPort,int physical,bool programOnly=false) : IAsyncDisposable
{
    internal readonly record struct Target(string Host,int Port,bool Udp)
    {
        public override string ToString()=>$"{(Udp?"UDP":"TCP")} {Host}:{Port}";
    }
    internal readonly record struct Route(bool Proxy,bool Trial,long Until,CancellationToken Detection=default);
    internal sealed class RouteState
    {
        internal readonly Dictionary<Target,Route> Routes=new();
        internal readonly Dictionary<Target,long> Silent=new();
    }
    RouteState state=new();
    Dictionary<Target,Route> routes=>state.Routes;
    Dictionary<Target,long> silent=>state.Silent;
    long Now=>Book?.ObservationTime??Environment.TickCount64;
    readonly TcpListener listener=new(IPAddress.Loopback,0);
    readonly CancellationTokenSource stop=new();
    readonly ConcurrentDictionary<int,Task> work=new();
    Task accepting=Task.CompletedTask;
    internal LearnedRoutes? Book
    {
        get;
        set
        {
            field=value;
            state=value?.RelayStates.GetOrAdd((programOnly,defaultProxy),_=>new RouteState())??new RouteState();
        }
    }
    internal FlowOwner Owners=new();
    readonly List<ApplicationRelay> programRelays=[];
    readonly HashSet<Target> pinned=[];
    internal void Restore()
    {
        if(Book==null)return;
        var entries=Book.Snapshot().Where(r=>!r.Web && (r.Pinned || r.Proxy!=defaultProxy)).ToArray();
        lock(routes)
        {
            pinned.Clear();
            foreach(var r in entries.Where(x=>x.Pinned))pinned.Add(new(r.Host,r.Port,r.Udp));
            foreach(var k in routes.Where(p=>!p.Value.Trial).Select(p=>p.Key).ToArray())routes.Remove(k);
            foreach(var r in entries)routes[new(r.Host,r.Port,r.Udp)]=new(r.Proxy,false,long.MaxValue);
        }
    }
    int owner;
    internal ConcurrentQueue<string>? Trace {get;set;}
    void Log(Target key,bool via)
    {
        if(Trace is not {} queue)return;
        queue.Enqueue($"{DateTime.Now:HH:mm:ss}   {key}   {(via?"proxy":"direct")}");
        while(queue.Count>80)queue.TryDequeue(out _);
    }
    internal string[] Learned(bool proxy)
    {
        lock(routes)return routes.Where(p=>!p.Value.Trial && p.Value.Proxy==proxy && p.Value.Until>Now)
            .Select(p=>p.Key.ToString()).Order().ToArray();
    }
    internal bool Select(Target key)
    {
        lock(routes)
        {
            if(!routes.TryGetValue(key,out var r))return defaultProxy;
            if(!r.Detection.IsCancellationRequested && r.Until>Now)return r.Proxy;
            if(r.Trial && r.Proxy==defaultProxy)
            {
                routes[key]=new(!defaultProxy,false,long.MaxValue);
                return !defaultProxy;
            }
            return defaultProxy;
        }
    }
    internal void Record(Target key,bool via,bool answered)
    {
        if(physical!=0 && (IPAddress.TryParse(key.Host,out var ip) ? !SystemTunSession.PublicTarget(ip) :
            !key.Host.Contains('.') || key.Host.EndsWith(".local") || key.Host.EndsWith(".lan") ||
            key.Host.EndsWith(".internal") || key.Host.EndsWith(".home.arpa") || key.Host.EndsWith(".localhost")))return;
        lock(routes)
        {
            var detection=Book?.Detection.Token??default;
            if(pinned.Contains(key) || detection.IsCancellationRequested || Select(key)!=via)return;
            if(programOnly && answered && via!=defaultProxy && Book!=null &&
               Owners.Lookup(key) is {} path && Book.ProgramReply(path,defaultProxy,via,key.ToString(),key.Host))
            {
                // A shared endpoint override would undo a later switch back for this EXE.
                routes.Remove(key);
                return;
            }
            if(!answered && key.Udp && via==defaultProxy && silent.GetValueOrDefault(key)>Now)return;
            if(!answered && via!=defaultProxy && key.Udp)
            {
                if(silent.Count>=512)silent.Remove(silent.MinBy(x=>x.Value).Key);
                silent[key]=Now+600000;
            }
            if(!programOnly && answered && via!=defaultProxy && Book!=null)
            {
                if(routes.TryGetValue(key,out var existing) && !existing.Trial)return;
                Book.Remember(key.Host,key.Port,key.Udp,via,Owners.Lookup(key));
            }
            // Keep the last confirmed endpoint until the opposite path actually answers.
            if(!programOnly && !answered && via!=defaultProxy && Book!=null &&
                routes.TryGetValue(key,out var confirmed) && !confirmed.Trial)
            {
                routes[key]=new(defaultProxy,true,Now+30000,detection);
                return;
            }
            if(!programOnly && answered && via==defaultProxy && Book!=null &&
                routes.TryGetValue(key,out var fallback) && fallback.Trial)
                Book.Remember(key.Host,key.Port,key.Udp,via,Owners.Lookup(key));
            if(answered && via==defaultProxy || !answered && via!=defaultProxy)
            {routes.Remove(key);return;}
            if(routes.Count>=512 && !routes.ContainsKey(key) && routes.FirstOrDefault(x=>x.Value.Trial) is {Value:{Trial:true}} trial)routes.Remove(trial.Key);
            routes[key]=new(!defaultProxy,!answered,answered && Book!=null && !programOnly?long.MaxValue:Now+(answered?600000:30000),answered?default:detection);
        }
    }

    internal static void Insert(JsonObject routing)
    {
        var list=routing["rules"]!.AsArray();
        // Keep HTTPS by name on the existing two-round detector.
        var last=list[^1]!.AsObject();
        var https=last.DeepClone().AsObject();
        https["network"]="tcp";https["port"]="443";https["domain"]=new JsonArray("regexp:.+");
        https["ruleTag"]="seeker-base";
        list.Insert(list.Count-1,https);
        last["outboundTag"]="adaptive";last.Remove("ruleTag");
    }
    internal void Configure(JsonObject config)
    {
        listener.Start();
        var inbounds=config["inbounds"]!.AsArray();
        inbounds.First(x=>(string?)x!["tag"]=="health")!["settings"]!["udp"]=true;
        var tun=inbounds.First(x=>(string?)x!["tag"]=="tun")!;
        var outputs=config["outbounds"]!.AsArray();
        if(tun["settings"]?["autoOutboundsInterface"] is JsonNode nic)
        {
            // Loopback has to stay unbound. Pin both external exits explicitly.
            foreach(var item in outputs.Where(x=>(string?)x!["tag"] is "direct" or "proxy"))
            {
                var stream=item!["streamSettings"]??=new JsonObject();
                var sock=stream["sockopt"]??=new JsonObject();
                sock["interface"]=nic.DeepClone();
            }
            tun["settings"]!.AsObject().Remove("autoOutboundsInterface");
        }
        outputs.Add(new JsonObject{["tag"]="adaptive",["protocol"]="socks",
            ["settings"]=new JsonObject{["address"]="127.0.0.1",["port"]=((IPEndPoint)listener.LocalEndpoint).Port}});
        // An automatic EXE rule must still observe real replies and try the
        // other path after failure. Manual rules stay ahead of both listeners.
        if(Book!=null)foreach(bool via in new[]{false,true})
        {
            var child=new ApplicationRelay(via,healthPort,physical,programOnly:true){Book=Book,Owners=Owners};
            programRelays.Add(child);
            child.listener.Start();
            outputs.Add(new JsonObject{["tag"]=via?"app-proxy":"app-direct",["protocol"]="socks",
                ["settings"]=new JsonObject{["address"]="127.0.0.1",["port"]=((IPEndPoint)child.listener.LocalEndpoint).Port}});
        }
        Insert(config["routing"]!.AsObject());
    }
    internal void Start(int pid)
    {
        owner=pid;accepting=Accept(stop.Token);
        foreach(var child in programRelays){child.Trace=Trace;child.Start(pid);}
    }
    async Task Accept(CancellationToken ct)
    {
        int id=0;
        try
        {
            while(!ct.IsCancellationRequested)
            {
                var c=await listener.AcceptTcpClientAsync(ct);
                if(work.Count>=2048){c.Dispose();continue;}
                int n=++id;
                var task=Serve(c,ct);
                work[n]=task;
                _=task.ContinueWith(t=>work.TryRemove(n,out var ignored),TaskScheduler.Default);
            }
        }
        catch(Exception e) when(ct.IsCancellationRequested && e is SocketException or OperationCanceledException or ObjectDisposedException){}
    }
    async Task Serve(TcpClient c,CancellationToken ct)
    {
        using(c)
        using(var setup=CancellationTokenSource.CreateLinkedTokenSource(ct))
        try
        {
            setup.CancelAfter(5000);
            var token=setup.Token;
            if(!WindowsTcpOwnership.OwnsConnection(owner,(IPEndPoint)c.Client.RemoteEndPoint!,(IPEndPoint)c.Client.LocalEndPoint!))return;
            c.NoDelay=true;
            var stream=c.GetStream();
            var head=new byte[2];await stream.ReadExactlyAsync(head,token);
            var methods=new byte[head[1]];await stream.ReadExactlyAsync(methods,token);
            if(head[0]!=5 || !methods.Contains((byte)0))return;
            await stream.WriteAsync(new byte[]{5,0},token);
            var req=await SocksFailureRouter.ReadMessageAsync(stream,token);
            if(req[1]==3)
            {
                using var udp=new UdpClient(new IPEndPoint(IPAddress.Loopback,0));
                var reply=SocksUdpSession.Encode((IPEndPoint)udp.Client.LocalEndPoint!,[]);
                reply[0]=5;await stream.WriteAsync(reply,token);
                using var life=CancellationTokenSource.CreateLinkedTokenSource(ct);
                var run=Datagrams(udp,life.Token);
                var closed=stream.ReadAsync(new byte[1],life.Token).AsTask();
                await Task.WhenAny(run,closed);
                life.Cancel();
                await run;
            }
            else if(req[1]==1)await Tcp(stream,req,ct);
        }
        catch(Exception e) when(e is IOException or SocketException or FormatException or ArgumentException or OperationCanceledException or ObjectDisposedException){}
    }
    static Target Parse(byte[] frame,bool udp)
    {
        if(frame.Length<7 || udp && (frame[0]!=0 || frame[1]!=0 || frame[2]!=0))throw new IOException();
        int len=frame[3] switch{1=>10,4=>22,3=>7+frame[4],_=>throw new IOException()};
        if(frame.Length<len)throw new IOException();
        return new(SocksFailureRouter.ReadHost(frame[..len]),BinaryPrimitives.ReadUInt16BigEndian(frame.AsSpan(len-2)),udp);
    }
    async Task<IPEndPoint> Resolve(Target key,CancellationToken ct)
    {
        var ip=IPAddress.TryParse(key.Host,out var literal)?literal:
            (await Dns.GetHostAddressesAsync(key.Host,ct)).OrderBy(x=>x.AddressFamily!=AddressFamily.InterNetwork).FirstOrDefault();
        if(ip==null || defaultProxy && physical!=0 && !SystemTunSession.PublicTarget(ip))throw new IOException();
        return new(ip,key.Port);
    }
    void Bind(Socket socket)
    {
        if(physical==0)return;
        if(socket.AddressFamily==AddressFamily.InterNetwork)
            socket.SetSocketOption(SocketOptionLevel.IP,(SocketOptionName)31,IPAddress.HostToNetworkOrder(physical));
        else socket.SetSocketOption(SocketOptionLevel.IPv6,(SocketOptionName)31,physical);
    }
    async Task<TcpClient> Connect(Target key,bool via,byte[] request,CancellationToken ct)
    {
        var ep=via?new IPEndPoint(IPAddress.Loopback,healthPort):await Resolve(key,ct);
        var client=new TcpClient(ep.AddressFamily){NoDelay=true};
        try
        {
            if(!via)Bind(client.Client);
            await client.ConnectAsync(ep,ct);
            if(via)
            {
                var s=client.GetStream();
                await s.WriteAsync(new byte[]{5,1,0},ct);
                var hello=new byte[2];await s.ReadExactlyAsync(hello,ct);
                if(hello[0]!=5 || hello[1]!=0)throw new IOException();
                await s.WriteAsync(request,ct);
                if((await SocksFailureRouter.ReadMessageAsync(s,ct))[1]!=0)throw new IOException();
            }
            return client;
        }
        catch{client.Dispose();throw;}
    }
    async Task Tcp(NetworkStream app,byte[] req,CancellationToken ct)
    {
        var key=Parse(req,false);
        bool via=Select(key);
        TcpClient? target=null;
        for(int i=0;i<2;i++)
        {
            using var timeout=CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(4500);
            try {target=await Connect(key,via,req,timeout.Token);break;}
            catch(Exception e) when(!ct.IsCancellationRequested && e is IOException or SocketException or OperationCanceledException)
            {
                Record(key,via,false);
                if(Select(key)==via || i==1)throw;
                via=!via;
            }
        }
        using var remote=target!;
        Log(key,via);
        using var life=CancellationTokenSource.CreateLinkedTokenSource(ct);
        await app.WriteAsync(new byte[]{5,0,0,1,127,0,0,1,0,0},ct);
        bool sent=false,answered=false;
        async Task Copy(NetworkStream from,NetworkStream to,bool upload)
        {
            var chunk=new byte[16384];
            int n=await from.ReadAsync(chunk,life.Token);
            if(n==0)return;
            if(upload)sent=true;
            else {answered=true;Record(key,via,true);}
            await to.WriteAsync(chunk.AsMemory(0,n),life.Token);
            await from.CopyToAsync(to,life.Token);
        }
        var up=Copy(app,remote.GetStream(),true);
        var down=Copy(remote.GetStream(),app,false);
        var done=await Task.WhenAny(up,down);
        if(done==up && up.IsCompletedSuccessfully)
        {
            try {remote.Client.Shutdown(SocketShutdown.Send);}catch(SocketException){}
            await Task.WhenAny(down,Task.Delay(3000,ct));
        }
        life.Cancel();
        try {await Task.WhenAll(up,down);}
        finally {if(sent && !answered && !ct.IsCancellationRequested)Record(key,via,false);}
    }
    async Task Datagrams(UdpClient local,CancellationToken ct)
    {
        IPEndPoint? source=null;
        Target? first=null;
        bool via=false,answered=false;
        int trials=0;
        var pattern=new UdpPattern();
        bool hardError=false;
        long started=0;
        int count=0;
        UdpClient? direct=null;
        SocksUdpSession? proxy=null;
        Task<UdpReceiveResult>? incoming=null,response=null;
        try
        {
            while(!ct.IsCancellationRequested)
            {
                incoming??=local.ReceiveAsync(ct).AsTask();
                if(response!=null && await Task.WhenAny(response,incoming)==response)
                {
                    UdpReceiveResult r;
                    try { r=await response; }
                    catch(SocketException) when(!answered && trials<2)
                    {
                        response=null;
                        hardError=true;
                        continue;
                    }
                    response=null;
                    var frame=via?r.Buffer:SocksUdpSession.Encode(r.RemoteEndPoint,r.Buffer);
                    if(frame.Length>0)
                    {
                        if(!answered)Record(first!.Value,via,true);
                        answered=true;
                        await local.SendAsync(frame,source!,ct);
                    }
                }
                else
                {
                    var packet=await incoming;incoming=null;
                    if(source!=null && !source.Equals(packet.RemoteEndPoint))continue;
                    source=packet.RemoteEndPoint;
                    var key=Parse(packet.Buffer,true);
                    if(first==null){first=key;via=Select(key);started=Environment.TickCount64;}
                    if(key!=first)continue;
                    long now=Environment.TickCount64;
                    if(!answered && trials<2 && (trials==1 ? hardError || now-started>=2000 :
                        pattern.Retry(count,now-started,now,hardError)))
                    {
                        hardError=false;
                        Record(key,via,false);
                        trials=via==defaultProxy?1:2;count=0;started=Environment.TickCount64;
                        if(Select(key)!=via)
                        {
                            direct?.Dispose();proxy?.Dispose();direct=null;proxy=null;
                            if(response!=null)try{await response;}catch(Exception e) when(e is SocketException or ObjectDisposedException){}
                            response=null;via=Select(key);
                        }
                    }
                    if(count==0)Log(key,via);
                    count++;
                    if(via)
                    {
                        proxy??=await SocksUdpSession.OpenAsync(new(IPAddress.Loopback,healthPort),ct);
                        await proxy.SendFrame(packet.Buffer,ct);
                    }
                    else
                    {
                        if(direct==null)
                        {
                            var dest=await Resolve(key,ct);
                            direct=new UdpClient(dest.AddressFamily);Bind(direct.Client);direct.Connect(dest);
                        }
                        int offset=packet.Buffer[3] switch{1=>10,4=>22,_=>7+packet.Buffer[4]};
                        await direct.SendAsync(packet.Buffer.AsMemory(offset),ct);
                    }
                }
                response??=via?proxy!.ReceiveFrame(ct).AsTask():direct!.ReceiveAsync(ct).AsTask();
            }
        }
        finally {direct?.Dispose();proxy?.Dispose();}
    }
    public async ValueTask DisposeAsync()
    {
        stop.Cancel();listener.Stop();
        foreach(var child in programRelays)await child.DisposeAsync();
        try
        {
            await accepting;
            await Task.WhenAll(work.Values);
        }
        catch(Exception) { /* Relay failure must never prevent TUN recovery. */ }
        finally {stop.Dispose();}
    }
}
