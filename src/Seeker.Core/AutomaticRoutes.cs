using System.Net;
using System.Net.Sockets;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using System.Threading.Channels;

namespace Seeker.Core;

public sealed partial class LearnedRoutes
{
    internal Func<long> Ticks=()=>Environment.TickCount64;
    long paused;
    internal long ObservationTime=>Ticks()-Interlocked.Read(ref paused);
    // Pause observation windows while disconnected. Both rounds
    // must use the new server, never a partial verdict from the old tunnel.
    (long At,CancellationToken Generation,Dictionary<string,Action<FlowOwner>?> Jobs)? interrupted;
    internal void SuspendChecks(RouteFailures source,IEnumerable<string> running,CancellationToken generation,FlowOwner? owners)
    {
        if(generation.IsCancellationRequested || generation!=Detection.Token)return;
        var jobs=new Dictionary<string,Action<FlowOwner>?>();
        foreach(var host in running)jobs.TryAdd(host,owners?.CaptureOwner(host));
        while(source.Discovery.TryRead(out var pending))jobs.TryAdd(pending,owners?.CaptureOwner(pending));
        while(source.Reader.TryRead(out var host))jobs.TryAdd(host,owners?.CaptureOwner(host));
        lock(gate)interrupted=(Ticks(),generation,jobs);
    }
    internal void BeginObservation()
    {
        lock(gate)
        {
            if(interrupted is not {} batch || batch.Generation!=Detection.Token)
            {
                interrupted=null;
                ResetVisits();
                return;
            }
            var now=Ticks();
            Interlocked.Add(ref paused,now-batch.At);
            interrupted=(now,batch.Generation,batch.Jobs);
        }
    }
    internal Queue<string> ResumeChecks(FlowOwner? owners)
    {
        Dictionary<string,Action<FlowOwner>?> jobs;
        lock(gate)
        {
            var pending=interrupted;
            interrupted=null;
            if(pending is not {} batch || batch.Generation.IsCancellationRequested ||
                batch.Generation!=Detection.Token)return new();
            jobs=batch.Jobs;
            // Do not wait for the periodic timer if a forecast was interrupted.
            foreach(var host in jobs.Keys)
                if(forecasts.TryGetValue(host,out var plan))forecasts[host]=(plan.Parent,-1);
        }
        if(owners!=null)
            foreach(var restore in jobs.Values)restore?.Invoke(owners);
        return new(jobs.Keys);
    }
}

internal sealed class RouteFailures
{
    readonly Dictionary<string,(ApplicationRelay.Target Key,long At,int Attempts)> flows=new();
    readonly Dictionary<ApplicationRelay.Target,(long Start,int Count)> attempts=new();
    readonly Dictionary<string,long> cooldown=new();
    readonly Channel<string> queue=Channel.CreateBounded<string>(256);
    readonly Channel<string> discovery=Channel.CreateBounded<string>(256);
    readonly Dictionary<string,long> seenSites=new();
    readonly SemaphoreSlim wake=new(0,1);
    internal Task<bool> WaitAsync(int ms,CancellationToken token)=>wake.WaitAsync(ms,token);
    internal void Signal()
    {
        if(wake.CurrentCount==0)try{wake.Release();}catch(SemaphoreFullException){}
    }
    internal void RetrySoon(string host)
    {
        lock(flows)if(seenSites.ContainsKey(host))seenSites[host]=Clock()-28000;
    }
    internal ChannelReader<string> Discovery { get { lock(flows){Active();return discovery.Reader;} } }
    internal RouteDetection? Detection;
    CancellationToken generation;
    bool Active()
    {
        var current=Detection?.Token??default;
        if(current!=generation)
        {
            flows.Clear();observations.Clear();activeApps.Clear();attempts.Clear();seenSites.Clear();
            while(discovery.Reader.TryRead(out _)){}
            cooldown.Clear();
            while(queue.Reader.TryRead(out _)){}
            generation=current;
        }
        return !current.IsCancellationRequested;
    }
    internal ChannelReader<string> Reader
    {
        get { lock(flows){Active();return queue.Reader;} }
    }
    static readonly Regex dispatch=new(@"app/dispatcher: Hit route rule: \[seeker-(?:base|auto-[0-9]+)\] so taking detour \[(direct|proxy)\] for \[(?<wire>tcp|udp):([a-zA-Z0-9.-]+):(?<port>\d{1,5})\]");
    static readonly Regex appDispatch=new(@"app/dispatcher: .*?taking detour \[(app-direct|app-proxy|adaptive)\] for \[(?<wire>tcp|udp):([a-zA-Z0-9.-]+):(?<port>\d{1,5})\]");
    internal void Observe(string line)
    {
        if(line.Length>4096)return;
        int pos=line.IndexOf("[Info] [",StringComparison.Ordinal);
        if(pos<0)return;
        int end=line.IndexOf(']',pos+8);
        if(end<0 || !uint.TryParse(line.AsSpan(pos+8,end-pos-8),out _))return;
        var id=line[(pos+8)..end];
        var now=Environment.TickCount64;
        lock(flows)
        {
            if(!Active())return;
            if(line.Contains("app/dispatcher:"))
            {
                var m=dispatch.Match(line);
                if(!m.Success)m=appDispatch.Match(line);
                if(!m.Success || !ushort.TryParse(m.Groups["port"].Value,out var port) || port==0)return;
                string h=m.Groups[2].Value.ToLowerInvariant();
                if(!h.Contains('.') || h.EndsWith(".local") || h.EndsWith(".localhost") ||
                    h.EndsWith(".lan") || h.EndsWith(".internal") || h.EndsWith(".home.arpa") ||
                    Uri.CheckHostName(h)!=UriHostNameType.Dns)return;
                var endpoint=new ApplicationRelay.Target(h,port,m.Groups["wire"].Value=="udp");
                ObserveTarget(endpoint);
                bool distinct=!flows.TryGetValue(id,out var existing) || existing.Key!=endpoint;
                if(flows.Count>=2048)flows.Remove(flows.Keys.First());
                flows[id]=(endpoint,now,0);
                // Repeated independent connections can indicate a stall after the TCP handshake.
                if(distinct)
                {
                    // A blocked page can end with one successful handshake, including QUIC.
                    // Keep first visits separate from failures so they never count as negative evidence.
                    if(line.Contains("[seeker-base]") && port==443)Discover(h);
                    if(attempts.TryGetValue(endpoint,out var burst) && now-burst.Start<=10000)
                    {
                        attempts[endpoint]=(burst.Start,burst.Count+1);
                        if(burst.Count>=2 && endpoint.Port==443)Schedule(h,now);
                    }
                    else
                    {
                        if(attempts.Count>=512)attempts.Remove(attempts.MinBy(p=>p.Value.Start).Key);
                        attempts[endpoint]=(now,1);
                    }
                }
                return;
            }
            bool retry=false;
            if(line.Contains("dialing TCP to tcp:") && flows.TryGetValue(id,out var previous))
            {
                flows[id]=(previous.Key,previous.At,previous.Attempts+1);
                retry=previous.Attempts>=2;
            }
            if(!retry && !line.Contains("failed to process outbound traffic") || !flows.Remove(id,out var flow) ||
               now-flow.At>120000 || line.Contains("context canceled") && now-flow.At<8000)return;
            Failed(flow.Key,now);
        }
    }
    internal Action<ApplicationRelay.Target>? OnFailure;
    void Failed(ApplicationRelay.Target key,long now)
    {
        OnFailure?.Invoke(key);
        if(key.Port==443)
        {
            Schedule(key.Host,now);
        }
    }
    // A transport event is distinct from an HTTPS probe. Never send a web
    // request to an arbitrary service or replay a user's application payload.
    readonly Dictionary<ApplicationRelay.Target,long> observations=[];
    internal Action<ApplicationRelay.Target>? OnTarget;
    internal void ObserveTarget(ApplicationRelay.Target key)
    {
        lock(flows)
        {
            if(!Active() || key.Port is <1 or >65535)return;
            if(observations.Count>=4096 && !observations.ContainsKey(key))observations.Remove(observations.Keys.First());
            observations[key]=observations.GetValueOrDefault(key)+1;
            OnTarget?.Invoke(key);
        }
    }
    internal long CountFor(ApplicationRelay.Target key)
    {
        lock(flows)return Active()?observations.GetValueOrDefault(key):0;
    }
    internal void Discover(string host)
    {
        if(!host.Contains('.') || Uri.CheckHostName(host)!=UriHostNameType.Dns ||
            host.EndsWith(".local") || host.EndsWith(".localhost") || host.EndsWith(".lan") ||
            host.EndsWith(".internal") || host.EndsWith(".home.arpa"))return;
        lock(flows)
        {
            long now=Clock();
            if(!Active() || seenSites.TryGetValue(host,out var last) && now-last<30000)return;
            if(seenSites.Count>=2048)seenSites.Remove(seenSites.MinBy(x=>x.Value).Key);
            if(discovery.Writer.TryWrite(host)){seenSites[host]=now;Signal();}
        }
    }
    internal Func<long> Clock=()=>Environment.TickCount64;
    readonly Dictionary<string,(long Last,long Due)> activeApps=new();
    internal void ObserveApp(string host)
    {
        lock(flows)
        {
            if(!Active())return;
            long now=Clock();
            if(!activeApps.TryGetValue(host,out var previous))
            {
                if(activeApps.Count>=512)activeApps.Remove(activeApps.MinBy(p=>p.Value.Last).Key);
                Schedule(host,now);
                previous=(now,now+120000);
            }
            activeApps[host]=(now,previous.Due);
        }
    }
    internal string? IdleApp(IEnumerable<string> busy)
    {
        lock(flows)
        {
            if(!Active())return null;
            long now=Clock();
            foreach(var pair in activeApps.OrderBy(p=>p.Value.Due))
            {
                if(pair.Value.Due>now)break;
                if(now-pair.Value.Last>300000){activeApps.Remove(pair.Key);continue;}
                if(busy.Contains(pair.Key))continue;
                activeApps[pair.Key]=(pair.Value.Last,now+120000);
                return pair.Key;
            }
            return null;
        }
    }
    internal void Request(string host)
    {
        lock(flows)if(Active())Schedule(host,Environment.TickCount64);
    }
    void Schedule(string host,long now)
    {
        if(cooldown.TryGetValue(host,out var last) && now-last<1500)return;
        if(cooldown.Count>=512)cooldown.Remove(cooldown.MinBy(x=>x.Value).Key);
        if(queue.Writer.TryWrite(host)){cooldown[host]=now;Signal();}
    }
}

// One watcher schedules a bounded window. Each round and detection generation
// gets independent controls. No target response is ever shared across hosts.
internal sealed class RouteProbeWindow
{
    internal const int Limit=24;
    readonly Dictionary<(string Host,int Round),(long At,CancellationToken Generation,Task<bool?[]> Result)> controls=[];
    readonly object gate=new();
    internal Task<bool?[]> Control(string host,int round,CancellationToken generation,Func<Task<bool?[]>> start)
    {
        lock(gate)
        {
            long now=Environment.TickCount64;
            if(controls.TryGetValue((host,round),out var slot) && slot.Generation==generation &&
               !slot.Result.IsCanceled && !slot.Result.IsFaulted &&
               (!slot.Result.IsCompleted || now-slot.At<750))return slot.Result;
            var result=start();
            controls[(host,round)]=(now,generation,result);
            return result;
        }
    }
}

public sealed partial class SystemTunSession
{
    string transportPath="";
    LearnedRoutes? book;
    int revision;
    LiveRouting? live;
    string? lastRules;
    volatile SystemTunSettings? applied;
    string[]? manualProxy;
    readonly SemaphoreSlim routeLock=new(1,1);
    RouteFailures failures=new();
    Task watcher=Task.CompletedTask;
    record Choice(bool Proxy,long At);
    volatile Dictionary<string,Choice> automatic=new();
    public bool CanUpdateRoutes=>live!=null;
    public string[] AutoAddresses(bool proxy)=>automatic.Where(x=>x.Value.Proxy==proxy).Select(x=>x.Key).Order().Concat(applications?.Learned(proxy)??[]).ToArray();
    public string? RoutingError {get;private set;}
    static bool Fixed(string h,SystemTunSettings s,string[]? hosts)=>
        SiteRoutes(s,hosts).Any(x=>h==x.Host || h.EndsWith("."+x.Host,StringComparison.Ordinal));

    internal static JsonObject PrepareRoutes(SystemTunSettings s,string[]? hosts,IEnumerable<(string Host,bool Proxy)> entries,LearnedRoutes? learned=null)
    {
        var config=BuildConfig(s,Guid.NewGuid(),new JsonObject{["tag"]="proxy"},1235,hosts);
        var routing=config["routing"]!.DeepClone().AsObject();
        var rules=routing["rules"]!.AsArray();
        // Keep DNS, applications, ordered policies and manual sites ahead of learned routes.
        bool direct=s.DefaultDirect ?? (hosts!=null || s.OnlyApps);
        int at=rules.Count-(direct?1:0);
        var related=new HashSet<string>(StringComparer.Ordinal);
        var manual=SiteRoutes(s,hosts).Select(x=>x.Host).ToArray();
        bool Pinned(string h)=>manual.Any(x=>h==x || h.EndsWith("."+x,StringComparison.Ordinal));
        var parents=SiteRoutes(s,hosts).ToDictionary(x=>x.Host,x=>x.Via=="proxy");
        var explicitHosts=new HashSet<string>();
        foreach(var (host,proxy) in entries)
            if(!Pinned(host))
            {
                explicitHosts.Add(host);
                parents[host]=proxy;
                if(proxy)
                {
                    related.UnionWith(RoutingRuleEditor.ServiceDomains(host,s.SiteLinks));

                }
                rules.Insert(at++,new JsonObject{["type"]="field",["inboundTag"]=new JsonArray("tun"),
                    ["network"]="tcp,udp",["ruleTag"]="seeker-auto-"+at,["domain"]=new JsonArray("full:"+host),["outboundTag"]=proxy?"proxy":"direct"});
            }
        var learnedDomains=learned?.ForecastDomains(parents,explicitHosts,s.SiteLinks,Pinned)??[];
        var directDomains=learnedDomains.Where(r=>!r.Proxy).Select(r=>(JsonNode?)JsonValue.Create("full:"+r.Host)).ToArray();
        if(directDomains.Length>0)
        {
            rules.Insert(at,new JsonObject{["type"]="field",["inboundTag"]=new JsonArray("tun"),
                ["network"]="tcp,udp",["ruleTag"]="seeker-auto-"+(at+1),
                ["domain"]=new JsonArray(directDomains),["outboundTag"]="direct"});
            at++;
        }
        var domains=related.Where(h=>!Pinned(h)).Select(h=>"domain:"+h)
            .Concat(learnedDomains.Where(r=>r.Proxy).Select(r=>"full:"+r.Host))
            .Select(h=>(JsonNode?)JsonValue.Create(h)).ToArray();
        if(domains.Length>0)
            rules.Insert(at,new JsonObject{["type"]="field",["inboundTag"]=new JsonArray("tun"),
                ["network"]="tcp,udp",["ruleTag"]="seeker-auto-"+(at+1),
                ["domain"]=new JsonArray(domains),["outboundTag"]="proxy"});
        if(!direct)rules.Add(DefaultProxy());
        rules[^1]!["ruleTag"]="seeker-base";
        return routing;
    }
    internal static JsonObject DefaultProxy()=>new(){["type"]="field",["inboundTag"]=new JsonArray("tun"),
        ["network"]="tcp,udp",["outboundTag"]="proxy"};

    async Task<bool> Commit(SystemTunSettings next,string[]? hosts,Dictionary<string,Choice> choices,CancellationToken ct)
    {
        try
        {
            var routing=PrepareRoutes(next,hosts,choices.Select(p=>(p.Key,p.Value.Proxy)),book);
            book?.InsertPrograms(routing,next);
            if(applications!=null)ApplicationRelay.Insert(routing);
            // Replace mutates its argument to protect the API listener.
            var rules=routing.ToJsonString();
            if(lastRules==rules || await live!.Replace(routing,core.Id,ct).ConfigureAwait(false))
            {
                if(lastRules!=rules)HealthEvent($"rules applied sites={choices.Count}");
                lastRules=rules;
                book?.ConfigureLinks(next,hosts);
                applied=next;manualProxy=hosts;automatic=choices;RoutingError=null;
                return true;
            }
        }
        catch(Exception ex) when(ex is IOException or ArgumentException or InvalidOperationException or
            OperationCanceledException or SocketException or System.ComponentModel.Win32Exception) {}
        HealthEvent("rules update failed");
        RoutingError="Не удалось обновить правила Xray. Проверьте маршрут.";
        return false;
    }
    public async Task<bool> UpdateRoutes(string[] bypass,string[] include,string[] direct,string[]? proxy,RoutingRuleEditor? links=null)
    {
        if(live==null)return false;
        var ct=stop.Token;
        await routeLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var next=applied! with { DirectApplications=bypass.Append(transportPath).Append(core.StartInfo.FileName).Distinct(StringComparer.OrdinalIgnoreCase).ToArray(),
                VpnApplications=include,DirectHosts=direct,SiteLinks=links??applied!.SiteLinks };
            var keep=automatic.Where(p=>!Fixed(p.Key,next,proxy)).ToDictionary();
            applications?.Restore();
            if(await Commit(next,proxy,keep,ct).ConfigureAwait(false))return true;
            if(ct.IsCancellationRequested)return false;
            return await Commit(next,proxy,keep,ct).ConfigureAwait(false);
        }
        finally { routeLock.Release(); }
    }

    internal static bool? Decide(bool? direct,bool? proxy,bool control)
        => !control || direct==null || proxy==null || direct==proxy ? null : proxy;

    // Never send an automatic direct probe to a private DNS answer.
    internal static bool PublicTarget(IPAddress ip)
    {
        if(ip.IsIPv4MappedToIPv6)ip=ip.MapToIPv4();
        var b=ip.GetAddressBytes();
        if(b.Length==16)return (b[0]&224)==32 && !(b[0]==32 && b[1]==2);
        return b[0] is not (0 or 10 or 127) && b[0]<224 &&
            !(b[0]==169 && b[1]==254 || b[0]==172 && b[1] is >=16 and <=31 ||
              b[0]==192 && b[1] is 0 or 168 || b[0]==100 && b[1] is >=64 and <=127 ||
              b[0]==198 && b[1] is 18 or 19);
    }
    static HttpClient DirectProbe(int physical)
    {
        var handler=new SocketsHttpHandler{UseProxy=false,AllowAutoRedirect=false,UseCookies=false};
        handler.ConnectCallback=async (context,token)=>
        {
            var addresses=await Dns.GetHostAddressesAsync(context.DnsEndPoint.Host,token);
            if(addresses.Any(ip=>!PublicTarget(ip)))throw new InvalidDataException();
            var allowed=addresses.Where(ip=>ip.AddressFamily==AddressFamily.InterNetwork).ToArray();
            if(allowed.Length==0)throw new InvalidDataException();
            var socket=new Socket(AddressFamily.InterNetwork,SocketType.Stream,ProtocolType.Tcp);
            try
            {
                DirectBaselineProbe.BindPhysical(socket,physical);
                await socket.ConnectAsync(allowed,context.DnsEndPoint.Port,token);
                return new NetworkStream(socket,true);
            }
            catch {socket.Dispose();throw;}
        };
        return new(handler){Timeout=TimeSpan.FromSeconds(3)};
    }

    static readonly Regex ResourceUrl=new(
        """<(?:script|img|video|source|audio|iframe|link)\b[^>]{0,1024}?\s(?:src|href)\s*=\s*["'](?:https?:)?//([a-z0-9.-]{1,253})(?=[:/"'?#\s])""",
        RegexOptions.IgnoreCase|RegexOptions.CultureInvariant,TimeSpan.FromMilliseconds(50));

    internal static async Task<bool?> Check(HttpClient client,string host,CancellationToken ct,bool control=false,
        Action<string[]>? resources=null,Action<string>? redirect=null)
    {
        try
        {
            bool page=!control;
            using var timeout=CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(client.Timeout);
            using var request=new HttpRequestMessage(page?HttpMethod.Get:HttpMethod.Head,new UriBuilder("https",host).Uri);
            using var result=await client.SendAsync(request,HttpCompletionOption.ResponseHeadersRead,timeout.Token);
            int status=(int)result.StatusCode;
            // A browser challenge can be delivered over one route and stall on the other.
            // Compare transport completeness without submitting or solving the challenge.
            bool challenge=page && status==403 && result.Headers.TryGetValues("cf-mitigated",out var values)
                && values.Any(v=>v.Equals("challenge",StringComparison.OrdinalIgnoreCase));
            if(status==451 || page && status==403 && !challenge)return false;
            // CDN roots often have no index. TLS and HTTP still reached this host.
            if(page && status is 404 or 405)return true;
            if(!challenge && (status is <200 or >=400))return null;
            if(!page)return true;
            if(!challenge && status>=300)
            {
                if(result.Headers.Location is {IsAbsoluteUri:true,Scheme:"https",HostNameType:UriHostNameType.Dns} location)
                {
                    resources?.Invoke([location.IdnHost]);
                    if(location.IsDefaultPort && location.IdnHost!=host)redirect?.Invoke(location.IdnHost);
                }
                return true;
            }
            // Do not accept headers alone if the TLS stream stalls during the page.
            await using var stream=await result.Content.ReadAsStreamAsync(timeout.Token);
            var buffer=new byte[challenge?65536:16384];
            int read=0;
            while(read<buffer.Length)
            {
                int n=await stream.ReadAsync(buffer.AsMemory(read),timeout.Token);
                if(n==0)break;
                read+=n;
            }
            if(read==0 || result.Content.Headers.ContentLength is long length && read<Math.Min(length,buffer.Length))return false;
            if(challenge)return read<buffer.Length || result.Content.Headers.ContentLength==read ? true : null;
            if(resources!=null)
            {
                try
                {
                    var html=System.Text.Encoding.UTF8.GetString(buffer,0,read);
                    resources(ExtractResources(html));
                }
                catch(RegexMatchTimeoutException) { }
            }
            return true;
        }
        catch(HttpRequestException e) when(e.InnerException is InvalidDataException){return null;}
        catch(HttpRequestException e) when(e.HttpRequestError is HttpRequestError.ConnectionError or
            HttpRequestError.NameResolutionError or HttpRequestError.SecureConnectionError){return false;}
        catch(OperationCanceledException) when(!ct.IsCancellationRequested){return false;}
        catch(HttpRequestException){return null;}
        catch(IOException){return false;}
    }
    internal static async Task<bool?> Confirm(bool defaultProxy,Func<Task<bool?[]>> probe,CancellationToken ct)
    {
        bool? Verdict(bool?[] results)
        {
            if(results.All(x=>x==true))return defaultProxy;
            return Decide(results[0],results[1],results[2]==true && results[3]==true);
        }
        bool? Compare(bool?[] a,bool?[] b)
        {
            var first=Verdict(a);
            var second=Verdict(b);
            if(first==second)return first;
            // Do not move traffic out of the tunnel on intermittent evidence.
            // Two healthy controls, two proxy replies and a stalled direct path
            // are sufficient to prefer the reliable tunnel.
            if(a[1]==true && b[1]==true && a[0]!=null && b[0]!=null &&
                a[2]==true && a[3]==true && b[2]==true && b[3]==true &&
                (a[0]==false || b[0]==false))return true;
            return null;
        }
        var first=probe();
        // Keep fast checks sequential. For slow paths overlap the timeouts,
        // using fresh clients and an independent control for each round.
        if(!first.IsCompleted && await Task.WhenAny(first,Task.Delay(40,ct))!=first)
        {
            if(ct.IsCancellationRequested){await first;ct.ThrowIfCancellationRequested();}
            var rounds=await Task.WhenAll(first,probe());
            return Compare(rounds[0],rounds[1]);
        }
        var initial=Verdict(await first);
        if(initial==null)return null;
        await Task.Delay(25,ct);
        return Compare(await first,await probe());
    }

    sealed record Finding(string Host,SystemTunSettings Settings,bool DefaultProxy,bool Proxy,
        bool Differential,string[] Resources,CancellationToken Generation,string? Redirect=null);

    async Task<bool?[]> ControlCheck(string host,int physical,CancellationToken generation,CancellationToken stopToken)
    {
        using var lifetime=CancellationTokenSource.CreateLinkedTokenSource(stopToken,generation);
        using var direct=DirectProbe(physical);
        using var proxy=ProxyObservationCollector.CreateProxyClient(healthPort);
        proxy.Timeout=direct.Timeout;
        return await Task.WhenAll(Check(direct,host,lifetime.Token,true),Check(proxy,host,lifetime.Token,true));
    }

    async Task<Finding?> Evaluate(string host,int physical,RouteProbeWindow window,CancellationToken generation,CancellationToken stopToken)
    {
        var snapshot=applied!;
        var manual=manualProxy;
        if(Fixed(host,snapshot,manual))return null;
        using var attempt=CancellationTokenSource.CreateLinkedTokenSource(stopToken,generation);
        var ct=attempt.Token;
        bool defaultProxy=!(snapshot.DefaultDirect??(manual!=null||snapshot.OnlyApps));
        bool preferred=automatic.TryGetValue(host,out var known)?known.Proxy:defaultProxy;
        bool[] differential=new bool[2];
        int round=0;
        string?[] redirects=new string?[4];
        string[][] directNames=[[],[]],proxyNames=[[],[]];
        var decision=await Confirm(preferred,async ()=>
        {
            using var direct=DirectProbe(physical);
            using var proxy=ProxyObservationCollector.CreateProxyClient(healthPort);
            proxy.Timeout=direct.Timeout;
            string control=host=="cp.cloudflare.com"?"www.microsoft.com":"cp.cloudflare.com";
            int index=round++;
            var health=window.Control(control,index,generation,()=>ControlCheck(control,physical,generation,stopToken));
            var target=Task.WhenAll(Check(direct,host,ct,false,names=>directNames[index]=names,h=>redirects[index]=h),
                Check(proxy,host,ct,false,names=>proxyNames[index]=names,h=>redirects[index+2]=h));
            await Task.WhenAll(health,target);
            var pair=await target;
            differential[index]=pair[0]!=pair[1];
            return pair.Concat(await health).ToArray();
        },ct);
        return decision is bool via?new(host,snapshot,defaultProxy,via,via?differential.Any(x=>x):differential.All(x=>x),
            (via?proxyNames:directNames).SelectMany(x=>x).Distinct().Take(128).ToArray(),generation,
            redirects[via?2:0]==redirects[via?3:1]?redirects[via?2:0]:null):null;
    }

    async Task ApplyFindings(List<Finding> batch,CancellationToken ct)
    {
        await routeLock.WaitAsync(ct);
        try
        {
            var next=new Dictionary<string,Choice>(automatic);
            var updates=new List<Finding>();
            var dependencies=new HashSet<string>();
            bool changed=false;
            foreach(var item in batch)
            {
                if(item.Generation.IsCancellationRequested || !ReferenceEquals(item.Settings,applied))continue;
                var owner=applications?.Owners.Lookup(new(item.Host,443,false)) ?? book?.EvidenceOwner(item.Host);
                bool known=owner!=null && book?.KnownApp(owner)==true;
                if(known)
                {
                    if(item.Differential && book!.RecheckProgram(owner!,item.Host,item.Proxy) &&
                        !next.ContainsKey(item.Host) && !book.IsDependency(item.Host))continue;
                    if(!item.Differential && !next.ContainsKey(item.Host) && !book!.IsDependency(item.Host))continue;
                    dependencies.Add(item.Host);
                }
                if(book?.IsDependency(item.Host)==true || item.Differential && owner==null && book?.KnownDependency(item.Host)==true)dependencies.Add(item.Host);
                if(!dependencies.Contains(item.Host) && item.Differential && item.Proxy!=item.DefaultProxy &&
                    applications?.Owners.RememberProgram(item.Host,item.Proxy)==true)continue;
                if(item.Proxy==item.DefaultProxy && !dependencies.Contains(item.Host) && !next.ContainsKey(item.Host))
                {
                    book?.NoteResources(item.Host,item.Resources);
                    continue;
                }
                changed|=!next.TryGetValue(item.Host,out var old) || old.Proxy!=item.Proxy;
                next[item.Host]=new(item.Proxy,Environment.TickCount64);
                updates.Add(item);
            }
            if(updates.Count==0)return;
            if(changed)
            {
                using var lifetime=CancellationTokenSource.CreateLinkedTokenSource(ct,updates[0].Generation);
                if(!await Commit(applied!,manualProxy,next,lifetime.Token))return;
            }
            else automatic=next;
            foreach(var item in updates)
            {
                book?.Remember(item.Host,0,false,item.Proxy,null,item.Differential,dependencies.Contains(item.Host));
                book?.NoteResources(item.Host,item.Resources);
            }
        }
        finally {routeLock.Release();}
    }

    async Task WatchRoutes(int physical,CancellationToken ct)
    {
        var due=new Dictionary<string,long>();
        var checking=new Dictionary<string,Task<Finding?>>();
        var window=new RouteProbeWindow();
        var waiting=new SiteWork();
        var quick=new HashSet<string>();
        var background=new Dictionary<string,string>();
        var redirects=new Dictionary<string,string>();
        var recentChecks=new Dictionary<string,long>();
        long idleAt=0;
        Task<Finding?> Probe(string host,CancellationToken detection,bool first=false)
        {
            var task=RunProbe(host,detection,first);
            _=task.ContinueWith(_=>failures.Signal(),CancellationToken.None,
                TaskContinuationOptions.ExecuteSynchronously,TaskScheduler.Default);
            return task;
        }
        async Task<Finding?> RunProbe(string host,CancellationToken detection,bool first)
        {
            try
            {
                if(first && book?.Predicted(host)==true && !Fixed(host,applied!,manualProxy))
                {
                    using var lifetime=CancellationTokenSource.CreateLinkedTokenSource(detection,ct);
                    using var client=ProxyObservationCollector.CreateProxyClient(healthPort);
                    client.Timeout=TimeSpan.FromSeconds(2);
                    var accessible=await Check(client,host,lifetime.Token);
                    if(accessible==true || accessible==null && book.IsMediaNode(host))return null;
                }
                return await Evaluate(host,physical,window,detection,ct);
            }
            catch(OperationCanceledException) when(ct.IsCancellationRequested || detection.IsCancellationRequested){}
            catch(Exception e) when(e is IOException or SocketException or ArgumentException or InvalidOperationException)
            { RoutingError="Не удалось проверить автоматический маршрут."; }
            return null;
        }
        long flushAt=0;
        Task<WindowsNetworkObserver.ProcessLink[]>? graph=null;
        string[] helpers=[];
        long nextGraph=0;
        var previous=book?.Detection.Token??default;
        if(book!=null)
            foreach(var host in book.ResumeChecks(applications?.Owners))
                waiting.Add(host,book.GroupFor(host));
        try
        {
            while(!ct.IsCancellationRequested)
            {
                long now=Environment.TickCount64;
                if(graph is {IsCompleted:true})
                {
                    if(graph.IsCompletedSuccessfully)
                    {
                        book?.LinkApplications(graph.Result);
                        applications?.Owners.CheckRelated();
                    }
                    else _=graph.Exception;
                    graph=null;
                }
                if(now>=flushAt)
                {
                    book?.ExpireHints();
                    book?.FlushLinks();
                    flushAt=now+1000;
                    if(graph==null && book?.Detection.Enabled==true)
                    {
                        var active=book.Programs(true).Concat(book.Programs(false)).Concat(book.ManualPaths()).ToArray();
                        if(active.Length!=0 && (now>=nextGraph || !active.SequenceEqual(helpers)))
                        {
                            graph=WindowsNetworkObserver.ProcessLinksAsync(ct);
                            nextGraph=now+12000;
                        }
                        helpers=active;
                    }
                }
                var detection=book?.Detection.Token??default;
                if(previous!=detection)
                {
                    // Previous-generation tasks are cancelled. Never enqueue their
                    // destinations again if a second reconnect follows the toggle.
                    await Task.WhenAll(checking.Values);
                    checking.Clear();
                    due.Clear();
                    waiting.Clear();
                    quick.Clear();background.Clear();redirects.Clear();recentChecks.Clear();
                    if(book!=null)revision=-1;
                    previous=detection;
                }
                var completed=new List<Finding>();
                var finished=checking.Where(p=>p.Value.IsCompleted).Select(p=>p.Key).ToArray();
                foreach(var key in finished.OrderByDescending(k=>checking[k].IsCompletedSuccessfully && checking[k].Result?.Redirect!=null))
                {
                    var finding=await checking[key];
                    if(finding==null){failures.RetrySoon(key);background.Remove(key);redirects.Remove(key);continue;}
                    if(finding.Settings!=applied || finding.Generation.IsCancellationRequested)continue;
                    if(recentChecks.Count>=2048)recentChecks.Remove(recentChecks.MinBy(x=>x.Value).Key);
                    if(redirects.Remove(key,out var origin) && finding.Differential)
                    {
                        book?.VerifiedDependency(key,origin);
                        if(!Fixed(origin,applied!,manualProxy))completed.Add(finding with {Host=origin,Resources=[],Redirect=null});
                    }
                    if(background.Remove(key,out var parent) && finding.Differential)
                        book?.VerifiedDependency(parent,key);
                    if(finding.Redirect is {} target && target.Contains('.') && !target.EndsWith(".local") &&
                        !target.EndsWith(".internal") && !target.EndsWith(".lan") && !target.EndsWith(".localhost") &&
                        !target.EndsWith(".home.arpa") && !Fixed(target,applied!,manualProxy))
                    {
                        if(automatic.TryGetValue(target,out var prior))
                        {
                            book?.VerifiedDependency(target,key);
                            if(prior.Proxy!=finding.DefaultProxy && !finding.Differential)
                                finding=finding with {Proxy=prior.Proxy,Resources=[],Redirect=null};
                        }
                        else if(!recentChecks.TryGetValue(target,out var checkedAt) || now-checkedAt>30000)
                        {
                            redirects[target]=key;
                            waiting.Prioritize(target,target);
                        }
                    }
                    recentChecks[key]=now;
                    if(finding.Resources.Length!=0)
                        foreach(var name in finding.Resources)
                            if(background.Count<256 && (!recentChecks.TryGetValue(name,out var at) || now-at>600000) && !automatic.ContainsKey(name)
                                && name!=finding.Redirect && name!=key && Uri.CheckHostName(name)==UriHostNameType.Dns
                                && book?.SitesUsing(name).Contains(key)==true)
                                {recentChecks.Remove(name);background.TryAdd(name,key);}
                    completed.Add(finding);
                }
                if(completed.Count!=0)await ApplyFindings(completed,ct);
                ct.ThrowIfCancellationRequested();
                foreach(var key in finished){checking.Remove(key);quick.Remove(key);waiting.Complete(key);}
                foreach(var key in due.Keys.Except(automatic.Keys).ToArray())due.Remove(key);
                while(waiting.Count<768 && failures.Reader.TryRead(out var failed))
                {
                    // Retain a failure that arrived during a running check.
                    book?.MarkFailed(failed);
                    waiting.Prioritize(failed,book?.GroupFor(failed)??failed);
                }
                while(waiting.Count<512 && failures.Discovery.TryRead(out var site))
                    if(!checking.ContainsKey(site) && (!automatic.ContainsKey(site) || !recentChecks.TryGetValue(site,out var lastCheck) || now-lastCheck>=30000))
                        waiting.Add(site,book?.GroupFor(site)??site);
                if(book!=null && revision!=book.Revision)
                {
                    await routeLock.WaitAsync(ct);
                    try
                    {
                        int expected=book.Revision;
                        applications?.Restore();
                        var saved=book.Snapshot(false).Where(r=>r.Web).Select(r=>r.Host).ToHashSet();
                        var keep=automatic.Where(x=>saved.Contains(x.Key)).ToDictionary();
                        if(await Commit(applied!,manualProxy,keep,ct))revision=expected;
                    }
                    finally { routeLock.Release(); }
                    if(RoutingError!=null)await Task.Delay(750,ct);
                }
                if(detection.IsCancellationRequested){await Task.Delay(250,ct);continue;}
                if(book!=null && waiting.Count!=0 && (finished.Length!=0 || checking.Count==0))
                    waiting.Refresh(book.GroupFor);
                if(waiting.Count>0)idleAt=now+300;
                while(waiting.Count==0 && quick.Count<2 && book?.NextForecast(checking.Keys) is {} prediction)
                {
                    quick.Add(prediction.Host);
                    checking[prediction.Host]=Probe(prediction.Host,detection,prediction.Quick);
                }
                while(checking.Count-quick.Count<RouteProbeWindow.Limit+2)
                {
                    bool reserve=checking.Count-quick.Count>=RouteProbeWindow.Limit;
                    var host=waiting.Take(checking.ContainsKey,reserve);
                    if(reserve && host==null)break;
                    if(host==null)
                    {
                        if(checking.Count-quick.Count>=2 || now<idleAt)break;
                        idleAt=now+250;
                        if(background.Keys.FirstOrDefault(h=>!recentChecks.ContainsKey(h) && !checking.ContainsKey(h)) is {} candidate)
                        {
                            recentChecks[candidate]=now;
                            checking[candidate]=Probe(candidate,detection);
                            break;
                        }
                        foreach(var done in background.Keys.Where(h=>recentChecks.ContainsKey(h) && !checking.ContainsKey(h)).ToArray())background.Remove(done);
                        host=failures.IdleApp(checking.Keys) ?? automatic.FirstOrDefault(x=>now-x.Value.At>=120000 &&
                            due.GetValueOrDefault(x.Key)<=now && !checking.ContainsKey(x.Key) &&
                            book?.Predicted(x.Key)!=true).Key;
                        if(host==null)break;
                    }
                    if(checking.ContainsKey(host))break;
                    if(book?.Predicted(host)==true)
                    {
                        waiting.Complete(host);
                        continue;
                    }
                    due[host]=now+120000;
                    checking[host]=Probe(host,detection);
                }
                await failures.WaitAsync(checking.Count==0?60:30,ct);
            }
        }
        catch(OperationCanceledException) when(ct.IsCancellationRequested){}
        finally
        {
            if(ct.IsCancellationRequested)
                book?.SuspendChecks(failures,checking.Keys.Concat(waiting.Pending),previous,applications?.Owners);
            await Task.WhenAll(checking.Values);
        }
    }
}
