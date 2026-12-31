using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Win32;
using Registry = Seeker.Core.PortableRegistry;

namespace Seeker.Core;

public sealed record LearnedRoute(string Host,int Port,bool Udp,bool Proxy,string? Program,DateTimeOffset At)
{
    public string? Reason {get;init;}
    public string? ForecastParent {get;init;}
    public bool Pinned {get;init;}
    public bool Dependency {get;init;}
    public bool Web=>Port==0;
    public string Caption=>Web?Host:$"{(Udp?"UDP":"TCP")} {Host}:{Port}";
}

public sealed class RouteDetection
{
    readonly object gate=new();
    CancellationTokenSource? active=new();
    internal CancellationToken Token { get { lock(gate)return active?.Token??new CancellationToken(true); } }
    public bool Enabled
    {
        get { lock(gate)return active!=null; }
        set
        {
            CancellationTokenSource? old;
            lock(gate)
            {
                if(value==(active!=null))return;
                old=active;
                active=value?new():null;
            }
            old?.Cancel();
        }
    }
}

public sealed partial class LearnedRoutes
{
    readonly object gate=new();
    public RouteDetection Detection { get; init; }=new();
    readonly List<LearnedRoute> rows=[];
    // Program decisions outlive the bounded endpoint history.
    sealed record Decision(bool Proxy,string? Source=null,string? EvidenceHost=null,string? Reason=null,DateTimeOffset? At=null,string? Endpoint=null);
    internal bool KnownApp(string path)
    {
        lock(gate)return programs.ContainsKey(path) && !manualApps.Contains(path);
    }
    public string? ProgramReason(string path)
    {
        lock(gate)return programs.GetValueOrDefault(path)?.Reason;
    }
    internal string? EvidenceOwner(string host)
    {
        lock(gate)
        {
            var owners=programs.Where(x=>x.Value.EvidenceHost==host && !manualApps.Contains(x.Key)).Take(2).ToArray();
            return owners.Length==1?owners[0].Key:null;
        }
    }
    internal bool RecheckProgram(string path,string host,bool via)
    {
        lock(gate)
        {
            if(!Enabled() || !KnownApp(path) || !PublicName(host))return false;
            var previous=programs[path];
            // Only the original deciding service can reverse the entire application.
            // Legacy decisions can use a single unambiguous service.
            if(previous.EvidenceHost!=host)
            {
                if(previous.EvidenceHost!=null || previous.Reason!=null)return false;
                var hosts=edges.Where(e=>StringComparer.OrdinalIgnoreCase.Equals(e.Parent,path) && PublicName(e.Child))
                    .Select(e=>e.Child).Distinct().Take(2).ToArray();
                if(hosts.Length!=1 || hosts[0]!=host)return false;
            }
            if(previous.Proxy!=via)
            {
                programs[path]=new(via,EvidenceHost:host,Reason:$"Повторная проверка {host}: предпочтителен {(via?"Proxy":"Direct")}",At:DateTimeOffset.UtcNow);
                Save();
            }
            return true;
        }
    }
    internal string[] ManualPaths(){lock(gate)return manualApps.ToArray();}
    readonly HashSet<string> related=new(StringComparer.OrdinalIgnoreCase);
    readonly Dictionary<string,string> displayParents=new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string,string> DisplayParents(){lock(gate)return new(displayParents,StringComparer.OrdinalIgnoreCase);}
    internal void LinkApplications(WindowsNetworkObserver.ProcessLink[] graph)
    {
        var index=graph.DistinctBy(x=>x.Id).ToDictionary(x=>x.Id);
        static bool Member(string path)=>Path.IsPathFullyQualified(path) && !FlowOwner.IsBrowser(path) &&
            Path.GetFileName(path).ToLowerInvariant() is not ("steam.exe" or "explorer.exe" or "epicgameslauncher.exe" or "cmd.exe" or "powershell.exe");
        var links=new Dictionary<int,List<int>>();
        void Connect(int a,int b)
        {
            if(!links.TryGetValue(a,out var list))links[a]=list=[];
            list.Add(b);
        }
        foreach(var child in index.Values)
        {
            if(!index.TryGetValue(child.Parent,out var parent) || parent.Born<=0 || parent.Born>child.Born ||
                !Member(child.Path) || !Member(parent.Path))continue;
            var home=Path.GetDirectoryName(parent.Path);
            if(string.IsNullOrEmpty(home) || Path.GetPathRoot(home)==home ||
                !child.Path.StartsWith(home+Path.DirectorySeparatorChar,StringComparison.OrdinalIgnoreCase))continue;
            Connect(parent.Id,child.Id);
            Connect(child.Id,parent.Id);
        }
        lock(gate)
        {
            related.Clear();
            if(!Detection.Enabled)return;
            var queue=new Queue<int>(index.Values.Where(p=>programs.ContainsKey(p.Path)||manualApps.Contains(p.Path)).Select(p=>p.Id));
            var visited=new HashSet<int>();
            while(queue.TryDequeue(out var id))
            {
                if(!visited.Add(id) || !links.TryGetValue(id,out var neighbors))continue;
                related.Add(index[id].Path);
                var child=index[id];
                if(neighbors.Contains(child.Parent) && index.TryGetValue(child.Parent,out var parent) &&
                    !StringComparer.OrdinalIgnoreCase.Equals(child.Path,parent.Path) &&
                    !StringComparer.OrdinalIgnoreCase.Equals(displayParents.GetValueOrDefault(child.Path),parent.Path))
                {
                    displayParents[child.Path]=parent.Path;
                    dirty=true;Interlocked.Increment(ref dependencyVersion);
                }
                foreach(var next in neighbors)queue.Enqueue(next);
            }
        }
    }
    sealed record State(LearnedRoute[] Addresses,Dictionary<string,Decision> Programs,Edge[]? Dependencies=null,LearnedRoute[]? Forecasts=null,Dictionary<string,string>? DisplayParents=null,Edge[]? VerifiedEdges=null);
    readonly Dictionary<string,Decision> programs=new(StringComparer.OrdinalIgnoreCase);
    readonly string? name;
    public bool StorageError {get;private set;}
    public int Revision=>Volatile.Read(ref revision);
    int revision;
    readonly bool unreadable;
    public LearnedRoutes(Guid adapter):this(adapter==Guid.Empty?null:"Routes-"+adapter.ToString("N")){}
    internal LearnedRoutes(string? key)
    {
        name=key;
        if(name==null || !OperatingSystem.IsWindows())return;
        try
        {
            using var k=Registry.CurrentUser.OpenSubKey(@"Software\Seeker\Desktop");
            if(k?.GetValue(name) is byte[] data)
            {
                var plain=new WindowsUserProtector().Unprotect(data);
                try
                {
                    if(plain[0]=='[')
                    {
                        rows.AddRange(JsonSerializer.Deserialize<LearnedRoute[]>(plain)!);
                    }
                    else
                    {
                        var state=JsonSerializer.Deserialize<State>(plain)!;
                        rows.AddRange(state.Addresses);
                        foreach(var p in state.DisplayParents??[])displayParents[p.Key]=p.Value;
                        foreach(var entry in (state.Forecasts??[]))
                            if(entry.Web && entry.ForecastParent is {} parent &&
                                (SubdomainOf(entry.Host,parent) || (state.VerifiedEdges??[]).Contains(new Edge(parent,entry.Host))) &&
                                !rows.Any(r=>r.Web && r.Host==entry.Host))
                                predictions[entry.Host]=entry;
                        foreach(var edge in state.VerifiedEdges??[])
                        {
                            verifiedEdges.Add(edge);
                            edges.Add(edge);
                        }
                        // Old edges did not record evidence. Keep only DNS descendants.
                        foreach(var edge in state.Dependencies??[])
                            if(SubdomainOf(edge.Child,edge.Parent) && !edges.Contains(edge))edges.Add(edge);
                        foreach(var pair in state.Programs)
                            if(pair.Value.Source==null && !FlowOwner.IsBrowser(pair.Key))programs[pair.Key]=pair.Value;
                    }
                    // Older builds stored single-server confirmations only in address history.
                    foreach(var row in rows.OrderByDescending(r=>r.At))
                        if(row.Program is {} path && !FlowOwner.IsBrowser(path))
                            programs.TryAdd(path,new(row.Proxy));
                }
                finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(plain); }
            }
        }
        catch(Exception){StorageError=true;unreadable=true;}
    }
    void Save(bool routesChanged=true)
    {
        dirty=false;
        if(routesChanged)Interlocked.Increment(ref revision);
        if(unreadable)return;
        if(name==null || !OperatingSystem.IsWindows())return;
        try
        {
            var data=JsonSerializer.SerializeToUtf8Bytes(new State(rows.ToArray(),programs,edges.ToArray(),predictions.Values.ToArray(),displayParents,verifiedEdges.ToArray()));
            try
            {
                using var k=Registry.CurrentUser.CreateSubKey(@"Software\Seeker\Desktop");
                k.SetValue(name,new WindowsUserProtector().Protect(data),RegistryValueKind.Binary);
                StorageError=false;
            }
            finally {System.Security.Cryptography.CryptographicOperations.ZeroMemory(data);}
        }
        catch(Exception){StorageError=true;}
    }
    public LearnedRoute[] Snapshot(bool includeForecasts=true)
    {
        lock(gate)return includeForecasts?rows.Concat(predictions.Values).ToArray():rows.ToArray();
    }
    public void PinEndpoint(LearnedRoute route)
    {
        if(route.Web)return;
        lock(gate)
        {
            rows.RemoveAll(r=>r.Host==route.Host && r.Port==route.Port && r.Udp==route.Udp);
            rows.Add(route with {Pinned=true,Program=null});
            Save();
        }
    }
    internal void Remember(string host,int port,bool udp,bool proxy,string? program,bool verified=true,bool dependency=false)
    {
        lock(gate)
        {
            if(!Detection.Enabled)return;
            if(program!=null && FlowOwner.IsBrowser(program))program=null;
            if(verified)ConfirmConnections(host,program,ObservationTime);
            // HTTPS discovered in a native app must not silently reroute a browser.
            if(program!=null && manualApps.Contains(program))return;
            if(port==0 && program!=null)
            {
                if(programs.TryGetValue(program,out var previous) && previous.Proxy==proxy)return;

                programs[program]=new(proxy,EvidenceHost:host,Reason:$"Проверка HTTPS: {host}",At:DateTimeOffset.UtcNow);
                Save();
                return;
            }
            var old=rows.FirstOrDefault(x=>x.Host==host && x.Port==port && x.Udp==udp);
            if(old?.Pinned==true)return;
            if(old!=null)rows.Remove(old);
            if(port==0){predictions.Remove(host);forecasts.Remove(host);}
            rows.Add(new(host,port,udp,proxy,program??(old?.Proxy==proxy?old.Program:null),DateTimeOffset.UtcNow){Reason=port==0?(verified?"Сравнение Direct и Proxy":"Проверка зависимости"):"Ответ на пробном маршруте",Dependency=dependency || old?.Dependency==true});
            if(program!=null && !manualApps.Contains(program) && !programs.ContainsKey(program))
                programs[program]=new(proxy,Reason:$"Ответ {(udp?"UDP":"TCP")} {host}:{port}",At:DateTimeOffset.UtcNow,Endpoint:new ApplicationRelay.Target(host,port,udp).ToString());
            Save();
        }
    }
    public void Forget(IEnumerable<LearnedRoute> entries,IEnumerable<string> programs)
    {
        var remove=entries.Select(x=>(x.Host,x.Port,x.Udp)).ToHashSet();
        var paths=programs.ToHashSet(StringComparer.OrdinalIgnoreCase);
        lock(gate)
        {

            int changes=paths.Count(this.programs.Remove);
            changes+=rows.RemoveAll(x=>remove.Contains((x.Host,x.Port,x.Udp)));
            for(int i=0;i<rows.Count;i++)
                if(rows[i].Program is {} path && paths.Contains(path))
                {rows[i]=rows[i] with {Program=null};changes++;}
            var deletedSites=remove.Where(x=>x.Port==0).Select(x=>x.Host).ToHashSet();
            foreach(var pair in predictions.Where(p=>deletedSites.Contains(p.Key) || deletedSites.Contains(p.Value.ForecastParent!)).ToArray())
                if(predictions.Remove(pair.Key))changes++;
            changes+=edges.RemoveAll(e=>paths.Contains(e.Parent) || deletedSites.Contains(e.Parent) || deletedSites.Contains(e.Child));
            verifiedEdges.RemoveWhere(e=>paths.Contains(e.Parent) || deletedSites.Contains(e.Parent) || deletedSites.Contains(e.Child));
            if(changes>0){ResetVisits();Save();}
        }
    }
    internal void Remove(string host,int port,bool udp)
    {
        lock(gate)if(rows.RemoveAll(r=>r.Host==host && r.Port==port && r.Udp==udp)>0)
        {
            if(port==0) { edges.RemoveAll(e=>e.Parent==host || e.Child==host); verifiedEdges.RemoveWhere(e=>e.Parent==host || e.Child==host); }
            Save();
        }
    }
    public string[] Programs(bool proxy)
    {
        lock(gate)return programs.Where(p=>p.Value.Proxy==proxy).Select(p=>p.Key).Order().ToArray();
    }
    internal bool ProgramReply(string path,bool original,bool actual,string? destination=null,string? host=null)
    {
        if(original==actual || !Detection.Enabled)return false;
        lock(gate)
        {
            // Ignore late replies from the previous route or a removed program.
            if(manualApps.Contains(path) || !programs.TryGetValue(path,out var current) || current.Proxy!=original)return false;

            if(host!=null && current.EvidenceHost!=null && host!=current.EvidenceHost)return false;
            if(destination!=null && current.Endpoint!=null && current.Endpoint!=destination)return false;
            programs[path]=new(actual,EvidenceHost:current.EvidenceHost,Endpoint:current.Endpoint,Reason:$"Ответ после сбоя: {destination}",At:DateTimeOffset.UtcNow);
            Save();
            return true;
        }
    }

    internal void InsertPrograms(JsonObject routing,SystemTunSettings settings)
    {
        var rules=routing["rules"]!.AsArray();
        int at=rules.Count-1;
        // A learned process is a fallback for destinations without a domain decision.
        foreach(bool via in new[]{false,true})
        {
            var paths=Programs(via).Except(settings.DirectApplications.Concat(settings.VpnApplications??[]),StringComparer.OrdinalIgnoreCase)
                .Select(p=>(JsonNode?)JsonValue.Create(p.Replace('\\','/'))).ToArray();
            if(paths.Length>0)rules.Insert(at++,new JsonObject{["type"]="field",["inboundTag"]=new JsonArray("tun"),
                ["process"]=new JsonArray(paths),["outboundTag"]=via?"app-proxy":"app-direct"});
        }
    }
}
