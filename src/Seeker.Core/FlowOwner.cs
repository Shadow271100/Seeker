using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;

namespace Seeker.Core;

internal sealed class FlowOwner
{
    internal LearnedRoutes? Book;
    internal RouteFailures? Checks;
    long ObservationTime=>Book?.ObservationTime??Environment.TickCount64;
    readonly Dictionary<ApplicationRelay.Target,(int Port,long When,string? Path,bool Ambiguous)> seen=[];
    // Xray's access record keeps the original IP even when the dispatcher
    // selected a domain. Access records have no flow id, so never use FIFO.
    readonly Dictionary<string,(string Host,long At)> sniffed=[];
    readonly record struct Notice(ApplicationRelay.Target Key,string Via,long At,long LogTime,
        int Source=0,string? Path=null,int Pid=0);
    readonly List<Notice> routes=[],accesses=[];
    static long LogTime(string line)=>line.Length>=26 && DateTime.TryParseExact(line.AsSpan(0,26),
        "yyyy/MM/dd HH:mm:ss.ffffff",System.Globalization.CultureInfo.InvariantCulture,
        System.Globalization.DateTimeStyles.None,out var time)?time.Ticks:0;

    // stdout and stderr are read independently. Join in either order, preferring
    // the timestamp written by Xray over the time the OS delivered the line.
    void Join(Notice item,bool isAccess)
    {
        Notice route,access;
        lock(seen)
        {
            var peers=isAccess?routes:accesses;
            var own=isAccess?accesses:routes;
            peers.RemoveAll(p=>item.At-p.At>1000);
            long Delta(Notice p)=>item.LogTime!=0 && p.LogTime!=0?
                Math.Abs(item.LogTime-p.LogTime):Math.Abs(item.At-p.At)*TimeSpan.TicksPerMillisecond;
            var matches=peers.Where(p=>p.Via==item.Via && p.Key.Port==item.Key.Port &&
                p.Key.Udp==item.Key.Udp && Delta(p)<=TimeSpan.TicksPerMillisecond*(p.LogTime==0 || item.LogTime==0 ? 100 : 5)).ToArray();
            if(matches.Length==0)
            {
                if(own.Count>=256)own.RemoveAt(0);
                own.Add(item);
                return;
            }
            var exact=matches.Where(p=>item.LogTime!=0 && p.LogTime==item.LogTime).ToArray();
            if(exact.Length==1)matches=exact;
            foreach(var match in matches)peers.Remove(match);
            if(matches.Length!=1)return;
            route=isAccess?matches[0]:item;
            access=isAccess?item:matches[0];
        }
        if(IPAddress.TryParse(access.Key.Host,out _) && Uri.CheckHostName(route.Key.Host)==UriHostNameType.Dns)
            Attribute(route.Key,access.Source,access.Pid,access.Path);
    }
    static readonly Regex Sniff=new(@"\[Info\] \[(\d+)\] app/dispatcher: sniffed domain: ([\w.-]+)");
    static readonly Regex Dispatch=new(@"\[Info\] \[(\d+)\] app/dispatcher: .*?taking detour \[([\w-]+)\] for \[(tcp|udp):(\[[^\]]+\]|[^: ]+):(\d+)\]");
    void Routed(string line)
    {
        var stamp=Environment.TickCount64;
        lock(seen)
        {
            if(line.Contains("sniffed domain:"))
            {
                var hit=Sniff.Match(line);
                if(!hit.Success)return;
                if(sniffed.Count>=512)sniffed.Remove(sniffed.Keys.First());
                sniffed[hit.Groups[1].Value]=(hit.Groups[2].Value.TrimEnd('.').ToLowerInvariant(),stamp);
                return;
            }
            var m=Dispatch.Match(line);
            if(!m.Success || !ushort.TryParse(m.Groups[5].Value,out var port))return;
            var id=m.Groups[1].Value;
            string host=m.Groups[4].Value.Trim('[',']').TrimEnd('.').ToLowerInvariant();
            if(sniffed.Remove(id,out var hint) && stamp-hint.At<5000 && IPAddress.TryParse(host,out _))host=hint.Host;
            Join(new(new(host,port,m.Groups[3].Value=="udp"),m.Groups[2].Value,stamp,LogTime(line)),false);
        }
    }
    static readonly Regex Access=new(@" from (?:tcp:|udp:)?(?:\[[^\]]+\]|[\d.]+):(\d+) accepted (tcp|udp):(\[[^\]]+\]|[^: ]+):(\d+) \[tun (?:->|>>) (adaptive|proxy|direct|app-proxy|app-direct)\]");
    internal void Observe(string line)
    {
        if(line.Length>2048)return;
        if(line.Contains("app/dispatcher:")){Routed(line);return;}
        if(!line.Contains(" accepted "))return;
        var m=Access.Match(line);
        if(!m.Success || !ushort.TryParse(m.Groups[1].Value,out var source) ||
           !ushort.TryParse(m.Groups[4].Value,out var port))return;
        var host=m.Groups[3].Value.Trim('[',']').ToLowerInvariant();
        var key=new ApplicationRelay.Target(host,port,m.Groups[2].Value=="udp");
        int pid=0;
        var stamp=Environment.TickCount64;
        var path=source==0?null:Resolve(key,source,out pid);
        Attribute(key,source,pid,path);
        Join(new(key,m.Groups[5].Value,stamp,LogTime(line),source,path,pid),true);
    }
    void Attribute(ApplicationRelay.Target key,int source,int pid,string? path)
    {
        if(path!=null && pid!=Environment.ProcessId)
            Book?.ObserveConnection(path,pid,key,Environment.TickCount64);
        if(pid!=Environment.ProcessId)Checks?.ObserveTarget(key);
        Track(key,source,path);
        if(path!=null && pid!=Environment.ProcessId && IsBrowser(path) && key.Port==443)
            Checks?.Discover(key.Host);
        if(path!=null && !IsBrowser(path) && pid!=Environment.ProcessId && key is {Port:443,Udp:false} &&
            Book?.NeedsOwnerCheck(key.Host,path)==true)
            Checks?.ObserveApp(key.Host);
    }
    void Track(ApplicationRelay.Target key,int source,string? path)
    {
        lock(seen)
        {
            long now=ObservationTime;
            bool recent=seen.TryGetValue(key,out var last) && now-last.When<15000;
            bool sameOwner=path!=null && StringComparer.OrdinalIgnoreCase.Equals(path,last.Path);
            bool ambiguous=recent && (last.Ambiguous || !sameOwner &&
                (last.Port!=source || last.Path!=null && path!=null));
            if(seen.Count>=2048)seen.Remove(seen.Keys.First());
            seen[key]=(source,now,path,ambiguous);
        }
    }

    // Carry only the owner of an interrupted HTTPS check. Xray flow IDs and
    // pending log matches belong to the old process and must never cross over.
    internal Action<FlowOwner>? CaptureOwner(string host)
    {
        var key=new ApplicationRelay.Target(host,443,false);
        lock(seen)
        {
            if(!seen.TryGetValue(key,out var row) || Lookup(key)==null)return null;
            return next=>
            {
                lock(next.seen)
                    if(next.seen.Count<2048 && next.ObservationTime-row.When<=30000)
                        next.seen.TryAdd(key,row);
            };
        }
    }

    internal void CheckRelated()
    {
        ApplicationRelay.Target[] targets;
        lock(seen)targets=seen.Keys.Where(k=>k is {Port:443,Udp:false}).ToArray();
        foreach(var key in targets)
            if(Lookup(key) is {} owner && Book?.KnownApp(owner)==false && Book?.NeedsOwnerCheck(key.Host,owner)==true)
                Checks?.Request(key.Host);
    }

    internal bool RememberProgram(string host,bool proxy)
    {
        if(Book==null || Lookup(new(host,443,false)) is not {} program)return false;
        Book.Remember(host,0,false,proxy,program);
        return true;
    }

    internal static bool IsBrowser(string path)=>Path.GetFileNameWithoutExtension(path).ToLowerInvariant()
        is "chrome" or "browser" or "msedge" or "firefox" or "brave" or "opera" or "vivaldi";

    internal string? Lookup(ApplicationRelay.Target key,bool allowCurrent=false)
    {
        string? path;
        lock(seen)
        {
            if(!seen.TryGetValue(key,out var row)||row.Ambiguous||ObservationTime-row.When>30000)return null;
            path=row.Path;
        }
        if(path!=null && IsBrowser(path))return null;
        return !allowCurrent && StringComparer.OrdinalIgnoreCase.Equals(path,Environment.ProcessPath)?null:path;
    }
    static string? Resolve(ApplicationRelay.Target key,int source,out int pid)
    {
        pid=0;
        try
        {
            var ids=new HashSet<int>();
            foreach(int family in new[]{2,23})
            {
                bool v6=family==23;
                uint size=0;
                uint Read(IntPtr ptr)=>key.Udp?GetExtendedUdpTable(ptr,ref size,false,family,1,0):
                    GetExtendedTcpTable(ptr,ref size,false,family,5,0);
                if(Read(IntPtr.Zero)!=122 || size<4 || size>16000000)return null;
                size+=4096; // Allow new connections between the size query and the read.
                int capacity=(int)size;
                var ptr=Marshal.AllocHGlobal(capacity);
                try
                {
                    if(Read(ptr)!=0)return null;
                    int width=key.Udp?(v6?28:12):(v6?56:24);
                    int n=Marshal.ReadInt32(ptr);
                    if(n<0||n>(capacity-4)/width)return null;
                    for(int i=0;i<n;i++)
                    {
                        var row=ptr+4+i*width;
                        int Port(int offset)=>(ushort)IPAddress.NetworkToHostOrder(Marshal.ReadInt16(row,offset));
                        if(Port(v6?20:key.Udp?4:8)!=source || !key.Udp && Port(v6?44:16)!=key.Port)continue;
                        ids.Add(Marshal.ReadInt32(row,width-4));
                    }
                }
                finally{Marshal.FreeHGlobal(ptr);}
            }
            if(ids.Count!=1 || ids.Single()<=4)return null;
            pid=ids.Single();
            using var p=Process.GetProcessById(pid);
            string? path=p.MainModule?.FileName;
            if(path==null || !Path.IsPathFullyQualified(path) || path.StartsWith(@"\\") ||
                !path.EndsWith(".exe",StringComparison.OrdinalIgnoreCase) ||
                path.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.Windows)+@"\",StringComparison.OrdinalIgnoreCase) ||
                p.ProcessName.ToLowerInvariant() is "xray" or "mihomo" or "sing-box")return null;
            return path;
        }
        catch(Exception){return null;}
    }
    [DllImport("iphlpapi.dll")] static extern uint GetExtendedTcpTable(IntPtr p,ref uint size,bool sort,int family,int type,uint reserved);
    [DllImport("iphlpapi.dll")] static extern uint GetExtendedUdpTable(IntPtr p,ref uint size,bool sort,int family,int type,uint reserved);
}

internal sealed class UdpPattern
{
    long last,interval;
    int uniform;
    internal bool Retry(int sent,long elapsed,long now,bool hardError)
    {
        if(hardError)return true;
        long gap=now-last;
        if(sent>=2 && interval>0 && Math.Abs(gap-interval)<=Math.Max(12,interval/6))uniform++;
        else uniform=0;
        last=now;interval=gap;
        if(sent<2 || elapsed<1800)return false;
        // A regular stream with no replies is commonly telemetry. A gap or
        // backoff permits a trial. Never replay a packet as a probe.
        return uniform==0 && (sent<6 || gap>=350);
    }
}
