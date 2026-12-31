using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;

namespace Seeker.Core;

public sealed partial class LearnedRoutes
{
    // A repeat failure on separate visits can justify a reversible VPN trial,
    // never a permanent relationship or an exception that bypasses the VPN.
    internal void ObserveFailure(ApplicationRelay.Target key)
    {
        lock(gate)
        {
            if(!Enabled() || !PublicName(key.Host) || IsRoot(key.Host))return;
            long now=ObservationTime;
            var possible=visits.Where(v=>IsRoot(v.Value.Site) && now-v.Value.Last<=120000).Take(2).ToArray();
            if(possible.Length!=1)return;
            var visit=possible[0].Value;
            if(!visit.Children.ContainsKey(key.Host) || visit.Uncertain.Contains(key.Host) ||
                links?.IsSeparated(visit.Site,key.Host)==true ||
                !rows.Any(r=>r.Web && r.Host==visit.Site && r.Proxy))return;
            var edge=new Edge(visit.Site,key.ToString());
            if(candidates.TryGetValue(edge,out var prior) && prior.Visit!=visit.Start && now-prior.Last<=600000)
            {
                if(policyHints.Count>=512)policyHints.Remove(policyHints.MinBy(x=>x.Value.At).Key);
                policyHints[key.Host]=(visit.Site,now);
                Interlocked.Increment(ref revision);
            }
            if(candidates.Count>=1024)candidates.Remove(candidates.MinBy(x=>x.Value.Last).Key);
            candidates[edge]=(visit.Start,now);
        }
    }
    internal void ExpireHints()
    {
        lock(gate)
        {
            var now=ObservationTime;
            foreach(var pair in policyHints.Where(p=>now-p.Value.At>120000).ToArray())
            {
                policyHints.Remove(pair.Key);
                Interlocked.Increment(ref revision);
            }
        }
    }
    // Recent traffic prioritizes the independent sweep even when Windows
    // can no longer resolve the owner of a short-lived connection.
    readonly Dictionary<string,long> seenEndpoints=[];
    internal void ObserveEndpoint(ApplicationRelay.Target target)
    {
        if(!SystemTunSession.PublicSite(target.Host))return;
        lock(gate)
        {
            if(!Enabled())return;
            if(seenEndpoints.Count>=4096 && !seenEndpoints.ContainsKey(target.Host))
                seenEndpoints.Remove(seenEndpoints.Keys.First());
            seenEndpoints[target.Host]=ObservationTime;
        }
    }
    internal long LastSeen(string host)
    {
        lock(gate)return seenEndpoints.GetValueOrDefault(host);
    }
    // A public resource explicitly declared both in the page and its CSP
    // can be prepared before the first browser connection. Do not fetch it.
    internal void PrepareDeclared(string site,string[] names,string[] patterns)
    {
        lock(gate)
        {
            if(!Enabled() || !IsRoot(site))return;
            foreach(var name in names.Where(n=>n!=site && PublicName(n) &&
                patterns.Any(p=>p==n || p.StartsWith("*.") && n.EndsWith(p[1..],StringComparison.Ordinal)))
                .Distinct().Take(32))
            {
                if(IsRoot(name) || links?.IsSeparated(site,name)==true)continue;
                if(policyHints.TryGetValue(name,out var previous) && previous.Parent!=site)
                {
                    policyHints[name]=("",ObservationTime);
                    Interlocked.Increment(ref revision);
                    continue;
                }
                if(policyHints.Count>=512)policyHints.Remove(policyHints.MinBy(x=>x.Value.At).Key);
                policyHints[name]=(site,ObservationTime);
                Interlocked.Increment(ref revision);
            }
        }
    }
    // DNS names only. Never retain signed URLs, headers or response bodies.
    readonly Dictionary<string,string[]> policies=new();
    internal void NotePolicy(string site,string[] patterns)
    {
        lock(gate)
        {
            if(!Enabled() || !IsRoot(site))return;
            if(policies.Count>=512 && !policies.ContainsKey(site))policies.Remove(policies.Keys.First());
            policies[site]=patterns;
            foreach(var history in browserHosts.Values)
                if(history.ContainsKey(site))foreach(var name in history.Keys)MatchPolicy(history,name,ObservationTime);
        }
    }
    void MatchPolicy(Dictionary<string,long> history,string host,long now)
    {
        if(!history.TryGetValue(host,out var at) || now-at>120000)return;
        string? match=null;
        foreach(var (site,patterns) in policies)
        {
            if(site==host || !history.TryGetValue(site,out var start) || now-start>120000 ||
               at<start-1000 || links?.IsSeparated(site,host)==true ||
               !patterns.Any(p=>p==host || p.StartsWith("*.") && host.EndsWith(p[1..],StringComparison.Ordinal)))continue;
            if(match!=null){if(policyHints.Remove(host))Interlocked.Increment(ref revision);return;}
            match=site;
        }
        // A CSP allow-list alone is not proof. Only forecast the observed exact
        // host through a unique VPN parent, never a wildcard or a direct bypass.
        if(match==null || !rows.Any(r=>r.Web && r.Host==match && r.Proxy) ||
            rows.Any(r=>r.Web && r.Host==host) || manualSites.Contains(host))return;
        if(!policyHints.TryGetValue(host,out var old) || old.Parent!=match || old.At<now-120000)
        {
            if(policyHints.Count>=512)policyHints.Remove(policyHints.MinBy(x=>x.Value.At).Key);
            policyHints[host]=(match,now);
            Interlocked.Increment(ref revision);
        }
        else policyHints[host]=(match,now);
    }
    readonly Dictionary<string,(string Parent,long At)> policyHints=[];
}

public sealed partial class SystemTunSession
{
    static readonly Regex EmbeddedResource=new(
        """(?:\b(?:fetch|import|WebSocket|EventSource|Worker|url)\s*\(\s*|["']?(?:apiUrl|baseUrl|uploadUrl|endpoint|assetPrefix|cdnUrl|src|poster)["']?\s*[:=]\s*)["']?(?:https?:|wss?:)?//([a-z0-9.-]+)(?=[:/"'?#\s)])""",
        RegexOptions.IgnoreCase|RegexOptions.CultureInvariant,TimeSpan.FromMilliseconds(100));
    internal static string[] ExtractResources(string text)
    {
        text=text.Replace(@"\/","/");
        return ResourceUrl.Matches(text).Concat(EmbeddedResource.Matches(text))
            .Select(m=>m.Groups[1].Value.ToLowerInvariant()).Where(PublicSite)
            .Distinct().Take(512).ToArray();
    }
    internal static bool PublicSite(string name)=>name.Length<=253 && name.Contains('.') &&
        Uri.CheckHostName(name)==UriHostNameType.Dns && !IPAddress.TryParse(name,out _) &&
        !new[]{".local",".localhost",".internal",".lan",".home.arpa"}.Any(s=>name.EndsWith(s,StringComparison.OrdinalIgnoreCase));
    internal static string[] PolicyHosts(IEnumerable<string> headers)
    {
        var names=new HashSet<string>();
        foreach(var part in headers.SelectMany(x=>x.Split(';')))
        {
            var words=part.Split((char[]?)null,StringSplitOptions.RemoveEmptyEntries);
            if(words.Length<2 || words[0] is not ("connect-src" or "img-src" or "media-src" or "script-src" or "worker-src"))continue;
            foreach(var word in words.Skip(1))
            {
                var value=word.ToLowerInvariant();
                if(value.StartsWith("https://"))value=value[8..];
                if(value.StartsWith("wss://"))value=value[6..];
                var host=value.Split('/',':')[0];
                var suffix=host.StartsWith("*.")?host[2..]:host;
                if(PublicSite(suffix) && !(host.StartsWith("*.") && suffix.Split('.') is [{Length:<=3},{Length:2}]))names.Add(host);
                if(names.Count>=256)return names.ToArray();
            }
        }
        return names.ToArray();
    }

    internal sealed class Sweep
    {
        internal const int Limit=3, Spacing=350;
        readonly Dictionary<string,long> due=new();
        readonly HashSet<string> busy=[];
        long next;
        internal (string Host,bool Proxy)? Take(IEnumerable<(string Host,bool Proxy)> roots,Func<string,long> seen,long now)
        {
            if(busy.Count>=Limit || now<next)return null;
            var chosen=roots.Where(x=>!busy.Contains(x.Host) && due.GetValueOrDefault(x.Host)<=now)
                .OrderByDescending(x=>seen(x.Host)).ThenBy(x=>due.GetValueOrDefault(x.Host)).FirstOrDefault();
            if(chosen.Host==null)return null;
            busy.Add(chosen.Host);
            next=now+Spacing;
            return chosen;
        }
        internal void Complete(string host,bool ok,long now)
        {
            busy.Remove(host);
            if(due.Count>=8192)due.Remove(due.MinBy(x=>x.Value).Key);
            due[host]=now+(ok?1800000:60000);
        }
    }

    async Task ExploreSites(int physical,CancellationToken stopToken)
    {
        if(book==null)return;
        var sweep=new Sweep();
        var active=new Dictionary<string,Task<bool>>();
        try
        {
            while(!stopToken.IsCancellationRequested)
            {
                foreach(var (name,task) in active.Where(x=>x.Value.IsCompleted).ToArray())
                {
                    active.Remove(name);
                    sweep.Complete(name,await task,Environment.TickCount64);
                }
                var generation=book.Detection.Token;
                var settings=applied;
                if(!generation.IsCancellationRequested && settings!=null && active.Count<Sweep.Limit)
                {
                    var roots=SiteRoutes(settings,manualProxy).Select(x=>(x.Host,Proxy:x.Via=="proxy"))
                        .Concat(automatic.Select(p=>(Host:p.Key,p.Value.Proxy)))
                        .Where(x=>PublicSite(x.Host)).DistinctBy(x=>x.Host);
                    if(sweep.Take(roots,book.LastSeen,Environment.TickCount64) is {} selected)
                        active.Add(selected.Host,ReadSite(selected,settings,generation));
                }
                await Task.Delay(Sweep.Spacing,stopToken);
            }
        }
        catch(OperationCanceledException) when(stopToken.IsCancellationRequested){}
        finally {await Task.WhenAll(active.Values);}

        async Task<bool> ReadSite((string Host,bool Proxy) selected,SystemTunSettings settings,CancellationToken generation)
        {
            try
            {
                string host=selected.Host;
                using var life=CancellationTokenSource.CreateLinkedTokenSource(stopToken,generation);
                life.CancelAfter(5000);
                var ct=life.Token;
                using var client=selected.Proxy?ProxyObservationCollector.CreateProxyClient(healthPort):DirectProbe(physical);
                using var req=new HttpRequestMessage(HttpMethod.Get,new UriBuilder("https",host).Uri);
                using var result=await client.SendAsync(req,HttpCompletionOption.ResponseHeadersRead,ct);
                if(!ReferenceEquals(settings,applied))return false;
                if(!result.IsSuccessStatusCode)return (int)result.StatusCode<500;
                ct.ThrowIfCancellationRequested();
                var patterns=result.Headers.TryGetValues("Content-Security-Policy",out var policy)?PolicyHosts(policy):[];
                book.NotePolicy(host,patterns);
                if(result.Content.Headers.ContentType?.MediaType is not ("text/html" or "application/xhtml+xml" or "application/json" or "text/javascript" or "application/javascript" or "text/css"))return true;
                var data=new byte[262144];
                await using var stream=await result.Content.ReadAsStreamAsync(ct);
                int n=await stream.ReadAtLeastAsync(data,data.Length,false,ct);
                var names=ExtractResources(Encoding.UTF8.GetString(data,0,n));
                ct.ThrowIfCancellationRequested();
                if(ReferenceEquals(settings,applied))
                {
                    book.NoteResources(host,names);
                    if(selected.Proxy)book.PrepareDeclared(host,names,patterns);
                }
                return true;
            }
            catch(Exception ex) when(ex is HttpRequestException or IOException or OperationCanceledException or SocketException or ArgumentException or RegexMatchTimeoutException or InvalidOperationException or UriFormatException){return false;}
        }
    }
}
