using System.Net;

namespace Seeker.Core;

public sealed partial class LearnedRoutes
{
    // Only confirmed edges are persisted. Visits and tentative correlations stay in memory.
    sealed record Edge(string Parent,string Child);
    readonly List<Edge> edges=[];
    readonly HashSet<Edge> verifiedEdges=[];
    readonly Dictionary<(string Path,int Pid,string Site),Visit> visits=[];
    readonly Dictionary<Edge,(long Visit,long Last)> candidates=[];
    readonly Dictionary<string,Dictionary<string,long>> recentApps=new(StringComparer.OrdinalIgnoreCase);
    sealed class Visit(string site,long start)
    {
        internal readonly string Site=site;
        internal readonly long Start=start;
        internal long Last=start;
        internal readonly Dictionary<string,long> Children=[];
        internal readonly HashSet<string> Uncertain=[];
    }
    readonly Dictionary<string,HashSet<string>> resources=new();
    readonly Dictionary<(string Path,int Pid),Dictionary<string,long>> browserHosts=[];

    public string DomainReport()
    {
        lock(gate)
        {
            var names=edges.Where(e=>PublicName(e.Child) &&
                (Path.IsPathFullyQualified(e.Parent)||links?.IsSeparated(e.Parent,e.Child)!=true))
                .Select(e=>Path.GetFileName(e.Parent)+" → "+e.Child).Distinct().Order().ToArray();
            return names.Length==0?"Подтверждённых связей пока нет.":string.Join(Environment.NewLine,names);
        }
    }

    internal bool KnownDependency(string host)
    {
        lock(gate)return edges.Any(e=>e.Child==host && programs.ContainsKey(e.Parent) && !manualApps.Contains(e.Parent));
    }

    internal bool NeedsOwnerCheck(string host,string path)
    {
        lock(gate)return Enabled() && PublicName(host) && !manualApps.Contains(path) &&
            (programs.ContainsKey(path) || related.Contains(path) || rows.Any(r=>r.Web && r.Host==host));
    }

    // Public HTML is never saved. A reference alone must not create a rule:
    // require the browser process to actually contact both destinations.
    internal void NoteResources(string site,string[] names)
    {
        lock(gate)
        {
            if(!Enabled() || !PublicName(site) || names.Length==0)return;
            if(resources.Count>=512 && !resources.ContainsKey(site))resources.Remove(resources.Keys.First());
            resources[site]=names.Where(h=>h!=site && PublicName(h)).Concat(resources.GetValueOrDefault(site)??[]).Distinct().Take(512).ToHashSet();
            foreach(var recent in browserHosts.Values)MatchResources(recent,site,ObservationTime);
        }
    }
    void MatchResources(Dictionary<string,long> recent,string site,long now)
    {
        if(!IsRoot(site) || !recent.TryGetValue(site,out var start) || now-start>120000 ||
            !resources.TryGetValue(site,out var names))return;
        foreach(var child in names)
            if(recent.TryGetValue(child,out var at) && at>=start-1000 && now-at<=120000)
                { verifiedEdges.Add(new(site,child)); Attach(site,child,false); }
    }

    RoutingRuleEditor? links;
    string[] manualSites=[];
    HashSet<string> manualApps=new(StringComparer.OrdinalIgnoreCase);
    CancellationToken generation;
    bool dirty;
    int dependencyVersion;
    public int DependencyVersion=>Volatile.Read(ref dependencyVersion);

    internal void ConfigureLinks(SystemTunSettings settings,string[]? hosts)
    {
        lock(gate)
        {
            links=settings.SiteLinks;
            manualSites=SystemTunSession.SiteRoutes(settings,hosts).Select(x=>x.Host).ToArray();
            manualApps=settings.DirectApplications.Concat(settings.VpnApplications??[]).ToHashSet(StringComparer.OrdinalIgnoreCase);
        }
    }

    bool Enabled()
    {
        var current=Detection.Token;
        if(generation!=current)
        {
            ResetVisits();generation=current;
        }
        return !current.IsCancellationRequested;
    }
    internal void ResetVisits()
    {
        lock(gate){ClearForecasts();visits.Clear();candidates.Clear();recentApps.Clear();seenEndpoints.Clear();policies.Clear();policyHints.Clear();resources.Clear();browserHosts.Clear();}
    }
    internal void FlushLinks()
    {
        lock(gate)if(dirty)Save(false);
    }
    public string[] Dependencies(string parent)
    {
        lock(gate)return edges.Where(e=>StringComparer.OrdinalIgnoreCase.Equals(e.Parent,parent) &&
            (Path.IsPathFullyQualified(parent)||links?.IsSeparated(parent,e.Child)!=true))
            .Select(e=>e.Child).Order().ToArray();
    }
    public string[] SitesUsing(string child)
    {
        lock(gate)return edges.Where(e=>e.Child==child && !Path.IsPathFullyQualified(e.Parent) &&
            links?.IsSeparated(e.Parent,child)!=true).Select(e=>e.Parent).Order().ToArray();
    }
    internal void VerifiedDependency(string parent,string child)
    {
        lock(gate)if(Enabled() && PublicName(parent) && PublicName(child)) { verifiedEdges.Add(new(parent,child)); Attach(parent,child,false); }
    }
    public (string App,string Host)[] ApplicationLinks()
    {
        lock(gate)return edges.Where(e=>Path.IsPathFullyQualified(e.Parent) && !FlowOwner.IsBrowser(e.Parent)
            && !Path.IsPathFullyQualified(e.Child)).Select(e=>(e.Parent,e.Child)).ToArray();
    }
    void Attach(string parent,string child,bool app)
    {
        var pair=new Edge(parent,child);
        if(app)verifiedEdges.Add(pair);
        if(parent==child || edges.Contains(pair) || !app && links?.IsSeparated(parent,child)==true)return;
        if(app && FlowOwner.IsBrowser(parent))return;
        edges.Add(pair);
        dirty=true;
        Interlocked.Increment(ref dependencyVersion);
        if(!app)Interlocked.Increment(ref revision);
    }
    static bool PublicName(string h)=>h.Length<=253 && h.Contains('.') &&
        Uri.CheckHostName(h)==UriHostNameType.Dns &&
        !h.EndsWith(".local") && !h.EndsWith(".localhost") && !h.EndsWith(".lan") &&
        !h.EndsWith(".internal") && !h.EndsWith(".home.arpa");

    static bool SubdomainOf(string host,string site)
    {
        string suffix=site.StartsWith("www.",StringComparison.Ordinal)?site[4..]:site;
        return suffix.Contains('.') && host.EndsWith("."+suffix,StringComparison.Ordinal);
    }

    internal void ObserveConnection(string path,int pid,ApplicationRelay.Target target,long now)
    {
        var h=target.Host;
        bool ip=IPAddress.TryParse(h,out var address);
        if(pid<=0 || (ip?!SystemTunSession.PublicTarget(address!):!PublicName(h)))return;
        lock(gate)
        {
            if(!Enabled())return;
            now-=Interlocked.Read(ref paused);
            if(!FlowOwner.IsBrowser(path))
            {
                string destination=ip?target.ToString():h;
                if(programs.ContainsKey(path)||manualApps.Contains(path))Attach(path,destination,true);
                else
                {
                    if(!recentApps.TryGetValue(path,out var recent))
                    {
                        if(recentApps.Count>=128)recentApps.Remove(recentApps.Keys.First());
                        recentApps[path]=recent=[];
                    }
                    if(recent.Count>=64)recent.Remove(recent.Keys.First());
                    recent[destination]=now;
                }
                return;
            }
            if(ip || target.Port is <1 or >65535)return;
            var browser=(path,pid);
            if(!browserHosts.TryGetValue(browser,out var history))
            {
                if(browserHosts.Count>=64)browserHosts.Remove(browserHosts.Keys.First());
                browserHosts[browser]=history=[];
            }
            if(history.Count>=256)history.Remove(history.MinBy(p=>p.Value).Key);
            history[h]=now;
            ObserveNode(h,history);
            MatchPolicy(history,h,now);
            foreach(var (siteName,names) in resources)
                if(siteName==h || names.Contains(h))MatchResources(history,siteName,now);

            string? root=manualSites.FirstOrDefault(x=>h==x || h.EndsWith("."+x,StringComparison.Ordinal));
            root??=rows.FirstOrDefault(r=>r.Web && r.Host==h)?.Host;
            // A browser process may serve several tabs. Prefer a unique observed
            // parent over recency, even if the first page was opened long ago.
            Visit? latest=null,match=null;
            bool ambiguous=false;
            int recentSites=0;
            foreach(var (key,prior) in visits)
            {
                if(key.Pid!=pid || key.Path!=path)continue;
                if(latest==null || prior.Last>latest.Last)latest=prior;
                if(now-prior.Last<=120000)recentSites++;
                if(root!=null || prior.Site==h || !IsRoot(prior.Site) ||
                    links?.IsSeparated(prior.Site,h)==true)continue;
                if(!SubdomainOf(h,prior.Site) &&
                    !(resources.TryGetValue(prior.Site,out var names) && names.Contains(h)))continue;
                if(match!=null)ambiguous=true;
                match=prior;
            }
            if(ambiguous)return;
            var visit=match??latest;
            string site=root??h;
            if(match!=null && now-match.Start>120000)
                visits[(path,pid,match.Site)]=visit=new(match.Site,now);
            bool restart=visit==null || now-visit.Start>120000 ||
                site==visit.Site && now-visit.Start>=8000 ||
                site!=visit.Site && root!=null && !edges.Contains(new(visit.Site,h)) ||
                site!=visit.Site && root==null && match==null && now-visit.Last>8000 && !IsRoot(visit.Site);
            if(restart)
            {
                var key=(path,pid,site);
                if(visits.Count>=64 && !visits.ContainsKey(key))visits.Remove(visits.MinBy(x=>x.Value.Last).Key);
                visits[key]=new(site,now);
                return;
            }
            if(match!=null && !SubdomainOf(h,match.Site)) { verifiedEdges.Add(new(match.Site,h)); Attach(match.Site,h,false); }
            visit!.Last=now;
            if(site==visit.Site || visit.Children.Count>=128 || links?.IsSeparated(visit.Site,h)==true)return;
            // Timing alone cannot identify a tab. Keep weak evidence only
            // for the existing repeated-visit test, never a one-off forecast.
            if(match==null && recentSites>1)visit.Uncertain.Add(h);
            else if(match!=null)visit.Uncertain.Remove(h);
            if(!visit.Children.TryAdd(h,now))return;
            if(IsRoot(visit.Site) && (SubdomainOf(h,visit.Site) ||
                now-visit.Start<=3500 && failedSites.ContainsKey(h)))
                Interlocked.Increment(ref revision);
            // Repeated timing alone cannot establish a parent.

        }
    }
    bool IsRoot(string site)=>rows.Any(r=>r.Web && r.Host==site)||manualSites.Contains(site);
    void ConfirmConnections(string host,string? program,long now)
    {
        if(!Enabled())return;
        if(program!=null)
        {
            if(recentApps.Remove(program,out var recent))
                foreach(var (destination,at) in recent)
                    if(now-at<=120000)Attach(program,destination,true);
            if(PublicName(host))Attach(program,host,true);
            return;
        }
        // Reachability alone cannot establish which page requested the host.

    }
}
