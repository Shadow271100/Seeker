namespace Seeker.Core;

// Assign each free slot to the least busy waiting group, FIFO on ties.
// A lone site can use every slot. No check is cancelled to admit a new site.
internal sealed class SiteWork
{
    readonly OrderedDictionary<string,string> groups=new();
    readonly Dictionary<string,string> running=[];
    readonly HashSet<string> urgent=[];
    internal int Count=>groups.Count;
    internal IEnumerable<string> Pending=>groups.Keys;
    internal void Add(string host,string parent)=>groups[host]=parent;
    internal void Prioritize(string host,string parent)
    {
        urgent.Add(host);
        groups[host]=parent;
    }
    internal void Clear(){groups.Clear();running.Clear();urgent.Clear();}
    internal void Complete(string host)=>running.Remove(host);
    internal void Refresh(Func<string,string> group)
    {
        foreach(var host in groups.Keys.ToArray())groups[host]=group(host);
        foreach(var host in running.Keys.ToArray())running[host]=group(host);
    }
    internal string? Take(Func<string,bool>? busy=null,bool onlyUrgent=false)
    {
        if(groups.Count==0)return null;
        if(urgent.Count!=0)
        {
            var ready=groups.FirstOrDefault(x=>urgent.Contains(x.Key) && busy?.Invoke(x.Key)!=true);
            if(ready.Key!=null)
            {
                urgent.Remove(ready.Key);
                groups.Remove(ready.Key);
                running[ready.Key]=ready.Value;
                return ready.Key;
            }
        }
        if(onlyUrgent)return null;
        var load=new Dictionary<string,int>();
        foreach(var site in running.Values)load[site]=load.GetValueOrDefault(site)+1;
        var item=busy==null?groups.GetAt(0):groups.FirstOrDefault(x=>!busy(x.Key));
        if(item.Key==null)return null;
        int best=load.GetValueOrDefault(item.Value);
        if(best>0)foreach(var candidate in groups)
        {
            if(busy?.Invoke(candidate.Key)==true)continue;
            int n=load.GetValueOrDefault(candidate.Value);
            if(n>=best)continue;
            item=candidate;
            best=n;
            if(best==0)break;
        }
        groups.Remove(item.Key);
        running[item.Key]=item.Value;
        return item.Key;
    }
}

public sealed partial class LearnedRoutes
{
    readonly Dictionary<string,LearnedRoute> predictions=[];
    internal bool IsDependency(string host){lock(gate)return predictions.ContainsKey(host) || rows.Any(r=>r.Web && r.Host==host && r.Dependency);}
    readonly Dictionary<string,long> failedSites=[];
    readonly Dictionary<string,(string Parent,long Due)> forecasts=[];
    void ClearForecasts(){failedSites.Clear();observedNodes.Clear();forecasts.Clear();}

    internal void MarkFailed(string host)
    {
        lock(gate)
        {
            if(!Enabled())return;
            if(failedSites.Count>=512)failedSites.Remove(failedSites.MinBy(p=>p.Value).Key);
            failedSites[host]=ObservationTime;
            if(forecasts.TryGetValue(host,out var plan))
            {
                if(plan.Due!=0)forecasts[host]=(plan.Parent,-1);
                return;
            }
            if(visits.Values.Any(v=>v.Children.ContainsKey(host) && IsRoot(v.Site)))
                Interlocked.Increment(ref revision);
        }
    }

    internal string GroupFor(string host)
    {
        lock(gate)
        {
            // A resource can have its own dependencies. Follow unique parents
            // only, and give cyclic links a stable group regardless of entry point.
            HashSet<string>? chain=null;
            while(true)
            {
                string? parent=null;
                if(forecasts.TryGetValue(host,out var active))parent=active.Parent;
                else
                {
                    foreach(var v in visits.Values)
                        if(!v.Uncertain.Contains(host) && v.Children.ContainsKey(host) && ObservationTime-v.Start<=120000)
                        {
                            if(parent!=null && parent!=v.Site)return host;
                            parent=v.Site;
                        }
                    if(parent==null)
                    {
                        foreach(var (app,recent) in recentApps)
                            if(recent.TryGetValue(host,out var at) && ObservationTime-at<=120000)return app;
                        foreach(var edge in edges)
                        {
                            if(edge.Child!=host || links?.IsSeparated(edge.Parent,host)==true)continue;
                            if(parent!=null && parent!=edge.Parent)return host;
                            parent=edge.Parent;
                        }
                    }
                }
                if(parent==null || parent==host)return host;
                if(Path.IsPathFullyQualified(parent))return parent;
                chain??=new();
                if(!chain.Add(host))return chain.Min(StringComparer.Ordinal)!;
                host=parent;
            }
        }
    }

    // A rotating node has a numbered pool, a machine token and a DNS suffix.
    // Infer only exact names seen by the browser, never a suffix-wide rule.
    static readonly System.Text.RegularExpressions.Regex NodeName=new(
        @"^([a-z]{1,12})[0-9]{1,5}---([a-z]{1,12})-[a-z0-9-]+(\.[a-z0-9.-]+\.[a-z]+)$",
        System.Text.RegularExpressions.RegexOptions.CultureInvariant);
    static string? Pool(string host)
    {
        var m=NodeName.Match(host);
        return m.Success?m.Groups[1].Value+"---"+m.Groups[2].Value+m.Groups[3].Value:null;
    }
    readonly Dictionary<string,string> observedNodes=[];
    bool ObserveNode(string host,Dictionary<string,long> history)
    {
        if(Pool(host) is not {} pool)return false;
        var siblings=edges.Where(e=>!Path.IsPathFullyQualified(e.Parent) && e.Child!=host &&
            Pool(e.Child)==pool && links?.IsSeparated(e.Parent,e.Child)!=true).ToArray();
        if(siblings.Length<2 || siblings.Any(e=>e.Parent!=siblings[0].Parent))return false;
        string parent=siblings[0].Parent;
        if(!history.TryGetValue(parent,out var seenAt) || ObservationTime-seenAt>120000 || !IsRoot(parent) || links?.IsSeparated(parent,host)==true)return false;
        if(observedNodes.GetValueOrDefault(host)!=parent)
        {
            if(observedNodes.Count>=512)observedNodes.Remove(observedNodes.Keys.First());
            observedNodes[host]=parent;
            Interlocked.Increment(ref revision);
        }
        return true;
    }
    internal bool IsMediaNode(string host)
    {
        lock(gate)return Pool(host)!=null && (observedNodes.ContainsKey(host) || edges.Any(e=>e.Child==host));
    }

    // Only browser-observed destinations qualify. A URL in HTML alone is insufficient.
    internal LearnedRoute[] ForecastDomains(Dictionary<string,bool> parents,HashSet<string> explicitHosts,
        RoutingRuleEditor? editor,Func<string,bool> fixedHost)
    {
        lock(gate)
        {
            var now=ObservationTime;
            var grouped=new Dictionary<string,string>();
            void Candidate(string parent,string child)
            {
                if(parent==child || Path.IsPathFullyQualified(parent))return;
                if(grouped.TryGetValue(child,out var prior) && prior!=parent)
                    grouped[child]="";
                else grouped[child]=parent;
            }
            if(Enabled())
            {
                foreach(var (host,prior) in predictions)
                    if(prior.Reason!="Временный прогноз VPN")Candidate(prior.ForecastParent!,host);
                foreach(var (host,hint) in policyHints)
                    if(now-hint.At<=120000 && parents.GetValueOrDefault(hint.Parent))Candidate(hint.Parent,host);
                foreach(var edge in edges)Candidate(edge.Parent,edge.Child);
                foreach(var (node,parent) in observedNodes)Candidate(parent,node);
                foreach(var v in visits.Values)
                {
                    if(now-v.Start>120000)continue;
                    foreach(var (host,at) in v.Children)
                    {
                        if(v.Uncertain.Contains(host))continue;
                        if(SubdomainOf(host,v.Site))
                            Candidate(v.Site,host);
                    }
                }
            }
            else return [];
            bool changed=false;
            var next=new HashSet<string>();
            foreach(var (host,parent) in grouped)
            {
                if(parent=="" || !parents.TryGetValue(parent,out bool via) || explicitHosts.Contains(host) ||
                    editor?.IsSeparated(parent,host)==true ||
                    fixedHost(host))continue;
                // Timing alone must not send a third-party host outside the tunnel.
                if(!via && !SubdomainOf(host,parent) && !edges.Contains(new(parent,host)))continue;
                next.Add(host);
                bool fresh=!predictions.TryGetValue(host,out var saved) || saved.ForecastParent!=parent || saved.Proxy!=via;
                if(fresh)
                {
                    predictions[host]=new(host,0,false,via,null,DateTimeOffset.UtcNow){ForecastParent=parent,Reason=policyHints.ContainsKey(host)?"Временный прогноз VPN":"Прогноз по "+parent};
                    changed=true;
                }
                if(fresh || !forecasts.ContainsKey(host))
                {
                    long age=(long)(DateTimeOffset.UtcNow-predictions[host].At).TotalMilliseconds;
                    forecasts[host]=(parent,fresh && via?0:Math.Max(1,now+15000-Math.Clamp(age,0,15000)));
                }

            }
            foreach(var stale in forecasts.Keys.Except(next).ToArray())forecasts.Remove(stale);
            foreach(var stale in predictions.Keys.Except(next).ToArray())changed|=predictions.Remove(stale);
            if(changed){Interlocked.Increment(ref dependencyVersion);Save(false);}
            return predictions.Values.ToArray();
        }
    }
    internal bool Predicted(string host){lock(gate)return forecasts.ContainsKey(host);}
    internal (string Host,bool Quick)? NextForecast(IEnumerable<string> active)
    {
        lock(gate)
        {
            if(forecasts.Count==0)return null;
            var now=ObservationTime;
            string? chosen=null;
            int best=int.MaxValue;
            Dictionary<string,int>? load=null;
            foreach(var (host,plan) in forecasts)
            {
                if(plan.Due>now || active.Contains(host))continue;
                // A policy suggestion expires; never convert it into a permanent
                // domain-wide route based on a successful generic homepage.
                if(policyHints.ContainsKey(host))continue;
                load??=active.Select(GroupFor).CountBy(x=>x).ToDictionary();
                int n=load.GetValueOrDefault(GroupFor(host));
                if(n>=best)continue;
                chosen=host;
                best=n;
                if(n==0)break;
            }
            if(chosen==null)return null;
            var selected=forecasts[chosen];
            forecasts[chosen]=(selected.Parent,now+(selected.Due==0?15000:120000));
            return (chosen,selected.Due==0);
        }
    }
}
