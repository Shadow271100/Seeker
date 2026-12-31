using Seeker.Core;

namespace Seeker.Desktop;

internal static class BrowserSites
{
    internal record Candidate(string Host,int Hits,bool Failed);
    internal static Candidate[] Related(SystemTunSession.DomainEvent[] events,string site,string[] sites,long now)
    {
        var anchors=new Dictionary<string,(long At,int Burst)>();
        var hits=new Dictionary<string,HashSet<int>>();
        var errors=new HashSet<string>();
        int burst=0;
        long first=-10000;
        foreach(var e in events)
        {
            if(now-e.At is <0 or >=300000)continue;
            string app=e.App??"";
            if(Matches(e.Host,site))
            {
                if(e.At-first>=6000){first=e.At;burst++;}
                anchors[app]=(e.At,burst);
                continue;
            }
            if(sites.Any(s=>Matches(e.Host,s))){anchors.Remove(app);continue;}
            if(!anchors.TryGetValue(app,out var a) || e.At-a.At>3500)continue;
            if(!hits.TryGetValue(e.Host,out var set))hits[e.Host]=set=[];
            set.Add(a.Burst);
            if(e.Failed)errors.Add(e.Host);
        }
        return hits.Select(p=>new Candidate(p.Key,p.Value.Count,errors.Contains(p.Key)))
            .Where(x=>x.Hits>=2)
            .OrderByDescending(x=>x.Hits).ThenBy(x=>x.Host).Take(60).ToArray();
    }
    internal static bool Matches(string host,string root)=>host.Equals(root,StringComparison.OrdinalIgnoreCase) ||
        host.EndsWith("."+root,StringComparison.OrdinalIgnoreCase);
    internal static bool Valid(string? host)=>host is {Length:>2 and <=253} && host.Contains('.') &&
        Uri.CheckHostName(host)==UriHostNameType.Dns;

}
