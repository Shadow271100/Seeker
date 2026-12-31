using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;

namespace Seeker.Core;

// A paired measurement is eligible only when both directions succeeded.
public static class SpeedSiteSelection
{
    public const double DownloadWeight = .70;
    public const double CloseScoreRatio = .95;

    public static SiteSpeed? Choose(IEnumerable<SiteSpeed> source, double? downloadReference = null,
        double? uploadReference = null)
    {
        var sites=source.Where(s=>s.Complete).ToArray();
        if(sites.Length==0)return null;
        static bool Positive(double? x)=>x is >0 && double.IsFinite(x.Value);
        double down=Positive(downloadReference)?downloadReference!.Value:sites.Max(s=>s.Download!.Mbps);
        double up=Positive(uploadReference)?uploadReference!.Value:sites.Max(s=>s.Upload!.Mbps);
        double Score(SiteSpeed s)
        {
            double d=Math.Min(1,s.Download!.Mbps/down), u=Math.Min(1,s.Upload!.Mbps/up);
            return 1/(DownloadWeight/d+(1-DownloadWeight)/u);
        }
        static double Stability(SiteSpeed s) =>
            s.Download!.Variation is double d && s.Upload!.Variation is double u &&
            double.IsFinite(d) && double.IsFinite(u) && d>=0 && u>=0 ? (d+u)/2 : double.PositiveInfinity;
        var ranked=sites.Select(s=>(Site:s,Score:Score(s))).ToArray();
        double best=ranked.Max(x=>x.Score);
        return ranked.Where(x=>x.Score>=best*CloseScoreRatio)
            .OrderBy(x=>Stability(x.Site)).ThenByDescending(x=>x.Score).ThenBy(x=>x.Site.Site)
            .First().Site;
    }
}

// Persistence is supplied by the host. Entries contain only a site number and a hashed key.
public sealed class SpeedSiteHistory
{
    public static SpeedSiteHistory Shared { get; } = new();
    public Func<string,string?>? Load { get; set; }
    public Action<string,string>? Save { get; set; }
    private readonly ConcurrentDictionary<string,SpeedSite> memory = new();
    public static string? Key(string network,string engine,string server)
    {
        if(string.IsNullOrWhiteSpace(network) || string.IsNullOrWhiteSpace(server))return null;
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(
            $"{network.Length}:{network}{engine.Length}:{engine}{server.Length}:{server}")));
    }
    public SpeedSite? Get(string? key)
    {
        if(key==null)return null;
        if(memory.TryGetValue(key,out var site))return site;
        string? text=Load?.Invoke(key);
        if(!int.TryParse(text,out int value) || !Enum.IsDefined(typeof(SpeedSite),value))return null;
        site=(SpeedSite)value;
        memory[key]=site;
        return site;
    }
    public void Set(string? key,SpeedSite site)
    {
        if(key==null || !Enum.IsDefined(site))return;
        if(memory.TryGetValue(key,out var old) && old==site)return;
        memory[key]=site;
        Save?.Invoke(key,((int)site).ToString(System.Globalization.CultureInfo.InvariantCulture));
    }
}
