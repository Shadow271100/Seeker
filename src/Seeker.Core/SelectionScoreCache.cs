namespace Seeker.Core;

// Test reports and scores stay in memory for the same ten-minute window.
public sealed record CachedTestResult(ScanReport Report, IReadOnlyDictionary<string, double> Scores,
    EngineKind Engine, DateTimeOffset MeasuredAt);

public sealed class SelectionScoreCache(Func<string>? networkIdentity = null)
{
    private readonly object gate = new();
    public Func<string,IReadOnlyDictionary<string,double>?>? LoadRanking {get;init;}
    public Action<string,IReadOnlyDictionary<string,double>>? SaveRanking {get;init;}
    private readonly Dictionary<string,IReadOnlyDictionary<string,double>> history=new();
    private readonly Dictionary<(string Network,string Id),long> failedUntil=new();
    private string Network()=>networkIdentity?.Invoke()??DirectBaselineProbe.NetworkKey();
    private IReadOnlyDictionary<string,double> Previous(string key)
    {
        if(!history.TryGetValue(key,out var last))
            history[key]=last=LoadRanking?.Invoke(key)??new Dictionary<string,double>();
        return last;
    }

    // Partial tests update only the profiles actually measured. A stale
    // ranking is a probe order, never proof that the server is online.
    public void UpdateRanking(IEnumerable<string> tested,IReadOnlyDictionary<string,double> measured,bool partial)
    {
        lock(gate)
        {
            var key=Network();
            if(key.Length==0)return;
            var next=partial?new Dictionary<string,double>(Previous(key)):new Dictionary<string,double>();
            foreach(var id in tested)
            {
                next.Remove(id);
                if(measured.TryGetValue(id,out var value) && double.IsFinite(value) && value>=0)next[id]=value;
            }
            history[key]=next;
            SaveRanking?.Invoke(key,next);
        }
    }

    internal ImportedServer[] StartupOrder(IEnumerable<ImportedServer> enabled,string lastId,IReadOnlyDictionary<string,int> priorities)
    {
        lock(gate)
        {
            var scores=Previous(Network());
            return enabled.Where(x=>x.Id==lastId || scores.ContainsKey(x.Id))
                .OrderByDescending(x=>x.Id==lastId)
                .ThenByDescending(x=>scores.GetValueOrDefault(x.Id)+ServerPriority.Bonus(x.Id,priorities))
                .Take(3).ToArray();
        }
    }
    public ImportedServer[] RecoveryOrder(IEnumerable<ImportedServer> enabled,string failed,
        IReadOnlyDictionary<string,int> priorities)
    {
        lock(gate)
        {
            var network=Network();
            var last=Previous(network);
            long now=Environment.TickCount64;
            foreach(var entry in failedUntil.Where(x=>x.Value<=now).ToArray())failedUntil.Remove(entry.Key);
            failedUntil[(network,failed)]=now+60000;
            return enabled.DistinctBy(s=>s.Id)
                .OrderBy(s=>s.Id==failed?2:failedUntil.ContainsKey((network,s.Id))?1:0)
                .ThenByDescending(s=>last.ContainsKey(s.Id))
                .ThenByDescending(s=>last.GetValueOrDefault(s.Id)+ServerPriority.Bonus(s.Id,priorities))
                .ThenByDescending(s=>ServerPriority.Level(s.Id,priorities))
                .ThenBy(s=>s.Id,StringComparer.Ordinal).ToArray();
        }
    }
    private DateTimeOffset measuredAt;
    private Timer? expiry;
    private void Expire()
    {
        lock(gate)
        {
            if(catalogKey==null || DateTimeOffset.UtcNow-measuredAt>=TimeSpan.FromMinutes(10))
            {
                catalogKey=null; scores=new Dictionary<string,double>(); report=null;
                expiry?.Dispose(); expiry=null;
            }
            else expiry?.Change(TimeSpan.FromMilliseconds(Math.Max(1,(measuredAt+TimeSpan.FromMinutes(10)-DateTimeOffset.UtcNow).TotalMilliseconds)),Timeout.InfiniteTimeSpan);
        }
    }
    private string? catalogKey;
    private EngineKind engine;
    public EngineKind Engine { get { lock (gate) return engine; } }
    private IReadOnlyDictionary<string, double> scores = new Dictionary<string, double>();
    private ScanReport? report;

    private string Key(IEnumerable<string> ids, IReadOnlyDictionary<string, int>? priorities = null) => Convert.ToHexString(
        System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(
            (networkIdentity?.Invoke() ?? DirectBaselineProbe.NetworkKey()) + "\n" + string.Join("\n", ids.Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal)
                .Select(id => id + ":" + ServerPriority.Level(id, priorities))))));

    public bool TryGet(IEnumerable<string> serverIds, DateTimeOffset now,
        out IReadOnlyDictionary<string, double> result)
    {
        var key = Key(serverIds);
        lock (gate)
        {
            if (catalogKey == key && now >= measuredAt && now - measuredAt < TimeSpan.FromMinutes(10) && scores.Count > 0)
            {
                result = scores;
                return true;
            }
            result = new Dictionary<string, double>();
            return false;
        }
    }

    public void Store(IEnumerable<string> serverIds, IReadOnlyDictionary<string, double> scores, DateTimeOffset now,
        EngineKind engine = EngineKind.Xray)
        => StoreReport(serverIds, scores, null, now, engine);

    public void StoreReport(IEnumerable<string> serverIds, IReadOnlyDictionary<string, double> scores,
        ScanReport? report, DateTimeOffset now, EngineKind engine = EngineKind.Xray,
        IReadOnlyDictionary<string, int>? priorities = null)
    {
        var ids = serverIds.ToHashSet(StringComparer.Ordinal);
        var copy = scores.Where(p => ids.Contains(p.Key) && double.IsFinite(p.Value) && p.Value >= 0)
            .ToDictionary(p => p.Key, p => p.Value, StringComparer.Ordinal);
        lock (gate)
        {
            catalogKey = Key(ids, priorities);
            // A report assembled from fresh per-server entries must expire
            // when its oldest measurement expires.
            measuredAt = report?.Measurements.Select(m=>m.MeasuredAt)
                .Where(t=>t!=default && t<=now).DefaultIfEmpty(now).Min() ?? now;
            this.engine = engine;
            this.scores = new System.Collections.ObjectModel.ReadOnlyDictionary<string, double>(copy);
            this.report = report is null ? null : Copy(report);
            expiry ??= new Timer(_=>Expire(),null,Timeout.Infinite,Timeout.Infinite);
            expiry.Change(TimeSpan.FromMilliseconds(Math.Max(1,(measuredAt+TimeSpan.FromMinutes(10)-DateTimeOffset.UtcNow).TotalMilliseconds)),Timeout.InfiniteTimeSpan);
            if(copy.Count>0)UpdateRanking(ids,copy,false);
        }
    }

    private static ScanReport Copy(ScanReport value) => new(value.Measurements.ToArray(),
        new System.Collections.ObjectModel.ReadOnlyDictionary<string, LatencySample>(
            value.Latencies.ToDictionary(p => p.Key, p => p.Value, StringComparer.Ordinal)), value.Baseline,
        value.EngineReports?.ToDictionary(p => p.Key, p => Copy(p.Value)));

    public bool TryGetReport(IEnumerable<string> serverIds, DateTimeOffset now, out CachedTestResult? result,
        IReadOnlyDictionary<string, int>? priorities = null)
    {
        var key = Key(serverIds, priorities);
        lock (gate)
        {
            if (catalogKey == key && now >= measuredAt && now - measuredAt < TimeSpan.FromMinutes(10) &&
                report is not null)
            {
                result = new(Copy(report), scores, engine, measuredAt);
                return true;
            }
            result = null;
            return false;
        }
    }

    public void Clear()
    {
        lock (gate)
        {
            catalogKey = null;
            scores = new Dictionary<string, double>();
            report = null;
            expiry?.Dispose();
            expiry=null;
        }
    }
}
