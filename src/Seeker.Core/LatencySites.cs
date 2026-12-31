namespace Seeker.Core;

public static class LatencySites
{
    public static Uri[] Targets(Uri primary) => new[] { primary, DirectBaselineProbe.MoscowTarget,
        DirectBaselineProbe.LocalTarget, DirectBaselineProbe.SecondaryLatencyTarget }.Distinct().ToArray();

    public static double? Representative(IEnumerable<double> values)
    {
        var sorted=values.Where(v=>double.IsFinite(v) && v>0).Order().ToArray();
        return Median(sorted.Take(3));
    }

    public static double? Median(IEnumerable<double> values)
    {
        var sorted=values.Where(v=>double.IsFinite(v) && v>0).Order().ToArray();
        return sorted.Length==0?null:(sorted[(sorted.Length-1)/2]+sorted[sorted.Length/2])/2;
    }

    public static async Task<Dictionary<Uri,MeasurementBatch>> MeasureAsync(HttpClient client,
        IEnumerable<Uri> targets,CancellationToken token,bool quick=false)
    {
        using var enough=CancellationTokenSource.CreateLinkedTokenSource(token);
        int ready=0;
        async Task<(Uri Site,MeasurementBatch Result)> One(Uri uri)
        {
            using var timeout=CancellationTokenSource.CreateLinkedTokenSource(enough.Token);
            timeout.CancelAfter(TimeSpan.FromSeconds(6));
            MeasurementBatch? latest=null;
            try
            {
                latest=await NetworkMeasurements.MeasureIdleAsync(client,uri,timeout.Token,b=>latest=b).ConfigureAwait(false);
            }
            catch(Exception e) when(!token.IsCancellationRequested &&
                e is IOException or HttpRequestException or TimeoutException or OperationCanceledException) { }
            token.ThrowIfCancellationRequested();
            if(quick && latest is { Successes:>=3, MedianMs:>0 and <double.PositiveInfinity } &&
                Interlocked.Increment(ref ready)==2)enough.CancelAfter(150);
            return (uri,latest??new MeasurementBatch([],1,[]));
        }
        var batches=await Task.WhenAll(targets.Distinct().Select(One)).ConfigureAwait(false);
        return batches.ToDictionary(x=>x.Site,x=>x.Result);
    }

    public static Dictionary<Uri,double> Valid(IReadOnlyDictionary<Uri,MeasurementBatch> batches)=>
        batches.Where(p=>p.Value.Successes>=3 && p.Value.MedianMs is >0 and <double.PositiveInfinity)
            .ToDictionary(p=>p.Key,p=>p.Value.MedianMs!.Value);

    public static LatencySample Pair(IReadOnlyDictionary<Uri,MeasurementBatch> batches,
        IReadOnlyDictionary<Uri,double>? direct)
    {
        var valid=Valid(batches);
        var common=valid.Keys.Where(u=>direct==null || direct.TryGetValue(u,out var d) && d>0 && double.IsFinite(d)).ToArray();
        var value=Representative(common.Select(u=>valid[u]));
        var reference=direct==null?null:Representative(common.Select(u=>direct[u]));
        // A follow-up HTTP check must target a site that answered on this path.
        var next=value is double median?common.OrderBy(u=>Math.Abs(valid[u]-median)).FirstOrDefault():null;
        return new(value,batches.Values.Sum(b=>b.Successes+b.Failures),common.Sum(u=>batches[u].Successes),
            Median(common.Select(u=>batches[u].SpreadMs??0))??0,Reliable:common.Length>0,
            PingTarget:next,PairedDirectMs:reference,SiteCount:common.Length,RawReplies:batches.Values.Sum(b=>b.Successes));
    }
}
