using System.Collections.Concurrent;

namespace Seeker.Core;

public sealed record TuningOutcome(int Losses,DateTimeOffset RetryAfter)
{
    public TuningOutcome Observe(bool tunedWorks,bool originalWorks,DateTimeOffset now)
    {
        if(tunedWorks)return new(0,DateTimeOffset.MinValue);
        if(!originalWorks)return this;
        return new(Math.Min(2,Losses+1),now.AddMinutes(Losses==0?10:30));
    }
}

public static class TuningHistory
{
    private static readonly ConcurrentDictionary<(string,string),TuningOutcome> outcomes=new();
    public static Action<string,string,TuningOutcome>? Persist;
    private static readonly TuningOutcome Empty=new(0,DateTimeOffset.MinValue);
    public static TuningOutcome Read(string id)=>outcomes.GetValueOrDefault((ConnectionOptimizer.Network,id),Empty);
    public static bool Paused(string id)=>Read(id).RetryAfter>DateTimeOffset.UtcNow;
    public static void Restore(string id,TuningOutcome state)=>outcomes[(ConnectionOptimizer.Network,id)]=state;
    public static void Observe(string key,string id,bool tuned,bool original)
    {
        if(key.Length==0 || key!=ConnectionOptimizer.Network)return;
        var before=Read(id);
        var after=before.Observe(tuned,original,DateTimeOffset.UtcNow);
        if(after==before)return;
        outcomes[(key,id)]=after;
        Persist?.Invoke(key,id,after);
    }
}
