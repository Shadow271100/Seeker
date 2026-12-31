namespace Seeker.Core;

public sealed record SettingTrial(string Key, string Original, string Candidate, bool Restart=false);

public sealed class SettingLease(Func<string,string> read, Action<string,string> write,
    Action<IReadOnlyList<SettingTrial>> checkpoint)
{
    private readonly List<SettingTrial> active = [];
    public void Recover(IEnumerable<SettingTrial> journal)
    {
        active.AddRange(journal);
        Rollback();
    }

    public bool Apply(SettingTrial trial)
    {
        if (string.IsNullOrWhiteSpace(trial.Original) || string.IsNullOrWhiteSpace(trial.Candidate) ||
            trial.Original==trial.Candidate || active.Any(t=>t.Key==trial.Key)) return false;
        // An optional capability can disappear between discovery and the first write.
        // Once journalled, read failures must propagate so that recovery is retried.
        try { if (read(trial.Key)!=trial.Original) return false; }
        catch (IOException) { return false; }
        active.Add(trial);
        checkpoint(active.ToArray());
        try
        {
            write(trial.Key,trial.Candidate);
            if (read(trial.Key)==trial.Candidate) return true;
        }
        catch (IOException) { }
        Undo(trial.Key);
        return false;
    }

    public void Undo(string key)
    {
        var item = active.FirstOrDefault(t=>t.Key==key);
        if (item==null) return;
        var current = read(key);
        if (current==item.Candidate)
        {
            write(key,item.Original);
            if (read(key)!=item.Original) throw new IOException("Rollback failed: "+key);
        }
        active.Remove(item);
        checkpoint(active.ToArray());
    }

    public void Commit()
    {
        if(active.Any(t=>read(t.Key)!=t.Candidate))throw new IOException("Настройки изменились.");
        checkpoint([]);
        active.Clear();
    }

    public void Rollback()
    {
        var failures = new List<Exception>();
        foreach (var t in active.AsEnumerable().Reverse().ToArray())
        {
            try { Undo(t.Key); }
            catch(Exception e) { failures.Add(e); }
        }
        if (failures.Count!=0) throw new AggregateException(failures);
    }
}
