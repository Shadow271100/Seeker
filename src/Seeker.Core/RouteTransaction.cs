namespace Seeker.Core;

// Backends must check the adapter identity and expected metric immediately before writing.
// No Windows network writer is registered by the headless prototype.
public interface IRouteStateBackend
{
    Task<NetworkStateSnapshot> CaptureAsync(CancellationToken token);
    Task<bool> TryChangeAsync(RouteChange change, int? expected, int? desired, CancellationToken token);
}

public interface IRouteTransactionStorage
{
    void Create(RouteRecoveryJournal journal);
    void Save(RouteRecoveryJournal journal);
    RouteRecoveryJournal Load();
}

public sealed class FileRouteTransactionStorage : IRouteTransactionStorage
{
    private readonly string path;
    private readonly RouteJournalStore store;
    public FileRouteTransactionStorage(string path, ISecretProtector protector)
    {
        this.path = Path.GetFullPath(path);
        store = new(protector);
    }
    public void Create(RouteRecoveryJournal journal) => store.Create(path, journal);
    public void Save(RouteRecoveryJournal journal)
    {
        if (store.Load(path).TransactionId != journal.TransactionId)
            throw new IOException("Route journal belongs to another transaction.");
        store.Save(path, journal);
    }
    public RouteRecoveryJournal Load() => store.Load(path);
}

public sealed record RouteTransactionRecovery(int Restored, int Conflicts);
public sealed class RouteTransactionException(RouteTransactionRecovery? recovery, Exception cause)
    : IOException("Route transaction failed. The journal must be retained for review.", cause)
{
    public RouteTransactionRecovery? Recovery { get; } = recovery;
}

public sealed class RouteTransaction(IRouteStateBackend backend, IRouteTransactionStorage storage)
{
    private readonly SemaphoreSlim gate = new(1, 1);

    public async Task ApplyAsync(RouteRecoveryJournal journal, CancellationToken token = default)
    {
        RouteRecovery.Validate(journal);
        if (journal.Changes.Length is < 1 or > 256 || journal.Changes.Any(c => c.Confirmed))
            throw new ArgumentException("Expected unconfirmed route changes.");
        await gate.WaitAsync(token).ConfigureAwait(false);
        try
        {
            var state = await backend.CaptureAsync(token).ConfigureAwait(false);
            foreach (var change in journal.Changes)
                if (!RouteRecovery.TryReadMetric(state, change, out var metric) || metric != change.BeforeMetric)
                    throw new IOException("Route precondition failed.");
            token.ThrowIfCancellationRequested();
            // Creation must fail if a previous journal already exists.
            storage.Create(journal);
            var changes = journal.Changes.ToArray();
            try
            {
                for (int i = 0; i < changes.Length; i++)
                {
                    var change = changes[i];
                    token.ThrowIfCancellationRequested();
                    state = await backend.CaptureAsync(token).ConfigureAwait(false);
                    if (!RouteRecovery.TryReadMetric(state, change, out var metric) || metric != change.BeforeMetric ||
                        !await backend.TryChangeAsync(change, change.BeforeMetric, change.AppliedMetric, token).ConfigureAwait(false))
                        throw new IOException("Route changed or write failed.");
                    // Finish recording an acknowledged write even if the caller cancelled.
                    using var verify = new CancellationTokenSource(TimeSpan.FromSeconds(30));
                    state = await backend.CaptureAsync(verify.Token).ConfigureAwait(false);
                    if (!RouteRecovery.TryReadMetric(state, change, out metric) || metric != change.AppliedMetric)
                        throw new IOException("Route write could not be verified.");
                    changes[i] = change with { Confirmed = true };
                    storage.Save(journal with { Changes = changes.ToArray() });
                }
            }
            catch (Exception ex)
            {
                RouteTransactionRecovery? recovery = null;
                try
                {
                    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
                    recovery = await RecoverLockedAsync(timeout.Token).ConfigureAwait(false);
                }
                catch (Exception) { /* The durable journal remains available for review. */ }
                throw new RouteTransactionException(recovery, ex);
            }
        }
        finally { gate.Release(); }
    }

    public async Task<RouteTransactionRecovery> RecoverAsync(CancellationToken token = default)
    {
        await gate.WaitAsync(token).ConfigureAwait(false);
        try { return await RecoverLockedAsync(token).ConfigureAwait(false); }
        finally { gate.Release(); }
    }

    private async Task<RouteTransactionRecovery> RecoverLockedAsync(CancellationToken token)
    {
        var journal = storage.Load();
        RouteRecovery.Validate(journal);
        int restored = 0, conflicts = 0;
        foreach (var change in journal.Changes.Reverse())
        {
            token.ThrowIfCancellationRequested();
            var single = journal with { Changes = [change] };
            var state = await backend.CaptureAsync(token).ConfigureAwait(false);
            var plan = RouteRecovery.Plan(single, state);
            if (plan.Conflicts != 0) { conflicts++; continue; }
            if (plan.Actions.Count == 0) continue;
            if (!await backend.TryChangeAsync(change, change.AppliedMetric, change.BeforeMetric, token).ConfigureAwait(false))
            { conflicts++; continue; }
            state = await backend.CaptureAsync(token).ConfigureAwait(false);
            var verified = RouteRecovery.Plan(single, state);
            if (verified.Conflicts == 0 && verified.Actions.Count == 0) restored++;
            else conflicts++;
        }
        return new(restored, conflicts);
    }
}
