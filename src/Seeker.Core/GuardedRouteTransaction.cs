namespace Seeker.Core;

public interface IRouteRecoveryGuard
{
    Task Exited { get; }
    Task ReleaseAsync(bool disarm);
}

public sealed class GuardedRouteTransaction
{
    private readonly RouteTransaction transaction;
    private readonly IRouteRecoveryGuard guard;
    private readonly SemaphoreSlim gate = new(1, 1);
    private readonly TaskCompletionSource stopping = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private RouteTransactionRecovery? result;
    private Task monitor = Task.CompletedTask;

    private GuardedRouteTransaction(RouteTransaction transaction, IRouteRecoveryGuard guard)
    { this.transaction = transaction; this.guard = guard; }

    // The caller must obtain explicit permission and independently verify that
    // the adapter belongs to Seeker. The headless CLI does not call this method.
    public static Task<GuardedRouteTransaction> StartWindowsAsync(bool networkChangesApproved,
        RouteRecoveryJournal journal, Guid ownedAdapterId, string adapterAlias, string journalPath,
        string helperDirectory, IReadOnlyDictionary<string, string> trustedHelperHashes,
        CancellationToken token = default)
    {
        if (!networkChangesApproved) throw new UnauthorizedAccessException("Network changes require explicit approval.");
        if (!Path.IsPathFullyQualified(journalPath)) throw new ArgumentException("Absolute journal path required.");
        var backend = new WindowsRouteBackend(ownedAdapterId, adapterAlias);
        var storage = new FileRouteTransactionStorage(journalPath, new WindowsUserProtector());
        return StartAsync(journal, ownedAdapterId, backend, storage,
            ct => RecoveryProcessGuard.StartAsync(helperDirectory, trustedHelperHashes, journal.TransactionId,
                ownedAdapterId, adapterAlias, journalPath, ct), token);
    }

    public static async Task<GuardedRouteTransaction> StartAsync(RouteRecoveryJournal journal, Guid ownedAdapterId,
        IRouteStateBackend backend, IRouteTransactionStorage storage,
        Func<CancellationToken, Task<IRouteRecoveryGuard>> startGuard, CancellationToken token = default)
    {
        RouteRecoveryWatchdog.ValidateScope(journal, journal.TransactionId, ownedAdapterId);
        if (journal.Changes.Any(c => c.Confirmed)) throw new ArgumentException("Expected unconfirmed routes.");
        var guard = await startGuard(token).ConfigureAwait(false);
        if (guard.Exited.IsCompleted)
        {
            await guard.ReleaseAsync(false).ConfigureAwait(false);
            throw new IOException("Recovery guard exited before application.");
        }
        var transaction = new RouteTransaction(backend, storage);
        try { await transaction.ApplyAsync(journal, token).ConfigureAwait(false); }
        catch (RouteTransactionException ex)
        {
            await guard.ReleaseAsync(ex.Recovery?.Conflicts == 0).ConfigureAwait(false);
            throw;
        }
        catch
        {
            await guard.ReleaseAsync(true).ConfigureAwait(false);
            throw;
        }
        var session = new GuardedRouteTransaction(transaction, guard);
        if (guard.Exited.IsCompleted)
        {
            await session.StopAsync().ConfigureAwait(false);
            throw new IOException("Recovery guard exited during application.");
        }
        session.monitor = session.MonitorAsync();
        return session;
    }

    public async Task<RouteTransactionRecovery> StopAsync()
    {
        await gate.WaitAsync().ConfigureAwait(false);
        try
        {
            if (result is not null) return result;
            if (!stopping.TrySetResult()) throw new IOException("Recovery did not finish.");
            try
            {
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
                result = await transaction.RecoverAsync(timeout.Token).ConfigureAwait(false);
            }
            catch
            {
                await guard.ReleaseAsync(false).ConfigureAwait(false);
                throw;
            }
            await guard.ReleaseAsync(result.Conflicts == 0).ConfigureAwait(false);
            return result;
        }
        finally { gate.Release(); }
    }

    public Task GuardMonitor => monitor;

    private async Task MonitorAsync()
    {
        var first = await Task.WhenAny(guard.Exited, stopping.Task).ConfigureAwait(false);
        if (first == stopping.Task) return;
        try { await guard.Exited.ConfigureAwait(false); } catch { }
        await StopAsync().ConfigureAwait(false);
    }
}
