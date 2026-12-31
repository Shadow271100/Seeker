using System.Diagnostics;
using System.Net;

namespace Seeker.Core;

public static class RouteRecoveryWatchdog
{
    public static async Task<RouteTransactionRecovery> RecoverAfterExitAsync(Task parentExit, Guid transactionId,
        Guid ownedAdapterId, IRouteStateBackend backend, IRouteTransactionStorage storage,
        CancellationToken token = default)
    {
        if (transactionId == Guid.Empty || ownedAdapterId == Guid.Empty)
            throw new IOException("Explicit transaction and adapter identities required.");
        await parentExit.WaitAsync(token).ConfigureAwait(false);
        token.ThrowIfCancellationRequested();
        var journal = storage.Load();
        ValidateScope(journal, transactionId, ownedAdapterId);
        // Recover from the validated copy, even if the file is replaced after this point.
        var frozen = journal with { Changes = journal.Changes.ToArray() };
        var transaction = new RouteTransaction(backend, new ReadOnlyStorage(frozen));
        return await transaction.RecoverAsync(token).ConfigureAwait(false);
    }

    internal static void ValidateScope(RouteRecoveryJournal journal, Guid transactionId, Guid ownedAdapterId)
    {
        if (transactionId == Guid.Empty || ownedAdapterId == Guid.Empty)
            throw new IOException("Explicit transaction and adapter identities required.");
        RouteRecovery.Validate(journal);
        if (journal.TransactionId != transactionId || journal.Changes.Length is < 1 or > 256 ||
            journal.Changes.Any(c => !Guid.TryParse(c.AdapterId, out var id) || id != ownedAdapterId ||
                c.BeforeMetric is not null || c.AppliedMetric is not (>= 1 and <= 65535) ||
                !IPNetwork.TryParse(c.Prefix, out var prefix) || prefix.PrefixLength == 0 ||
                !IPAddress.TryParse(c.NextHop, out var hop) ||
                !(hop.Equals(IPAddress.Any) || hop.Equals(IPAddress.IPv6Any))))
            throw new IOException("Journal is outside the authorized recovery scope.");
    }

    private sealed class ReadOnlyStorage(RouteRecoveryJournal journal) : IRouteTransactionStorage
    {
        public RouteRecoveryJournal Load() => journal;
        public void Create(RouteRecoveryJournal value) => throw new NotSupportedException();
        public void Save(RouteRecoveryJournal value) => throw new NotSupportedException();
    }
}

// Open the process handle before the client changes routes. A reused PID is rejected.
public sealed class ProcessExitWatch : IDisposable
{
    private readonly Process process;
    private ProcessExitWatch(Process process) => this.process = process;

    public static ProcessExitWatch Open(int processId, long startUtcTicks)
    {
        if (processId <= 0 || processId == Environment.ProcessId || startUtcTicks <= 0)
            throw new ArgumentException("Invalid parent identity.");
        var process = Process.GetProcessById(processId);
        try
        {
            _ = process.Handle;
            if (process.HasExited || process.StartTime.ToUniversalTime().Ticks != startUtcTicks)
                throw new IOException("Parent identity changed.");
            return new(process);
        }
        catch { process.Dispose(); throw; }
    }

    public Task WaitAsync(CancellationToken token = default) => process.WaitForExitAsync(token);
    public void Dispose() => process.Dispose();
}
