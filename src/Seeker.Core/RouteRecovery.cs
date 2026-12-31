using System.Net;
using System.Security.Cryptography;
using System.Text.Json;

namespace Seeker.Core;

public sealed record RouteChange(string Prefix, string NextHop, string AdapterId,
    int? BeforeMetric, int? AppliedMetric, bool Confirmed);
public sealed record RouteRecoveryJournal(int Version, Guid TransactionId, RouteChange[] Changes);
public sealed record RouteRestoreAction(string Prefix, string NextHop, Guid AdapterId, int? RestoreMetric);
public sealed record RouteRecoveryPlan(IReadOnlyList<RouteRestoreAction> Actions, int Conflicts);

public static class RouteRecovery
{
    public static void Validate(RouteRecoveryJournal journal)
    {
        if (journal.Version != 1 || journal.TransactionId == Guid.Empty || journal.Changes is null ||
            journal.Changes.Length > 4096) throw new InvalidDataException("Invalid route journal.");
        var keys = new HashSet<(string, string, Guid)>();
        foreach (var c in journal.Changes)
        {
            if (c is null || !IPNetwork.TryParse(c.Prefix, out var prefix) ||
                !IPAddress.TryParse(c.NextHop, out var hop) || prefix.BaseAddress.AddressFamily != hop.AddressFamily ||
                !Guid.TryParse(c.AdapterId, out var adapter) || adapter == Guid.Empty ||
                c.BeforeMetric is < 0 or > 65535 || c.AppliedMetric is < 0 or > 65535 ||
                c.BeforeMetric == c.AppliedMetric || !keys.Add((prefix.ToString(), hop.ToString(), adapter)))
                throw new InvalidDataException("Invalid route change.");
        }
    }

    // Produces a plan only. Unconfirmed writes and unexpected current values require manual review.
    public static RouteRecoveryPlan Plan(RouteRecoveryJournal journal, NetworkStateSnapshot current)
    {
        Validate(journal);
        var actions = new List<RouteRestoreAction>();
        int conflicts = 0;
        foreach (var change in journal.Changes.Reverse())
        {
            var adapter = Guid.Parse(change.AdapterId);
            if (!TryReadMetric(current, change, out var metric)) { conflicts++; continue; }
            if (metric == change.BeforeMetric) continue;
            if (!change.Confirmed || metric != change.AppliedMetric) { conflicts++; continue; }
            actions.Add(new(change.Prefix, change.NextHop, adapter, change.BeforeMetric));
        }
        return new(actions, conflicts);
    }

    internal static bool TryReadMetric(NetworkStateSnapshot current, RouteChange change, out int? metric)
    {
        metric = null;
        if (!Guid.TryParse(change.AdapterId, out var adapter) ||
            !IPNetwork.TryParse(change.Prefix, out var prefix) ||
            !IPAddress.TryParse(change.NextHop, out var nextHop)) return false;
        var indices = current.Interfaces.Where(i => Guid.TryParse(i.AdapterId, out var id) && id == adapter)
            .Select(i => i.Index).Distinct().ToArray();
        if (indices.Length != 1) return false;
        var routes = current.Routes.Where(r => r.InterfaceIndex == indices[0] &&
            IPNetwork.TryParse(r.Prefix, out var actualPrefix) && actualPrefix.Equals(prefix) &&
            IPAddress.TryParse(r.NextHop, out var actualHop) && actualHop.Equals(nextHop)).ToArray();
        if (routes.Length > 1) return false;
        if (routes.Length == 1) metric = routes[0].Metric;
        return true;
    }
}

public sealed class RouteJournalStore(ISecretProtector protector)
{
    private const int MaxBytes = 2_000_000;

    public void Save(string path, RouteRecoveryJournal journal) => Write(path, journal, overwrite: true);

    public void Create(string path, RouteRecoveryJournal journal) => Write(path, journal, overwrite: false);

    private void Write(string path, RouteRecoveryJournal journal, bool overwrite)
    {
        RouteRecovery.Validate(journal);
        byte[] plain = JsonSerializer.SerializeToUtf8Bytes(journal);
        byte[] encrypted;
        try { encrypted = protector.Protect(plain); }
        finally { CryptographicOperations.ZeroMemory(plain); }
        try
        {
            if (encrypted.Length > MaxBytes) throw new IOException("Journal too large.");
            string full = Path.GetFullPath(path);
            string temp = full + "." + Guid.NewGuid().ToString("N") + ".tmp";
            try
            {
                using (var file = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None,
                           81920, FileOptions.WriteThrough))
                { file.Write(encrypted); file.Flush(true); }
                File.Move(temp, full, overwrite);
            }
            finally { if (File.Exists(temp)) File.Delete(temp); }
        }
        finally { CryptographicOperations.ZeroMemory(encrypted); }
    }

    public RouteRecoveryJournal Load(string path)
    {
        var info = new FileInfo(path);
        if (info.Length is < 1 or > MaxBytes) throw new IOException("Invalid journal size.");
        byte[] encrypted = File.ReadAllBytes(path);
        if (encrypted.Length > MaxBytes) throw new IOException("Journal too large.");
        byte[] plain = protector.Unprotect(encrypted);
        try
        {
            var journal = JsonSerializer.Deserialize<RouteRecoveryJournal>(plain) ??
                throw new InvalidDataException("Invalid journal.");
            RouteRecovery.Validate(journal);
            return journal;
        }
        finally { CryptographicOperations.ZeroMemory(plain); }
    }
}
