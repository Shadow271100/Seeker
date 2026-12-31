using System.Diagnostics;
using System.Runtime.InteropServices;

namespace Seeker.Core;

// The manifest must come from a trusted build. The caller must obtain network
// permission and verify adapter ownership before starting a guarded transaction.
public sealed class RecoveryProcessGuard : IRouteRecoveryGuard
{
    private static readonly string[] Files = ["Seeker.Recovery.exe", "Seeker.Recovery.dll", "Seeker.Core.dll",
        "Seeker.Recovery.deps.json", "Seeker.Recovery.runtimeconfig.json"];
    private readonly Process process;
    private int released;
    private RecoveryProcessGuard(Process process)
    {
        this.process = process;
        Exited = process.WaitForExitAsync();
        _ = DrainAsync(process.StandardOutput);
        _ = DrainAsync(process.StandardError);
    }

    public Task Exited { get; }
    public int ProcessId => process.Id;

    public static async Task<IRouteRecoveryGuard> StartAsync(string directory,
        IReadOnlyDictionary<string, string> trustedHashes, Guid transactionId, Guid ownedAdapterId,
        string adapterAlias, string journalPath, CancellationToken token = default)
    {
        if (!OperatingSystem.IsWindows() || transactionId == Guid.Empty || ownedAdapterId == Guid.Empty ||
            string.IsNullOrWhiteSpace(adapterAlias) || adapterAlias.Length > 128 || adapterAlias.Any(char.IsControl) ||
            !Path.IsPathFullyQualified(directory) || !Path.IsPathFullyQualified(journalPath) || File.Exists(journalPath))
            throw new ArgumentException("Explicit identities and new absolute journal path required.");
        directory = Path.GetFullPath(directory);
        foreach (var name in Files)
            if (!trustedHashes.TryGetValue(name, out var hash) || !CoreIntegrity.Verify(Path.Combine(directory, name), hash))
                throw new IOException("Recovery helper integrity check failed.");
        using var parent = Process.GetCurrentProcess();
        var info = new ProcessStartInfo(Path.Combine(directory, Files[0]))
        {
            UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = directory,
            RedirectStandardOutput = true, RedirectStandardError = true
        };
        // A private .NET installation need not be registered with Windows. Use the
        // runtime hosting this client for the helper as well, when it has a shared layout.
        var runtime = new DirectoryInfo(RuntimeEnvironment.GetRuntimeDirectory());
        if (runtime.Parent?.Name == "Microsoft.NETCore.App" && runtime.Parent.Parent?.Name == "shared" &&
            runtime.Parent.Parent.Parent is { } root && File.Exists(Path.Combine(root.FullName, "dotnet.exe")))
        {
            string architecture = RuntimeInformation.ProcessArchitecture.ToString().ToUpperInvariant();
            info.Environment[$"DOTNET_ROOT_{architecture}"] = root.FullName;
        }
        foreach (var arg in new[] { "--approved-owned-routes", parent.Id.ToString(System.Globalization.CultureInfo.InvariantCulture),
            parent.StartTime.ToUniversalTime().Ticks.ToString(System.Globalization.CultureInfo.InvariantCulture),
            transactionId.ToString("D"), ownedAdapterId.ToString("D"), adapterAlias, journalPath })
            info.ArgumentList.Add(arg);
        var process = Process.Start(info) ?? throw new IOException("Recovery helper did not start.");
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(TimeSpan.FromSeconds(10));
            var ready = await process.StandardOutput.ReadLineAsync(timeout.Token).ConfigureAwait(false);
            if (ready != "Ready" || process.HasExited)
            {
                if (ready is null) await process.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
                string detail = process.HasExited ? await process.StandardError.ReadToEndAsync(timeout.Token).ConfigureAwait(false) : "";
                throw new IOException($"Recovery helper did not become ready. {detail.Trim()}");
            }
            return new RecoveryProcessGuard(process);
        }
        catch
        {
            try { if (!process.HasExited) { process.Kill(); await process.WaitForExitAsync().ConfigureAwait(false); } }
            finally { process.Dispose(); }
            throw;
        }
    }

    private static async Task DrainAsync(StreamReader reader)
    {
        try { await reader.BaseStream.CopyToAsync(Stream.Null).ConfigureAwait(false); }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException) { }
    }

    public async Task ReleaseAsync(bool disarm)
    {
        if (Interlocked.Exchange(ref released, 1) != 0) return;
        try
        {
            if (disarm && !process.HasExited)
            {
                process.Kill();
                await Exited.ConfigureAwait(false);
            }
        }
        catch (InvalidOperationException) when (process.HasExited) { }
        finally { process.Dispose(); }
    }
}
