using System.Diagnostics;
using System.Text.Json;
using Seeker.Core;

namespace Seeker.Desktop;

internal sealed record ProxyWatchRequest(UserProxySettings Original, UserProxySettings Owned);

// An independent process restores the settings if the desktop process exits unexpectedly.
internal sealed class WindowsProxySession
{
    private readonly WindowsProxyStore store = new();
    private readonly ProxyWatchRequest request;
    private readonly Process watchdog;
    private bool stopped;
    public bool IsGuardRunning => !stopped && !watchdog.HasExited;

    private WindowsProxySession(ProxyWatchRequest request, Process watchdog)
    { this.request = request; this.watchdog = watchdog; }

    public static async Task<WindowsProxySession> StartAsync(int port, UserProxySettings original)
    {
        var store = new WindowsProxyStore();
        if (store.Read() != original) throw new IOException("Windows proxy settings changed.");
        var request = new ProxyWatchRequest(original, ProxySettingsLease.ForPort(original, port));
        var info = new ProcessStartInfo(Path.Combine(AppContext.BaseDirectory, "Seeker.Desktop.exe"))
        {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardInput = true,
            RedirectStandardOutput = true, RedirectStandardError = true
        };
        info.ArgumentList.Add("--proxy-watch");
        var process = Process.Start(info) ?? throw new IOException("Unable to start proxy recovery.");
        try
        {
            await process.StandardInput.WriteLineAsync(JsonSerializer.Serialize(request));
            await process.StandardInput.FlushAsync();
            string? ready = await process.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(5));
            if (ready != "READY") throw new IOException("Proxy recovery did not start.");
            // The watchdog has the original state before any settings are changed.
            ProxySettingsLease.Acquire(store, port, original);
            if (store.Read() != request.Owned) throw new IOException("Windows proxy settings were not applied.");
            return new(request, process);
        }
        catch
        {
            process.StandardInput.Close(); // EOF asks the watchdog to restore if needed.
            process.Dispose();
            throw;
        }
    }

    public async Task StopAsync()
    {
        if (stopped) return;
        stopped = true;
        try
        {
            ProxySettingsLease.RestoreIfOwned(store, request.Original, request.Owned);
            await watchdog.StandardInput.WriteLineAsync("DONE");
            await watchdog.StandardInput.FlushAsync();
        }
        finally
        {
            watchdog.StandardInput.Close();
            watchdog.Dispose();
        }
    }

    public static int Watch()
    {
        try
        {
            var request = JsonSerializer.Deserialize<ProxyWatchRequest>(Console.ReadLine() ?? "")
                ?? throw new IOException("Missing proxy recovery state.");
            Console.WriteLine("READY");
            Console.Out.Flush();
            if (Console.ReadLine() != "DONE")
                ProxySettingsLease.RestoreIfOwned(new WindowsProxyStore(), request.Original, request.Owned);
            return 0;
        }
        catch { return 1; }
    }
}
