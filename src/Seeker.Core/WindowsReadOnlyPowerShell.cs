using System.Diagnostics;
using System.Text;

namespace Seeker.Core;

// Only fixed, internal read-only scripts are passed to this helper.
internal static class WindowsReadOnlyPowerShell
{
    public static async Task<string> ExecuteAsync(string script, CancellationToken token)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        var executable = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System),
            "WindowsPowerShell", "v1.0", "powershell.exe");
        var info = new ProcessStartInfo(executable)
        {
            UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardOutput = true, RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8, StandardErrorEncoding = Encoding.UTF8
        };
        foreach (var arg in new[] { "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script })
            info.ArgumentList.Add(arg);
        using var process = Process.Start(info) ?? throw new IOException("Unable to start network observation.");
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
        timeout.CancelAfter(TimeSpan.FromSeconds(30));
        try
        {
            var output = ReadBoundedAsync(process.StandardOutput, timeout.Token);
            var errors = process.StandardError.BaseStream.CopyToAsync(Stream.Null, timeout.Token);
            await Task.WhenAll(process.WaitForExitAsync(timeout.Token), output, errors).ConfigureAwait(false);
            if (process.ExitCode != 0) throw new IOException("Network observation failed.");
            return await output.ConfigureAwait(false);
        }
        finally
        {
            try
            {
                if (!process.HasExited) { process.Kill(); await process.WaitForExitAsync().ConfigureAwait(false); }
            }
            catch (InvalidOperationException) { }
        }
    }

    private static async Task<string> ReadBoundedAsync(StreamReader reader, CancellationToken token)
    {
        var result = new StringBuilder();
        var buffer = new char[8192];
        int count;
        while ((count = await reader.ReadAsync(buffer.AsMemory(), token).ConfigureAwait(false)) != 0)
        {
            if (result.Length + count > 8_000_000) throw new IOException("Network observation too large.");
            result.Append(buffer, 0, count);
        }
        return result.ToString();
    }
}
