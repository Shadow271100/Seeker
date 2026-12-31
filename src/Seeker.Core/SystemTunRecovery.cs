using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;

namespace Seeker.Core;

public sealed record SystemTunManifest(int Version, Guid AdapterId, int ParentId, long ParentStartTicks,
    bool Ipv6, Guid NameToken = default)
{
    public string Alias => "Seeker-" + (Version==2 ? NameToken : AdapterId).ToString("N");
}

// The manifest authorizes cleanup of one newly created adapter only.
public static class SystemTunRecovery
{
    public static void Create(string path, SystemTunManifest manifest)
    {
        Validate(manifest);
        if (!Path.IsPathFullyQualified(path)) throw new ArgumentException("Absolute manifest path required.");
        byte[] plain = JsonSerializer.SerializeToUtf8Bytes(manifest);
        try
        {
            var encrypted = new WindowsUserProtector().Protect(plain);
            using var file = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            file.Write(encrypted); file.Flush(true);
        }
        finally { CryptographicOperations.ZeroMemory(plain); }
    }

    public static SystemTunManifest Load(string path)
    {
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (file.Length is < 1 or > 16384) throw new InvalidDataException("Invalid TUN manifest.");
        var data = new byte[file.Length]; file.ReadExactly(data);
        var plain = new WindowsUserProtector().Unprotect(data);
        try
        {
            var manifest = JsonSerializer.Deserialize<SystemTunManifest>(plain) ?? throw new InvalidDataException();
            Validate(manifest); return manifest;
        }
        finally { CryptographicOperations.ZeroMemory(plain); }
    }

    private static void Validate(SystemTunManifest m)
    {
        if (m.Version is not (1 or 2) || (m.Version==1 ? m.AdapterId : m.NameToken)==Guid.Empty || m.ParentId <= 0 || m.ParentStartTicks <= 0)
            throw new InvalidDataException("Invalid TUN recovery identity.");
    }

    [System.Runtime.InteropServices.DllImport("iphlpapi.dll",ExactSpelling=true)]
    static extern uint ConvertInterfaceGuidToLuid(ref Guid id,out ulong luid);
    [System.Runtime.InteropServices.DllImport("iphlpapi.dll",ExactSpelling=true,CharSet=System.Runtime.InteropServices.CharSet.Unicode)]
    static extern uint ConvertInterfaceAliasToLuid(string alias,out ulong luid);

    internal static bool AdapterGone(SystemTunManifest m)
    {
        if(!OperatingSystem.IsWindows() || m.AdapterId==Guid.Empty)return false;
        try
        {
            var id=m.AdapterId;
            var all=System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces();
            if(all.Any(n=>string.Equals(n.Name,m.Alias,StringComparison.OrdinalIgnoreCase) ||
                Guid.TryParse(n.Id,out var current) && current==id))return false;
            // Windows can return ERROR_INVALID_PARAMETER for missing interfaces.
            // Verify both lookups against an existing adapter on this machine.
            if(!all.Any(n=>Guid.TryParse(n.Id,out var live) && ConvertInterfaceGuidToLuid(ref live,out var a)==0 &&
                ConvertInterfaceAliasToLuid(n.Name,out var b)==0 && a==b))return false;
            return ConvertInterfaceGuidToLuid(ref id,out _) is 87 or 1168 &&
                ConvertInterfaceAliasToLuid(m.Alias,out _) is 87 or 1168;
        }
        catch(Exception e) when(e is System.Net.NetworkInformation.NetworkInformationException or
            EntryPointNotFoundException or DllNotFoundException){return false;}
    }

    public static async Task RecoverAsync(string path, bool ownerHasExited, CancellationToken token = default)
    {
        var m = Load(path);
        if (ownerHasExited)
        {
            try
            {
                using var owner = Process.GetProcessById(m.ParentId);
                if (!owner.HasExited && owner.StartTime.ToUniversalTime().Ticks == m.ParentStartTicks)
                    throw new IOException("TUN owner is still running.");
            }
            catch (ArgumentException) { }
        }
        // On normal shutdown the owner has already waited for the core.
        // A crash or uncertain identity still requires the full recovery path.
        if(ownerHasExited || m.AdapterId==Guid.Empty)
            await Task.Delay(TimeSpan.FromSeconds(2),token).ConfigureAwait(false);
        else
        {
            token.ThrowIfCancellationRequested();
            if(AdapterGone(m)){File.Delete(path);return;}
            long until=Environment.TickCount64+2000;
            try
            {
                while(Environment.TickCount64<until)
                {
                    await Task.Delay(80,token).ConfigureAwait(false);
                    if(AdapterGone(m)){File.Delete(path);return;}
                }
            }
            catch(System.Net.NetworkInformation.NetworkInformationException)
            { await Task.Delay(TimeSpan.FromSeconds(2),token).ConfigureAwait(false); }
        }
        var state = await WindowsNetworkState.CaptureAsync(token).ConfigureAwait(false);
        if (m.Version==2 && state.Interfaces.Any(i => i.Alias.Equals(m.Alias,StringComparison.OrdinalIgnoreCase)
            && (m.AdapterId==Guid.Empty || !Guid.TryParse(i.AdapterId,out var guid) || guid!=m.AdapterId)))
            throw new IOException("Unconfirmed tunnel identity. No adapter removed.");
        if (m.AdapterId==Guid.Empty) { File.Delete(path); return; }
        var interfaces = state.Interfaces.Where(i => Guid.TryParse(i.AdapterId, out var id) && id == m.AdapterId).ToArray();
        if (interfaces.Any(i => !i.Alias.Equals(m.Alias, StringComparison.Ordinal)))
            throw new IOException("TUN adapter identity changed.");
        if (interfaces.Length > 0)
        {
            // Remove only default routes requested by Seeker on this unique adapter.
            var indices = interfaces.Select(i => i.Index).Distinct().ToArray();
            if (indices.Length != 1) throw new IOException("Ambiguous TUN adapter.");
            var backend = new WindowsRouteBackend(m.AdapterId, m.Alias);
            foreach (var r in state.Routes.Where(r => r.InterfaceIndex == indices[0] &&
                (r.Prefix == "0.0.0.0/0" || (m.Ipv6 && r.Prefix == "::/0") ||
                 m.Version==2 && (r.Prefix is "0.0.0.0/1" or "128.0.0.0/1" || m.Ipv6 && (r.Prefix is "::/1" or "8000::/1")))))
            {
                var change = new RouteChange(r.Prefix, r.NextHop, m.AdapterId.ToString("D"), null, r.Metric, true);
                if (!await backend.TryChangeAsync(change, r.Metric, null, token).ConfigureAwait(false))
                    throw new IOException("TUN route changed during recovery.");
            }
            // A surviving Wintun device may retain DNS settings. Remove only the
            // device whose GUID and randomly generated alias were checked above.
            string script = """
                $ErrorActionPreference='Stop'
                $a=@(Get-NetAdapter -IncludeHidden | Where-Object { [Guid]$_.InterfaceGuid -eq [Guid]'__ID__' -and $_.Name -ceq '__ALIAS__' })
                if($a.Count -eq 0) { exit 0 }
                if($a.Count -ne 1) { exit 2 }
                $w=@(Get-CimInstance Win32_NetworkAdapter | Where-Object { $_.GUID -and [Guid]$_.GUID -eq [Guid]'__ID__' })
                if($w.Count -ne 1 -or !$w[0].PNPDeviceID -or $a[0].InterfaceDescription -notmatch 'Wintun|Seeker') { exit 3 }
                & "$env:windir\System32\pnputil.exe" /remove-device $w[0].PNPDeviceID | Out-Null
                if($LASTEXITCODE -ne 0) { exit 4 }
                """.Replace("__ID__", m.AdapterId.ToString("D"), StringComparison.Ordinal)
                .Replace("__ALIAS__", m.Alias, StringComparison.Ordinal);
            await RunRemovalAsync(script, token).ConfigureAwait(false);
            state = await WindowsNetworkState.CaptureAsync(token).ConfigureAwait(false);
            if (state.Interfaces.Any(i => Guid.TryParse(i.AdapterId, out var id) && id == m.AdapterId))
                throw new IOException("TUN adapter remains; retain recovery manifest.");
        }
        File.Delete(path);
    }

    private static async Task RunRemovalAsync(string script, CancellationToken token)
    {
        var info = new ProcessStartInfo(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System),
            "WindowsPowerShell", "v1.0", "powershell.exe"))
        { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var arg in new[] { "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script }) info.ArgumentList.Add(arg);
        using var p = Process.Start(info) ?? throw new IOException("Unable to remove owned TUN device.");
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
        timeout.CancelAfter(TimeSpan.FromSeconds(30));
        try
        {
            await Task.WhenAll(p.WaitForExitAsync(timeout.Token), p.StandardOutput.BaseStream.CopyToAsync(Stream.Null, timeout.Token),
                p.StandardError.BaseStream.CopyToAsync(Stream.Null, timeout.Token)).ConfigureAwait(false);
            if (p.ExitCode != 0) throw new IOException("Owned TUN device removal failed.");
        }
        finally { try { if (!p.HasExited) p.Kill(); } catch (InvalidOperationException) { } }
    }

    public static async Task<int> WatchAsync(string path)
    {
        try
        {
            var m = Load(path);
            using var parent = ProcessExitWatch.Open(m.ParentId, m.ParentStartTicks);
            var exited = parent.WaitAsync();
            Console.WriteLine("Ready"); Console.Out.Flush();
            var command = Console.In.ReadLineAsync();
            var first = await Task.WhenAny(exited, command).ConfigureAwait(false);
            bool parentExited = first == exited;
            if (first == command)
            {
                var line = await command.ConfigureAwait(false);
                if (line is null) { await exited.ConfigureAwait(false); parentExited = true; }
                else if (line != "Recover") throw new IOException("Invalid recovery command.");
            }
            await RecoverAsync(path, ownerHasExited: parentExited).ConfigureAwait(false);
            Console.WriteLine("Recovered"); Console.Out.Flush(); return 0;
        }
        catch (Exception ex) { Console.Error.WriteLine("TUN recovery failed: " + ex.GetType().Name); return 1; }
    }
}
