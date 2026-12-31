using System.Diagnostics;
using System.Net;
using System.Text;
using System.Text.Json;

namespace Seeker.Core;

// Construct only after explicit network-change approval and independent verification
// that this adapter was created by this client. The headless CLI never constructs it.
public sealed class WindowsRouteBackend : IRouteStateBackend
{
    private readonly Guid adapterId;
    private readonly string adapterAlias;

    public WindowsRouteBackend(Guid ownedAdapterId, string ownedAdapterAlias)
    {
        if (ownedAdapterId == Guid.Empty || string.IsNullOrWhiteSpace(ownedAdapterAlias) ||
            ownedAdapterAlias.Length > 128 || ownedAdapterAlias.Any(char.IsControl))
            throw new ArgumentException("An explicitly owned adapter is required.");
        adapterId = ownedAdapterId;
        adapterAlias = ownedAdapterAlias;
    }

    public Task<NetworkStateSnapshot> CaptureAsync(CancellationToken token) => WindowsNetworkState.CaptureAsync(token);

    // The operation is restricted to the named adapter and ActiveStore. Windows does
    // not provide an atomic compare-and-swap for routes; verify again after writing.
    public async Task<bool> TryChangeAsync(RouteChange change, int? expected, int? desired, CancellationToken token)
    {
        RouteRecovery.Validate(new(1, Guid.NewGuid(), [change]));
        if (Guid.Parse(change.AdapterId) != adapterId || expected == desired ||
            !((expected == change.BeforeMetric && desired == change.AppliedMetric) ||
              (expected == change.AppliedMetric && desired == change.BeforeMetric)) ||
            (expected is null && desired == 0))
            throw new ArgumentException("Route change is outside the authorized adapter or journal.");
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        token.ThrowIfCancellationRequested();
        var payload = JsonSerializer.SerializeToUtf8Bytes(new
        {
            Adapter = adapterId.ToString("D"), Alias = adapterAlias,
            Prefix = IPNetwork.Parse(change.Prefix).ToString(),
            NextHop = IPAddress.Parse(change.NextHop).ToString(), Expected = expected, Desired = desired
        });
        string script = Script.Replace("__PAYLOAD__", Convert.ToBase64String(payload), StringComparison.Ordinal);
        var info = new ProcessStartInfo(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System),
            "WindowsPowerShell", "v1.0", "powershell.exe"))
        {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true,
            RedirectStandardError = true, StandardOutputEncoding = Encoding.UTF8, StandardErrorEncoding = Encoding.UTF8
        };
        foreach (var arg in new[] { "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script })
            info.ArgumentList.Add(arg);
        using var process = Process.Start(info) ?? throw new IOException("Unable to start route operation.");
        // Once started, allow the operation to finish so cancellation cannot hide a write.
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        try
        {
            var output = process.StandardOutput.ReadToEndAsync(timeout.Token);
            var errors = process.StandardError.BaseStream.CopyToAsync(Stream.Null, timeout.Token);
            await Task.WhenAll(process.WaitForExitAsync(timeout.Token), output, errors).ConfigureAwait(false);
            if (process.ExitCode != 0) throw new IOException("Route operation failed; inspect the journal.");
            return (await output.ConfigureAwait(false)).Trim() == "changed";
        }
        finally
        {
            try { if (!process.HasExited) { process.Kill(); await process.WaitForExitAsync().ConfigureAwait(false); } }
            catch (InvalidOperationException) { }
        }
    }

    private const string Script = """
        $ErrorActionPreference = 'Stop'
        [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
        $p = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('__PAYLOAD__')) | ConvertFrom-Json
        $adapters = @(Get-NetAdapter -IncludeHidden | Where-Object {
          [Guid]$_.InterfaceGuid -eq [Guid]$p.Adapter -and $_.Name -ceq $p.Alias
        })
        if ($adapters.Count -ne 1) { [Console]::Write('conflict'); exit 0 }
        $index = [int]$adapters[0].ifIndex
        $parts = $p.Prefix.Split('/')
        $address = [Net.IPAddress]::Parse($parts[0])
        $hop = [Net.IPAddress]::Parse($p.NextHop)
        $routes = @(Get-NetRoute -PolicyStore ActiveStore | Where-Object {
          if ($_.InterfaceIndex -ne $index) { return $false }
          $actual = ([string]$_.DestinationPrefix).Split('/')
          $actual.Count -eq 2 -and $actual[1] -eq $parts[1] -and
            [Net.IPAddress]::Parse($actual[0]).Equals($address) -and
            [Net.IPAddress]::Parse([string]$_.NextHop).Equals($hop)
        })
        if ($routes.Count -gt 1) { [Console]::Write('conflict'); exit 0 }
        if ($routes.Count -eq 0) {
          if ($null -ne $p.Expected -or $null -eq $p.Desired -or $p.Desired -eq 0) {
            [Console]::Write('conflict'); exit 0
          }
          New-NetRoute -DestinationPrefix $p.Prefix -InterfaceIndex $index -NextHop $p.NextHop `
            -RouteMetric ([uint16]$p.Desired) -PolicyStore ActiveStore | Out-Null
        } else {
          if ($null -eq $p.Expected -or [int]$routes[0].RouteMetric -ne [int]$p.Expected) {
            [Console]::Write('conflict'); exit 0
          }
          if ($null -eq $p.Desired) {
            Remove-NetRoute -DestinationPrefix $p.Prefix -InterfaceIndex $index -NextHop $p.NextHop `
              -RouteMetric ([uint16]$p.Expected) -PolicyStore ActiveStore -Confirm:$false
          } else {
            Set-NetRoute -DestinationPrefix $p.Prefix -InterfaceIndex $index -NextHop $p.NextHop `
              -RouteMetric ([uint16]$p.Desired) -PolicyStore ActiveStore -Confirm:$false
          }
        }
        [Console]::Write('changed')
        """;
}
