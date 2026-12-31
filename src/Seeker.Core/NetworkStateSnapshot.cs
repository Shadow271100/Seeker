using System.Text.Json;

namespace Seeker.Core;

public sealed record NetworkRouteState(string Prefix, string NextHop, int InterfaceIndex, int Metric);
public sealed record NetworkInterfaceState(int Index, string? AdapterId, string Alias, string Family, int Metric,
    string WeakHostSend, string WeakHostReceive, string Forwarding, string Dhcp, string DnsServers);
public sealed record NetworkStateSnapshot(NetworkRouteState[] Routes, NetworkInterfaceState[] Interfaces);
public sealed record NetworkStateDifference(int AddedRoutes, int RemovedRoutes, int ChangedRoutes,
    int AddedInterfaces, int RemovedInterfaces, int ChangedInterfaces)
{
    public bool IsUnchanged => AddedRoutes + RemovedRoutes + ChangedRoutes + AddedInterfaces +
        RemovedInterfaces + ChangedInterfaces == 0;
}

public static class NetworkStateComparison
{
    public static NetworkStateDifference Compare(NetworkStateSnapshot before, NetworkStateSnapshot after)
    {
        static (int Added, int Removed, int Changed) Diff<T, TKey>(IEnumerable<T> first, IEnumerable<T> second,
            Func<T, TKey> key) where TKey : notnull
        {
            var a = first.Distinct().ToDictionary(key);
            var b = second.Distinct().ToDictionary(key);
            return (b.Keys.Count(k => !a.ContainsKey(k)), a.Keys.Count(k => !b.ContainsKey(k)),
                a.Keys.Count(k => b.TryGetValue(k, out var value) && !EqualityComparer<T>.Default.Equals(a[k], value)));
        }
        var routes = Diff(before.Routes, after.Routes, r => (r.Prefix, r.NextHop, r.InterfaceIndex));
        var interfaces = Diff(before.Interfaces, after.Interfaces, i => (i.Index, i.Family));
        return new(routes.Added, routes.Removed, routes.Changed, interfaces.Added, interfaces.Removed, interfaces.Changed);
    }
}

public static class WindowsNetworkState
{
    // Read-only. Route lifetimes and other frequently changing counters are intentionally omitted.
    private const string Script = """
        $ErrorActionPreference = 'Stop'
        [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
        $adapters = @{}
        Get-NetAdapter -IncludeHidden | ForEach-Object { $adapters[[int]$_.ifIndex] = [string]$_.InterfaceGuid }
        $dns = @{}
        Get-DnsClientServerAddress | ForEach-Object {
          $dns["$($_.InterfaceIndex)|$($_.AddressFamily)"] = $_.ServerAddresses -join ','
        }
        $routes = @(Get-NetRoute -PolicyStore ActiveStore | Select-Object -First 16385 |
          ForEach-Object { @{ Prefix=[string]$_.DestinationPrefix; NextHop=[string]$_.NextHop;
            InterfaceIndex=[int]$_.InterfaceIndex; Metric=[int]$_.RouteMetric } })
        $interfaces = @(Get-NetIPInterface | Select-Object -First 4097 | ForEach-Object {
          $index = [int]$_.InterfaceIndex; $family = [string]$_.AddressFamily
          @{ Index=$index; AdapterId=$adapters[$index]; Alias=[string]$_.InterfaceAlias; Family=$family;
             Metric=[int]$_.InterfaceMetric; WeakHostSend=[string]$_.WeakHostSend;
             WeakHostReceive=[string]$_.WeakHostReceive; Forwarding=[string]$_.Forwarding;
             Dhcp=[string]$_.Dhcp; DnsServers=[string]$dns["$index|$family"] }
        })
        [Console]::Write((@{Routes=$routes;Interfaces=$interfaces} | ConvertTo-Json -Depth 4 -Compress))
        """;

    public static async Task<NetworkStateSnapshot> CaptureAsync(CancellationToken token = default)
    {
        var json = await WindowsReadOnlyPowerShell.ExecuteAsync(Script, token).ConfigureAwait(false);
        var snapshot = JsonSerializer.Deserialize<NetworkStateSnapshot>(json);
        if (snapshot?.Routes is null || snapshot.Interfaces is null || snapshot.Routes.Length > 16384 ||
            snapshot.Interfaces.Length > 4096) throw new IOException("Invalid network state.");
        return snapshot;
    }
}
