using System.Net;
using System.Text.Json;

namespace Seeker.Core;

public sealed record DnsCacheEntry(string Entry, string Name, string Type, string Data);
public sealed record TcpObservation(string LocalAddress, int LocalPort, string RemoteAddress,
    int RemotePort, string State, int OwningProcess);
public sealed record UdpObservation(string LocalAddress, int LocalPort, int OwningProcess);
public sealed record ProcessIdentity(int Id, string Name, long StartUtcTicks);
public sealed record WindowsNetworkSnapshot(DnsCacheEntry[] Dns, TcpObservation[] Tcp, UdpObservation[] Udp,
    bool DnsAvailable, bool TcpAvailable, bool UdpAvailable, ProcessIdentity[]? Processes = null,
    long CapturedBeforeTcpUtcTicks = 0);
public sealed record DomainConnectionCandidate(int ProcessId, string Host, string RemoteAddress);
public sealed record ProcessDomainGroup(string SessionId, string[] Hosts);

public sealed class WindowsNetworkObserver
{
    // Read-only Windows cmdlets. No network configuration is changed.
    private const string Script = """
        $ErrorActionPreference = 'Stop'
        [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
        $dns = @(); $tcp = @(); $udp = @()
        $da = $false; $ta = $false; $ua = $false
        try {
          $dns = @(Get-DnsClientCache | Select-Object -First 4096 |
            Select-Object @{n='Entry';e={[string]$_.Entry}},@{n='Name';e={[string]$_.Name}},
              @{n='Type';e={[string]$_.Type}},@{n='Data';e={[string]$_.Data}})
          $da = $true
        } catch {}
        $capturedBeforeTcp = [DateTime]::UtcNow.Ticks
        try {
          $tcp = @(Get-NetTCPConnection | Where-Object RemotePort -gt 0 | Select-Object -First 4096 |
            Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,
              @{n='State';e={[string]$_.State}},OwningProcess)
          $ta = $true
        } catch {}
        try {
          $udp = @(Get-NetUDPEndpoint | Select-Object -First 4096 |
            Select-Object LocalAddress,LocalPort,OwningProcess)
          $ua = $true
        } catch {}
        $processes = @()
        # PROCESS_OBSERVATION
        [Console]::Write((@{Dns=$dns;Tcp=$tcp;Udp=$udp;Processes=$processes;CapturedBeforeTcpUtcTicks=$capturedBeforeTcp;DnsAvailable=$da;TcpAvailable=$ta;UdpAvailable=$ua} |
          ConvertTo-Json -Depth 4 -Compress))
        """;

    public async Task<WindowsNetworkSnapshot> CaptureAsync(CancellationToken token = default, bool includeProcesses = false)
    {
        const string processScript = """
            $ids = @($tcp | Select-Object -ExpandProperty OwningProcess -Unique | Where-Object { $_ -gt 0 } | Select-Object -First 512)
            if ($ids.Count -gt 0) {
              $processes = @(Get-Process -Id $ids -ErrorAction SilentlyContinue | ForEach-Object {
                try { @{ Id=[int]$_.Id; Name=[string]$_.ProcessName; StartUtcTicks=$_.StartTime.ToUniversalTime().Ticks } } catch {}
              })
            }
            """;
        string script = includeProcesses ? Script.Replace("# PROCESS_OBSERVATION", processScript) : Script;
        return Parse(await WindowsReadOnlyPowerShell.ExecuteAsync(script, token).ConfigureAwait(false));
    }

    public static WindowsNetworkSnapshot Parse(string json) =>
        JsonSerializer.Deserialize<WindowsNetworkSnapshot>(json)
        ?? throw new FormatException("Invalid network snapshot.");

    public static void ObserveAliases(WindowsNetworkSnapshot snapshot, DomainRelationships groups, DateTimeOffset now)
    {
        foreach (var (owner, target) in AliasPairs(snapshot))
            groups.ObserveTemporaryGroup("dns:" + owner, [owner, target], now, TimeSpan.FromMinutes(5));
    }

    public static IEnumerable<(string Owner, string Target)> AliasPairs(WindowsNetworkSnapshot snapshot)
    {
        foreach (var record in snapshot.Dns.Where(d => d.Type.Equals("CNAME", StringComparison.OrdinalIgnoreCase) || d.Type == "5"))
        {
            string owner = (string.IsNullOrWhiteSpace(record.Name) ? record.Entry : record.Name).TrimEnd('.');
            string target = record.Data.TrimEnd('.');
            if (Uri.CheckHostName(owner) != UriHostNameType.Dns || Uri.CheckHostName(target) != UriHostNameType.Dns ||
                owner.Equals(target, StringComparison.OrdinalIgnoreCase)) continue;
            yield return (owner.ToLowerInvariant(), target.ToLowerInvariant());
        }
    }

    // Tab captions stay inside the helper. Report only bare domains.
    public static async Task<string[]> VisibleTabsAsync(CancellationToken token)
    {
        const string script="""
            Add-Type -AssemblyName UIAutomationClient
            Add-Type -AssemblyName UIAutomationTypes
            $type=[System.Windows.Automation.ControlType]::TabItem
            $filter=[System.Windows.Automation.PropertyCondition]::new([System.Windows.Automation.AutomationElement]::ControlTypeProperty,$type)
            foreach($p in Get-Process -Name browser,chrome,msedge,brave,opera,firefox -ErrorAction SilentlyContinue) {
              if(!$p.MainWindowHandle.ToInt64()){continue}
              try {
                $window=[System.Windows.Automation.AutomationElement]::FromHandle($p.MainWindowHandle)
                foreach($tab in $window.FindAll([System.Windows.Automation.TreeScope]::Descendants,$filter)){
                  $title=$tab.Current.Name.Trim()
                  if($title -match '^(?:https?://)?([a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,})/?$'){$Matches[1].ToLowerInvariant()}
                }
              } catch {}
            }
            """;
        return (await WindowsReadOnlyPowerShell.ExecuteAsync(script,token)).Split(['\r','\n'],StringSplitOptions.RemoveEmptyEntries)
            .Where(s=>Uri.CheckHostName(s)==UriHostNameType.Dns).ToArray();
    }

    public sealed record ProcessLink(int Id,int Parent,string Path,long Born);
    public static async Task<ProcessLink[]> ProcessLinksAsync(CancellationToken token)
    {
        const string script="""
            [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
            $rows=@(Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -and $_.CreationDate } | ForEach-Object {
                @{Id=[int]$_.ProcessId;Parent=[int]$_.ParentProcessId;Path=[string]$_.ExecutablePath;Born=$_.CreationDate.ToUniversalTime().Ticks}
            })
            ConvertTo-Json -Compress -InputObject $rows
            """;
        return JsonSerializer.Deserialize<ProcessLink[]>(await WindowsReadOnlyPowerShell.ExecuteAsync(script,token)) ?? [];
    }

    // Address matches are candidates only. Shared CDN addresses cannot confirm a relationship.
    public static IReadOnlyList<DomainConnectionCandidate> FindCandidates(WindowsNetworkSnapshot snapshot)
    {
        var hosts = AddressHosts(snapshot);
        var candidates = new HashSet<DomainConnectionCandidate>();
        var seen = new HashSet<(int ProcessId, string Address)>();
        foreach (var connection in snapshot.Tcp)
        {
            if (connection.OwningProcess <= 0 || !IPAddress.TryParse(connection.RemoteAddress, out var address) ||
                !seen.Add((connection.OwningProcess, connection.RemoteAddress)) ||
                !hosts.TryGetValue(address, out var names)) continue;
            foreach (var name in names)
            {
                candidates.Add(new(connection.OwningProcess, name, connection.RemoteAddress));
                if (candidates.Count > 8192) throw new InvalidOperationException("Candidate limit reached.");
            }
        }
        return candidates.ToArray();
    }

    private static Dictionary<IPAddress, HashSet<string>> AddressHosts(WindowsNetworkSnapshot snapshot)
    {
        var hosts = new Dictionary<IPAddress, HashSet<string>>();
        foreach (var record in snapshot.Dns)
        {
            if (string.IsNullOrWhiteSpace(record.Entry)) continue;
            string host = record.Entry.TrimEnd('.').ToLowerInvariant();
            if (Uri.CheckHostName(host) != UriHostNameType.Dns || !IPAddress.TryParse(record.Data, out var address)) continue;
            if (!hosts.TryGetValue(address, out var names)) hosts[address] = names = new(StringComparer.OrdinalIgnoreCase);
            names.Add(host);
        }
        return hosts;
    }

    // Opt-in, temporary candidates. Shared IPs and unidentified processes never form groups.
    public static IReadOnlyList<ProcessDomainGroup> FindProcessGroups(WindowsNetworkSnapshot snapshot,
        IReadOnlySet<string> allowedNames)
    {
        if (!snapshot.DnsAvailable || !snapshot.TcpAvailable || snapshot.Processes is null) return [];
        var hosts = AddressHosts(snapshot);
        var unambiguous = snapshot.Tcp.Where(t => t.OwningProcess > 0 &&
                IPAddress.TryParse(t.RemoteAddress, out var address) &&
                hosts.TryGetValue(address, out var names) && names.Count == 1)
            .Select(t => (t.OwningProcess, Host: hosts[IPAddress.Parse(t.RemoteAddress)].Single()))
            .Distinct().ToLookup(c => c.OwningProcess, c => c.Host);
        return snapshot.Processes.Where(p => p.Id > 0 && p.StartUtcTicks > 0 &&
                p.StartUtcTicks <= snapshot.CapturedBeforeTcpUtcTicks && allowedNames.Contains(p.Name))
            .Select(p => new ProcessDomainGroup($"process:{p.Id}:{p.StartUtcTicks}",
                unambiguous[p.Id].Distinct(StringComparer.OrdinalIgnoreCase).Take(33).ToArray()))
            .Where(g => g.Hosts.Length is >= 2 and <= 32).ToArray();
    }
}
