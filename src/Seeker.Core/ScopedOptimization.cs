using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;

namespace Seeker.Core;

public static class TemporaryMtu
{
    public static void Serve(TextReader input, TextWriter output, Func<int> read, Action<int> write, Func<string,string>? option = null, Action? finish = null,int? linkMtu=null,Action? commit=null)
    {
        int original = read(), owned = original;
        output.WriteLine(original);
        try
        {
            while (input.ReadLine() is { } line && line != "stop")
            {
                if(line=="commit" && commit!=null)
                {
                    if(read()!=owned)throw new IOException("MTU changed");
                    commit();
                    original=owned;
                    output.WriteLine("committed");
                    return;
                }
                if (line.StartsWith("opt:",StringComparison.Ordinal) && option!=null)
                {
                    output.WriteLine(option(line[4..]));
                    continue;
                }
                if (line=="check")
                {
                    output.WriteLine(read()==owned ? "active" : "changed");
                    continue;
                }
                if (original==0 || !int.TryParse(line,out int next) || next != original && !TemporaryMtu.Candidates(original,linkMtu).Contains(next)
                    || read() != owned) throw new IOException("Unowned value");
                if (owned != next)
                {
                    if (owned != original && next != original) throw new IOException("Restore first");
                    if (next != original) owned = next;
                    try { write(next); }
                    catch (IOException) when (next!=original && read()==original)
                    {
                        owned=original;
                        output.WriteLine("skip");
                        continue;
                    }
                    owned = next;
                }
                output.WriteLine(owned);
            }
        }
        finally
        {
            try
            {
            for (int attempt=0; owned!=original && attempt<3; attempt++)
            {
                try
                {
                    if (TemporaryMtu.Restore(original,owned,read()) is int restore) write(restore);
                    owned = original;
                }
                catch when (attempt<2) { Thread.Sleep(400); }
            }
            }
            finally { finish?.Invoke(); }
        }
        output.WriteLine("restored");
    }
    public static IEnumerable<int> Candidates(int current,int? linkMtu=null)
    {
        if (current is <576 or >65535) return [];
        int ceiling=linkMtu is >=576 and <=65535 ? linkMtu.Value : current;
        return new[]{Math.Min(ceiling,1500),1492,1460,1400}
            .Where(n=>n>=1280 && n<=ceiling && n!=current && (n<current || linkMtu.HasValue)).Distinct();
    }
    public static int? Restore(int original, int owned, int observed) =>
        owned != original && observed == owned ? original : null;
}

// A saved preference cannot supply a new destination. Only addresses still
// returned for this profile on this network can be used.
public sealed record ServerTuning(string Network, EngineKind Engine, string? AddressHash, bool Relay, bool FastOpen = false, bool Mux = false, TunChoice? Tun = null,string? BuildHash=null,int Mss=0)
{
    private static readonly ConcurrentDictionary<string,ServerTuning> saved = new();
    public static void Set(string id, ServerTuning? value)
    {
        if (value == null) saved.TryRemove(id, out _);
        else saved[id] = value;
    }
    public static ServerTuning? Stored(string id) =>
        saved.TryGetValue(id,out var p) && p.Network == ConnectionOptimizer.Network && p.Network.Length > 0 ? p : null;

    public static ServerTuning? Get(string id) =>
        TuningHistory.Paused(id) ? null : Stored(id);

    public static string Fingerprint(IPAddress ip) => Convert.ToHexString(SHA256.HashData(ip.GetAddressBytes()));
    public IPAddress? Resolve(string network, IEnumerable<IPAddress> addresses) =>
        network == Network && AddressHash != null ? addresses.FirstOrDefault(x => Fingerprint(x) == AddressHash) : null;

    public static async Task<IPAddress[]> AddressesAsync(ImportedServer server, CancellationToken token)
    {
        string? host = (string?)server.CreateXrayOutbound()["settings"]?["address"];
        if (string.IsNullOrWhiteSpace(host)) return [];
        if (IPAddress.TryParse(host,out var literal)) return [literal];
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(token);
        limit.CancelAfter(TimeSpan.FromSeconds(4));
        try
        {
            return (await Dns.GetHostAddressesAsync(host,limit.Token).ConfigureAwait(false))
                .Where(x => !IPAddress.IsLoopback(x) && !x.IsIPv6LinkLocal && !x.IsIPv6Multicast &&
                    !x.Equals(IPAddress.Any) && !x.Equals(IPAddress.IPv6Any) && !x.IsIPv4MappedToIPv6 &&
                    (x.AddressFamily != AddressFamily.InterNetwork || x.GetAddressBytes()[0] < 224)).Distinct().ToArray();
        }
        catch (Exception ex) when (ex is SocketException or ArgumentException || ex is OperationCanceledException && !token.IsCancellationRequested)
        { return []; }
    }
    public static async Task<ImportedServer> ForConnectionAsync(ImportedServer server, EngineKind kind, CancellationToken token,int? probeIndex=null)
    {
        if (server.ExplicitEndpoint || Get(server.Id) is not { } p || kind != p.Engine)
            return server;
        if (p.Mux && kind==EngineKind.Xray) server=server.WithMux();
        if (p.FastOpen && kind == EngineKind.Xray) server = server.WithFastOpen();
        if (!SystemTunBootstrap.Active && p.AddressHash!=null)
        {
            var addresses=probeIndex is int index && (string?)server.CreateXrayOutbound()["settings"]?["address"] is {} host
                ? await ProbeDns.Resolve(host,index,token).ConfigureAwait(false) : await AddressesAsync(server,token).ConfigureAwait(false);
            var address = p.Resolve(ConnectionOptimizer.Network,addresses);
            if (address!=null) server=server.AtAddress(address);
        }
        return server.WithMss(p.Mss);
    }
}

public sealed record TunChoice(int OriginalMtu,string OriginalStack,int Mtu,string Stack)
{
    public static IEnumerable<TunChoice> Candidates(SystemTunSettings settings,EngineKind engine)
    {
        if (settings.Mtu==0)
            foreach (var size in new[]{1420,1380,1280})
                yield return new(0,settings.Stack,size,settings.Stack);
    }

    public SystemTunSettings Apply(SystemTunSettings settings,EngineKind engine) =>
        Candidates(settings,engine).Contains(this) ? settings with { Mtu=Mtu,Stack=Stack } : settings;
}
