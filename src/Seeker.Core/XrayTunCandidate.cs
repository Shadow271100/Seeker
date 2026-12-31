using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text.Json.Nodes;

namespace Seeker.Core;

public sealed record TunCandidateOptions(string TunnelName, Guid TunnelGuid, string OutboundInterface,
    IReadOnlyList<string> DnsServers, bool RouteIpv4 = true, bool RouteIpv6 = true);

// Builds a candidate only. No adapter, route, DNS or WFP settings are changed here.
public static class XrayTunCandidate
{
    public static JsonObject Build(ImportedServer server, IEnumerable<string> proxyHosts, TunCandidateOptions options)
    {
        static bool ValidName(string name) => !string.IsNullOrWhiteSpace(name) && name.Length <= 128 &&
            !name.Any(char.IsControl) && name == name.Trim();
        if (!ValidName(options.TunnelName) || !ValidName(options.OutboundInterface) ||
            options.OutboundInterface.Equals("auto", StringComparison.OrdinalIgnoreCase) ||
            options.TunnelName.Equals(options.OutboundInterface, StringComparison.OrdinalIgnoreCase) ||
            options.TunnelGuid == Guid.Empty || (!options.RouteIpv4 && !options.RouteIpv6))
            throw new ArgumentException("Explicit tunnel and outbound interface identities are required.");
        var dns = options.DnsServers.Select(s =>
        {
            if (!IPAddress.TryParse(s, out var address) || IPAddress.IsLoopback(address) ||
                address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any) ||
                (address.AddressFamily == AddressFamily.InterNetwork && !options.RouteIpv4) ||
                (address.AddressFamily == AddressFamily.InterNetworkV6 && !options.RouteIpv6))
                throw new ArgumentException("DNS servers must be covered by the candidate routes.");
            return address.ToString();
        }).Distinct().ToArray();
        if (dns.Length is < 1 or > 8) throw new ArgumentException("Explicit DNS servers are required.");
        static JsonArray Strings(IEnumerable<string> values) =>
            new(values.Select(s => (JsonNode?)JsonValue.Create(s)).ToArray());
        var routes = new List<string>();
        if (options.RouteIpv4) routes.Add("0.0.0.0/0");
        if (options.RouteIpv6) routes.Add("::/0");
        var config = new JsonObject
        {
            ["log"] = new JsonObject { ["loglevel"] = "none" },
            ["inbounds"] = new JsonArray(new JsonObject
            {
                ["tag"] = "tun", ["protocol"] = "tun",
                ["settings"] = new JsonObject
                {
                    ["name"] = options.TunnelName, ["guid"] = options.TunnelGuid.ToString("D"),
                    ["dns"] = Strings(dns), ["autoSystemRoutingTable"] = Strings(routes),
                    ["autoOutboundsInterface"] = options.OutboundInterface,
                    ["autoSystemWfpBlockLeak"] = Strings(["dns", "misconfigtun"])
                }
            }),
            ["outbounds"] = new JsonArray(server.CreateXrayOutbound())
        };
        XrayRoutingConfiguration.Apply(config, proxyHosts);
        return config;
    }

    // Xray's -test mode parses configuration and exits without launching a server.
    public static async Task<bool> ValidateAsync(string executable, string sha256, JsonObject config,
        CancellationToken token = default, EngineKind engine = EngineKind.Xray)
    {
        if (!CoreIntegrity.Verify(executable, sha256)) throw new IOException("Xray integrity verification failed.");
        var info = new ProcessStartInfo(Path.GetFullPath(executable))
        {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardInput = true,
            RedirectStandardOutput = true, RedirectStandardError = true
        };
        foreach (var arg in NativeTun.Arguments(engine, true, executable))
            info.ArgumentList.Add(arg);
        using var process = new Process { StartInfo = info };
        using var job = new WindowsProcessJob();
        if (!process.Start()) throw new IOException("Unable to validate Xray configuration.");
        try
        {
            job.Assign(process);
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(TimeSpan.FromSeconds(10));
            var stdout = process.StandardOutput.BaseStream.CopyToAsync(Stream.Null, timeout.Token);
            var stderr = process.StandardError.BaseStream.CopyToAsync(Stream.Null, timeout.Token);
            await process.StandardInput.WriteAsync(config.ToJsonString().AsMemory(), timeout.Token).ConfigureAwait(false);
            process.StandardInput.Close();
            await process.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
            await Task.WhenAll(stdout, stderr).ConfigureAwait(false);
            return process.ExitCode == 0;
        }
        finally
        {
            job.Dispose();
            try { if (!process.HasExited) { process.Kill(); await process.WaitForExitAsync().ConfigureAwait(false); } }
            catch (InvalidOperationException) { }
        }
    }
}
