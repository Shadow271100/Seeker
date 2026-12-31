using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text.Json.Nodes;

namespace Seeker.Core;

public sealed record ManagedTunRequest(string OutboundInterface, Guid OutboundAdapterId,
    string[] ProtectedAddresses, ScopedRouteProposal[] Routes, Uri HealthTarget);

// Experimental, explicitly authorized IP-scoped routing. No default routes, DNS
// settings or WFP rules are installed. Windows routes affect every application.
public sealed class ManagedTunSession : IAsyncDisposable
{
    private readonly Process process;
    private readonly WindowsProcessJob job;
    private readonly GuardedRouteTransaction routes;
    private readonly CancellationTokenSource stop = new();
    private readonly int healthPort;
    private readonly Uri healthTarget;
    private readonly Task monitor;
    private readonly SemaphoreSlim cleanup = new(1, 1);
    private bool cleaned;
    public Task Completion => monitor;

    private ManagedTunSession(Process process, WindowsProcessJob job, GuardedRouteTransaction routes,
        int healthPort, Uri healthTarget)
    {
        this.process = process; this.job = job; this.routes = routes;
        this.healthPort = healthPort; this.healthTarget = healthTarget;
        monitor = MonitorAsync();
    }

    public static JsonObject BuildConfig(ImportedServer server, TunCandidateOptions options, int healthPort)
    {
        if (healthPort is < 1 or > 65535) throw new ArgumentOutOfRangeException(nameof(healthPort));
        // Reuse identity validation. The managed configuration omits automatic
        // routing, DNS and WFP settings, which can affect other VPN clients.
        var validation = options with { DnsServers = [options.RouteIpv4 ? "1.1.1.1" : "2606:4700:4700::1111"] };
        var config = XrayTunCandidate.Build(server, [], validation);
        var inbound = config["inbounds"]!.AsArray()[0]!.AsObject();
        var settings = inbound["settings"]!.AsObject();
        settings.Remove("dns"); settings.Remove("autoSystemRoutingTable"); settings.Remove("autoSystemWfpBlockLeak");
        config["routing"] = null;
        config.AsObject().Remove("routing");
        var outbounds = config["outbounds"]!.AsArray();
        // All traffic entering this TUN, and its private health listener, uses the proxy.
        for (int i = outbounds.Count - 1; i >= 0; i--)
            if ((string?)outbounds[i]?["tag"] == "direct") outbounds.RemoveAt(i);
        config["inbounds"]!.AsArray().Add(new JsonObject
        {
            ["listen"] = "127.0.0.1", ["port"] = healthPort, ["protocol"] = "socks",
            ["settings"] = new JsonObject { ["udp"] = false }
        });
        return config;
    }

    public static void PinEndpoint(JsonObject outbound, string originalHost, IPAddress address)
    {
        var settings = outbound["settings"]?.AsObject() ?? throw new ArgumentException("Missing outbound settings.");
        var stream = outbound["streamSettings"]?.AsObject() ?? throw new ArgumentException("Missing stream settings.");
        settings["address"] = address.ToString();
        string? security = (string?)stream["security"];
        if (security is "tls" or "reality" && !IPAddress.TryParse(originalHost, out _))
        {
            string key = security + "Settings";
            var tls = stream[key] as JsonObject ?? new JsonObject();
            if (tls.Parent is null) stream[key] = tls;
            if (tls["serverName"] is null) tls["serverName"] = originalHost;
        }
        if (!IPAddress.TryParse(originalHost, out _))
        {
            string? network = (string?)stream["network"];
            if (network == "ws")
            {
                var ws = stream["wsSettings"] as JsonObject ?? new JsonObject();
                if (ws.Parent is null) stream["wsSettings"] = ws;
                var headers = ws["headers"] as JsonObject ?? new JsonObject();
                if (headers.Parent is null) ws["headers"] = headers;
                if (!headers.Any(p => p.Key.Equals("Host", StringComparison.OrdinalIgnoreCase))) headers["Host"] = originalHost;
            }
            if (network == "grpc")
            {
                var grpc = stream["grpcSettings"] as JsonObject ?? new JsonObject();
                if (grpc.Parent is null) stream["grpcSettings"] = grpc;
                if (grpc["authority"] is null) grpc["authority"] = originalHost;
            }
        }
    }

    public static async Task<ManagedTunSession> StartAsync(bool networkChangesApproved, ImportedServer server,
        string executable, string sha256, ManagedTunRequest request, string journalPath,
        string helperDirectory, IReadOnlyDictionary<string, string> trustedHelperHashes,
        CancellationToken token = default)
    {
        if (!networkChangesApproved) throw new UnauthorizedAccessException("Explicit network approval required.");
        if (!OperatingSystem.IsWindows() || !Path.IsPathFullyQualified(journalPath) || File.Exists(journalPath) ||
            request.HealthTarget.Scheme != Uri.UriSchemeHttps || request.HealthTarget.UserInfo.Length != 0 ||
            request.Routes.Length is < 1 or > 256 || request.ProtectedAddresses.Length is < 1 or > 256)
            throw new ArgumentException("Invalid managed tunnel request.");
        if (request.OutboundAdapterId == Guid.Empty || string.IsNullOrWhiteSpace(request.OutboundInterface) ||
            request.ProtectedAddresses.Any(a => !IPAddress.TryParse(a, out var ip) || IPAddress.IsLoopback(ip) ||
                ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any) || ip.IsIPv6LinkLocal || ip.IsIPv6Multicast ||
                ip.IsIPv4MappedToIPv6 || (ip.AddressFamily == AddressFamily.InterNetworkV6 && ip.ScopeId != 0)))
            throw new ArgumentException("Valid outbound identity and protected addresses required.");
        if (!CoreIntegrity.Verify(executable, sha256)) throw new IOException("Xray integrity verification failed.");
        var outbound = server.CreateXrayOutbound();
        string serverHost = (string?)outbound["settings"]?["address"]
            ?? throw new ArgumentException("Unsupported outbound address.");
        var serverAddresses = await Dns.GetHostAddressesAsync(serverHost, token).ConfigureAwait(false);
        if (serverAddresses.Length is < 1 or > 64) throw new IOException("Unable to resolve the tunnel endpoint.");
        var protectedAddresses = request.ProtectedAddresses.Concat(serverAddresses.Select(a => a.ToString()))
            .Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        if (protectedAddresses.Length > 256) throw new ArgumentException("Too many protected addresses.");
        bool ipv4 = false, ipv6 = false;
        foreach (var route in request.Routes)
        {
            if (route is null || !System.Net.IPNetwork.TryParse(route.Prefix, out var prefix) || prefix.PrefixLength == 0 ||
                !IPAddress.TryParse(route.NextHop, out var hop) || hop.AddressFamily != prefix.BaseAddress.AddressFamily ||
                !(hop.Equals(IPAddress.Any) || hop.Equals(IPAddress.IPv6Any)) || route.Metric is < 1 or > 65535)
                throw new ArgumentException("Explicit non-default prefixes required.");
            if (protectedAddresses.Any(value => IPAddress.TryParse(value, out var address) &&
                address.AddressFamily == prefix.BaseAddress.AddressFamily && prefix.Contains(address)))
                throw new ArgumentException("A proposed route covers a protected endpoint.");
            if (prefix.BaseAddress.AddressFamily == AddressFamily.InterNetwork) ipv4 = true;
            else ipv6 = true;
        }
        var id = Guid.NewGuid();
        var options = new TunCandidateOptions("Seeker-" + id.ToString("N"), id, request.OutboundInterface, [], ipv4, ipv6);
        var before = await WindowsNetworkState.CaptureAsync(token).ConfigureAwait(false);
        var preflight = TunPreflight.Evaluate(before, options, managedRoutes: true);
        if (preflight.Blockers.Count != 0) throw new IOException("TUN preflight: " + string.Join(", ", preflight.Blockers));
        if (!before.Interfaces.Any(i => Guid.TryParse(i.AdapterId, out var g) && g == request.OutboundAdapterId &&
            i.Alias.Equals(request.OutboundInterface, StringComparison.OrdinalIgnoreCase)))
            throw new IOException("Outbound adapter identity changed.");
        using var reservation = new TcpListener(IPAddress.Loopback, 0);
        reservation.Start();
        int port = ((IPEndPoint)reservation.LocalEndpoint).Port;
        var config = BuildConfig(server, options, port);
        // Pin the resolved endpoint so a later DNS change cannot enter the tunnel.
        // Preserve the original TLS name and WebSocket/gRPC authority.
        PinEndpoint(config["outbounds"]!.AsArray()[0]!.AsObject(), serverHost, serverAddresses[0]);
        if (!await XrayTunCandidate.ValidateAsync(executable, sha256, config, token).ConfigureAwait(false))
            throw new IOException("Xray rejected managed TUN configuration.");
        var info = new ProcessStartInfo(Path.GetFullPath(executable))
        {
            UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = Path.GetDirectoryName(Path.GetFullPath(executable))!,
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true
        };
        foreach (var arg in new[] { "run", "-format", "json", "-config", "stdin:" }) info.ArgumentList.Add(arg);
        var process = new Process { StartInfo = info };
        var job = new WindowsProcessJob();
        GuardedRouteTransaction? transaction = null;
        try
        {
            reservation.Stop();
            if (!process.Start()) throw new IOException("Unable to start TUN core.");
            job.Assign(process);
            _ = process.StandardOutput.BaseStream.CopyToAsync(Stream.Null);
            _ = process.StandardError.BaseStream.CopyToAsync(Stream.Null);
            await process.StandardInput.WriteAsync(config.ToJsonString().AsMemory(), token).ConfigureAwait(false);
            process.StandardInput.Close();
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(TimeSpan.FromSeconds(30));
            NetworkStateSnapshot current;
            while (true)
            {
                timeout.Token.ThrowIfCancellationRequested();
                if (process.HasExited) throw new IOException("TUN core exited.");
                current = await WindowsNetworkState.CaptureAsync(timeout.Token).ConfigureAwait(false);
                if (current.Interfaces.Any(i => Guid.TryParse(i.AdapterId, out var g) && g == id &&
                    i.Alias.Equals(options.TunnelName, StringComparison.OrdinalIgnoreCase)) &&
                    await CheckHealthAsync(process, port, request.HealthTarget, timeout.Token).ConfigureAwait(false)) break;
                await Task.Delay(250, timeout.Token).ConfigureAwait(false);
            }
            // Only the newly created adapter and its own routes may differ.
            var ownedIndices = current.Interfaces.Where(i => Guid.TryParse(i.AdapterId, out var g) && g == id)
                .Select(i => i.Index).ToHashSet();
            var unrelated = new NetworkStateSnapshot(current.Routes.Where(r => !ownedIndices.Contains(r.InterfaceIndex)).ToArray(),
                current.Interfaces.Where(i => !ownedIndices.Contains(i.Index)).ToArray());
            if (!NetworkStateComparison.Compare(before, unrelated).IsUnchanged)
                throw new IOException("Unrelated network state changed during TUN startup.");
            var routeRequest = new RouteSafetyRequest(id, request.OutboundAdapterId, protectedAddresses, request.Routes);
            var assessment = RouteSafetyPlanner.Evaluate(current, routeRequest);
            if (assessment.Journal is not { } journal)
                throw new IOException("Route preflight: " + string.Join(", ", assessment.Blockers));
            transaction = await GuardedRouteTransaction.StartWindowsAsync(true, journal, id, options.TunnelName,
                journalPath, helperDirectory, trustedHelperHashes, token).ConfigureAwait(false);
            return new(process, job, transaction, port, request.HealthTarget);
        }
        catch
        {
            try { if (transaction is not null) await transaction.StopAsync().ConfigureAwait(false); }
            finally
            {
                job.Dispose();
                try { if (!process.HasExited) process.Kill(); } catch (InvalidOperationException) { }
                process.Dispose();
            }
            throw;
        }
    }

    private static async Task<bool> CheckHealthAsync(Process process, int port, Uri target, CancellationToken token)
    {
        if (process.HasExited) return false;
        try
        {
            using var socket = new TcpClient(AddressFamily.InterNetwork);
            await socket.ConnectAsync(IPAddress.Loopback, port, token).ConfigureAwait(false);
            var peer = (IPEndPoint)socket.Client.LocalEndPoint!;
            if (!WindowsTcpOwnership.OwnsConnection(process.Id, new(IPAddress.Loopback, port), peer)) return false;
            var result = await SocksTlsProbe.MeasureAsync(new(IPAddress.Loopback, port), target, 1, token).ConfigureAwait(false);
            return result.Successes > 0;
        }
        catch (SocketException) { return false; }
        catch (IOException) { return false; }
    }

    private async Task MonitorAsync()
    {
        int failures = 0;
        try
        {
            while (!stop.IsCancellationRequested)
            {
                await Task.Delay(TimeSpan.FromSeconds(10), stop.Token).ConfigureAwait(false);
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stop.Token);
                timeout.CancelAfter(TimeSpan.FromSeconds(8));
                bool healthy;
                try { healthy = await CheckHealthAsync(process, healthPort, healthTarget, timeout.Token).ConfigureAwait(false); }
                catch (OperationCanceledException) when (!stop.IsCancellationRequested) { healthy = false; }
                failures = healthy ? 0 : failures + 1;
                if (failures >= 2 || routes.GuardMonitor.IsCompleted) break;
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        finally { await CleanupAsync().ConfigureAwait(false); }
    }

    private async Task CleanupAsync()
    {
        await cleanup.WaitAsync().ConfigureAwait(false);
        try
        {
            if (cleaned) return;
            try
            {
                var recovery = await routes.StopAsync().ConfigureAwait(false);
                if (recovery.Conflicts != 0) throw new IOException("Route recovery conflict. Retain the journal.");
            }
            finally
            {
                job.Dispose();
                try { await process.WaitForExitAsync().ConfigureAwait(false); }
                finally { process.Dispose(); cleaned = true; }
            }
        }
        finally { cleanup.Release(); }
    }

    public async ValueTask DisposeAsync()
    {
        stop.Cancel();
        try { await monitor.ConfigureAwait(false); }
        finally { stop.Dispose(); }
    }
}
