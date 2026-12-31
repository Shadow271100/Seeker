using System.Net;
using System.Diagnostics;
using System.Net.Sockets;
using System.Text.Json;
using System.Security.Cryptography;
using System.Runtime.InteropServices;
using Seeker.Core;

// Experimental. This command is never invoked by the desktop client.
if (args.Length == 9 && args[0] == "managed-tun-run")
{
    if (Console.IsInputRedirected)
    {
        Console.Error.WriteLine("Interactive network approval required.");
        return 1;
    }
    try
    {
        static async Task<T> ReadJson<T>(string path)
        {
            using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (input.Length > 65536) throw new IOException("File too large.");
            return await JsonSerializer.DeserializeAsync<T>(input, new JsonSerializerOptions
            {
                PropertyNameCaseInsensitive = true, MaxDepth = 8,
                UnmappedMemberHandling = System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow
            }) ?? throw new IOException("Invalid input.");
        }
        var catalog = new CatalogStore(new WindowsUserProtector()).Load(args[3]);
        var server = catalog.Servers.Single(s => s.Id == args[4]);
        var request = await ReadJson<ManagedTunRequest>(args[5]);
        var hashes = await ReadJson<Dictionary<string, string>>(args[7]);
        Console.WriteLine("Experimental TUN: scoped IP routes affect all applications. DNS and WFP are not managed.");
        Console.WriteLine("A recovery journal will be created. Type ENABLE TUN to authorize these network changes.");
        if (Console.ReadLine() != "ENABLE TUN") return 1;
        using var stop = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) => { e.Cancel = true; stop.Cancel(); };
        await using var session = await ManagedTunSession.StartAsync(true, server, args[1], args[2], request,
            Path.GetFullPath(args[8]), Path.GetFullPath(args[6]), hashes, stop.Token);
        Console.WriteLine("TUN active. Press Ctrl+C to stop and restore routes.");
        try { await session.Completion.WaitAsync(stop.Token); }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        return 0;
    }
    catch (Exception ex) { Console.Error.WriteLine($"Managed TUN failed ({ex.GetType().Name})."); return 1; }
}

if (args.Length == 1 && args[0] == "baseline-diagnostic")
{
    try
    {
        using var handler = new SocketsHttpHandler { UseProxy = false, AllowAutoRedirect = false,
            AutomaticDecompression = DecompressionMethods.None, ConnectTimeout = TimeSpan.FromSeconds(5) };
        using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(15) };
        using var budget = new CancellationTokenSource(TimeSpan.FromSeconds(100));
        var result = await NetworkSpeedSuite.MeasureAsync(client, new(MaxBytes: 512L * 1024 * 1024), budget.Token);
        Console.WriteLine($"Primary download={result.Download.Speed.Mbps:F1} Mbps elapsed={result.Download.Speed.Elapsed.TotalSeconds:F2}s bytes={result.Download.Speed.Bytes} limited={result.Download.Speed.BudgetLimited}");
        Console.WriteLine($"Primary upload={result.Upload.Speed.Mbps:F1} Mbps elapsed={result.Upload.Speed.Elapsed.TotalSeconds:F2}s bytes={result.Upload.Speed.Bytes} limited={result.Upload.Speed.BudgetLimited}");
        Console.WriteLine($"Secondary download={result.SecondaryDownload:F1} upload={result.SecondaryUpload:F1} Mbps complete={result.SecondaryComplete}");
        return 0;
    }
    catch (Exception ex) { Console.Error.WriteLine($"Direct speed diagnostic failed: {ex.GetType().Name}"); return 1; }
}

if ((args.Length == 3 || (args.Length == 4 && args[3] == "--process")) && args[0] == "routing-evidence")
{
    try
    {
        var snapshot = await new WindowsNetworkObserver().CaptureAsync(includeProcesses: args.Length == 4);
        if (args.Length != 4) snapshot = snapshot with { Processes = null };
        var evidence = DomainEvidence.Evaluate(snapshot, args[1], args[2]);
        static string Status(bool? value) => value switch { true => "Observed", false => "NotObserved", null => "Unknown" };
        Console.WriteLine($"CnameLinked={Status(evidence.CnameLinked)} SharedAddress={Status(evidence.SharedAddress)} " +
            $"SameProcess={Status(evidence.SameProcess)} ReadOnly=True");
        return 0;
    }
    catch (Exception ex) { Console.Error.WriteLine($"Domain evidence failed ({ex.GetType().Name})."); return 1; }
}

if (args.Length == 2 && args[0] == "routing-init")
{
    try
    {
        RoutingRuleEditor.Parse("""{"proxyHosts":[]}""").SaveNew(args[1]);
        Console.WriteLine("New routing file created.");
        return 0;
    }
    catch (Exception ex) { Console.Error.WriteLine($"Routing creation failed ({ex.GetType().Name})."); return 1; }
}

if (args.Length == 2 && args[0] == "routing-list")
{
    try { Console.WriteLine(RoutingRuleEditor.Load(args[1]).ListJson()); return 0; }
    catch (Exception ex) { Console.Error.WriteLine($"Routing listing failed ({ex.GetType().Name})."); return 1; }
}

if ((args.Length == 6 || args.Length == 7) && args[0] == "routing-edit")
{
    try
    {
        var editor = RoutingRuleEditor.Load(args[1]);
        if (args.Length == 6 && args[3] == "override")
            editor.SetOverride(args[4], args[5] switch
            {
                "proxy" => true, "direct" => false, "auto" => null,
                _ => throw new ArgumentException("Invalid override.")
            });
        else if (args.Length == 7 && args[3] == "relation")
            editor.SetRelation(args[4], args[5], args[6] switch
            {
                "merge" => true, "separate" => false, "auto" => null,
                _ => throw new ArgumentException("Invalid relation.")
            });
        else throw new ArgumentException("Invalid edit.");
        editor.SaveNew(args[2]);
        Console.WriteLine("Updated routing file saved to a new file.");
        return 0;
    }
    catch (Exception ex) { Console.Error.WriteLine($"Routing edit failed ({ex.GetType().Name})."); return 1; }
}

if ((args.Length == 2 || (args.Length == 3 && args[2] == "--names")) && args[0] == "catalog-list")
{
    try
    {
        var catalog = new CatalogStore(new WindowsUserProtector()).Load(args[1]);
        foreach (var server in catalog.Servers.OrderBy(s => s.Id, StringComparer.Ordinal))
        {
            var preference = catalog.GetPreferences(server.Id);
            string name = args.Length == 3 ? " Name=" + JsonSerializer.Serialize(server.Name) : "";
            Console.WriteLine($"Id={server.Id} Enabled={preference.Enabled} Priority={preference.Priority}{name}");
        }
        return 0;
    }
    catch (Exception ex) { Console.Error.WriteLine($"Catalog listing failed ({ex.GetType().Name})."); return 1; }
}

if (args.Length == 6 && args[0] == "catalog-set")
{
    try
    {
        if (args[3].Length != 64 || !args[3].All(Uri.IsHexDigit) || !bool.TryParse(args[4], out bool enabled) ||
            !int.TryParse(args[5], System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out int priority))
            throw new ArgumentException("Invalid profile settings.");
        var store = new CatalogStore(new WindowsUserProtector());
        var catalog = store.Load(args[1]);
        var server = catalog.Servers.Single(s => s.Id.Equals(args[3], StringComparison.OrdinalIgnoreCase));
        catalog.SetPreferences(server.Id, new(enabled, priority));
        store.Save(args[2], catalog, overwrite: false);
        Console.WriteLine("Updated catalog saved to a new file.");
        return 0;
    }
    catch (Exception ex) { Console.Error.WriteLine($"Catalog update failed ({ex.GetType().Name})."); return 1; }
}

if (args.Length == 3 && args[0] is "catalog-export-portable" or "catalog-import-portable")
{
    char[]? password = null, confirmation = null;
    try
    {
        bool export = args[0] == "catalog-export-portable";
        if (File.Exists(args[2])) throw new IOException("Destination exists.");
        var local = new CatalogStore(new WindowsUserProtector());
        var catalog = export ? local.Load(args[1]) : null;
        password = ReadCatalogPassword("Portable catalog password (12–256 characters): ");
        if (export)
        {
            confirmation = ReadCatalogPassword("Confirm password: ");
            if (!password.AsSpan().SequenceEqual(confirmation)) throw new ArgumentException("Passwords differ.");
        }
        using var protection = new PasswordProtector(password);
        var portable = new CatalogStore(protection);
        if (export) portable.Save(args[2], catalog!, overwrite: false);
        else local.Save(args[2], portable.Load(args[1]), overwrite: false);
        Console.WriteLine(export ? "Portable encrypted catalog exported." : "Catalog imported for this Windows user.");
        return 0;
    }
    catch (Exception ex) { Console.Error.WriteLine($"Portable catalog operation failed ({ex.GetType().Name})."); return 1; }
    finally
    {
        if (password is not null) CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(password.AsSpan()));
        if (confirmation is not null) CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(confirmation.AsSpan()));
    }
}

if (args.Length == 3 && args[0] is "catalog-backup" or "catalog-restore")
{
    try
    {
        new CatalogStore(new WindowsUserProtector()).CopyValidated(args[1], args[2]);
        Console.WriteLine("Encrypted catalog copied and validated for this Windows user.");
        return 0;
    }
    catch (Exception ex) { Console.Error.WriteLine($"Catalog copy failed ({ex.GetType().Name})."); return 1; }
}

if (args.Length == 2 && args[0] is "catalog-import" or "catalog-refresh")
{
    try
    {
        var store = new CatalogStore(new WindowsUserProtector());
        bool refresh = args[0] == "catalog-refresh";
        var catalog = refresh ? store.Load(args[1]) : new SubscriptionCatalog();
        if (!refresh)
        {
            if (File.Exists(args[1])) throw new IOException("Destination exists.");
            var input = (await Console.In.ReadLineAsync())?.Trim();
            if (!Uri.TryCreate(input, UriKind.Absolute, out var source)) throw new IOException("Invalid source.");
            catalog.SetSources([new("default", source)]);
        }
        using var http = SubscriptionDownloader.CreateClient();
        using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(2));
        var summary = await new SubscriptionRefreshService(new SubscriptionDownloader(http)).RefreshAsync(catalog, timeout.Token);
        store.Save(args[1], catalog, overwrite: refresh);
        Console.WriteLine($"Sources={summary.Sources} Servers={summary.Servers} Unsupported={summary.Unsupported}");
        return 0;
    }
    catch (SubscriptionDownloadException ex)
    {
        Console.Error.WriteLine($"SubscriptionFailure={ex.Failure} HttpStatus={ex.HttpStatus?.ToString() ?? "unknown"} " +
            $"RedirectHop={ex.RedirectHop?.ToString() ?? "unknown"}");
        return 1;
    }
    catch (Exception ex) { Console.Error.WriteLine($"Catalog update failed ({ex.GetType().Name})."); return 1; }
}

SubscriptionCatalog? storedCatalog = null;
bool catalogRouted = args.Length is 5 or 6 && args[0] is "run-catalog-routed" or "catalog-routed-test";
bool catalogOnce = (args.Length is 4 or 5 && args[0] == "catalog-test") ||
    (catalogRouted && args[0] == "catalog-routed-test");
if (catalogRouted || (args.Length is 4 or 5 && args[0] is "run-catalog" or "catalog-test"))
{
    try { storedCatalog = new CatalogStore(new WindowsUserProtector()).Load(args[3]); }
    catch (Exception ex) { Console.Error.WriteLine($"Catalog load failed ({ex.GetType().Name})."); return 1; }
    if (catalogRouted)
        args = args.Length == 6 ? ["run-routed", args[1], args[2], args[4], args[5]] : ["run-routed", args[1], args[2], args[4]];
    else args = args.Length == 5 ? ["run", args[1], args[2], args[4]] : ["run", args[1], args[2]];
}

if (args.Length == 2 && args[0] == "route-plan-check")
{
    try
    {
        using var file = new FileStream(args[1], FileMode.Open, FileAccess.Read, FileShare.Read);
        var buffer = new byte[65537];
        int length = 0, read;
        while (length < buffer.Length && (read = await file.ReadAsync(buffer.AsMemory(length))) != 0) length += read;
        if (length == buffer.Length) throw new IOException("Request too large.");
        var input = JsonSerializer.Deserialize<RouteSafetyFile>(buffer.AsSpan(0, length), new JsonSerializerOptions
        {
            PropertyNameCaseInsensitive = true, MaxDepth = 8,
            UnmappedMemberHandling = System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow
        }) ?? throw new IOException("Invalid request.");
        if (!Guid.TryParse(input.OwnedAdapterId, out var owned) || !Guid.TryParse(input.OutboundAdapterId, out var outbound))
            throw new IOException("Invalid adapter identity.");
        var request = new RouteSafetyRequest(owned, outbound, input.ProtectedAddresses ?? [], input.Routes ?? []);
        var result = RouteSafetyPlanner.Evaluate(await WindowsNetworkState.CaptureAsync(), request);
        Console.WriteLine($"Blockers={string.Join(",", result.Blockers)} Proposed={result.Journal?.Changes.Length ?? 0} " +
            "ReadOnly=True OwnershipAndEndpointListUnverified=True");
        return result.Blockers.Count == 0 ? 0 : 1;
    }
    catch (Exception ex) { Console.Error.WriteLine($"Route assessment failed ({ex.GetType().Name})."); return 1; }
}

if (args.Length == 2 && args[0] == "route-recovery-check")
{
    try
    {
        var journal = new RouteJournalStore(new WindowsUserProtector()).Load(args[1]);
        var plan = RouteRecovery.Plan(journal, await WindowsNetworkState.CaptureAsync());
        Console.WriteLine($"Restorable={plan.Actions.Count} Conflicts={plan.Conflicts} ReadOnly=True");
        return plan.Conflicts == 0 ? 0 : 1;
    }
    catch (Exception ex) { Console.Error.WriteLine($"Recovery assessment failed ({ex.GetType().Name})."); return 1; }
}

if (args.Length is 5 or 6 && args[0] == "tun-preflight")
{
    try
    {
        if (!Guid.TryParse(args[3], out var guid)) throw new ArgumentException("Invalid tunnel GUID.");
        var family = args.Length == 6 ? args[5] : "dual";
        if (family is not ("dual" or "ipv4" or "ipv6")) throw new ArgumentException("Invalid address family.");
        var options = new TunCandidateOptions(args[2], guid, args[1],
            args[4].Split(',', StringSplitOptions.RemoveEmptyEntries), family != "ipv6", family != "ipv4");
        var result = TunPreflight.Evaluate(await WindowsNetworkState.CaptureAsync(), options);
        Console.WriteLine($"Blockers={string.Join(",", result.Blockers)} Warnings={string.Join(",", result.Warnings)}");
        return result.Blockers.Count == 0 ? 0 : 1;
    }
    catch (Exception ex) { Console.Error.WriteLine($"Preflight failed ({ex.GetType().Name})."); return 1; }
}

if (args.Length == 1 && args[0] == "network-preflight")
{
    try
    {
        var first = await WindowsNetworkState.CaptureAsync();
        var second = await WindowsNetworkState.CaptureAsync();
        var diff = NetworkStateComparison.Compare(first, second);
        Console.WriteLine($"Routes={first.Routes.Length} Interfaces={first.Interfaces.Length} " +
            $"DefaultIPv4={first.Routes.Count(r => r.Prefix == "0.0.0.0/0")} " +
            $"DefaultIPv6={first.Routes.Count(r => r.Prefix == "::/0")} " +
            $"Unchanged={diff.IsUnchanged}");
        return 0;
    }
    catch (Exception ex) { Console.Error.WriteLine($"Preflight failed ({ex.GetType().Name})."); return 1; }
}

if (args.Length == 1 && args[0] is "observe-test" or "observe-process-test")
{
    var snapshot = await new WindowsNetworkObserver().CaptureAsync(includeProcesses: args[0] == "observe-process-test");
    string candidateCount;
    try { candidateCount = WindowsNetworkObserver.FindCandidates(snapshot).Count.ToString(); }
    catch (InvalidOperationException) { candidateCount = "LimitExceeded"; }
    Console.WriteLine($"DnsAvailable={snapshot.DnsAvailable} DnsCount={snapshot.Dns.Length} " +
        $"TcpAvailable={snapshot.TcpAvailable} TcpCount={snapshot.Tcp.Length} " +
        $"UdpAvailable={snapshot.UdpAvailable} UdpCount={snapshot.Udp.Length} " +
        $"Candidates={candidateCount} Processes={snapshot.Processes?.Length ?? 0}");
    return 0;
}

bool routedRun = args.Length is 4 or 5 && args[0] == "run-routed";
if (!routedRun && (args.Length is < 3 or > 4 || args[0] is not ("run" or "switch-test" or "scan-test" or "scan-full-test" or "client-test" or "resource-test" or "resource-load-test" or "soak-test" or "soak-long-test" or "calibrate-test" or "calibrate-multi-test" or "calibrate-upload-test" or "udp-test")))
{
    Console.Error.WriteLine("Usage: Seeker.Cli <run|run-routed|switch-test|scan-test|scan-full-test> <xray-executable> <working-directory> [routing-file for run-routed] [core-lock-file]");
    Console.Error.WriteLine("Read the HTTPS subscription URL from stdin.");
    return 2;
}
try
{
    ImportResult result;
    if (storedCatalog is not null) result = new(storedCatalog.Servers.ToArray(), 0, 0);
    else
    {
        var url = (await Console.In.ReadLineAsync())?.Trim();
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri)) throw new IOException("Invalid subscription.");
        using var downloaderClient = SubscriptionDownloader.CreateClient();
        string json;
        try { json = await new SubscriptionDownloader(downloaderClient).DownloadAsync(uri); }
        catch (SubscriptionDownloadException ex)
        {
            Console.Error.WriteLine($"SubscriptionFailure={ex.Failure} HttpStatus={ex.HttpStatus?.ToString() ?? "unknown"} " +
                $"RedirectHop={ex.RedirectHop?.ToString() ?? "unknown"}");
            throw;
        }
        result = XraySubscriptionImporter.Parse(json);
    }
    var directory = Directory.CreateDirectory(args[2]).FullName;
    int lockIndex = routedRun ? 4 : 3;
    using var lockFile = JsonDocument.Parse(File.ReadAllText(args.Length > lockIndex ? args[lockIndex] : "experiments/cores.lock.json"));
    var expectedHash = lockFile.RootElement.EnumerateArray()
        .Single(item => item.GetProperty("name").GetString() == "xray")
        .GetProperty("executableSha256").GetString() ?? throw new IOException("Invalid core lock.");
    if (!CoreIntegrity.Verify(args[1], expectedHash))
        throw new IOException("Xray integrity verification failed.");
    if (args[0] == "udp-test")
    {
        using var budget = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        int index = 0, successes = 0;
        foreach (var server in result.Servers.Take(2))
        {
            index++;
            try
            {
                await using var core = await XrayProcess.StartAsync(args[1], directory, server, expectedHash, budget.Token);
                bool reachable = await UdpDnsProbe.CheckAsync(core.Endpoint,
                    new IPEndPoint(IPAddress.Parse("1.1.1.1"), 53), budget.Token);
                if (reachable) successes++;
                Console.WriteLine($"Profile={index} UdpReachable={reachable}");
            }
            catch (Exception ex) when (ex is IOException or TimeoutException ||
                (ex is OperationCanceledException && !budget.IsCancellationRequested))
            { Console.WriteLine($"Profile={index} UdpReachable=false"); }
        }
        return successes > 0 ? 0 : 1;
    }
    if (args[0] == "run" || routedRun)
    {
        RoutingRules? routing = null;
        SocksFailureRouter? failureRouter = null;
        var targets = new List<(Uri Target, Uri Control)>();
        bool observeDns = false;
        var sessionProcesses = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        bool requireUdp = false;
        double maxLatencyMs = ProfileQuality.UnlimitedLatency, latencyScaleMs = 500;
        if (routedRun)
        {
            var editor = RoutingRuleEditor.Load(args[3]);
            using var rulesFile = JsonDocument.Parse(editor.ToJson());
            routing = editor.CreateRules();
            observeDns = rulesFile.RootElement.TryGetProperty("observeDnsAliases", out var dns) && dns.GetBoolean();
            if (rulesFile.RootElement.TryGetProperty("sessionProcesses", out var processes))
            {
                if (processes.GetArrayLength() > 16) throw new IOException("Too many process names.");
                foreach (var process in processes.EnumerateArray())
                {
                    var name = process.GetString();
                    if (string.IsNullOrWhiteSpace(name) || name.Length > 128 || name.Any(char.IsControl))
                        throw new IOException("Invalid process name.");
                    sessionProcesses.Add(name);
                }
            }
            requireUdp = rulesFile.RootElement.TryGetProperty("requireUdp", out var udp) && udp.GetBoolean();
            if (rulesFile.RootElement.TryGetProperty("selection", out var selection))
            {
                static double ReadScale(JsonElement element, string name, double fallback)
                {
                    if (!element.TryGetProperty(name, out var value)) return fallback;
                    if (!value.TryGetDouble(out double number) || !double.IsFinite(number) || number <= 0)
                        throw new IOException("Invalid selection scale.");
                    return number;
                }
                latencyScaleMs = ReadScale(selection, "latencyScaleMs", latencyScaleMs);
            }
            if (rulesFile.RootElement.TryGetProperty("failurePolicy", out var failure))
            {
                static SocksFailureMode ReadMode(JsonElement element, string name)
                {
                    if (!element.TryGetProperty(name, out var value)) return SocksFailureMode.Reject;
                    return value.GetString()?.ToLowerInvariant() switch
                    {
                        "reject" => SocksFailureMode.Reject,
                        "direct" => SocksFailureMode.Direct,
                        _ => throw new IOException("Invalid failure policy.")
                    };
                }
                var failurePolicy = new SocksFailurePolicy(ReadMode(failure, "direct"), ReadMode(failure, "proxy"));
                failureRouter = new SocksFailureRouter(failurePolicy, host => routing.ClassifyFailureRoute(host, DateTimeOffset.UtcNow));
                if (failurePolicy.Proxy == SocksFailureMode.Direct)
                    Console.Error.WriteLine("Warning: proxy failures may expose the direct IP.");
            }
            if (rulesFile.RootElement.TryGetProperty("probeTargets", out var probes))
            {
                if (probes.GetArrayLength() > 16) throw new IOException("Too many probe targets.");
                foreach (var probe in probes.EnumerateArray())
                {
                    if (!Uri.TryCreate(probe.GetProperty("target").GetString(), UriKind.Absolute, out var target) ||
                        !Uri.TryCreate(probe.GetProperty("control").GetString(), UriKind.Absolute, out var control) ||
                        target.Scheme != "https" || control.Scheme != "https" ||
                        target.UserInfo.Length != 0 || control.UserInfo.Length != 0 ||
                        target.IdnHost.Equals(control.IdnHost, StringComparison.OrdinalIgnoreCase))
                        throw new IOException("Invalid probe endpoints.");
                    targets.Add((target, control));
                }
            }
            Console.Error.WriteLine("Routing enabled for local SOCKS traffic. Unlisted hosts use the system route directly.");
            if (targets.Count > 0) Console.Error.WriteLine("Configured targets will be checked directly and through the proxy.");
            if (observeDns) Console.Error.WriteLine("Windows DNS cache will be read for temporary aliases.");
            if (sessionProcesses.Count > 0) Console.Error.WriteLine("Temporary groups will be inferred for configured process names.");
        }
        var catalog = storedCatalog ?? new SubscriptionCatalog();
        if (storedCatalog is null) catalog.Replace(result.Servers);
        var selectionPolicy = new ServerSelectionPolicy { SoftQuality = true, RequireUdp = requireUdp, MaxLatencyMs = maxLatencyMs,
            LatencyScaleMs = latencyScaleMs };
        var options = new XrayProbeOptions(new Uri("https://cp.cloudflare.com/"),
            [new Uri("https://www.rfc-editor.org/rfc/rfc9110.txt"), new Uri("https://httpbin.org/bytes/32768")],
            [new Uri("https://api.ipify.org/"), new Uri("https://checkip.amazonaws.com/")],
            [new Uri("https://httpbin.org/post"), new Uri("https://postman-echo.com/post")], 32768,
            new IPEndPoint(IPAddress.Parse("1.1.1.1"), 53), MeasureTlsHandshake: false, SustainedSpeed: new(), SoftQuality: true);
        using var stop = new CancellationTokenSource();
        ConsoleCancelEventHandler cancel = (_, e) => { e.Cancel = true; stop.Cancel(); };
        Console.CancelKeyPress += cancel;
        await using var client = new HeadlessClient(new XrayCoreFactory(args[1], directory, expectedHash, routing),
            new ServerScanner(new XrayProfileProbe(args[1], directory, expectedHash, options))
                { SoftQuality = true, MaxLatencyMs = maxLatencyMs, BaselineProbe = new DirectBaselineProbe(), MaxSpeedPayloadBytesPerScan = 6L * 1024 * 1024 * 1024 },
            selectionPolicy, async (core, ct) =>
            {
                try { await Probe(core is XrayProcess xray ? xray.HealthPort : core.Endpoint.Port, ct); return true; }
                catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException or IOException)
                { return false; }
            }, failureRouter);
        var scanProgress = new ConsoleScanProgress();
        if (catalogOnce)
        {
            try
            {
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stop.Token);
                timeout.CancelAfter(TimeSpan.FromMinutes(3));
                var cycle = await client.EvaluateAsync(catalog, scanProgress, timeout.Token);
                Console.WriteLine($"Active={cycle.ActiveServerId is not null} Measurements={cycle.Measurements.Count} " +
                    $"ProbeDownloadBytes={cycle.Measurements.Sum(m => m.DownloadPayloadBytes)} " +
                    $"ProbeUploadSubmittedBytes={cycle.Measurements.Sum(m => m.UploadSubmittedBytes)}");
                return cycle.ActiveServerId is null ? 1 : 0;
            }
            finally { Console.CancelKeyPress -= cancel; }
        }
        async Task ObserveRoutes()
        {
            var nextDns = DateTimeOffset.MinValue;
            try
            {
                while (!stop.IsCancellationRequested)
                {
                    if ((observeDns || sessionProcesses.Count > 0) && routing is not null && DateTimeOffset.UtcNow >= nextDns)
                    {
                        try
                        {
                            var snapshot = await new WindowsNetworkObserver().CaptureAsync(stop.Token, sessionProcesses.Count > 0);
                            if (observeDns) routing.ObserveDnsAliases(snapshot, DateTimeOffset.UtcNow);
                            if (sessionProcesses.Count > 0) routing.ObserveProcessSessions(snapshot, sessionProcesses, DateTimeOffset.UtcNow);
                        }
                        catch (Exception ex) when (ex is IOException or System.Text.Json.JsonException ||
                            (ex is OperationCanceledException && !stop.IsCancellationRequested))
                        { Console.Error.WriteLine($"Network observation failed ({ex.GetType().Name})."); }
                        nextDns = DateTimeOffset.UtcNow.AddMinutes(2);
                    }
                    if (routing is not null)
                        foreach (var (target, control) in targets)
                        {
                            try
                            {
                                var observation = await client.ObserveRoutingAsync(routing, target, control, stop.Token);
                                if (observation is not null)
                                    Console.Error.WriteLine($"Direct={observation.DirectEvidence?.Failure} " +
                                        $"Proxy={observation.ProxyEvidence?.Failure} Control={observation.ControlEvidence?.Failure}");
                            }
                            catch (Exception ex) when (ex is HttpRequestException or IOException)
                            { Console.Error.WriteLine($"Observation failed ({ex.GetType().Name})."); }
                        }
                    await Task.Delay(TimeSpan.FromMinutes(1), stop.Token);
                }
            }
            catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        }
        var observations = targets.Count > 0 || observeDns || sessionProcesses.Count > 0 ? ObserveRoutes() : Task.CompletedTask;
        try
        {
            await client.RunMonitorAsync(catalog, TimeSpan.FromMinutes(5), cycle =>
            {
                Console.WriteLine($"Active={cycle.ActiveServerId is not null} Changed={cycle.Changed} SOCKS=127.0.0.1:{client.Port} Reason={cycle.Decision.Reason} " +
                    $"ProbeDownloadBytes={cycle.Measurements.Sum(m => m.DownloadPayloadBytes)} " +
                    $"ProbeUploadSubmittedBytes={cycle.Measurements.Sum(m => m.UploadSubmittedBytes)}");
                var measured = cycle.Measurements.FirstOrDefault(m => m.ServerId == cycle.ActiveServerId && m.Reachable && m.Complete && m.LatencyAvailable);
                if (measured is not null)
                {
                    var score = ServerSelectionPolicy.Explain(measured, selectionPolicy.LatencyScaleMs, selectionPolicy.SpeedScaleMbps);
                    Console.WriteLine($"Score={score.Total:F2} Latency={score.Latency:F2} Stability={score.Stability:F2} " +
                        $"Speed={score.Speed:F2} IpStability={score.IpStability:F2} Errors={score.Errors:F2}");
                }
            },
                stop.Token, error => Console.Error.WriteLine($"Monitor error ({error.Name})."), progress: scanProgress);
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        finally
        {
            stop.Cancel();
            await observations;
            Console.CancelKeyPress -= cancel;
        }
        return 0;
    }
    if (args[0] == "calibrate-upload-test")
    {
        var servers = result.Servers.Take(2).ToArray();
        if (servers.Length == 0) throw new IOException("No supported servers.");
        var directions = new[] { new Uri("https://httpbin.org/post"), new Uri("https://postman-echo.com/post") };
        using var deadline = new CancellationTokenSource(TimeSpan.FromMinutes(3));
        bool success = true;
        for (int i = 0; i < servers.Length; i++)
        {
            XrayProcess core;
            try { core = await XrayProcess.StartAsync(args[1], directory, servers[i], expectedHash, deadline.Token); }
            catch (Exception ex) when (ex is IOException or TimeoutException ||
                (ex is OperationCanceledException && !deadline.IsCancellationRequested))
            {
                Console.Error.WriteLine($"Profile={i + 1} CoreStartFailed={ex.GetType().Name}");
                success = false;
                continue;
            }
            await using var ownedCore = core;
            using var client = CreateLocalProxyClient(core.Port);
            for (int direction = 0; direction < directions.Length; direction++)
            {
                var samples = await NetworkMeasurements.CalibrateUploadAsync(client, directions[direction], deadline.Token);
                foreach (var sample in samples)
                    Console.WriteLine($"Profile={i + 1} Direction={direction + 1} SubmittedBytes={sample.SubmittedBytes} " +
                        $"ElapsedMs={sample.ElapsedMs:F0} EffectiveMbps={sample.Mbps:F2} Success={sample.Success}");
                success &= samples.All(s => s.Success && s.Mbps.HasValue);
            }
        }
        return success ? 0 : 1;
    }
    if (args[0] is "calibrate-test" or "calibrate-multi-test")
    {
        var servers = result.Servers.Take(2).ToArray();
        if (servers.Length == 0) throw new IOException("No supported servers.");
        var directions = args[0] == "calibrate-multi-test"
            ? new[] { new Uri("https://speed.cloudflare.com/__down?bytes=1048576"), new Uri("https://www.rfc-editor.org/rfc/rfc9110.txt") }
            : [new Uri("https://speed.cloudflare.com/__down?bytes=1048576")];
        using var deadline = new CancellationTokenSource(TimeSpan.FromMinutes(3));
        bool success = true;
        for (int i = 0; i < servers.Length; i++)
        {
            await using var core = await XrayProcess.StartAsync(args[1], directory, servers[i], expectedHash, deadline.Token);
            using var client = CreateLocalProxyClient(core.Port);
            for (int direction = 0; direction < directions.Length; direction++)
            {
                var samples = await NetworkMeasurements.CalibrateDownloadAsync(client, new Uri("https://example.com/"),
                    directions[direction], deadline.Token);
                foreach (var sample in samples)
                    Console.WriteLine($"Profile={i + 1} Direction={direction + 1} Bytes={sample.Bytes} ElapsedMs={sample.ElapsedMs:F0} " +
                        $"EffectiveMbps={(sample.ElapsedMs > 0 ? sample.Bytes * 8.0 / (sample.ElapsedMs * 1000) : 0):F2} Success={sample.Success}");
                success &= samples.All(s => s.Success && s.Bytes > 0);
            }
        }
        return success ? 0 : 1;
    }
    if (args[0] is "resource-test" or "resource-load-test" or "soak-test" or "soak-long-test")
    {
        foreach (var server in result.Servers.Take(5))
        {
            XrayProcess? core = null;
            try
            {
                core = await XrayProcess.StartAsync(args[1], directory, server, expectedHash);
                await Probe(core.Port);
                using var self = Process.GetCurrentProcess();
                self.Refresh();
                var startCpu = self.TotalProcessorTime + core.ReadResources().CpuTime;
                var watch = Stopwatch.StartNew();
                long peak = 0;
                bool soak = args[0] is "soak-test" or "soak-long-test";
                bool longRun = args[0] == "soak-long-test";
                var load = args[0] != "resource-test" ? LoadSample(core.Port, soak, longRun) : null;
                self.Refresh();
                long initial = self.WorkingSet64 + core.ReadResources().WorkingSetBytes;
                var initialClientPrivate = self.PrivateMemorySize64;
                var initialCorePrivate = core.ReadResources().PrivateBytes;
                var initialManaged = GC.GetTotalMemory(false);
                long final = initial;
                for (int i = 0; i < (longRun ? 60 : soak ? 60 : 15); i++)
                {
                    await Task.Delay(longRun ? 5000 : 1000);
                    self.Refresh();
                    final = self.WorkingSet64 + core.ReadResources().WorkingSetBytes;
                    peak = Math.Max(peak, final);
                }
                self.Refresh();
                var cpu = self.TotalProcessorTime + core.ReadResources().CpuTime - startCpu;
                var sample = load is null ? (Requests: 0, Bytes: 0L, HttpErrors: 0, Timeouts: 0, IoErrors: 0,
                    Failures: new Dictionary<string, int>()) : await load;
                Console.WriteLine($"Seconds={watch.Elapsed.TotalSeconds:F1} InitialMiB={initial / 1048576.0:F1} FinalMiB={final / 1048576.0:F1} PeakWorkingSetMiB={peak / 1048576.0:F1} CpuMs={cpu.TotalMilliseconds:F0} " +
                    $"Requests={sample.Requests} Bytes={sample.Bytes} HttpErrors={sample.HttpErrors} Timeouts={sample.Timeouts} IoErrors={sample.IoErrors}");
                Console.WriteLine("FailureKinds=" + string.Join(",", sample.Failures.OrderBy(p => p.Key).Select(p => $"{p.Key}:{p.Value}")));
                Console.WriteLine($"ClientPrivateMiB={initialClientPrivate / 1048576.0:F1}->{self.PrivateMemorySize64 / 1048576.0:F1} " +
                    $"CorePrivateMiB={initialCorePrivate / 1048576.0:F1}->{core.ReadResources().PrivateBytes / 1048576.0:F1} " +
                    $"ManagedMiB={initialManaged / 1048576.0:F1}->{GC.GetTotalMemory(false) / 1048576.0:F1}");
                return 0;
            }
            catch (Exception ex) when (ex is IOException or HttpRequestException or OperationCanceledException or TimeoutException) { }
            finally { if (core is not null) await core.DisposeAsync(); }
        }
        throw new IOException("No reachable server.");
    }
    if (args[0] is "scan-test" or "scan-full-test" or "client-test")
    {
        bool full = args[0] != "scan-test";
        var servers = result.Servers.Take(full ? 2 : 3).ToArray();
        if (servers.Length == 0) throw new IOException("No supported servers.");
        var options = full
            ? new XrayProbeOptions(new Uri("https://example.com/"),
                [new Uri("https://www.rfc-editor.org/rfc/rfc9110.txt"), new Uri("https://httpbin.org/bytes/32768")],
                [new Uri("https://api.ipify.org/"), new Uri("https://checkip.amazonaws.com/")],
                [new Uri("https://httpbin.org/post"), new Uri("https://postman-echo.com/post")], 32768)
            : new XrayProbeOptions(new Uri("https://example.com/"), [], []);
        var probe = new XrayProfileProbe(args[1], directory, expectedHash, options);
        using var budget = new CancellationTokenSource(TimeSpan.FromMinutes(2));
        if (args[0] == "client-test")
        {
            var catalog = new SubscriptionCatalog();
            catalog.Replace(servers);
            await using var client = new HeadlessClient(new XrayCoreFactory(args[1], directory, expectedHash),
                new ServerScanner(probe), new ServerSelectionPolicy(), async (core, ct) =>
                {
                    try { await Probe(core.Endpoint.Port, ct); return true; }
                    catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException or IOException)
                    { return false; }
                });
            var initial = await client.EvaluateAsync(catalog, token: budget.Token);
            if (initial.ActiveServerId is null) throw new IOException("No complete measurement.");
            await Probe(client.Port!.Value);
            catalog.SetPreferences(initial.ActiveServerId, new(false));
            var next = await client.EvaluateAsync(catalog, token: budget.Token);
            await Probe(client.Port!.Value);
            Console.WriteLine($"Initial={initial.Changed} Switched={next.Changed} " +
                $"Different={initial.ActiveServerId != next.ActiveServerId} Measurements={next.Measurements.Count}");
            return next.Changed ? 0 : 1;
        }
        var measurements = await new ServerScanner(probe).ScanAsync(servers, null, token: budget.Token);
        foreach (var m in measurements)
        {
            Console.WriteLine($"Profile={Array.FindIndex(servers, s => s.Id == m.ServerId) + 1} Reachable={m.Reachable} LatencyMs={m.LatencyMs:F0} TlsMs={m.TlsHandshakeMs:F0} Complete={m.Complete} DownMbps={m.DownloadMbps:F2} UpMbps={m.UploadMbps:F2}");
            if (full)
            {
                static string Directions(IReadOnlyList<double?>? values) => string.Join("/", (values ?? [])
                    .Select(v => v?.ToString("F2") ?? "unavailable"));
                Console.WriteLine($"DownDirectionsMbps={Directions(m.DownloadDirectionsMbps)} " +
                    $"UpDirectionsMbps={Directions(m.UploadDirectionsMbps)}");
                if (m.Reachable && m.Complete && m.LatencyAvailable)
                {
                    var score = ServerSelectionPolicy.Explain(m);
                    Console.WriteLine($"Score={score.Total:F2} Latency={score.Latency:F2} Stability={score.Stability:F2} " +
                        $"Speed={score.Speed:F2} IpStability={score.IpStability:F2} Errors={score.Errors:F2}");
                }
            }
        }
        Console.WriteLine($"ProbeDownloadBytes={measurements.Sum(m => m.DownloadPayloadBytes)} " +
            $"ProbeUploadSubmittedBytes={measurements.Sum(m => m.UploadSubmittedBytes)}");
        if (full)
        {
            var decision = new ServerSelectionPolicy().Select(measurements, null, DateTimeOffset.UtcNow, null);
            Console.WriteLine($"SelectionAvailable={decision.ServerId is not null} Reason={decision.Reason}");
        }
        else Console.WriteLine("Speed and external IP checks were not configured.");
        return 0;
    }
    if (result.Servers.Count < 2) throw new IOException("Two servers required.");
    // Test only a bounded number of candidates. All child processes are owned here.
    XrayProcess? first = null, second = null;
    try
    {
        foreach (var server in result.Servers.Take(5))
        {
            XrayProcess? candidate = null;
            try
            {
                candidate = await XrayProcess.StartAsync(args[1], directory, server, expectedHash);
                await Probe(candidate.Port);
                if (first is null) { first = candidate; candidate = null; }
                else { second = candidate; candidate = null; break; }
            }
            catch (Exception ex) when (ex is IOException or HttpRequestException or
                                       OperationCanceledException or TimeoutException) { }
            finally { if (candidate is not null) await candidate.DisposeAsync(); }
        }
        if (first is null || second is null) throw new IOException("Two reachable servers required.");
        await using var relay = new TcpSwitchRelay(first.Endpoint);
        var before = await Probe(relay.Port);
        SocksUdpSession? oldUdp = null;
        var udpBefore = "unavailable";
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(6));
            oldUdp = await SocksUdpSession.OpenAsync(new IPEndPoint(IPAddress.Loopback, relay.Port), timeout.Token);
            await ProbeUdp(oldUdp, timeout.Token);
            udpBefore = "ok";
        }
        catch (Exception ex) when (ex is IOException or SocketException or OperationCanceledException or FormatException) { }
        var watch = Stopwatch.StartNew();
        relay.Switch(second.Endpoint);
        var after = await Probe(relay.Port);
        var elapsed = watch.ElapsedMilliseconds;
        var oldUdpAfter = "unavailable";
        var newUdp = "unavailable";
        using (oldUdp)
        {
            if (oldUdp is not null)
            {
                try
                {
                    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(6));
                    await ProbeUdp(oldUdp, timeout.Token);
                    oldUdpAfter = "ok";
                }
                catch (Exception ex) when (ex is IOException or SocketException or OperationCanceledException or FormatException) { }
            }
        }
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(6));
            using var session = await SocksUdpSession.OpenAsync(new IPEndPoint(IPAddress.Loopback, relay.Port), timeout.Token);
            await ProbeUdp(session, timeout.Token);
            newUdp = "ok";
        }
        catch (Exception ex) when (ex is IOException or SocketException or OperationCanceledException or FormatException) { }
        Console.WriteLine($"Before={before} After={after} SwitchAndProbeMs={elapsed} UdpBefore={udpBefore} UdpOldAfter={oldUdpAfter} UdpNew={newUdp}");
    }
    finally
    {
        if (second is not null) await second.DisposeAsync();
        if (first is not null) await first.DisposeAsync();
    }
    return 0;
}
catch (Exception ex)
{
    Console.Error.WriteLine($"Test failed ({ex.GetType().Name}).");
    return 1;
}

static HttpClient CreateLocalProxyClient(int port) => new(new SocketsHttpHandler
{
    Proxy = new WebProxy(new Uri($"socks5://127.0.0.1:{port}")),
    UseProxy = true, AllowAutoRedirect = false, ConnectTimeout = TimeSpan.FromSeconds(8)
}) { Timeout = TimeSpan.FromSeconds(20) };

static async Task<int> Probe(int port, CancellationToken token = default)
{
    using var handler = new SocketsHttpHandler
    {
        Proxy = new WebProxy(new Uri($"socks5://127.0.0.1:{port}")),
        UseProxy = true, ConnectTimeout = TimeSpan.FromSeconds(10)
    };
    using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(15) };
    using var request = new HttpRequestMessage(HttpMethod.Head, "https://example.com/");
    using var response = await client.SendAsync(request, token);
    response.EnsureSuccessStatusCode();
    return (int)response.StatusCode;
}

static async Task<(int Requests, long Bytes, int HttpErrors, int Timeouts, int IoErrors, Dictionary<string, int> Failures)> LoadSample(int port, bool soak, bool longRun)
{
    using var client = new HttpClient(new SocketsHttpHandler
    {
        Proxy = new WebProxy(new Uri($"socks5://127.0.0.1:{port}")),
        UseProxy = true, AllowAutoRedirect = false
    });
    using var budget = new CancellationTokenSource(TimeSpan.FromSeconds(longRun ? 290 : soak ? 55 : 15));
    int requests = 0, httpErrors = 0, timeouts = 0, ioErrors = 0;
    var failures = new Dictionary<string, int>();
    void CountFailure(string kind) => failures[kind] = failures.GetValueOrDefault(kind) + 1;
    long bytes = 0;
    var buffer = new byte[16384];
    for (int i = 0; i < (longRun ? 60 : soak ? 12 : 8) && !budget.IsCancellationRequested; i++)
    {
        try
        {
            using var response = await client.GetAsync("https://www.rfc-editor.org/rfc/rfc9110.txt",
                HttpCompletionOption.ResponseHeadersRead, budget.Token);
            response.EnsureSuccessStatusCode();
            using var stream = await response.Content.ReadAsStreamAsync(budget.Token);
            int received = 0;
            int limit = longRun ? 65536 : 262144;
            while (received < limit)
            {
                int n = await stream.ReadAsync(buffer.AsMemory(0, Math.Min(buffer.Length, limit - received)), budget.Token);
                if (n == 0) break;
                received += n;
            }
            bytes += received;
            requests++;
        }
        catch (HttpRequestException ex)
        {
            httpErrors++;
            CountFailure(ex.StatusCode is { } status ? $"HTTP_{(int)status}" : ex.HttpRequestError.ToString());
        }
        catch (OperationCanceledException) { timeouts++; CountFailure("Timeout"); }
        catch (IOException) { ioErrors++; CountFailure("IO"); }
        if (!budget.IsCancellationRequested)
        {
            try { await Task.Delay(soak ? 4000 : 1000, budget.Token); }
            catch (OperationCanceledException) when (budget.IsCancellationRequested) { }
        }
    }
    return (requests, bytes, httpErrors, timeouts, ioErrors, failures);
}

static async Task ProbeUdp(SocksUdpSession session, CancellationToken token)
{
    var query = Convert.FromHexString("4A3101000001000000000000076578616D706C6503636F6D0000010001");
    var response = await session.ExchangeAsync(new IPEndPoint(IPAddress.Parse("1.1.1.1"), 53), query, token);
    if (response.Length < 12 || response[0] != 0x4a || response[1] != 0x31 ||
        (response[2] & 0x80) == 0 || (response[3] & 0x0f) != 0)
        throw new IOException("Invalid DNS response.");
}

static char[] ReadCatalogPassword(string prompt)
{
    if (Console.IsInputRedirected || Console.IsOutputRedirected)
        throw new IOException("An interactive console is required.");
    Console.Write(prompt);
    var buffer = new char[256];
    int length = 0;
    try
    {
        while (true)
        {
            var key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter) { Console.WriteLine(); return buffer.AsSpan(0, length).ToArray(); }
            if (key.Key == ConsoleKey.Escape) { Console.WriteLine(); throw new OperationCanceledException(); }
            if (key.Key == ConsoleKey.Backspace) { if (length > 0) buffer[--length] = '\0'; continue; }
            if (!char.IsControl(key.KeyChar))
            {
                if (length == buffer.Length) throw new ArgumentException("Password too long.");
                buffer[length++] = key.KeyChar;
            }
        }
    }
    finally { CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(buffer.AsSpan())); }
}

sealed class ConsoleScanProgress : IProgress<ScanProgress>
{
    private readonly object gate = new();
    private string? phase;
    private int bucket = -1;

    public void Report(ScanProgress value)
    {
        lock (gate)
        {
            if (phase != value.Phase || value.Completed == 0) { phase = value.Phase; bucket = -1; }
            int next = value.Total == 0 ? 10 : (int)(10L * value.Completed / value.Total);
            if (next <= bucket) return;
            bucket = next;
            Console.Error.WriteLine($"Scan={value.Phase} {value.Completed}/{value.Total} Deferred={value.Deferred}");
        }
    }
}

sealed record RouteSafetyFile(string? OwnedAdapterId, string? OutboundAdapterId,
    string[]? ProtectedAddresses, ScopedRouteProposal[]? Routes);
