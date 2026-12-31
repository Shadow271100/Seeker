using System.Globalization;
using System.Net;
using Seeker.Core;

if (args.Length == 3 && args[0] == "--system-tun-traffic-check" &&
    Guid.TryParse(args[1], out var trafficAdapter) && IPAddress.TryParse(args[2], out var trafficDns))
{
    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
    try { return (int)await TunTrafficProbe.CheckAsync(trafficAdapter, trafficDns, timeout.Token); }
    catch (Exception ex) when (ex is OperationCanceledException or System.Net.NetworkInformation.NetworkInformationException)
    { return (int)TunTrafficResult.Https; }
}

if (args.Length == 2 && args[0] == "--system-tun-watch")
    return await SystemTunRecovery.WatchAsync(args[1]);
if (args.Length == 2 && args[0] == "--system-tun-recover")
{
    try { await SystemTunRecovery.RecoverAsync(args[1], ownerHasExited: true); return 0; }
    catch (Exception ex) { Console.Error.WriteLine("TUN recovery failed: " + ex.GetType().Name); return 1; }
}

// This helper is opt-in. The caller must establish adapter ownership and obtain
// permission before starting it or applying any routes. No elevation is requested.
if (args.Length != 7 || args[0] != "--approved-owned-routes" ||
    !int.TryParse(args[1], NumberStyles.None, CultureInfo.InvariantCulture, out int parentId) ||
    !long.TryParse(args[2], NumberStyles.None, CultureInfo.InvariantCulture, out long parentStart) ||
    !Guid.TryParse(args[3], out var transactionId) || transactionId == Guid.Empty ||
    !Guid.TryParse(args[4], out var adapterId) || adapterId == Guid.Empty ||
    !Path.IsPathFullyQualified(args[6]))
{
    Console.Error.WriteLine("Explicit approval, parent identity, transaction, owned adapter and absolute journal path required.");
    return 2;
}

using var stop = new CancellationTokenSource();
Console.CancelKeyPress += (_, e) => { e.Cancel = true; stop.Cancel(); };
try
{
    using var parent = ProcessExitWatch.Open(parentId, parentStart);
    var backend = new WindowsRouteBackend(adapterId, args[5]);
    var storage = new FileRouteTransactionStorage(args[6], new WindowsUserProtector());
    // The client must receive Ready before applying its first route.
    Console.WriteLine("Ready");
    Console.Out.Flush();
    var result = await RouteRecoveryWatchdog.RecoverAfterExitAsync(parent.WaitAsync(stop.Token),
        transactionId, adapterId, backend, storage, stop.Token);
    Console.WriteLine($"Restored={result.Restored} Conflicts={result.Conflicts}");
    return result.Conflicts == 0 ? 0 : 1;
}
catch (Exception ex)
{
    Console.Error.WriteLine($"Recovery stopped ({ex.GetType().Name}); retain the journal for review.");
    return 1;
}
