using System.Net;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
using System.Text;

namespace Seeker.Core;

public enum TunTrafficResult { Ready = 0, Adapter = 10, DnsRoute = 11, Dns = 12, HttpsRoute = 13, Https = 14, SystemDns = 15 }

// Run in a separate process that is not excluded by the TUN application rules.
// Ordinary sockets deliberately bypass Windows HTTP proxy settings.
public static class TunTrafficProbe
{
    public static bool OwnsAddress(IEnumerable<IPAddress> addresses, IPAddress source) =>
        addresses.Any(address => address.Equals(source));

    public static async Task<TunTrafficResult> CheckAsync(Guid adapterId, IPAddress dns, CancellationToken token)
    {
        if (adapterId == Guid.Empty || dns.AddressFamily != AddressFamily.InterNetwork)
            return TunTrafficResult.Adapter;
        IPAddress[] addresses;
        try
        {
            var adapter = NetworkInterface.GetAllNetworkInterfaces().SingleOrDefault(n =>
                Guid.TryParse(n.Id, out var id) && id == adapterId && n.OperationalStatus == OperationalStatus.Up);
            if (adapter is null) return TunTrafficResult.Adapter;
            addresses = adapter.GetIPProperties().UnicastAddresses.Select(a => a.Address).ToArray();
        }
        catch (NetworkInformationException) { return TunTrafficResult.Adapter; }
        catch (InvalidOperationException) { return TunTrafficResult.Adapter; }
        if (addresses.Length == 0) return TunTrafficResult.Adapter;

        var resolver = new IPEndPoint(dns, 53);
        try
        {
            using var socket = new UdpClient(AddressFamily.InterNetwork);
            socket.Connect(resolver);
            if (socket.Client.LocalEndPoint is not IPEndPoint source || !OwnsAddress(addresses, source.Address))
                return TunTrafficResult.DnsRoute;
        }
        catch (SocketException) { return TunTrafficResult.DnsRoute; }
        if (!await UdpDnsProbe.CheckDirectAsync(resolver, token).ConfigureAwait(false))
            return TunTrafficResult.Dns;

        bool routed = false, resolved = false;
        foreach (var host in new[] { "example.com", "cp.cloudflare.com" })
        {
            try
            {
                var targets = await Dns.GetHostAddressesAsync(host, AddressFamily.InterNetwork, token).ConfigureAwait(false);
                resolved |= targets.Length > 0;
                foreach (var target in targets.Take(3))
                {
                    using var attempt = CancellationTokenSource.CreateLinkedTokenSource(token);
                    attempt.CancelAfter(TimeSpan.FromSeconds(4));
                    try
                    {
                        using var tcp = new TcpClient(AddressFamily.InterNetwork);
                        await tcp.ConnectAsync(target, 443, attempt.Token).ConfigureAwait(false);
                        if (tcp.Client.LocalEndPoint is not IPEndPoint source || !OwnsAddress(addresses, source.Address))
                            continue;
                        routed = true;
                        using var tls = new SslStream(tcp.GetStream());
                        await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = host },
                            attempt.Token).ConfigureAwait(false);
                        var request = Encoding.ASCII.GetBytes($"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
                        await tls.WriteAsync(request, attempt.Token).ConfigureAwait(false);
                        var prefix = new byte[5];
                        await tls.ReadExactlyAsync(prefix, attempt.Token).ConfigureAwait(false);
                        if (prefix.AsSpan().SequenceEqual("HTTP/"u8)) return TunTrafficResult.Ready;
                    }
                    catch (Exception ex) when (ex is IOException or SocketException or System.Security.Authentication.AuthenticationException ||
                        (ex is OperationCanceledException && !token.IsCancellationRequested)) { }
                }
            }
            catch (Exception ex) when (ex is SocketException or IOException) { }
        }
        return !resolved ? TunTrafficResult.SystemDns : routed ? TunTrafficResult.Https : TunTrafficResult.HttpsRoute;
    }

    public static TunStartupStage ToStartupStage(TunTrafficResult result) => result switch
    {
        TunTrafficResult.Ready => TunStartupStage.Ready,
        TunTrafficResult.Adapter or TunTrafficResult.DnsRoute or TunTrafficResult.HttpsRoute => TunStartupStage.TrafficRoute,
        TunTrafficResult.Dns or TunTrafficResult.SystemDns => TunStartupStage.TrafficDns,
        _ => TunStartupStage.TrafficHttps
    };
}
