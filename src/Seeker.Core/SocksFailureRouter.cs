using System.Net;
using System.Net.Sockets;
using System.Text;

namespace Seeker.Core;

public enum TrafficRouteClass { Unknown, Direct, Proxy }
public enum SocksFailureMode { Reject, Direct }
public sealed record SocksFailurePolicy(SocksFailureMode Direct, SocksFailureMode Proxy);

public sealed class SocksFailureRouter(SocksFailurePolicy policy, Func<string, TrafficRouteClass> classify)
{
    private int proxyAvailable = 1;
    public bool ProxyAvailable => Volatile.Read(ref proxyAvailable) != 0;
    public void SetProxyAvailable(bool available) => Volatile.Write(ref proxyAvailable, available ? 1 : 0);

    // Optional SOCKS5 gateway. Only an explicit route class can permit direct fallback.
    // UDP and failures after a successful CONNECT never fall back.
    public async Task ForwardAsync(TcpClient client, IPEndPoint upstream, CancellationToken token, bool tune = false)
    {
        using (client)
        using (var server = new TcpClient(upstream.AddressFamily))
        {
            try
            {
                if (!IPAddress.IsLoopback(upstream.Address)) throw new ArgumentException("Loopback upstream required.");
                TcpSwitchRelay.ConfigurePair(client, server, tune);
                var input = client.GetStream();
                using var handshake = CancellationTokenSource.CreateLinkedTokenSource(token);
                handshake.CancelAfter(TimeSpan.FromSeconds(10));
                var hello = new byte[2];
                await input.ReadExactlyAsync(hello, handshake.Token).ConfigureAwait(false);
                if (hello[0] != 5 || hello[1] == 0) return;
                var methods = new byte[hello[1]];
                await input.ReadExactlyAsync(methods, handshake.Token).ConfigureAwait(false);
                bool noAuth = methods.Contains((byte)0);
                await input.WriteAsync(new byte[] { 5, noAuth ? (byte)0 : (byte)255 }, handshake.Token).ConfigureAwait(false);
                if (!noAuth) return;
                byte[] request = await ReadMessageAsync(input, handshake.Token).ConfigureAwait(false);
                byte command = request[1];
                if (command is not (1 or 3))
                {
                    await input.WriteAsync(Failure(7), handshake.Token).ConfigureAwait(false);
                    return;
                }
                string host = ReadHost(request);
                int port = (request[^2] << 8) | request[^1];
                if (command == 1 && port == 0) throw new IOException("Invalid destination.");
                var route = command == 1 ? classify(host) : TrafficRouteClass.Unknown;
                byte[]? reply = null;
                if (command == 1 && route == TrafficRouteClass.Proxy && Volatile.Read(ref proxyAvailable) == 0)
                    reply = Failure(1);
                else try
                {
                    await server.ConnectAsync(upstream, handshake.Token).ConfigureAwait(false);
                    var remote = server.GetStream();
                    await remote.WriteAsync(new byte[] { 5, 1, 0 }, handshake.Token).ConfigureAwait(false);
                    var greeting = new byte[2];
                    await remote.ReadExactlyAsync(greeting, handshake.Token).ConfigureAwait(false);
                    if (greeting[0] != 5 || greeting[1] != 0) throw new IOException("Upstream negotiation failed.");
                    await remote.WriteAsync(request, handshake.Token).ConfigureAwait(false);
                    reply = await ReadMessageAsync(remote, handshake.Token).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is IOException or SocketException ||
                    (ex is OperationCanceledException && !token.IsCancellationRequested)) { }

                if (reply is not null && reply[1] == 0)
                {
                    await input.WriteAsync(reply, token).ConfigureAwait(false);
                    await TcpSwitchRelay.BridgeAsync(client, server, token).ConfigureAwait(false);
                    return;
                }
                bool eligibleFailure = reply is null || reply[1] is 1 or 3 or 4 or 5 or 6;
                bool bypass = eligibleFailure && route switch
                {
                    TrafficRouteClass.Direct => policy.Direct == SocksFailureMode.Direct,
                    TrafficRouteClass.Proxy => policy.Proxy == SocksFailureMode.Direct,
                    _ => false
                };
                if (bypass)
                {
                    using var direct = new TcpClient();
                    ConnectionOptimizer.Apply(direct.Client, ConnectionOptimizer.Buffered);
                    using var connect = CancellationTokenSource.CreateLinkedTokenSource(token);
                    connect.CancelAfter(TimeSpan.FromSeconds(5));
                    bool connected = false;
                    try
                    {
                        await direct.ConnectAsync(host, port, connect.Token).ConfigureAwait(false);
                        connected = true;
                    }
                    catch (Exception ex) when (ex is IOException or SocketException ||
                        (ex is OperationCanceledException && !token.IsCancellationRequested)) { }
                    if (connected)
                    {
                        await input.WriteAsync(Failure(0), token).ConfigureAwait(false);
                        await TcpSwitchRelay.BridgeAsync(client, direct, token).ConfigureAwait(false);
                        return;
                    }
                }
                await input.WriteAsync(reply ?? Failure(1), token).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is IOException or SocketException or ArgumentException or OperationCanceledException) { }
        }
    }

    private static byte[] Failure(byte code) => [5, code, 0, 1, 0, 0, 0, 0, 0, 0];

    internal static async Task<byte[]> ReadMessageAsync(Stream stream, CancellationToken token)
    {
        var header = new byte[4];
        await stream.ReadExactlyAsync(header, token).ConfigureAwait(false);
        if (header[0] != 5 || header[2] != 0) throw new IOException("Invalid SOCKS message.");
        int length = header[3] switch { 1 => 4, 4 => 16, 3 => -1, _ => throw new IOException("Invalid address type.") };
        byte[] prefix = [];
        if (length < 0)
        {
            prefix = new byte[1];
            await stream.ReadExactlyAsync(prefix, token).ConfigureAwait(false);
            length = prefix[0];
            if (length == 0) throw new IOException("Empty SOCKS host.");
        }
        var tail = new byte[length + 2];
        await stream.ReadExactlyAsync(tail, token).ConfigureAwait(false);
        return [.. header, .. prefix, .. tail];
    }

    internal static string ReadHost(byte[] message)
    {
        string host = message[3] switch
        {
            1 => new IPAddress(message.AsSpan(4, 4)).ToString(),
            4 => new IPAddress(message.AsSpan(4, 16)).ToString(),
            3 => Encoding.ASCII.GetString(message, 5, message[4]),
            _ => throw new IOException("Invalid address type.")
        };
        return RoutingHost.Normalize(host);
    }
}
