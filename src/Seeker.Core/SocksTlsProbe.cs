using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text;

namespace Seeker.Core;

public sealed record TlsProbeSample(double? MedianMs, double? SpreadMs, int Attempts, int Successes);

public static class SocksTlsProbe
{
    // Direct counterpart for the baseline. Certificate validation remains enabled.
    public static async Task<TlsProbeSample> MeasureDirectAsync(Uri target, int attempts, CancellationToken token = default)
    {
        if (!target.IsAbsoluteUri || target.Scheme != "https" || target.UserInfo.Length != 0 || attempts is < 1 or > 3)
            throw new ArgumentException("Invalid TLS probe.");
        var host = RoutingHost.Normalize(target.IdnHost.Trim('[', ']'));
        var samples = new List<double>();
        for (int i = 0; i < attempts; i++)
        {
            token.ThrowIfCancellationRequested();
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(TimeSpan.FromSeconds(5));
            var watch = Stopwatch.StartNew();
            try
            {
                using var client = new TcpClient();
                await client.ConnectAsync(host, target.Port, timeout.Token).ConfigureAwait(false);
                using var tls = new SslStream(client.GetStream());
                await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = host }, timeout.Token)
                    .ConfigureAwait(false);
                samples.Add(watch.Elapsed.TotalMilliseconds);
            }
            catch (Exception ex) when (ex is IOException or SocketException or AuthenticationException ||
                (ex is OperationCanceledException && !token.IsCancellationRequested)) { }
        }
        samples.Sort();
        return samples.Count == 0 ? new(null, null, attempts, 0) :
            new((samples[(samples.Count - 1) / 2] + samples[samples.Count / 2]) / 2,
                samples[^1] - samples[0], attempts, samples.Count);
    }

    // Measure SOCKS CONNECT plus the authenticated TLS handshake, with normal certificate validation.
    public static async Task<TlsProbeSample> MeasureAsync(IPEndPoint socks, Uri target, int attempts,
        CancellationToken token = default)
    {
        if (!IPAddress.IsLoopback(socks.Address) || !target.IsAbsoluteUri || target.Scheme != "https" ||
            target.UserInfo.Length != 0 || attempts is < 1 or > 3) throw new ArgumentException("Invalid TLS probe.");
        var host = RoutingHost.Normalize(target.IdnHost.Trim('[', ']'));
        var samples = new List<double>();
        for (int i = 0; i < attempts; i++)
        {
            token.ThrowIfCancellationRequested();
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(TimeSpan.FromSeconds(5));
            var watch = Stopwatch.StartNew();
            try
            {
                using var client = new TcpClient(socks.AddressFamily);
                await client.ConnectAsync(socks, timeout.Token).ConfigureAwait(false);
                var stream = client.GetStream();
                await stream.WriteAsync(new byte[] { 5, 1, 0 }, timeout.Token).ConfigureAwait(false);
                var hello = new byte[2];
                await stream.ReadExactlyAsync(hello, timeout.Token).ConfigureAwait(false);
                if (hello[0] != 5 || hello[1] != 0) throw new IOException("SOCKS negotiation failed.");
                byte[] address;
                byte type;
                if (IPAddress.TryParse(host, out var ip))
                {
                    address = ip.GetAddressBytes();
                    type = address.Length == 4 ? (byte)1 : (byte)4;
                }
                else
                {
                    var name = Encoding.ASCII.GetBytes(host);
                    address = new byte[] { checked((byte)name.Length) }.Concat(name).ToArray();
                    type = 3;
                }
                var request = new byte[6 + address.Length];
                request[0] = 5; request[1] = 1; request[3] = type;
                address.CopyTo(request, 4);
                BinaryPrimitives.WriteUInt16BigEndian(request.AsSpan(4 + address.Length), (ushort)target.Port);
                await stream.WriteAsync(request, timeout.Token).ConfigureAwait(false);
                var reply = new byte[4];
                await stream.ReadExactlyAsync(reply, timeout.Token).ConfigureAwait(false);
                if (reply[0] != 5 || reply[1] != 0 || reply[2] != 0) throw new IOException("SOCKS connect failed.");
                int length = reply[3] switch { 1 => 4, 4 => 16, 3 => -1, _ => throw new IOException("Invalid SOCKS reply.") };
                if (length == -1)
                {
                    var size = new byte[1];
                    await stream.ReadExactlyAsync(size, timeout.Token).ConfigureAwait(false);
                    length = size[0];
                }
                await stream.ReadExactlyAsync(new byte[length + 2], timeout.Token).ConfigureAwait(false);
                using var tls = new SslStream(stream, leaveInnerStreamOpen: true);
                await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = host }, timeout.Token)
                    .ConfigureAwait(false);
                samples.Add(watch.Elapsed.TotalMilliseconds);
            }
            catch (Exception ex) when (ex is IOException or SocketException or AuthenticationException ||
                (ex is OperationCanceledException && !token.IsCancellationRequested)) { }
        }
        if (samples.Count == 0) return new(null, null, attempts, 0);
        samples.Sort();
        return new((samples[(samples.Count - 1) / 2] + samples[samples.Count / 2]) / 2,
            samples[^1] - samples[0], attempts, samples.Count);
    }
}
