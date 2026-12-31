using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

namespace Seeker.Core;

public sealed class SocksUdpSession : IDisposable
{
    private readonly TcpClient control;
    private readonly UdpClient udp;
    private SocksUdpSession(TcpClient control, UdpClient udp) { this.control = control; this.udp = udp; }

    public static byte[] Encode(IPEndPoint destination, ReadOnlySpan<byte> payload)
    {
        var address = destination.Address.GetAddressBytes();
        var result = new byte[4 + address.Length + 2 + payload.Length];
        result[3] = address.Length == 4 ? (byte)1 : (byte)4;
        address.CopyTo(result, 4);
        BinaryPrimitives.WriteUInt16BigEndian(result.AsSpan(4 + address.Length), (ushort)destination.Port);
        payload.CopyTo(result.AsSpan(6 + address.Length));
        return result;
    }

    public static byte[] Decode(ReadOnlySpan<byte> frame)
    {
        if (frame.Length < 4 || frame[0] != 0 || frame[1] != 0 || frame[2] != 0)
            throw new FormatException("Invalid SOCKS UDP frame.");
        int length = frame[3] switch
        {
            1 => 4, 4 => 16, 3 when frame.Length >= 5 => 1 + frame[4],
            _ => throw new FormatException("Invalid SOCKS address.")
        };
        int offset = 4 + length + 2;
        if (frame.Length < offset) throw new FormatException("Incomplete SOCKS UDP frame.");
        return frame[offset..].ToArray();
    }

    public static async Task<SocksUdpSession> OpenAsync(IPEndPoint endpoint, CancellationToken token)
    {
        if (!IPAddress.IsLoopback(endpoint.Address)) throw new ArgumentException("Loopback required.");
        var tcp = new TcpClient(endpoint.AddressFamily);
        UdpClient? udp = null;
        try
        {
            await tcp.ConnectAsync(endpoint, token).ConfigureAwait(false);
            var stream = tcp.GetStream();
            await stream.WriteAsync(new byte[] { 5, 1, 0 }, token).ConfigureAwait(false);
            var greeting = new byte[2];
            await stream.ReadExactlyAsync(greeting, token).ConfigureAwait(false);
            if (greeting[0] != 5 || greeting[1] != 0) throw new IOException("SOCKS authentication failed.");
            await stream.WriteAsync(new byte[] { 5, 3, 0, 1, 0, 0, 0, 0, 0, 0 }, token).ConfigureAwait(false);
            var header = new byte[4];
            await stream.ReadExactlyAsync(header, token).ConfigureAwait(false);
            if (header[0] != 5 || header[1] != 0 || header[3] is not (1 or 4))
                throw new IOException("SOCKS UDP association failed.");
            var address = new byte[header[3] == 1 ? 4 : 16];
            await stream.ReadExactlyAsync(address, token).ConfigureAwait(false);
            var port = new byte[2];
            await stream.ReadExactlyAsync(port, token).ConfigureAwait(false);
            var ip = new IPAddress(address);
            if (ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any)) ip = endpoint.Address;
            if (!IPAddress.IsLoopback(ip)) throw new IOException("Unexpected SOCKS UDP endpoint.");
            udp = new UdpClient(ip.AddressFamily);
            udp.Connect(new IPEndPoint(ip, BinaryPrimitives.ReadUInt16BigEndian(port)));
            return new SocksUdpSession(tcp, udp);
        }
        catch { udp?.Dispose(); tcp.Dispose(); throw; }
    }

    public async Task<byte[]> ExchangeAsync(IPEndPoint destination, byte[] payload, CancellationToken token)
    {
        await udp.SendAsync(Encode(destination, payload), token).ConfigureAwait(false);
        var response = await udp.ReceiveAsync(token).ConfigureAwait(false);
        return Decode(response.Buffer);
    }

    internal ValueTask<int> SendFrame(byte[] frame,CancellationToken ct)=>udp.SendAsync(frame,ct);
    internal ValueTask<UdpReceiveResult> ReceiveFrame(CancellationToken ct)=>udp.ReceiveAsync(ct);
    public void Dispose() { udp.Dispose(); control.Dispose(); }
}
