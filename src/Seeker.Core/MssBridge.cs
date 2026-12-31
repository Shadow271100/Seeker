using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.Json.Nodes;

namespace Seeker.Core;

// One listener per engine process. Only that process can reach the fixed server.
// TLS and protocol negotiation remain inside the engine.
public sealed class MssBridge : IDisposable
{
    public static IReadOnlyList<int> Sizes { get; }=Array.AsReadOnly(new[]{1400,1360,1220});
    private readonly TcpListener listener=new(IPAddress.Loopback,0);
    private readonly CancellationTokenSource stop=new();
    private readonly IPAddress[] addresses;
    private readonly int port,size;
    private readonly string? physical;
    private int measured;
    public int Measured=>Volatile.Read(ref measured);
    public static void Limit(Socket socket,int size)
    {
        if (!Sizes.Contains(size)) throw new ArgumentOutOfRangeException(nameof(size));
        bool v6=socket.AddressFamily==AddressFamily.InterNetworkV6;
        // IP_USER_MTU / IPV6_USER_MTU. Account for IP and TCP headers.
        socket.SetSocketOption(v6?SocketOptionLevel.IPv6:SocketOptionLevel.IP,(SocketOptionName)76,size+(v6?60:40));
    }
    public static int ReadMss(Socket socket)
    {
        var info=new byte[256];
        if (socket.IOControl(unchecked((int)0xd8000027),new byte[4],info)<8) throw new IOException("SIO_TCP_INFO");
        return BitConverter.ToInt32(info,4);
    }
    private MssBridge(IPAddress[] addresses,int port,int size,string? physical)
    {
        this.addresses=addresses; this.port=port; this.size=size; this.physical=physical;
    }
    internal static async Task<MssBridge?> PrepareAsync(ImportedServer server,JsonObject outbound,string? physical,CancellationToken token)
    {
        if (server.Mss==0) return null;
        var settings=outbound["settings"]!.AsObject();
        var host=(string)settings["address"]!;
        var addresses=IPAddress.TryParse(host,out var literal) ? new[]{literal} :
            await ServerTuning.AddressesAsync(server,token).ConfigureAwait(false);
        if (addresses.Length==0) throw new IOException("MSS: DNS");
        var bridge=new MssBridge(addresses,(int)settings["port"]!,server.Mss,physical);
        try
        {
            bridge.listener.Start();
            ManagedTunSession.PinEndpoint(outbound,host,IPAddress.Loopback);
            if (IPAddress.TryParse(host,out _) && (string?)outbound["streamSettings"]?["security"]=="tls")
            {
                var tls=outbound["streamSettings"]!["tlsSettings"] ??=new JsonObject();
                if (string.IsNullOrEmpty((string?)tls["serverName"])) tls["serverName"]=host;
            }
            settings["port"]=((IPEndPoint)bridge.listener.LocalEndpoint).Port;
            return bridge;
        }
        catch { bridge.Dispose(); throw; }
    }
    internal void Start(int pid)=>_ = AcceptAsync(pid,stop.Token);
    private async Task AcceptAsync(int pid,CancellationToken token)
    {
        try
        {
            while (!token.IsCancellationRequested)
            {
                var socket=await listener.AcceptSocketAsync(token).ConfigureAwait(false);
                _=ForwardAsync(socket,pid,token);
            }
        }
        catch (Exception ex) when (ex is SocketException or OperationCanceledException or ObjectDisposedException) { }
    }
    private async Task ForwardAsync(Socket local,int pid,CancellationToken token)
    {
        using (local)
        try
        {
            if (!WindowsTcpOwnership.OwnsConnection(pid,(IPEndPoint)local.RemoteEndPoint!,(IPEndPoint)local.LocalEndPoint!)) return;
            foreach (var ip in addresses)
            {
                using var remote=new Socket(ip.AddressFamily,SocketType.Stream,ProtocolType.Tcp){NoDelay=true};
                using var timeout=CancellationTokenSource.CreateLinkedTokenSource(token);
                timeout.CancelAfter(TimeSpan.FromSeconds(5));
                try
                {
                    if (physical!=null)
                    {
                        var nic=NetworkInterface.GetAllNetworkInterfaces().FirstOrDefault(n=>n.Name.Equals(physical,StringComparison.OrdinalIgnoreCase));
                        var props=nic?.GetIPProperties();
                        if (props==null) return;
                        bool v6=ip.AddressFamily==AddressFamily.InterNetworkV6;
                        var source=props.UnicastAddresses.FirstOrDefault(a=>a.Address.AddressFamily==ip.AddressFamily && !a.Address.IsIPv6LinkLocal);
                        if (source==null) continue;
                        remote.SetSocketOption(v6?SocketOptionLevel.IPv6:SocketOptionLevel.IP,(SocketOptionName)31,
                            v6?props.GetIPv6Properties()!.Index:IPAddress.HostToNetworkOrder(props.GetIPv4Properties()!.Index));
                        remote.Bind(new IPEndPoint(source.Address,0));
                    }
                    Limit(remote,size);
                    await remote.ConnectAsync(ip,port,timeout.Token).ConfigureAwait(false);
                    var actual=ReadMss(remote);
                    if (actual<=0 || actual>size) continue;
                    Volatile.Write(ref measured,actual);
                }
                catch (Exception e) when (e is SocketException || e is OperationCanceledException && !token.IsCancellationRequested) { continue; }
                local.NoDelay=true;
                using var a=new NetworkStream(local);
                using var b=new NetworkStream(remote);
                using var session=CancellationTokenSource.CreateLinkedTokenSource(token);
                async Task Pump(NetworkStream from,NetworkStream to,Socket target)
                {
                    try { await from.CopyToAsync(to,session.Token).ConfigureAwait(false); target.Shutdown(SocketShutdown.Send); }
                    catch { session.Cancel(); throw; }
                }
                await Task.WhenAll(Pump(a,b,remote),Pump(b,a,local)).ConfigureAwait(false);
                return;
            }
        }
        catch (Exception e) when (e is IOException or SocketException or OperationCanceledException or ObjectDisposedException or NetworkInformationException) { }
    }
    public void Dispose() { stop.Cancel(); listener.Stop(); stop.Dispose(); }
}