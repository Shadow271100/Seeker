using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

namespace Seeker.Core;

// Keep the local SOCKS endpoint stable. A new generation terminates CONNECT
// streams and replaces only the upstream half of each UDP association.
public sealed class TunSwitch : IAsyncDisposable
{
    sealed record Route(IPEndPoint Target,CancellationTokenSource End,ProxyTraffic Traffic);
    readonly TcpListener listener=new(IPAddress.Loopback,0);
    readonly CancellationTokenSource stop=new();
    readonly HashSet<Task> clients=[];
    readonly Task accepting;
    volatile Route route;
    static Route Create(int port,ProxyTraffic? traffic)=>new(new(IPAddress.Loopback,port),new(),traffic??new());
    public ProxyTraffic Traffic=>route.Traffic;
    public TunSwitch(int initialPort,ProxyTraffic? traffic=null)
    {
        route=Create(initialPort,traffic);
        listener.Start();
        accepting=Accept();
    }
    public int Port=>((IPEndPoint)listener.LocalEndpoint).Port;
    public void Switch(int port,ProxyTraffic? traffic=null)
    {
        var old=route;
        route=Create(port,traffic);
        old.End.Cancel();
    }
    async Task Accept()
    {
        try
        {
            while(true)
            {
                var socket=await listener.AcceptTcpClientAsync(stop.Token).ConfigureAwait(false);
                var task=Serve(socket,stop.Token);
                lock(clients)clients.Add(task);
                _=task.ContinueWith(t=>{lock(clients)clients.Remove(t);},TaskScheduler.Default);
            }
        }
        catch(Exception e) when(stop.IsCancellationRequested && e is SocketException or OperationCanceledException or ObjectDisposedException){}
    }
    static bool Expected(Exception e)=>e is IOException or SocketException or OperationCanceledException or ObjectDisposedException;
    async Task Serve(TcpClient socket,CancellationToken ct)
    {
        using(socket)
        using(var setup=CancellationTokenSource.CreateLinkedTokenSource(ct))
        try
        {
            setup.CancelAfter(5000);
            var token=setup.Token;
            socket.NoDelay=true;
            var input=socket.GetStream();
            byte[] hello=new byte[2];
            await input.ReadExactlyAsync(hello,token).ConfigureAwait(false);
            byte[] methods=new byte[hello[1]];
            await input.ReadExactlyAsync(methods,token).ConfigureAwait(false);
            if(hello[0]!=5 || !methods.Contains((byte)0))return;
            await input.WriteAsync(new byte[]{5,0},token).ConfigureAwait(false);
            var request=await SocksFailureRouter.ReadMessageAsync(input,token).ConfigureAwait(false);
            if(request[1]==3)
            {
                using var local=new UdpClient(new IPEndPoint(IPAddress.Loopback,0));
                var reply=SocksUdpSession.Encode((IPEndPoint)local.Client.LocalEndPoint!,[]);
                reply[0]=5;
                await input.WriteAsync(reply,token).ConfigureAwait(false);
                using var life=CancellationTokenSource.CreateLinkedTokenSource(ct);
                var data=Datagrams(local,life.Token);
                var closed=input.ReadAsync(new byte[1],life.Token).AsTask();
                await Task.WhenAny(data,closed).ConfigureAwait(false);
                life.Cancel();
                await Task.WhenAll(data,closed).ConfigureAwait(false);
                return;
            }
            if(request[1]!=1)return;
            var current=route;
            using var stream=CancellationTokenSource.CreateLinkedTokenSource(ct,current.End.Token);
            using var remote=new TcpClient(AddressFamily.InterNetwork){NoDelay=true};
            using var reset=stream.Token.Register(()=>{socket.Dispose();remote.Dispose();});
            await remote.ConnectAsync(current.Target,token).ConfigureAwait(false);
            var output=remote.GetStream();
            await output.WriteAsync(new byte[]{5,1,0},token).ConfigureAwait(false);
            await output.ReadExactlyAsync(hello,token).ConfigureAwait(false);
            if(hello[0]!=5 || hello[1]!=0)return;
            await output.WriteAsync(request,token).ConfigureAwait(false);
            var response=await SocksFailureRouter.ReadMessageAsync(output,token).ConfigureAwait(false);
            await input.WriteAsync(response,token).ConfigureAwait(false);
            if(response[1]==0)await TcpSwitchRelay.BridgeAsync(socket,remote,stream.Token,current.Traffic).ConfigureAwait(false);
        }
        catch(Exception e) when(Expected(e) || e is InvalidOperationException){}
    }
    // Keep DNS on the same proxy and resolver even if its UDP path is silent.
    readonly SemaphoreSlim dnsSlots=new(32);
    static bool DnsFrame(byte[] frame,out int offset)
    {
        offset=frame.Length<4?0:frame[3] switch {1=>10,4=>22,_=>0};
        return offset!=0 && frame.Length>=offset+12 && frame.Length<=offset+4096 &&
            frame[0]==0 && frame[1]==0 && frame[2]==0 && frame[offset-2]==0 && frame[offset-1]==53 &&
            (frame[offset+2]&0xF8)==0 && frame[offset+4]==0 && frame[offset+5]==1;
    }
    internal static async Task<byte[]> ResolveAsync(IPEndPoint target,byte[] frame,CancellationToken ct)
    {
        if(!DnsFrame(frame,out int offset))throw new IOException("Invalid DNS frame");
        bool Matches(byte[] data)=>data.Length>=offset+12 && data.AsSpan(0,offset+2).SequenceEqual(frame.AsSpan(0,offset+2))
            && (data[offset+2]&128)!=0;
        using var udpLimit=CancellationTokenSource.CreateLinkedTokenSource(ct);
        udpLimit.CancelAfter(850);
        try
        {
            using var udp=await SocksUdpSession.OpenAsync(target,udpLimit.Token).ConfigureAwait(false);
            await udp.SendFrame(frame,udpLimit.Token).ConfigureAwait(false);
            var result=await udp.ReceiveFrame(udpLimit.Token).ConfigureAwait(false);
            // A truncated DNS datagram requires a complete response from the same resolver.
            if(Matches(result.Buffer) && (result.Buffer[offset+2]&2)==0)return result.Buffer;
        }
        catch(Exception e) when(Expected(e) && !ct.IsCancellationRequested){}
        ct.ThrowIfCancellationRequested();
        using var tcp=new TcpClient(AddressFamily.InterNetwork){NoDelay=true};
        await tcp.ConnectAsync(target,ct).ConfigureAwait(false);
        var stream=tcp.GetStream();
        await stream.WriteAsync(new byte[]{5,1,0},ct).ConfigureAwait(false);
        byte[] header=new byte[2];
        await stream.ReadExactlyAsync(header,ct).ConfigureAwait(false);
        if(header[0]!=5 || header[1]!=0)throw new IOException("SOCKS authentication failed");
        var request=frame[..offset];request[0]=5;request[1]=1;
        await stream.WriteAsync(request,ct).ConfigureAwait(false);
        if((await SocksFailureRouter.ReadMessageAsync(stream,ct).ConfigureAwait(false))[1]!=0)
            throw new IOException("DNS connection rejected");
        BinaryPrimitives.WriteUInt16BigEndian(header,(ushort)(frame.Length-offset));
        await stream.WriteAsync(header,ct).ConfigureAwait(false);
        await stream.WriteAsync(frame.AsMemory(offset),ct).ConfigureAwait(false);
        await stream.ReadExactlyAsync(header,ct).ConfigureAwait(false);
        int size=BinaryPrimitives.ReadUInt16BigEndian(header);
        if(size<12 || size>65507-offset)throw new IOException("Invalid DNS response size");
        var response=new byte[size+offset];
        frame.AsSpan(0,offset).CopyTo(response);
        await stream.ReadExactlyAsync(response.AsMemory(offset),ct).ConfigureAwait(false);
        if(!Matches(response))throw new IOException("Unexpected DNS response");
        return response;
    }

    async Task ForwardDns(Route current,UdpClient local,UdpReceiveResult packet,CancellationToken ct)
    {
        using var life=CancellationTokenSource.CreateLinkedTokenSource(ct,current.End.Token);
        life.CancelAfter(4200);
        try
        {
            await dnsSlots.WaitAsync(life.Token).ConfigureAwait(false);
            try
            {
                current.Traffic.Sent(Environment.TickCount64);
                var response=await ResolveAsync(current.Target,packet.Buffer,life.Token).ConfigureAwait(false);
                life.Token.ThrowIfCancellationRequested();
                current.Traffic.Received(Environment.TickCount64);
                await local.SendAsync(response,packet.RemoteEndPoint,life.Token).ConfigureAwait(false);
            }
            finally{dnsSlots.Release();}
        }
        catch(Exception e) when(Expected(e)){}
    }
    async Task Datagrams(UdpClient local,CancellationToken ct)
    {
        var requests=new List<Task>();
        Task<UdpReceiveResult>? active=null;
        using var life=CancellationTokenSource.CreateLinkedTokenSource(ct);
        async Task<UdpReceiveResult> Receive()
        {
            while(true)
            {
                var packet=await local.ReceiveAsync(life.Token).ConfigureAwait(false);
                if(!DnsFrame(packet.Buffer,out _))return packet;
                if(!IPAddress.IsLoopback(packet.RemoteEndPoint.Address))continue;
                requests.RemoveAll(x=>x.IsCompleted);
                if(requests.Count<32)requests.Add(ForwardDns(route,local,packet,life.Token));
            }
        }
        try{await RelayDatagrams(local,()=>active=Receive(),life.Token).ConfigureAwait(false);}
        finally
        {
            life.Cancel();
            if(active!=null)try{await active.ConfigureAwait(false);}catch(Exception e) when(Expected(e)){}
            await Task.WhenAll(requests).ConfigureAwait(false);
        }
    }
    async Task RelayDatagrams(UdpClient local,Func<Task<UdpReceiveResult>> receive,CancellationToken ct)
    {
        IPEndPoint? sender=null;
        Task<UdpReceiveResult>? pending=receive();
        while(!ct.IsCancellationRequested)
        {
            pending??=receive();
            await pending.ConfigureAwait(false);
            var current=route;
            using var life=CancellationTokenSource.CreateLinkedTokenSource(ct,current.End.Token);
            var token=life.Token;
            try
            {
                using var setup=CancellationTokenSource.CreateLinkedTokenSource(token);
                setup.CancelAfter(4000);
                using var remote=await SocksUdpSession.OpenAsync(current.Target,setup.Token).ConfigureAwait(false);
                var reply=remote.ReceiveFrame(token).AsTask();
                while(true)
                {
                    pending??=receive();
                    await Task.WhenAny(reply,pending).ConfigureAwait(false);
                    token.ThrowIfCancellationRequested();
                    if(reply.IsCompleted)
                    {
                        var packet=await reply.ConfigureAwait(false);
                        if(sender!=null)
                        {
                            if(packet.Buffer.Length>0)current.Traffic.Received(Environment.TickCount64);
                            await local.SendAsync(packet.Buffer,sender,token).ConfigureAwait(false);
                        }
                        reply=remote.ReceiveFrame(token).AsTask();
                    }
                    if(pending.IsCompleted)
                    {
                        var packet=await pending.ConfigureAwait(false);
                        pending=null;
                        sender??=packet.RemoteEndPoint;
                        if(sender.Equals(packet.RemoteEndPoint))
                        {
                            current.Traffic.Sent(Environment.TickCount64);
                            await remote.SendFrame(packet.Buffer,token).ConfigureAwait(false);
                        }
                    }
                }
            }
            catch(Exception e) when(Expected(e))
            {
                if(!token.IsCancellationRequested)
                {
                    if(pending?.IsCompletedSuccessfully==true)pending=null;
                    await Task.Delay(250,ct).ConfigureAwait(false);
                }
            }
        }
    }
    public async ValueTask DisposeAsync()
    {
        await stop.CancelAsync().ConfigureAwait(false);
        listener.Stop();
        await accepting.ConfigureAwait(false);
        Task[] active;
        lock(clients)active=clients.ToArray();
        await Task.WhenAll(active).ConfigureAwait(false);
        stop.Dispose();
        route.End.Dispose();
    }
}
