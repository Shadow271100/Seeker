using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;

namespace Seeker.Core;

public static class UdpDnsProbe
{
    public static async Task<bool> CheckDirectAsync(IPEndPoint resolver, CancellationToken token = default,int? testInterface=null) =>
        await DirectResultAsync(resolver,token,testInterface).ConfigureAwait(false)==true;

    internal static async Task<bool?> DirectResultAsync(IPEndPoint resolver,CancellationToken token,int? testInterface)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
        timeout.CancelAfter(TimeSpan.FromSeconds(5));
        try
        {
            using var udp = new UdpClient(resolver.AddressFamily);
            if(testInterface is int index)
            {
                if(!OperatingSystem.IsWindows())throw new PlatformNotSupportedException();
                DirectBaselineProbe.BindPhysical(udp.Client,index);
            }
            udp.Connect(resolver);
            var query = CreateQuery();
            await udp.SendAsync(query.AsMemory(), timeout.Token).ConfigureAwait(false);
            var response = await udp.ReceiveAsync(timeout.Token).ConfigureAwait(false);
            return Matches(query, response.Buffer);
        }
        catch (Exception ex) when (ex is IOException or SocketException or FormatException ||
            (ex is OperationCanceledException && !token.IsCancellationRequested)) { return null; }
    }

    internal static bool MatchesStun(byte[] query,byte[] response) =>
        query.Length==20 && response.Length>=20 && response[0]==1 && response[1]==1 &&
        BinaryPrimitives.ReadUInt16BigEndian(response.AsSpan(2))==response.Length-20 &&
        response.AsSpan(4,16).SequenceEqual(query.AsSpan(4,16));

    internal static async Task<bool?> PhysicalResultAsync(int index,CancellationToken token)
    {
        using var limit=CancellationTokenSource.CreateLinkedTokenSource(token);
        limit.CancelAfter(XrayProfileProbe.IpUdpTimeoutMs);
        async Task<bool?> Stun()
        {
            try
            {
                await Task.Delay(250,limit.Token).ConfigureAwait(false);
                var addresses=await ProbeDns.Resolve("stun.cloudflare.com",index,limit.Token).ConfigureAwait(false);
                using var socket=new UdpClient(AddressFamily.InterNetwork);
                DirectBaselineProbe.BindPhysical(socket.Client,index);
                socket.Connect(addresses[0],3478);
                var query=Convert.FromHexString("000100002112A442000000000000000000000000");
                RandomNumberGenerator.Fill(query.AsSpan(8));
                await socket.SendAsync(query,limit.Token).ConfigureAwait(false);
                var reply=await socket.ReceiveAsync(limit.Token).ConfigureAwait(false);
                return MatchesStun(query,reply.Buffer)?true:null;
            }
            catch(Exception e) when(e is IOException or SocketException or OperationCanceledException){return null;}
        }
        async Task<bool?> Dns()
        {
            try{return await DirectResultAsync(new(IPAddress.Parse("1.1.1.1"),53),limit.Token,index).ConfigureAwait(false);}
            catch(OperationCanceledException){return null;}
        }
        var dns=Dns();
        var stun=Stun();
        var first=await Task.WhenAny(dns,stun).ConfigureAwait(false);
        if(await first.ConfigureAwait(false)==true)limit.Cancel();
        var results=await Task.WhenAll(dns,stun).ConfigureAwait(false);
        token.ThrowIfCancellationRequested();
        return results.Contains(true)?true:results[0];
    }

    public static byte[] CreateQuery()
    {
        // A standard A query for example.com, with a fresh transaction ID.
        var query = Convert.FromHexString("000001000001000000000000076578616D706C6503636F6D0000010001");
        RandomNumberGenerator.Fill(query.AsSpan(0, 2));
        return query;
    }

    public static bool Matches(ReadOnlySpan<byte> query, ReadOnlySpan<byte> response)
    {
        if (query.Length < 17 || response.Length < query.Length + 12) return false;
        if (!query[..2].SequenceEqual(response[..2]) || (response[2] & 0x80) == 0 ||
            (response[2] & 0x02) != 0 || (response[2] & 0x78) != (query[2] & 0x78) ||
            (response[3] & 0x0f) != 0 || BinaryPrimitives.ReadUInt16BigEndian(response[4..]) != 1 ||
            BinaryPrimitives.ReadUInt16BigEndian(response[6..]) == 0) return false;
        return query[12..].SequenceEqual(response.Slice(12, query.Length - 12));
    }

    public static async Task<bool> CheckAsync(IPEndPoint socks, IPEndPoint resolver, CancellationToken token) =>
        (await ProbeAsync(socks,resolver,token).ConfigureAwait(false)).Value == true;

    public static async Task<(bool? Value,string? Issue)> ProbeAsync(IPEndPoint socks, IPEndPoint resolver, CancellationToken token,int timeoutMs=5000)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
        timeout.CancelAfter(timeoutMs);
        int valid=0;
        bool opened=false;
        try
        {
            using var session = await SocksUdpSession.OpenAsync(socks, timeout.Token).ConfigureAwait(false);
            opened=true;
            return await VerifyPairAsync(
                async (q,ct)=>{await session.SendFrame(SocksUdpSession.Encode(resolver,q),ct).ConfigureAwait(false);},
                async ct=>SocksUdpSession.Decode((await session.ReceiveFrame(ct).ConfigureAwait(false)).Buffer),
                timeoutMs/2,n=>valid=n,timeout.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!token.IsCancellationRequested)
        { return (null,opened?$"DNS {resolver} — ответов {valid}/2 за {timeoutMs} мс":"Тайм-аут открытия UDP через SOCKS"); }
        catch (Exception ex) when (ex is IOException or SocketException or FormatException)
        { return (null,ex is SocketException se ? $"Ошибка сокета {se.SocketErrorCode}" : "Не удалось выполнить DNS-запрос через прокси"); }
    }

    internal static async Task<(bool? Value,string? Issue)> VerifyPairAsync(
        Func<byte[],CancellationToken,Task> send,Func<CancellationToken,Task<byte[]>> receive,
        int retryMs,Action<int> report,CancellationToken token)
    {
        var first=CreateQuery();
        var second=CreateQuery();
        if(first.AsSpan(0,2).SequenceEqual(second.AsSpan(0,2)))second[1]^=1;
        var pending=new List<byte[]>{first,second};
        for(int round=0;round<2;round++)
        {
            using var deadline=CancellationTokenSource.CreateLinkedTokenSource(token);
            if(round==0)deadline.CancelAfter(retryMs);
            try
            {
                foreach(var q in pending)await send(q,deadline.Token).ConfigureAwait(false);
                while(pending.Count>0)
                {
                    var r=await receive(deadline.Token).ConfigureAwait(false);
                    var q=pending.Find(x=>r.Length>=2 && x[0]==r[0] && x[1]==r[1]);
                    if(q==null)continue; // duplicate or unrelated transaction
                    if(!Matches(q,r))return (false,"DNS-ответ не прошёл проверку");
                    pending.Remove(q);
                    report(2-pending.Count);
                }
                return (true,null);
            }
            catch(OperationCanceledException) when(round==0 && !token.IsCancellationRequested && deadline.IsCancellationRequested){}
        }
        return (null,"Нет двух DNS-ответов");
    }
}
