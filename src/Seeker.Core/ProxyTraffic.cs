namespace Seeker.Core;

// One instance per upstream. Only payload bytes after the proxy handshake
// count. Monotonic time avoids false failures after a system clock change.
public sealed class ProxyTraffic
{
    const long None=long.MinValue;
    long received=None,pending=None,lastCheck;
    volatile bool oneWay;
    public ProxyTraffic():this(Environment.TickCount64){}
    internal ProxyTraffic(long now)=>lastCheck=now;
    internal void Received(long now)
    {
        if(oneWay)oneWay=false;
        if(Volatile.Read(ref received)!=now)Volatile.Write(ref received,now);
        if(Volatile.Read(ref pending)!=None)Interlocked.Exchange(ref pending,None);
    }
    internal void Sent(long now)
    {
        if(Volatile.Read(ref pending)==None)Interlocked.CompareExchange(ref pending,now,None);
    }
    internal bool Fresh(long now)
    {
        long last=Volatile.Read(ref received);
        return last!=None && now-last<2000 && !Stalled(now);
    }
    bool Stalled(long now)
    {
        long first=Volatile.Read(ref pending);
        return first!=None && now-first>=700 && first>=Volatile.Read(ref received);
    }
    internal bool Due(long now)=>
        (!oneWay && Stalled(now)) || (!Fresh(now) && now-Volatile.Read(ref lastCheck)>=3000);
    public bool NeedsProbe=>Due(Environment.TickCount64);
    public bool HasReplies=>Fresh(Environment.TickCount64);
    // Give the primary a head start, but keep the second endpoint inside
    // the same health deadline when the first server is silent.
    public static async Task<bool> CheckTargetsAsync(Func<CancellationToken,Task<bool>> primary,
        Func<CancellationToken,Task<bool>> backup,CancellationToken token)
    {
        using var life=CancellationTokenSource.CreateLinkedTokenSource(token);
        var first=primary(life.Token);
        Task<bool>? second=null;
        try
        {
            await Task.WhenAny(first,Task.Delay(300,life.Token)).ConfigureAwait(false);
            token.ThrowIfCancellationRequested();
            if(first.IsCompleted && await first.ConfigureAwait(false))return true;
            second=backup(life.Token);
            var done=await Task.WhenAny(first,second).ConfigureAwait(false);
            return await done.ConfigureAwait(false) || await (done==first?second:first).ConfigureAwait(false);
        }
        finally
        {
            life.Cancel();
            try { await Task.WhenAll(first,second??Task.CompletedTask).ConfigureAwait(false); }
            catch(OperationCanceledException) when(life.IsCancellationRequested){}
        }
    }

    internal void Checked(long now)
    {
        // An upload or one-way datagram stream can be healthy without replies.
        // After its first accelerated check, resume the idle cadence.
        oneWay=Volatile.Read(ref pending)!=None;
        Volatile.Write(ref lastCheck,now);
        Interlocked.Exchange(ref pending,None);
    }
}

// A CONNECT acknowledgement is generated locally. Only bytes following
// the complete 2xx header can confirm the remote path.
internal sealed class HttpTunnelTraffic(ProxyTraffic traffic)
{
    int offset,matched;
    bool accepted=true;
    internal void Reply(ReadOnlySpan<byte> data,long now)
    {
        if(!accepted)return;
        while(matched<4 && !data.IsEmpty)
        {
            byte b=data[0];data=data[1..];
            if((offset<5 && b!="HTTP/"u8[offset]) || (offset==9 && b!='2') || ++offset>16384)
            {accepted=false;return;}
            matched=b=="\r\n\r\n"u8[matched]?matched+1:b==13?1:0;
        }
        if(!data.IsEmpty && offset>=12)traffic.Received(now);
    }
}
