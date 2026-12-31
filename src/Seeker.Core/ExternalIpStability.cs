using System.Net;

namespace Seeker.Core;

public static class ExternalIpStability
{
    internal static async Task<(IPAddress? Address,string? Error)> ReadWithRetryAsync(Uri service,
        Func<Uri,CancellationToken,Task<IPAddress?>> read,CancellationToken token,TransferWindow? window=null)
    {
        string reason = "некорректный адрес";
        for (int attempt=0; attempt<(window?.Retry==false?1:2); attempt++)
        {
            token.ThrowIfCancellationRequested();
            using var deadline=CancellationTokenSource.CreateLinkedTokenSource(token);
            deadline.CancelAfter(window?.FirstMs??3000);
            try
            {
                if(await read(service,deadline.Token) is {} address) return (address,null);
                reason="ответ без IP";
            }
            catch(OperationCanceledException) when(!token.IsCancellationRequested) { reason=window==null?"тайм-аут 3 с":"тайм-аут"; }
            catch(HttpRequestException e) { reason=e.StatusCode is {} code ? $"HTTP {(int)code}" : "ошибка HTTPS"; }
            catch(IOException) { reason="ошибка чтения"; }
        }
        return (null,$"{service.Host} — {reason} (попыток: {(window?.Retry==false?1:2)})");
    }

    internal static async Task<(IPAddress?[] Addresses,string? Error)> SampleServiceAsync(Uri service,
        Func<Uri,CancellationToken,Task<IPAddress?>> read,CancellationToken token)
    {
        // Both connections and retries share the same deadline.
        const int total=XrayProfileProbe.IpUdpTimeoutMs;
        var clock=System.Diagnostics.Stopwatch.StartNew();
        var values=new IPAddress?[2];
        async Task<string?> Sample(int index)
        {
            if(index==1)await Task.Delay(250,token).ConfigureAwait(false);
            string error="истекло время";
            int attempts=0;
            while(attempts<2)
            {
                token.ThrowIfCancellationRequested();
                int left=total-(int)clock.ElapsedMilliseconds;
                if(left<=0)break;
                int limit=attempts==0 ? Math.Min(left,total/2) : left;
                using var timeout=CancellationTokenSource.CreateLinkedTokenSource(token);
                timeout.CancelAfter(limit);
                attempts++;
                try
                {
                    if(await read(service,timeout.Token).ConfigureAwait(false) is {} ip)
                    { values[index]=ip;return null; }
                    error="ответ без IP";
                }
                catch(OperationCanceledException) when(!token.IsCancellationRequested){error=$"тайм-аут {limit} мс";}
                catch(HttpRequestException ex)
                {
                    error=ex.StatusCode is {} code ? $"HTTP {(int)code}" : $"HTTPS {ex.HttpRequestError}";
                    if(ex.StatusCode is {} status && (int)status is >=400 and <500)break;
                }
                catch(IOException){error="ошибка чтения";}
            }
            return $"запрос {index+1} — {error}, попыток {attempts}";
        }
        var errors=await Task.WhenAll(Sample(0),Sample(1)).ConfigureAwait(false);
        token.ThrowIfCancellationRequested();
        return (values,errors.All(e=>e==null)?null:$"{service.Host} — "+string.Join(", ",errors.OfType<string>()));
    }

    internal static bool? ComparePair(IReadOnlyList<IPAddress?> values)
    {
        if(values.Count!=2 || values[0] is not {} a || values[1] is not {} b)return null;
        if(a.IsIPv4MappedToIPv6)a=a.MapToIPv4();
        if(b.IsIPv4MappedToIPv6)b=b.MapToIPv4();
        return a.AddressFamily==b.AddressFamily ? a.Equals(b) : null;
    }

    public static bool? Consensus(IReadOnlyList<IPAddress?> samples,int services)
    {
        if(services<2 || samples.Count!=2*services)return null;
        var observed=samples.OfType<IPAddress>().Select(a=>a.IsIPv4MappedToIPv6?a.MapToIPv4():a).Distinct().ToArray();
        if(observed.GroupBy(a=>a.AddressFamily).Any(g=>g.Count()>1))return false;
        return observed.Length==1 && samples.All(a=>a!=null) ? true : null;
    }

    // Samples are ordered by round, then by service. Different services or IP families
    // can legitimately see different egress addresses.
    public static bool? Evaluate(IReadOnlyList<IPAddress?> samples, int services)
    {
        if (services < 1 || samples.Count < services * 2) return null;
        bool comparable = false;
        static IPAddress Normalize(IPAddress address) => address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
        for (int i = 0; i < services; i++)
        {
            if (samples[i] is not IPAddress first || samples[i + services] is not IPAddress second) continue;
            first = Normalize(first); second = Normalize(second);
            if (first.AddressFamily != second.AddressFamily) continue;
            comparable = true;
            if (!first.Equals(second)) return false;
        }
        return comparable ? true : null;
    }
}
