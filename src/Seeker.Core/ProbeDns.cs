using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.Json;

namespace Seeker.Core;

internal static class ProbeDns
{
    internal static int Index(string name) =>
        NetworkInterface.GetAllNetworkInterfaces().FirstOrDefault(n=>n.Name==name &&
            n.OperationalStatus==OperationalStatus.Up)?.GetIPProperties().GetIPv4Properties()?.Index
            ?? throw new IOException("Физический интерфейс недоступен");

    // Literal HTTPS endpoints avoid a recursive lookup through Windows DNS.
    internal static async Task<IPAddress[]> Resolve(string host,int index,CancellationToken token)
    {
        if(IPAddress.TryParse(host,out var literal))return [literal];
        using var client=new HttpClient(ConnectionOptimizer.Handler(false,interfaceIndex:index))
            { MaxResponseContentBufferSize=65536, Timeout=TimeSpan.FromSeconds(3) };
        client.DefaultRequestHeaders.Accept.ParseAdd("application/dns-json");
        foreach(var endpoint in new[]{"https://1.1.1.1/dns-query","https://8.8.8.8/resolve"})
        {
            try
            {
                var body=await client.GetByteArrayAsync(endpoint+"?type=A&name="+Uri.EscapeDataString(host),token).ConfigureAwait(false);
                using var doc=JsonDocument.Parse(body);
                var root=doc.RootElement;
                if(!root.TryGetProperty("Status",out var status)||status.GetInt32()!=0||
                    !root.TryGetProperty("Answer",out var answers))continue;
                var ips=new List<IPAddress>();
                foreach(var a in answers.EnumerateArray())
                    if(a.GetProperty("type").GetInt32()==1 && IPAddress.TryParse(a.GetProperty("data").GetString(),out var ip)
                        && ip.AddressFamily==AddressFamily.InterNetwork && !IPAddress.IsLoopback(ip) && !ip.Equals(IPAddress.Any))
                        ips.Add(ip);
                if(ips.Count>0)return ips.ToArray();
            }
            catch(Exception e) when(!token.IsCancellationRequested && e is HttpRequestException or IOException or
                OperationCanceledException or JsonException or KeyNotFoundException or InvalidOperationException){}
        }
        token.ThrowIfCancellationRequested();
        throw new IOException("Нет ответа DNS через физический интерфейс");
    }
}
