using AngleSharp.Html.Parser;
using Seeker.Core;
using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;

namespace Seeker.Desktop;

internal static class SiteDiscovery
{
    internal static bool Public(IPAddress ip)
    {
        if(ip.IsIPv4MappedToIPv6)ip=ip.MapToIPv4();
        var b=ip.GetAddressBytes();
        if(b.Length==16)return (b[0]&224)==32 && !(b[0]==32 && b[1]==2);
        return b[0] is not (0 or 10 or 127) && b[0]<224 &&
            !(b[0]==169 && b[1]==254 || b[0]==172 && b[1] is >=16 and <=31 ||
              b[0]==192 && b[1] is 0 or 168 || b[0]==100 && b[1] is >=64 and <=127 ||
              b[0]==198 && b[1] is 18 or 19);
    }
    private static async ValueTask<Stream> Connect(SocketsHttpConnectionContext context,CancellationToken token)
    {
        var addresses=await Dns.GetHostAddressesAsync(context.DnsEndPoint.Host,token);
        var socket=new Socket(SocketType.Stream,ProtocolType.Tcp);
        try
        {
            var allowed=addresses.Where(Public).ToArray();
            if(allowed.Length==0)throw new IOException("Нет публичного адреса");
            await socket.ConnectAsync(allowed,443,token);
            return new NetworkStream(socket,true);
        }
        catch {socket.Dispose();throw;}
    }
    private static readonly Regex links=new(@"(?:https:|wss:|(?<=[""']))//([a-z0-9.-]+\.[a-z]{2,63})(?=[:/""'?#\s]|$)",
        RegexOptions.IgnoreCase|RegexOptions.CultureInvariant,TimeSpan.FromMilliseconds(250));
    internal static void Script(string text,Action<string,string> add)
    {
        foreach(Match m in links.Matches(text.Replace(@"\/","/")).Take(256))add(m.Groups[1].Value,"JS");
    }
    internal static Uri[] Parse(Uri page,string html,Action<string,string> add)
    {
        using var doc=new HtmlParser().ParseDocument(html);
        var scripts=new List<Uri>();
        if(Uri.TryCreate(page,doc.QuerySelector("base[href]")?.GetAttribute("href"),out var basis))page=basis;
        foreach(var node in doc.QuerySelectorAll("script,img,video,audio,source,iframe,link,embed,track").Take(2500))
        {
            if(node.LocalName=="link" && node.GetAttribute("rel") is not ("stylesheet" or "preload" or "modulepreload" or "preconnect" or "icon" or "dns-prefetch"))continue;
            var src=node.GetAttribute("src")??node.GetAttribute("href");
            if(node.LocalName=="script" && src==null)Script(node.TextContent,add);
            if(!Uri.TryCreate(page,src,out var uri) || uri.Scheme is not ("https" or "http"))continue;
            add(uri.IdnHost,"HTML");
            if(node.LocalName=="script" && uri.Scheme=="https" && uri.IsDefaultPort && uri.UserInfo=="" &&
                uri.IdnHost==page.IdnHost)scripts.Add(uri);
        }
        return scripts.Distinct().Take(4).ToArray();
    }
    internal static async Task<(Dictionary<string,string> Hosts,string Status)> Find(string site,CancellationToken stop)
    {
        var found=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
        void Add(string name,string source)
        {
            var host=name.TrimEnd('.').ToLowerInvariant();
            if(found.Count<150 && BrowserSites.Valid(host) && !BrowserSites.Matches(host,site))found.TryAdd(host,source);
        }
        using var timeout=CancellationTokenSource.CreateLinkedTokenSource(stop);
        timeout.CancelAfter(15000);
        var token=timeout.Token;
        using var client=new HttpClient(new SocketsHttpHandler{UseCookies=false,UseProxy=false,AllowAutoRedirect=false,
            AutomaticDecompression=DecompressionMethods.All,ConnectCallback=Connect,ConnectTimeout=TimeSpan.FromSeconds(4)});
        client.DefaultRequestHeaders.UserAgent.ParseAdd("Seeker/1.0");
        var page=new UriBuilder("https",site).Uri;
        var status="Поиск завершён.";
        try
        {
            for(int i=0;i<4;i++)
            {
                using var response=await client.GetAsync(page,HttpCompletionOption.ResponseHeadersRead,token);
                if((int)response.StatusCode is >=300 and <400 && Uri.TryCreate(page,response.Headers.Location,out var next))
                {
                    if(next.Scheme!="https" || !next.IsDefaultPort || next.UserInfo!="" || !BrowserSites.Matches(next.IdnHost,site))
                    {Add(next.IdnHost,"Переход");status="Сайт перенаправляет на другой адрес.";break;}
                    page=next;status="Слишком много перенаправлений.";continue;
                }
                response.EnsureSuccessStatusCode();
                await response.Content.LoadIntoBufferAsync(2_000_000,token);
                var scripts=Parse(page,await response.Content.ReadAsStringAsync(token),Add);
                status="Поиск завершён.";
                foreach(var script in scripts)
                {
                    if(!BrowserSites.Matches(script.IdnHost,site))continue;
                    try
                    {
                        using var js=await client.GetAsync(script,HttpCompletionOption.ResponseHeadersRead,token);
                        if(!js.IsSuccessStatusCode)continue;
                        await js.Content.LoadIntoBufferAsync(1_000_000,token);
                        Script(await js.Content.ReadAsStringAsync(token),Add);
                    }
                    catch(HttpRequestException){status="Часть скриптов недоступна.";}
                }
                break;
            }
        }
        catch(Exception e) when(e is HttpRequestException or IOException or OperationCanceledException or RegexMatchTimeoutException)
        {status="Сайт удалось проверить лишь частично.";}
        try
        {
            var snap=await new WindowsNetworkObserver().CaptureAsync(token);
            foreach(var pair in WindowsNetworkObserver.AliasPairs(snap))
                if(BrowserSites.Matches(pair.Owner,site))Add(pair.Target,"CNAME");
        }
        catch(Exception){status+=" DNS недоступен.";}
        return (found,status);
    }
}
