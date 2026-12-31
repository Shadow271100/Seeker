using Seeker.Core;
using System.Net;
using System.Net.Sockets;
using System.Diagnostics;
using System.Text.Json.Nodes;

internal static class LiveCheck
{
    internal static async Task Run()
    {
        using var limit=new CancellationTokenSource(15000);
        var ct=limit.Token;
        int Port(){using var l=new TcpListener(IPAddress.Loopback,0);l.Start();return ((IPEndPoint)l.LocalEndpoint).Port;}
        foreach(var version in EngineVersions.Installed(Path.GetFullPath("vendor")).Where(d=>d.Kind==EngineKind.Xray).SelectMany(EngineVersions.Options))
        {
        var x=version.Executable;
        var settings=new SystemTunSettings("Ethernet",Guid.NewGuid(),["first.exe"],VpnApplications:["second.exe"],DefaultDirect:true);
        var bridge=JsonNode.Parse("""{"tag":"proxy","protocol":"socks","settings":{"address":"127.0.0.1","port":12345}}""")!.AsObject();
        var tun=NativeTun.Build(EngineKind.Xray,settings,Guid.NewGuid(),bridge,12346,["manual.example"]);
        tun["routing"]=SystemTunSession.PrepareRoutes(settings,["manual.example"],[("auto.example",true)]);
        new LiveRouting(x,version.Sha256,12347).Configure(tun);
        if(!await XrayTunCandidate.ValidateAsync(x,version.Sha256,tun,ct))throw new IOException("live config rejected");
        var api=new LiveRouting(x,CoreIntegrity.Hash(x),Port());
        var port=Port();
        var cfg=JsonNode.Parse("""{"log":{"loglevel":"info"},"inbounds":[{"listen":"127.0.0.1","protocol":"socks","tag":"tun"}],"outbounds":[{"protocol":"freedom","tag":"direct","settings":{"targetStrategy":"UseIPv4"}},{"protocol":"blackhole","tag":"proxy"}],"routing":{"rules":[{"type":"field","network":"tcp","outboundTag":"direct"}]}}""")!.AsObject();
        cfg["inbounds"]![0]!["port"]=port;
        api.Configure(cfg);
        using var p=Process.Start(new ProcessStartInfo(x,"run -format json -config stdin:"){UseShellExecute=false,CreateNoWindow=true,RedirectStandardInput=true})!;
        try
        {
            await p.StandardInput.WriteAsync(cfg.ToJsonString()); p.StandardInput.Close();
            await Task.Delay(450,ct);
            using var server=new TcpListener(IPAddress.Loopback,0);server.Start();
            int dest=((IPEndPoint)server.LocalEndpoint).Port;
            async Task<TcpClient> Open(bool domain=false)
            {
                var socket=new TcpClient(AddressFamily.InterNetwork);
                await socket.ConnectAsync(IPAddress.Loopback,port,ct);
                var stream=socket.GetStream();
                await stream.WriteAsync(new byte[]{5,1,0},ct);await stream.ReadExactlyAsync(new byte[2],ct);
                await stream.WriteAsync(domain ? (byte[])[5,1,0,3,9,.."localhost"u8,(byte)(dest>>8),(byte)dest,42] : new byte[]{5,1,0,1,127,0,0,1,(byte)(dest>>8),(byte)dest,42},ct);
                await stream.ReadExactlyAsync(new byte[10],ct);
                return socket;
            }
            using var first=await Open();using var peer=await server.AcceptTcpClientAsync(ct);
            foreach(var via in new[]{"proxy","direct"})
            {
                var r=SystemTunSession.PrepareRoutes(settings with {DirectApplications=[],VpnApplications=[]},
                    via=="proxy"?["127.0.0.1"]:[],Enumerable.Range(0,512).Select(i=>($"auto{i}.example",true)));
                if(!await api.Replace(r,p.Id,ct))throw new IOException("replace");
                using var next=await Open();
                if(via=="proxy")
                {
                    if(await next.GetStream().ReadAsync(new byte[1],ct)!=0 || server.Pending())throw new IOException("block");
                }
                else {using var other=await server.AcceptTcpClientAsync(ct);}
            }
            // A domain on an ephemeral port must override the opposite default.
            foreach(bool proxy in new[]{true,false})
            {
                var r=SystemTunSession.PrepareRoutes(settings with {DirectApplications=[],VpnApplications=[],DefaultDirect=proxy},
                    [],[("localhost",proxy)]);
                if(!await api.Replace(r,p.Id,ct))throw new IOException("domain replace");
                using var next=await Open(true);
                if(proxy)
                {
                    if(await next.GetStream().ReadAsync(new byte[1],ct)!=0 || server.Pending())throw new IOException("domain proxy");
                }
                else {using var other=await server.AcceptTcpClientAsync(ct);}
            }
            await first.GetStream().WriteAsync(new byte[]{43},ct);
            var pair=new byte[2];await peer.GetStream().ReadExactlyAsync(pair,ct);
            if(pair[0]!=42 || pair[1]!=43)throw new IOException("stream");
            Console.WriteLine("LIVE OK");
        }
        finally { if(!p.HasExited)p.Kill();await p.WaitForExitAsync(); }
        }
    }
}
