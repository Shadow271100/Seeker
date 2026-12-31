using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Seeker.Core;

internal static class SniffCheck
{
    internal static async Task Run(string executable,int port)
    {
        using var limit=new CancellationTokenSource(8000);
        var ct=limit.Token;
        // Local SOCKS emulates a TUN destination IP. The HTTP host is learned by Xray.
        // A blackhole outbound ensures that the synthetic request cannot leave this machine.
        var config="""
        {"log":{"loglevel":"info","access":""},
         "inbounds":[{"protocol":"socks","tag":"tun","listen":"127.0.0.1","port":PORT,
           "sniffing":{"enabled":true,"destOverride":["http"],"routeOnly":false}}],
         "outbounds":[{"protocol":"blackhole","tag":"direct"}],
         "routing":{"rules":[{"type":"field","inboundTag":["tun"],"network":"tcp",
            "ruleTag":"seeker-base","outboundTag":"direct"}]}}
        """.Replace("PORT",port.ToString());
        using var p=Process.Start(new ProcessStartInfo(executable,"run -format json -config stdin:")
        {UseShellExecute=false,CreateNoWindow=true,RedirectStandardInput=true,RedirectStandardOutput=true,RedirectStandardError=true})!;
        try
        {
            var owners=new FlowOwner();
            var accepted=new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var routed=new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            async Task Read(StreamReader stream)
            {
                while(await stream.ReadLineAsync() is {} line)
                {
                    owners.Observe(line);
                    if(line.Contains("taking detour [direct]"))routed.TrySetResult();
                    if(line.Contains(" accepted tcp:"))accepted.TrySetResult();
                }
            }
            var read=Task.WhenAll(Read(p.StandardOutput),Read(p.StandardError));
            await p.StandardInput.WriteAsync(config);p.StandardInput.Close();
            await Task.Delay(500,ct);
            using var client=new TcpClient(AddressFamily.InterNetwork);
            await client.ConnectAsync(IPAddress.Loopback,port,ct);
            var s=client.GetStream();
            await s.WriteAsync(new byte[]{5,1,0},ct);await s.ReadExactlyAsync(new byte[2],ct);
            await s.WriteAsync(new byte[]{5,1,0,1,192,0,2,1,(byte)(port>>8),(byte)port},ct);
            await s.ReadExactlyAsync(new byte[10],ct);
            await s.WriteAsync(Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nHost: identity.example\r\n\r\n"),ct);
            await Task.WhenAll(accepted.Task,routed.Task).WaitAsync(ct);
            if(owners.Lookup(new("identity.example",port,false),true)!=Environment.ProcessPath)
                throw new IOException("Sniffed domain lost its Windows owner, IP matched="+(owners.Lookup(new("192.0.2.1",port,false),true)!=null));
            Console.WriteLine("SNIFF OK "+Path.GetFileName(executable));
            p.Kill();await read.WaitAsync(ct);
        }
        finally{if(!p.HasExited)p.Kill();await p.WaitForExitAsync();}
    }
}
