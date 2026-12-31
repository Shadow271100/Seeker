using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json.Nodes;

namespace Seeker.Core;

// Only RoutingService is exposed, behind a per-session authenticated SOCKS inbound.
// The short-lived CLI bridge accepts only the child process started for this update.
internal sealed class LiveRouting(string executable,string hash,int port)
{
    readonly string password=Guid.NewGuid().ToString("N");
    internal void Configure(JsonObject config)
    {
        config["api"]=new JsonObject { ["tag"]="control",["services"]=new JsonArray("RoutingService") };
        config["inbounds"]!.AsArray().Add(new JsonObject {
            ["tag"]="admin",["protocol"]="socks",["listen"]="127.0.0.1",["port"]=port,
            ["settings"]=new JsonObject { ["auth"]="password",["accounts"]=new JsonArray(
                new JsonObject { ["user"]="local",["pass"]=password }) } });
        Protect(config["routing"]!.AsObject());
    }
    static void Protect(JsonObject routing)=>routing["rules"]!.AsArray().Insert(0,new JsonObject {
        ["type"]="field",["inboundTag"]=new JsonArray("admin"),["outboundTag"]="control" });

    internal async Task<bool> Replace(JsonObject routing,int owner,CancellationToken cancel)
    {
        Protect(routing);
        using var budget=CancellationTokenSource.CreateLinkedTokenSource(cancel);
        budget.CancelAfter(6000);
        var token=budget.Token;
        if(!CoreIntegrity.Verify(executable,hash))return false;
        using var listener=new TcpListener(IPAddress.Loopback,0);
        listener.Start();
        var info=new ProcessStartInfo(executable){UseShellExecute=false,CreateNoWindow=true,
            WorkingDirectory=Path.GetDirectoryName(executable)!,RedirectStandardInput=true,
            RedirectStandardOutput=true,RedirectStandardError=true,StandardInputEncoding=new UTF8Encoding(false)};
        foreach(var arg in new[]{"api","adrules","--server="+listener.LocalEndpoint,"stdin:"})info.ArgumentList.Add(arg);
        using var cli=Process.Start(info) ?? throw new IOException();
        Task write=Task.CompletedTask;
        try
        {
            _=cli.StandardOutput.ReadToEndAsync();
            _=cli.StandardError.ReadToEndAsync();
            // The CLI connects before reading stdin. A full Windows pipe must
            // never block the SOCKS handshake needed to start that read.
            var payload=new JsonObject{["routing"]=routing}.ToJsonString();
            write=Task.Run(async ()=>
            {
                await cli.StandardInput.WriteAsync(payload.AsMemory(),token);
                cli.StandardInput.Close();
            },token);
            using var inbound=await listener.AcceptTcpClientAsync(token);
            listener.Stop();
            if(!WindowsTcpOwnership.OwnsConnection(cli.Id,(IPEndPoint)inbound.Client.RemoteEndPoint!,
                (IPEndPoint)inbound.Client.LocalEndPoint!))return false;
            using var upstream=new TcpClient(AddressFamily.InterNetwork);
            await upstream.ConnectAsync(IPAddress.Loopback,port,token);
            if(!WindowsTcpOwnership.OwnsConnection(owner,(IPEndPoint)upstream.Client.RemoteEndPoint!,
                (IPEndPoint)upstream.Client.LocalEndPoint!))return false;
            var remote=upstream.GetStream();
            async Task Expect(byte[] request,int length,byte version,byte status)
            {
                await remote.WriteAsync(request,token);
                var reply=new byte[length];
                await remote.ReadExactlyAsync(reply,token);
                if(reply[0]!=version || reply[1]!=status)throw new IOException();
            }
            await Expect([5,1,2],2,5,2);
            await Expect([1,5,..Encoding.ASCII.GetBytes("local"),32,..Encoding.ASCII.GetBytes(password)],2,1,0);
            await Expect([5,1,0,1,127,0,0,1,0,80],10,5,0);
            var local=inbound.GetStream();
            var up=local.CopyToAsync(remote,token);
            var down=remote.CopyToAsync(local,token);
            try { await write; await cli.WaitForExitAsync(token); return cli.ExitCode==0; }
            finally
            {
                budget.Cancel();
                try { await Task.WhenAll(up,down); } catch(Exception e) when(e is IOException or OperationCanceledException) {}
            }
        }
        finally
        {
            if(!cli.HasExited)cli.Kill();
            try { await write; }
            catch(Exception e) when(e is IOException or OperationCanceledException) { }
        }
    }
}
