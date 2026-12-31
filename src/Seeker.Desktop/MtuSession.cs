using System.Diagnostics;
using System.IO.Pipes;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Principal;
using Seeker.Core;

namespace Seeker.Desktop;

internal sealed class MtuSession : IAsyncDisposable
{
    private readonly NamedPipeServerStream pipe;
    private readonly StreamReader input;
    private readonly StreamWriter output;
    private MtuSession(NamedPipeServerStream pipe)
    {
        this.pipe = pipe;
        input = new(pipe);
        output = new(pipe) { AutoFlush = true };
    }

    private readonly SemaphoreSlim io = new(1,1);
    internal async Task<bool> IsCurrentAsync()
    {
        if (!io.Wait(0)) return true;
        try
        {
            if (!pipe.IsConnected) return false;
            await output.WriteLineAsync("check");
            return await ReadAsync(default) == "active";
        }
        catch (Exception ex) when (ex is IOException or TimeoutException or InvalidOperationException) { return false; }
        finally { io.Release(); }
    }
    internal int Original { get; private set; }
    internal static async Task<NetworkInterface?> PhysicalAsync(CancellationToken token)
    {
        var route=await PhysicalRoute.DetectAsync(token);
        return route==null?null:NetworkInterface.GetAllNetworkInterfaces().FirstOrDefault(n=>
            Guid.TryParse(n.Id,out var id) && id==route.Id && n.OperationalStatus==OperationalStatus.Up);
    }

    internal static Process Elevate(params string[] args)
    {
            var psi = new ProcessStartInfo(Environment.ProcessPath ?? throw new IOException("Executable unavailable."))
                { UseShellExecute=true,Verb="runas",WindowStyle=ProcessWindowStyle.Hidden };
            foreach (var arg in args) psi.ArgumentList.Add(arg);
            return Process.Start(psi) ?? throw new IOException();
    }

    internal async Task<string> OptionAsync(string cmd)
    {
        await io.WaitAsync();
        try
        {
            await output.WriteLineAsync("opt:"+cmd);
            return await ReadAsync(default,300) ?? throw new IOException("Служебное соединение прервано.");
        }
        finally { io.Release(); }
    }

    internal static async Task<MtuSession> StartAsync(NetworkInterface nic, CancellationToken token)
    {
        var nonce = Guid.NewGuid();
        var pipe = new NamedPipeServerStream("Seeker.Mtu."+nonce.ToString("N"),PipeDirection.InOut,1,
            PipeTransmissionMode.Byte,PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
        try
        {
            using var launcher=Elevate("--mtu-guard",nonce.ToString("N"),Guid.Parse(nic.Id).ToString("N"));
            await pipe.WaitForConnectionAsync(token).WaitAsync(TimeSpan.FromSeconds(30),token);
            var session = new MtuSession(pipe);
            var hello=await session.ReadAsync(token);
            if(hello=="vpn")throw new IOException("Снова обнаружен VPN или прокси. Настройки не изменены.");
            if (hello=="pending") throw new IOException("Восстановите настройки при следующем запуске Seeker.");
            if (!int.TryParse(hello, out int mtu) || mtu!=0 && mtu is < 576 or > 65535)
                throw new IOException("Не удалось прочитать текущий IPv4 MTU. Настройки не изменены.");
            session.Original = mtu;
            return session;
        }
        catch { pipe.Dispose(); throw; }
    }
    private async Task<string?> ReadAsync(CancellationToken token,int seconds=25) =>
        await input.ReadLineAsync(token).AsTask().WaitAsync(TimeSpan.FromSeconds(seconds),token);

    internal async Task<bool> SetAsync(int value)
    {
        await output.WriteLineAsync(value.ToString());
        var result=await ReadAsync(default,60);
        if (result=="skip") return false;
        if (result!=value.ToString()) throw new IOException("Изменение MTU не подтверждено.");
        return true;
    }

    internal async Task CommitAsync()
    {
        await io.WaitAsync();
        try
        {
            await output.WriteLineAsync("commit");
            if(await ReadAsync(default,900)!="committed")throw new IOException("Сохранение параметров не подтверждено.");
            pipe.Dispose();
        }
        finally { io.Release(); }
    }

    public async ValueTask DisposeAsync()
    {
        await io.WaitAsync();
        try
        {
            await output.WriteLineAsync("stop");
            if (await ReadAsync(default,900) != "restored") throw new IOException("MTU rollback not confirmed");
        }
        finally { pipe.Dispose(); io.Release(); }
    }

    private static IPv4InterfaceProperties Properties(Guid id) =>
        NetworkInterface.GetAllNetworkInterfaces().Single(n => Guid.TryParse(n.Id,out var g) && g==id)
            .GetIPProperties().GetIPv4Properties() ?? throw new IOException("IPv4 unavailable");

    // NetworkInterface reports the link MTU, even after an IPv4 override.
    internal static int ActiveMtu(Guid id)
    {
        int index=Properties(id).Index;
        var psi=new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,@"WindowsPowerShell\v1.0\powershell.exe"))
            { UseShellExecute=false,CreateNoWindow=true,RedirectStandardOutput=true,RedirectStandardError=true,
              WorkingDirectory=Environment.SystemDirectory };
        psi.Environment["PSModulePath"]=Path.Combine(Environment.SystemDirectory,@"WindowsPowerShell\v1.0\Modules");
        foreach (var arg in new[]{"-NoProfile","-NonInteractive","-Command",
            $"(Get-NetIPInterface -PolicyStore ActiveStore -AddressFamily IPv4 -InterfaceIndex {index} -ErrorAction Stop).NlMtu"})
            psi.ArgumentList.Add(arg);
        using var ps=Process.Start(psi) ?? throw new IOException();
        var output=ps.StandardOutput.ReadToEndAsync();
        var error=ps.StandardError.ReadToEndAsync();
        if (!ps.WaitForExit(12000)) { ps.Kill(); ps.WaitForExit(); throw new IOException("IPv4 MTU timeout"); }
        if (ps.ExitCode!=0 || !int.TryParse(output.GetAwaiter().GetResult().Trim(),out int value)
            || value is <576 or >65535 || Properties(id).Index!=index) throw new IOException("IPv4 MTU unavailable");
        return value;
    }

    private static void Set(Guid id,int mtu)
    {
        var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,"netsh.exe"))
            { UseShellExecute=false,CreateNoWindow=true };
        foreach (string a in new[] {"interface","ipv4","set","subinterface",Properties(id).Index.ToString(),
            "mtu="+mtu,"store=active"}) psi.ArgumentList.Add(a);
        using var child = Process.Start(psi) ?? throw new IOException();
        if (!child.WaitForExit(8000)) { child.Kill(); child.WaitForExit(); throw new IOException(); }
        if (child.ExitCode != 0 || ActiveMtu(id) != mtu) throw new IOException("MTU readback failed");
    }

    internal static int Guard(Guid nonce,Guid id)
    {
        using var mutex = new Mutex(true,WindowsTuning.LockName,out bool owner);
        using var pipe = new NamedPipeClientStream(".","Seeker.Mtu."+nonce.ToString("N"),PipeDirection.InOut,
            PipeOptions.None,TokenImpersonationLevel.Identification);
        pipe.Connect(10000);
        using var input = new StreamReader(pipe);
        using var output = new StreamWriter(pipe) { AutoFlush=true };
        if (!owner || !SystemTunSession.IsAdministrator()) { output.WriteLine("busy"); return 1; }
        var route=PhysicalRoute.DetectAsync(default).GetAwaiter().GetResult();
        if (route==null || route.Id!=id) { output.WriteLine("changed"); return 1; }
        if (WindowsTuning.Pending()!=null) { output.WriteLine("pending"); return 1; }
        if(route.ProtectConnection){ output.WriteLine("vpn");return 1; }
        var tuning=new WindowsTuning(id);
        // Zero signals an unavailable measurement. No MTU write is allowed in this mode.
        int? link=null;
        bool available=false;
        try { link=Properties(id).Mtu; available=ActiveMtu(id) is >=576 and <=65535; }
        catch (Exception e) when (e is IOException or NetworkInformationException or System.ComponentModel.Win32Exception) { }
        TemporaryMtu.Serve(input,output,()=>available ? ActiveMtu(id) : 0,mtu=>Set(id,mtu),tuning.Command,tuning.Finish,link,tuning.Commit);
        return 0;
    }
}
