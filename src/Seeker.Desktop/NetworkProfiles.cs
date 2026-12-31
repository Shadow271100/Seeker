using System.Diagnostics;
using System.Net.NetworkInformation;
using System.Text.Json;
using Seeker.Core;

namespace Seeker.Desktop;

internal sealed record PhysicalRoute(Guid Id,string Name,string Key,int Index,bool ProtectConnection)
{
    internal string NetworkLabel {get;init;}="";
    internal string ProfileKey {get;init;}="";
    internal async Task<bool> HasDirectInternetAsync(CancellationToken token)
    {
        using var client=new HttpClient(ConnectionOptimizer.Handler(false,interfaceIndex:Index))
            { Timeout=TimeSpan.FromSeconds(3) };
        foreach(var target in new[]{DirectBaselineProbe.MoscowTarget,NetworkMeasurements.DefaultPing,DirectBaselineProbe.LocalTarget})
        {
            token.ThrowIfCancellationRequested();
            try
            {
                using var request=new HttpRequestMessage(HttpMethod.Head,target);
                using var response=await client.SendAsync(request,HttpCompletionOption.ResponseHeadersRead,token);
                return true;
            }
            catch(Exception e) when(!token.IsCancellationRequested && e is HttpRequestException or IOException or OperationCanceledException){}
        }
        return false;
    }

    internal async Task<bool> VerifyExitAsync()
    {
        using var limit=new CancellationTokenSource(TimeSpan.FromSeconds(25));
        async Task<System.Net.IPAddress?> Read(bool physical,Uri uri)
        {
            using var handler=ConnectionOptimizer.Handler(false,interfaceIndex:physical?Index:null);
            using var client=new HttpClient(handler);
            return await NetworkMeasurements.ReadExternalIpAsync(client,uri,limit.Token);
        }
        foreach(var url in new[]{"https://api.ipify.org/","https://checkip.amazonaws.com/"})
        {
            try
            {
                var uri=new Uri(url);
                var normal=await Read(false,uri);
                var direct=await Read(true,uri);
                if(normal!=null && direct!=null && !normal.Equals(direct))return true;
            }
            catch(Exception e) when(e is IOException or HttpRequestException or OperationCanceledException)
            {Console.WriteLine(e.GetType().Name);}
        }
        return false;
    }
    internal static async Task<PhysicalRoute?> DetectAsync(CancellationToken token)
    {
        const string query="""
            $ErrorActionPreference='Stop'
            $physical=@(Get-NetAdapter -Physical | Where-Object Status -eq Up)
            $route=Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -PolicyStore ActiveStore |
                Where-Object { $_.InterfaceIndex -in $physical.ifIndex } |
                Sort-Object @{Expression={ [long]$_.RouteMetric + $_.InterfaceMetric }}, InterfaceIndex | Select-Object -First 1
            if(!$route){exit 2}
            $nic=$physical | Where-Object ifIndex -eq $route.InterfaceIndex | Select-Object -First 1
            $profile=Get-NetConnectionProfile -InterfaceIndex $route.InterfaceIndex -ErrorAction SilentlyContinue | Select-Object -First 1
            $name=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes([string]$profile.Name))
            $other=@(Get-NetAdapter -IncludeHidden | Where-Object { !$_.HardwareInterface -and $_.Status -eq 'Up' -and $_.ifIndex -ne $route.InterfaceIndex })
            $routes=@(Get-NetRoute -PolicyStore ActiveStore | Where-Object { $_.InterfaceIndex -in $other.ifIndex -and $_.DestinationPrefix -notin @('224.0.0.0/4','ff00::/8','127.0.0.0/8') })
            $tunnel=@($other | Where-Object { $_.ifIndex -in $routes.InterfaceIndex } | Where-Object { ($_.Name+' '+$_.InterfaceDescription) -match 'VPN|WireGuard|TAP-Windows|TUN|Tailscale|AnyConnect|Fortinet' })
            $routed=@($routes | Where-Object DestinationPrefix -Match '/[0-8]$')
            $proxy=Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction SilentlyContinue
            $protect=($routed.Count -gt 0 -or $tunnel.Count -gt 0 -or $proxy.ProxyEnable -eq 1 -or $proxy.AutoConfigURL)
            $mac=Get-NetNeighbor -InterfaceIndex $route.InterfaceIndex -IPAddress $route.NextHop -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty LinkLayerAddress
            Write-Output ("{0}|{1}|{2}|{3}|{4}" -f $nic.InterfaceGuid,$route.NextHop,$name,[int]$protect,$mac)
            """;
        var psi=new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,@"WindowsPowerShell\v1.0\powershell.exe"))
            { UseShellExecute=false,CreateNoWindow=true,RedirectStandardOutput=true,RedirectStandardError=true };
        psi.Environment["PSModulePath"]=Path.Combine(Environment.SystemDirectory,@"WindowsPowerShell\v1.0\Modules");
        foreach(var arg in new[]{"-NoProfile","-NonInteractive","-Command",query})psi.ArgumentList.Add(arg);
        using var ps=Process.Start(psi)??throw new IOException();
        var output=ps.StandardOutput.ReadToEndAsync(token);
        var errors=ps.StandardError.ReadToEndAsync(token);
        try { await ps.WaitForExitAsync(token).WaitAsync(TimeSpan.FromSeconds(15),token); }
        finally { if(!ps.HasExited)ps.Kill(); }
        await errors;
        var line=(await output).Trim();
        if(ps.ExitCode!=0 || line.Split('|') is not [var guid,var gateway,var encoded,var protect,var mac] || !Guid.TryParse(guid,out var id))return null;
        var nic=NetworkInterface.GetAllNetworkInterfaces().FirstOrDefault(n=>Guid.TryParse(n.Id,out var g)&&g==id);
        if(nic?.GetIPProperties().GetIPv4Properties()?.Index is not int index)return null;
        var label=System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(encoded));
        var key=ConnectionOptimizer.ScopeKey($"{guid}|{gateway}|{encoded}","physical");
        var ip=nic.GetIPProperties().UnicastAddresses.FirstOrDefault(x=>x.Address.AddressFamily==System.Net.Sockets.AddressFamily.InterNetwork);
        var subnet=ip==null?"":Convert.ToHexString(ip.Address.GetAddressBytes().Zip(ip.IPv4Mask.GetAddressBytes(),(a,b)=>(byte)(a&b)).ToArray())+"/"+ip.PrefixLength;
        var reliable=System.Text.RegularExpressions.Regex.IsMatch(mac,@"^(?:[0-9A-Fa-f]{2}-){5}[0-9A-Fa-f]{2}$") && mac!="00-00-00-00-00-00" && mac!="FF-FF-FF-FF-FF-FF";
        return new(id,nic.Name,key,index,protect!="0"){
            NetworkLabel=nic.NetworkInterfaceType==NetworkInterfaceType.Wireless80211 ? (label.Length>0?label:"Wi-Fi") :
                (label.Length==0 || label=="Ethernet"?"Ethernet":"Ethernet · "+label),
            ProfileKey=reliable?ConnectionOptimizer.ScopeKey($"{key}|{mac}|{subnet}","pc"):""};

    }
}

internal sealed partial class MainForm
{
    private PhysicalRoute? routeProfile;
    private long checkedRoute;
    private string optimizationMode="normal";
    private int networkChanged=1;
    private void RouteChanged(object? sender,EventArgs args)=>Interlocked.Exchange(ref networkChanged,1);
    private void SelectScope(string mode)
    {
        optimizationMode=mode;
        var key=ConnectionOptimizer.ScopeKey(routeProfile?.Key??"",mode);
        if(ConnectionOptimizer.Network==key){LoadHistory(key);return;}
        ConnectionOptimizer.SetProfileScope(key);
        DesktopConnection.ClearScores();
        tuningDetails.Clear();
        RestoreServerTunings();
        LoadHistory(key);
    }

    private async Task<bool> PrepareTests()
    {
        if(!await PrepareRoute(false,force:runningGroup==null))return false;
        if(routeProfile==null){DirectStatus("Нет физического маршрута IPv4. Проверка остановлена.");return false;}
        if(tunSettings!=null && connection==null)
            tunSettings=tunSettings with { OutboundInterface=routeProfile.Name, OutboundAdapterId=routeProfile.Id };
        return true;
    }

    private async Task<bool> PrepareRoute(bool requireTun=true,bool force=false)
    {
        if(preview)return true;
        if(force || Environment.TickCount64-checkedRoute>30000 || Volatile.Read(ref networkChanged)!=0)
        {
            Interlocked.Exchange(ref networkChanged,0);
            PhysicalRoute? next;
            try { next=await PhysicalRoute.DetectAsync(operation?.Token??default); }
            catch(Exception e) when(e is IOException or TimeoutException or System.ComponentModel.Win32Exception){ next=null; }
            checkedRoute=Environment.TickCount64;
            bool changed=next?.Key!=routeProfile?.Key || next?.ProfileKey!=routeProfile?.ProfileKey;
            if(changed && directSession!=null && !optimizing)await StopDirectAsync();
            routeProfile=next;
            DesktopConnection.TestRoute=next;
            if(changed)
            {
                activePc=null;
                pcMessage="";
                reloadPc?.Invoke();
                SelectScope("normal");
            }
            else SelectScope(optimizationMode);
            if(!optimizing && (changed || pcDeferred))await ResumePcAsync(next);
        }
        if(requireTun && tunSettings!=null)
        {
            if(routeProfile==null){ StatusText="Нет физического маршрута для TUN.";return false; }
            tunSettings=tunSettings with { OutboundInterface=routeProfile.Name, OutboundAdapterId=routeProfile.Id };
        }
        return true;
    }

    private static void SaveOutcome(string scope,string id,TuningOutcome state)
    {
        try { Seeker.Core.PortableRegistry.SetValue(@"HKEY_CURRENT_USER\Software\Seeker","TuneHealth_"+scope+"_"+id,JsonSerializer.Serialize(state)); }
        catch(Exception e) when(e is IOException or UnauthorizedAccessException){}
    }
    private void ResetOutcome(string id)
    {
        var clean=new TuningOutcome(0,DateTimeOffset.MinValue);
        TuningHistory.Restore(id,clean);
        SaveOutcome(ConnectionOptimizer.Network,id,clean);
    }
    private static string HealthHint(string id)
    {
        var state=TuningHistory.Read(id);
        string hint=state.Losses switch {
            >=2=>"Оптимизация устарела. Исходный профиль дважды сработал после отказа настроенного.",
            1=>"Возможно, оптимизация устарела. Исходный профиль сработал после отказа настроенного.",
            _=>"" };
        return !TuningHistory.Paused(id)?hint:hint+$" До {state.RetryAfter.ToLocalTime():HH:mm} используется исходный профиль.";
    }
    private string ProfileKey(string id)=>ConnectionOptimizer.Network+"_"+id;
    private sealed record DirectPreset(int Original,int Best,TrialInfo[] Choices)
    {
        public bool Compatible(int mtu,int[] candidates, TrialInfo[] options,bool drivers)=>
            Choices!=null && Original==mtu && (Best==mtu || candidates.Contains(Best)) &&
            (Best!=mtu || Choices.Length>0) &&
            Choices.All(c=>c!=null && (!c.Restart || drivers) && options.Contains(c)) &&
            Choices.Select(c=>c.Key).Distinct().Count()==Choices.Length;
    }

    internal static void VerifyPresets()
    {
        var entry=new TrialInfo("ReceiveBuffers",true,"64","128");
        var saved=new DirectPreset(1492,1450,[entry]);
        var rows=new List<PcProfile>();
        var before=new PcProfile("A","Ethernet","base",new(1492,1492,[]),true);
        var tuned=before with {Before=false,Preset=saved};
        foreach(var row in new[]{before,before,tuned,tuned,tuned with {Key="B"},tuned with {Preset=saved with {Best=1400}}})
            UpsertPc(rows,row);
        var read=JsonSerializer.Deserialize<List<PcProfile>>(JsonSerializer.Serialize(rows))!;
        if(read.Count!=3 || !read[0].Before || read[1].Preset.Best!=1400 || read[2].Preset.Best!=1450)
            throw new InvalidOperationException("Ошибка сохранения профилей ПК.");
        var snapshot=JsonSerializer.Serialize(new{values=new[]{new{entry.Key,entry.Original}}});
        var original=before with {Baseline=snapshot};
        var later=JsonSerializer.Deserialize<PcProfile>(JsonSerializer.Serialize(original))!;
        var reverse=entry with {Original="128",Candidate="64"};
        if(!ResolvePc(later,1400,[1492],[reverse],out var reset) || !reset.SequenceEqual([0]) ||
           !ResolvePc(tuned with {Baseline=snapshot},1492,[1450],[entry],out var set) || !set.SequenceEqual([0]) ||
           ResolvePc(later,1492,[],[],out _))throw new InvalidOperationException("Ошибка применения профилей ПК.");
        RememberPc(rows,tuned);
        RememberPc(rows,tuned with {Key="B"});
        RememberPc(rows,before);
        var remembered=JsonSerializer.Deserialize<List<PcProfile>>(JsonSerializer.Serialize(rows))!;
        if(remembered.Count(x=>x.Last)!=2 || !remembered.Single(x=>x.Last && x.Key=="A").Before ||
           remembered.Single(x=>x.Last && x.Key=="B").Before)throw new InvalidOperationException("Ошибка выбора последнего профиля.");
        var restored=JsonSerializer.Deserialize<DirectPreset>(JsonSerializer.Serialize(saved))!;
        if(!restored.Compatible(1492,[1450],[entry],true) ||
            restored.Compatible(1500,[1450],[entry],true) ||
            restored.Compatible(1492,[1450],[entry],false) ||
            restored.Compatible(1492,[],[entry],true) ||
            restored.Compatible(1492,[1450],[entry with { Candidate="256" }],true) ||
            restored.Compatible(1492,[1450],[entry with { Original="32" }],true) ||
            restored.Compatible(1492,[1450],[],true))
            throw new InvalidOperationException("Несовместимый профиль ПК.");
    }
}
