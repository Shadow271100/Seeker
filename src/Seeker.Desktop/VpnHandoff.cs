using System.Diagnostics;
using System.Text;

namespace Seeker.Desktop;

internal static class VpnHandoff
{
    // The inspection path never issues disconnect commands.
    private const string Script = """
        $ErrorActionPreference='Stop'
        [Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
        $apply=$env:SEEKER_HANDOFF -eq 'connect'
        $throne=Get-Process -Name Throne -ErrorAction SilentlyContinue | Select-Object -First 1
        if($throne){
            try{
                [Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
                $dir=Join-Path (Split-Path -Parent $throne.Path) 'automation'
                $cli=Join-Path $dir 'thronectl.exe'
                if((Get-FileHash -LiteralPath $cli -Algorithm SHA256).Hash -ne '47301A194897C40A67DA3451D7AA25E61364852A01851127D4CBA28BAD7AC0D9'){if(!$apply){Write-Output 'cli mismatch'};exit 11}
                $env:THRONE_ADDR='127.0.0.1:9095'
                $env:THRONE_KEY=[pscredential]::new('ThroneLocalApi',(Import-Clixml -LiteralPath (Join-Path $dir 'key.xml'))).GetNetworkCredential().Password
                function Invoke-SeekerThrone {
                    $v=& $cli --json --timeout 7s @args
                    if($LASTEXITCODE){throw 'Throne'}
                    if($v){$v|ConvertFrom-Json}
                }
                $s=Invoke-SeekerThrone status
                if(!$s.state){if(!$apply){Write-Output "no state"};exit 11}
                if($apply){
                    if($s.system_proxy -eq $true){$null=Invoke-SeekerThrone proxy off}
                    if($s.state -ne 'idle'){$null=Invoke-SeekerThrone disconnect}
                    for($i=0;$i -lt 12;$i++){
                        $s=Invoke-SeekerThrone status
                        if($s.state -eq 'idle' -and !$s.system_proxy){break}
                        Start-Sleep -Milliseconds 250
                    }
                    if($s.state -ne 'idle' -or $s.system_proxy){exit 11}
                }else{Write-Output ("Throne "+$s.state)}
            }catch{if(!$apply){Write-Output $_.Exception.GetType().Name;Write-Output $_.InvocationInfo.ScriptLineNumber};exit 11}finally{Remove-Item Env:THRONE_KEY -ErrorAction SilentlyContinue}
        }
        try{
            function Get-SeekerActiveVpn {
                if(Get-Command Get-VpnConnection -ErrorAction SilentlyContinue){
                    @(Get-VpnConnection; Get-VpnConnection -AllUserConnection) |
                        Where-Object ConnectionStatus -eq Connected | Select-Object -ExpandProperty Name -Unique
                }
            }
            $vpn=@(Get-SeekerActiveVpn)
            if($apply){
                foreach($name in $vpn){
                    $null=& "$env:SystemRoot\System32\rasdial.exe" $name /disconnect
                    if($LASTEXITCODE){exit 12}
                }
                if($vpn.Count -and @(Get-SeekerActiveVpn).Count){exit 12}
            }else{Write-Output ("Windows "+$vpn.Count)}
        }catch{exit 12}
        try{
            $wg=@(Get-Service -Name 'WireGuardTunnel$*' -ErrorAction SilentlyContinue | Where-Object Status -eq Running)
            if($apply){
                foreach($service in $wg){
                    Stop-Service -InputObject $service -ErrorAction Stop
                    $service.WaitForStatus('Stopped',[timespan]::FromSeconds(6))
                }
            }else{Write-Output ("WireGuard "+$wg.Count)}
        }catch{exit 13}
        function Get-SeekerTunnels {
            $adapters=@(Get-NetAdapter -IncludeHidden | Where-Object { !$_.HardwareInterface -and $_.Status -eq 'Up' })
            $routes=@(Get-NetRoute -PolicyStore ActiveStore | Where-Object { $_.InterfaceIndex -in $adapters.ifIndex })
            foreach($adapter in $adapters){
                $own=@($routes | Where-Object InterfaceIndex -eq $adapter.ifIndex)
                $wide=@($own | Where-Object { $_.DestinationPrefix -notin @('224.0.0.0/4','ff00::/8','127.0.0.0/8') -and $_.DestinationPrefix -match '/[0-8]$' })
                $marker=($adapter.Name+' '+$adapter.InterfaceDescription) -match 'VPN|WireGuard|TAP-Windows|TUN|Tailscale|AnyConnect|Fortinet'
                if($wide.Count -or ($marker -and @($own | Where-Object DestinationPrefix -Match '/(9|1[0-9]|2[0-9]|30)$').Count)){
                    $adapter
                }
            }
        }
        function Get-SeekerProxyOwner {
            $settings=Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction SilentlyContinue
            if(!$settings.ProxyEnable){return}
            foreach($match in [regex]::Matches([string]$settings.ProxyServer,'(?i)(?:^|[=/; ])(?:127\.0\.0\.1|localhost|\[::1\]):(\d+)')){
                $port=[int]$match.Groups[1].Value
                Get-NetTCPConnection -State Listen -LocalPort $port -ErrorAction SilentlyContinue |
                    Where-Object LocalAddress -in @('127.0.0.1','::1','0.0.0.0','::') |
                    ForEach-Object { Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue }
            }
        }
        function Resolve-SeekerService($adapter,$services){
            # Only dedicated VPN services with an identifiable matching product.
            $label=($adapter.Name+' '+$adapter.InterfaceDescription).ToLowerInvariant()
            $matchesFound=@(foreach($svc in $services){
                $product=($svc.Name+' '+$svc.DisplayName).ToLowerInvariant()
                if($product -notmatch 'vpn|wireguard|tailscale|tunnel|openconnect' -or
                   $product -match 'interactive|update|installer|monitor|watchdog|helper|firewall|filter|security|agent|policy|throne'){continue}
                if($svc.ServiceType -ne 'Own Process' -or !$svc.AcceptStop -or !$svc.ProcessId){continue}
                $exe=Get-Process -Id $svc.ProcessId -ErrorAction SilentlyContinue
                if(!$exe -or $exe.ProcessName -match '^(svchost|services|system|Seeker.*)$'){continue}
                $words=@(($svc.DisplayName+' '+$svc.Name).ToLowerInvariant() -split '[^a-z0-9]+' |
                    Where-Object { $_.Length -ge 5 -and $_ -notmatch '^(service|tunnel|adapter|virtual|network|client|windows|server|wireguard|wintun|ethernet|secure|connection|system|servicehost|remote|local|access)$' })
                foreach($word in $words){
                    if($label -match ('(?<![a-z0-9])'+[regex]::Escape($word)+'(?![a-z0-9])') -and
                       ($exe.ProcessName -like "*$word*" -or $exe.Path -like "*\$word\*")){$svc;break}
                }
            })
            if($matchesFound.Count -eq 1){$matchesFound[0]}
        }
        $tunnels=@(Get-SeekerTunnels)
        if($tunnels.Count){
            $services=@(Get-CimInstance Win32_Service -Filter "State='Running'")
            foreach($adapter in $tunnels){
                $service=Resolve-SeekerService $adapter $services
                if(!$apply){Write-Output ("Tunnel "+$adapter.Name+" service "+$service.Name);continue}
                if(!$service){continue}
                $control=Get-Service -Name ([WildcardPattern]::Escape($service.Name)) -ErrorAction SilentlyContinue
                if(!$control -or !$control.CanStop -or $control.Status -ne 'Running'){continue}
                try {
                    Stop-Service -InputObject $control -ErrorAction Stop
                    $control.WaitForStatus('Stopped',[timespan]::FromSeconds(6))
                }catch{Write-Output $service.DisplayName;exit 15}
            }
        }
        if(!$apply){
            foreach($owner in @(Get-SeekerProxyOwner)){Write-Output ("Local proxy "+$owner.ProcessName)}
            exit 0
        }
        for($i=0;$i -lt 4;$i++){
            $pending=@(Get-SeekerTunnels)
            if(!$pending.Count){break}
            Start-Sleep -Milliseconds 400
        }
        if($pending.Count){Write-Output ($pending.Name -join ', ');exit 14}
        $owners=@(Get-SeekerProxyOwner)
        if($owners.Count){Write-Output ($owners.ProcessName -join ', ');exit 16}
        $physical=@(Get-NetAdapter -Physical | Where-Object Status -eq Up)
        if(!@(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -PolicyStore ActiveStore |
            Where-Object { $_.InterfaceIndex -in $physical.ifIndex }).Count){exit 17}
        exit 0
        """;

    internal static Task<int> InspectAsync()=>RunAsync(false,default,null);
    internal static Task<int> DisconnectExternalAsync(CancellationToken token,Action<string> onConflict)=>RunAsync(true,token,onConflict);
    private static async Task<int> RunAsync(bool connect,CancellationToken token,Action<string>? onConflict)
    {
        token.ThrowIfCancellationRequested();
        var psi=new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,@"WindowsPowerShell\v1.0\powershell.exe"))
            {UseShellExecute=false,CreateNoWindow=true,RedirectStandardOutput=true,StandardOutputEncoding=Encoding.UTF8,RedirectStandardError=true};
        psi.Environment["SEEKER_HANDOFF"]=connect?"connect":"inspect";
        psi.Environment["PSModulePath"]=Path.Combine(Environment.SystemDirectory,@"WindowsPowerShell\v1.0\Modules");
        foreach(var arg in new[]{"-NoProfile","-NonInteractive","-EncodedCommand",Convert.ToBase64String(Encoding.Unicode.GetBytes(Script))})
            psi.ArgumentList.Add(arg);
        using var ps=Process.Start(psi)??throw new IOException();
        var output=ps.StandardOutput.ReadToEndAsync(token);
        var errors=ps.StandardError.ReadToEndAsync(token);
        try {await ps.WaitForExitAsync(token).WaitAsync(TimeSpan.FromSeconds(50),token);}
        finally {if(!ps.HasExited)ps.Kill();}
        await errors;
        string detail=(await output).Trim();
        if(!connect)Console.WriteLine(detail);
        else if(ps.ExitCode is 14 or 15 or 16 && detail.Length>0)onConflict?.Invoke(detail);
        return ps.ExitCode;
    }
}

internal sealed partial class MainForm
{
    private async Task<bool> BeforeVpnAsync()
    {
        if(preview)return true;
        if(routingSettings==null || !catalog.Servers.Any(s=>catalog.GetPreferences(s.Id).Enabled))return false;
        if(backgroundRetry)
        {
            if(tunSettings!=null && !Seeker.Core.SystemTunSession.IsAdministrator())return false;
            if(!await PrepareRoute(force:true) || routeProfile is not { ProtectConnection:false } route ||
                (new WindowsProxyStore().Read().Flags & 6u)!=0)return false;
            return await route.HasDirectInternetAsync(operation?.Token??default);
        }
        if(tunSettings!=null && !Seeker.Core.SystemTunSession.IsAdministrator())return ConfirmTun();
        return await PrepareExclusiveAsync(false);
    }

    private async Task<bool> PrepareExclusiveAsync(bool optimization)
    {
        if(preview)return false;
        if(!await PrepareRoute(false,true) || routeProfile==null)
        {
            DirectStatus("Нет физического маршрута IPv4. Сторонние VPN оставлены без изменений.");
            return false;
        }
        StatusText="Проверка прямого подключения…";
        string conflict="";
        int result=await VpnHandoff.DisconnectExternalAsync(operation?.Token??default,name=>conflict=name);
        if(result==0)
        {
            if(!await PrepareRoute(force:true) || routeProfile==null)result=17;
            else if(optimization && routeProfile.ProtectConnection)result=19;
            else if((new WindowsProxyStore().Read().Flags & 6u)!=0)result=16;
            else if(!await routeProfile.HasDirectInternetAsync(operation?.Token??default))result=18;
            else return true;
        }
        string reason=result switch
        {
            11=>"Не удалось отключить Throne через локальный API.",
            12=>"Не удалось проверить или отключить VPN Windows.",
            13=>"Не удалось остановить туннель WireGuard. Проверьте права.",
            14=>"Остался активный маршрут другого VPN.",
            15=>"Служба VPN не остановилась.",
            16=>"Остался активный системный прокси.",
            17=>"После отключения VPN нет прямого маршрута IPv4.",
            18=>"Нет ответа по HTTPS через физическую сеть. Проверьте подключение и блокировку трафика в другом VPN.",
            19=>"Внешний VPN или прокси остался активным. Полный подбор недоступен.",
            _=>"Не удалось проверить VPN-подключения."
        };
        StatusText=reason+(conflict.Length>0?" "+conflict+".":"")+
            (optimization?" Оптимизация остановлена.":" Подключение Seeker остановлено.");
        MessageBox.Show(this,StatusText,"Seeker",MessageBoxButtons.OK,MessageBoxIcon.Error);
        return false;
    }
}
