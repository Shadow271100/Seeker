using Seeker.Core;

namespace Seeker.Desktop;

internal sealed partial class MainForm
{
    private async Task<(TunChoice? Choice,string Note)> CompareTunAsync(ImportedServer dial,EngineDefinition definition,
        string network,CancellationToken token)
    {
        if (tunSettings is not {} settings) return (null,"");
        var candidates=TunChoice.Candidates(settings,definition.Kind).ToArray();
        if (candidates.Length==0) return (null," · TUN вручную");
        if (settings.OnlyApps || routingSettings==null || routingSettings.UsesRules || routingSettings.Policy?.Active==true ||
            settings.DirectApplications.Any(a=>Path.GetFileNameWithoutExtension(a).Equals("Seeker.Desktop",StringComparison.OrdinalIgnoreCase)))
            return (null,"\nTUN проверен без переключения маршрутов. Подбор MTU доступен в полном режиме.");
        if (!SystemTunSession.IsAdministrator()) return (null,"\nДля подбора MTU TUN запустите Seeker от администратора.");
        if((await PhysicalRoute.DetectAsync(token)) is not {ProtectConnection:false} current || current.Id!=settings.OutboundAdapterId)
            return (null,"\nВнешнее подключение сохранено. Переключение системного TUN пропущено.");
        if (directSession!=null || (new WindowsProxyStore().Read().Flags & 6u)!=0 ||
            await MtuSession.PhysicalAsync(token) is not {} physical || Guid.Parse(physical.Id)!=settings.OutboundAdapterId)
            return (null,"\nTUN не переключался. Нужен прямой маршрут без прокси и активной оптимизации ПК.");
        var (helper,hashes)=RecoveryFiles();
        var apps=settings.DirectApplications.Concat(Definitions().Values.Select(d=>Path.GetFullPath(d.Executable)))
            .Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        var initial=settings with { DirectApplications=apps,Policy=routingSettings.Policy };
        TunChoice? winner=null;
        double gain=0;
        foreach (var choice in candidates)
        {
            var result=await ConnectionOptimizer.CompareAsync([SpeedSite.Moscow,SpeedSite.Cloudflare],async (site,i)=>{
                if (ConnectionOptimizer.Network!=network) throw new OperationCanceledException();
                if((await PhysicalRoute.DetectAsync(token)) is not {ProtectConnection:false} active || active.Id!=settings.OutboundAdapterId)
                    return null;
                var trial=i is 1 or 2 ? choice.Apply(initial,definition.Kind) : initial;
                StatusText=$"TUN · MTU {trial.Mtu} · {i+1}/4";
                await using var tunnel=await SystemTunSession.StartAsync(true,trial,definition,dial,null,helper,hashes,token);
                var source=tunnel.MeasurementAddress() ?? throw new IOException("TUN unavailable");
                var measurement=await ConnectionOptimizer.MeasureAsync(false,token,site:site,
                    target:site==SpeedSite.Moscow ? DirectBaselineProbe.MoscowTarget : NetworkMeasurements.DefaultPing,source:source);
                if (tunnel.Completion.IsCompleted || !tunnel.ProxyHealthy || tunnel.MeasurementAddress()?.Equals(source)!=true)
                    throw new IOException("TUN disconnected");
                return measurement;
            },token);
            if (result?.Tuned!=true) continue;
            var runs=result.Runs;
            static double Value(DirectTrial x)=>Math.Sqrt(x.Download*x.Upload/(x.Ping*(x.Loaded??x.Ping)));
            var ratio=(Value(runs[1])+Value(runs[2]))/(Value(runs[0])+Value(runs[3]));
            if (ratio>gain) { gain=ratio; winner=choice; }
        }
        return (winner,winner==null ? "\nTUN · прирост не подтверждён." :
            "\nTUN · MTU "+winner.Mtu);
    }
}