using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using Seeker.Core;

namespace Seeker.Desktop;

internal sealed partial class MainForm
{
    private readonly HashSet<string> manualOverrides = new();
    private readonly Dictionary<string,string> tuningDetails = new();
    private string? optimizingId;

    private void RestoreServerTunings()
    {
        if(preview || ConnectionOptimizer.Network.Length==0)return;
        var legacy=optimizationMode=="normal"?ConnectionOptimizer.LegacyNetwork:"";
        foreach (var server in catalog.Servers)
        {
            var json = ReadPreference("ServerTune_"+ProfileKey(server.Id));
            if(json==null && legacy.Length>0 && ReadPreference("ServerTune_"+server.Id) is {} old)
            {
                try
                {
                    if(JsonSerializer.Deserialize<ServerTuning>(old) is {} previous && previous.Network==legacy)
                    {
                        json=JsonSerializer.Serialize(previous with { Network=ConnectionOptimizer.Network });
                        WritePreference("ServerTune_"+ProfileKey(server.Id),json);
                        WritePreference("ServerTuneReport_"+ProfileKey(server.Id),ReadPreference("ServerTuneReport_"+server.Id)??"");
                    }
                }
                catch(JsonException){}
            }
            if (string.IsNullOrEmpty(json)) continue;
            try
            {
                if (JsonSerializer.Deserialize<ServerTuning>(json) is { } p && p.Network==ConnectionOptimizer.Network && server.CompatibleEngines.Contains(p.Engine))
                {
                    ServerTuning.Set(server.Id,p);
                    if(ReadPreference("TuneHealth_"+ProfileKey(server.Id)) is {} history && JsonSerializer.Deserialize<TuningOutcome>(history) is {} state)
                        TuningHistory.Restore(server.Id,state);
                    if (ReadPreference("ServerTuneReport_"+ProfileKey(server.Id)) is {Length:>0} report)
                        tuningDetails[server.Id]=report;
                }
            }
            catch (JsonException) { }
        }
    }

    private EngineKind[] OptimizationOrder(IReadOnlyDictionary<EngineKind,EngineDefinition> definitions) =>
        engineSettings.Automatic.Where(definitions.ContainsKey)
            .Where(k => tunSettings != null || routingSettings?.Policy?.Geo != true || k==EngineKind.Xray)
            .Order().ToArray();

    private IReadOnlyDictionary<EngineKind,EngineDefinition> ProfileDefinitions()
    {
        var all=Definitions();
        return OptimizationOrder(all).ToDictionary(k=>k,k=>all[k]);
    }

    private EngineKind ManualEngineFor(string? id)
    {
        var server=catalog.Servers.FirstOrDefault(s=>s.Id==id);
        return server==null ? EngineKind.Xray : DesktopConnection.Resolve(server,ProfileDefinitions()).Kind;
    }


    private void ForgetServerTuning(string id,bool refresh=true)
    {
        if (busy || connection != null) return;
        ServerTuning.Set(id,null);
        ResetOutcome(id);
        manualOverrides.Remove(id);
        tuningDetails.Remove(id);
        WritePreference("ServerTune_"+ProfileKey(id),"");
        WritePreference("ServerTuneReport_"+ProfileKey(id),"");
        DesktopConnection.ClearScores();
        rowTests.Remove(id);
        if (refresh) Render();
    }

    private async Task<string> DiagnoseAsync(ImportedServer server, IPAddress[] addresses, CancellationToken token)
    {
        if (addresses.Length==0) return "Не удалось получить адрес узла через DNS.";
        var config = server.CreateXrayOutbound();
        if ((string?)config["streamSettings"]?["network"] is not (null or "tcp" or "raw" or "ws" or "grpc") ||
            (int?)config["settings"]?["port"] is not int port) return "Нет подтверждённого ответа через профиль.";
        string? failure=null;
        foreach (var address in addresses.Take(3))
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(TimeSpan.FromSeconds(3));
            try
            {
                if(routeProfile==null || address.AddressFamily!=AddressFamily.InterNetwork)continue;
                using var socket = new TcpClient(address.AddressFamily);
                DirectBaselineProbe.BindPhysical(socket.Client,routeProfile.Index);
                await socket.ConnectAsync(address,port,timeout.Token);
                if ((string?)config["streamSettings"]?["security"]!="tls")
                    return "TCP доступен. Обмен данными через профиль не подтверждён.";
                var name=(string?)config["streamSettings"]?["tlsSettings"]?["serverName"];
                if (string.IsNullOrWhiteSpace(name)) name=(string?)config["settings"]?["address"];
                using var tls=new System.Net.Security.SslStream(socket.GetStream());
                failure="TCP доступен, стандартный TLS не подтверждён.";
                await tls.AuthenticateAsClientAsync(new System.Net.Security.SslClientAuthenticationOptions{TargetHost=name},timeout.Token);
                return "TCP и стандартный TLS работают. HTTPS через профиль не подтверждён.";
            }
            catch (Exception ex) when (ex is SocketException or IOException or System.Security.Authentication.AuthenticationException || ex is OperationCanceledException && !token.IsCancellationRequested) { }
        }
        return failure ?? "Не удалось установить TCP-соединение с адресами сервера.";
    }

    private sealed record Trial(EngineDefinition Build,ImportedServer Dial,IPAddress? Address=null,bool Fast=false,bool Mux=false)
    {
        public string Name => $"{EngineSettings.Name(Build.Kind)} {EngineVersions.Version(Build)}";
    }
    private sealed record TrialResult(Trial Trial,ScanReport Report,ServerMeasurement Sample,double Score)
    {
        public EngineKind Kind=>Trial.Build.Kind;
        public ImportedServer Dial=>Trial.Dial;
        public IPAddress? Address=>Trial.Address;
        public bool Fast=>Trial.Fast;
        public bool Mux=>Trial.Mux;
    }

    private async Task OptimizeServerAsync(string id)
    {
        if (connection!=null || automaticTesting || preview || catalog.Servers.FirstOrDefault(x=>x.Id==id) is not { } server) return;
        var token = operation!.Token;
        var definitions = Definitions();
        var order = OptimizationOrder(definitions).Prepend(engineSettings.Manual).Distinct()
            .Where(k=>definitions.ContainsKey(k) && server.CompatibleEngines.Contains(k) &&
                (tunSettings!=null || routingSettings?.Policy?.Geo!=true || k==EngineKind.Xray)).ToArray();
        if (order.Length==0)
        { MessageBox.Show(this,"Нет активной сети или совместимого разрешённого движка.","Seeker"); return; }
        if(runningGroup==null && !await PrepareExclusiveAsync(true))return;
        var network=ConnectionOptimizer.Network;
        if(network.Length==0 || routeProfile is not {ProtectConnection:false})return;
        optimizingId = id;
        testRunning = true;

        UpdateControls();
        var summary = "Подбор отменён. Профиль не изменён.";
        try
        {
            var buildsTask= Task.Run(()=>order.SelectMany(k=>EngineVersions.Options(definitions[k])).ToArray(),token);
            var addresses = await ServerTuning.AddressesAsync(server,token);
            var variants = new List<(ImportedServer Dial,IPAddress? Address)> { (server.OriginalEndpoint(),null) };
            if (!IPAddress.TryParse((string?)server.CreateXrayOutbound()["settings"]?["address"],out _))
                foreach (var ip in addresses.GroupBy(x=>x.AddressFamily).SelectMany(g=>g.Take(2)))
                    variants.Add((server.AtAddress(ip),ip));

            var baseline = DesktopConnection.Baseline;
            var priorities = new Dictionary<string,int> { [id]=0 }; // Priority cannot turn a failed trial into a success.
            var policy = new ServerSelectionPolicy { Adaptive=true, SoftQuality=true };
            var progress = new Progress<ScanProgress>(p=> { if (optimizingId==id && operation?.Token==token) manualRingProgress.Report(p); });
            var updates = new Progress<ScanUpdate>(u=>
            {
                if (optimizingId!=id || operation?.Token!=token) return;
                if (u.Baseline!=null) ShowBaseline(u.Baseline);
                if (u.Measurement?.LiveSpeed is {} transfer) manualRingProgress.Transfer(transfer);
            });
            var results = new List<TrialResult>();
            var failures = new List<string>();
            int count = 0;
            var builds=await buildsTask;
            var trials = new List<Trial>();
            foreach (var v in variants)
                foreach (var build in builds.Where(d=>v.Dial.CompatibleEngines.Contains(d.Kind)))
                    trials.Add(new(build,v.Dial,v.Address));
            foreach (var build in builds.Where(d=>d.Kind==EngineKind.Xray))
            {
                if (server.CanTryFastOpen) trials.Add(new(build,server.WithFastOpen(),Fast:true));
                if (server.CanTryMux) trials.Add(new(build,server.WithMux(),Mux:true));
            }
            int passes=trials.Count+(server.CanTryMss ? MssBridge.Sizes.Count : 0)+4;
            StartScanAnimation(manualRingProgress,passes);
            await using var routing=routingSettings?.CreateConnection(tunSettings?.DnsAddress);
            var apps=tunSettings==null ? [] : tunSettings.DirectApplications
                .Concat(builds.Select(d=>Path.GetFullPath(d.Executable))).Append(Environment.ProcessPath!)
                .Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
            async Task Check(Trial variant)
            {
                var d=variant.Build;
                var kind=d.Kind;
                token.ThrowIfCancellationRequested();
                StatusText = $"{server.Name} · {variant.Name} · {++count}/{passes}" +
                    (variant.Dial.Mss>0 ? $" · MSS {variant.Dial.Mss}" : "");
                if (network!=ConnectionOptimizer.Network) throw new OperationCanceledException();
                var scanner = DesktopConnection.CreateScanner(d.Executable,d.Sha256,Path.GetDirectoryName(d.Executable)!,
                    engine:kind,physicalInterface:tunSettings?.OutboundInterface,shared:baseline,passes:passes);
                try
                {
                    if (tunSettings!=null)
                    {
                        var outbound=await SystemTunBootstrap.PrepareTunOutboundAsync(variant.Dial.CreateXrayOutbound(),token);
                        var cfg=NativeTun.Build(kind,tunSettings with { DirectApplications=apps,DirectHosts=routing?.DirectHosts,Policy=routingSettings?.Policy },
                            Guid.NewGuid(),outbound,19080,routing?.ProxyHosts,NativeTun.GeoDirectory(d.Executable));
                        if (!await XrayTunCandidate.ValidateAsync(d.Executable,d.Sha256,cfg,token,kind))
                        { failures.Add(variant.Name+" отклонил конфигурацию TUN"); return; }
                    }
                    var report = await Task.Run(()=>scanner.ScanDetailedAsync([variant.Dial],null,progress,token,updates,priorities),token);
                    var sample = report.Measurements.FirstOrDefault();
                    if (sample==null) { failures.Add(variant.Name+" — нет результата"); return; }
                    var decision = policy.Select(report.Measurements,null,DateTimeOffset.UtcNow,null,priorities:priorities,baseline:report.Baseline);
                    double score = sample.Complete && sample.SpeedMeasured && decision.ServerId==id && decision.Scores.TryGetValue(id,out var value) ? value : -1;
                    results.Add(new(variant,report,sample,score));
                    if (sample.RejectionReason!=null) failures.Add(sample.RejectionReason);
                }
                catch (Exception ex) when (ex is IOException or ArgumentException or TimeoutException or HttpRequestException or SocketException or FormatException ||
                    ex is OperationCanceledException && !token.IsCancellationRequested)
                { failures.Add(variant.Name+" — проверка не завершена"); }
            }

            foreach (var variant in trials)
            {
                if (network!=ConnectionOptimizer.Network) { summary="Сеть изменилась. Подбор прерван."; return; }
                await Check(variant);
            }
            TrialResult? Choose()=>results.OrderByDescending(r=>r.Score>=0).ThenByDescending(r=>r.Sample.Reachable)
                .ThenByDescending(r=>r.Sample.FailedSites==CheckSites.None).ThenByDescending(r=>r.Score)
                .ThenBy(r=>r.Sample.LatencyMs).FirstOrDefault();
            var best=Choose();
            var mssBase=results.Where(r=>r.Dial.CanTryMss).OrderByDescending(r=>r.Score)
                .ThenByDescending(r=>r.Sample.Reachable).FirstOrDefault()?.Trial ?? trials.FirstOrDefault(t=>t.Dial.CanTryMss);
            if (mssBase!=null)
            {
                foreach (var size in MssBridge.Sizes)
                    await Check(mssBase with { Dial=mssBase.Dial.WithMss(size) });
                best=Choose();
            }
            var mssReport=string.Join("\n",results.Where(r=>r.Dial.Mss>0).Select(r=>
                $"MSS {r.Dial.Mss} · "+(r.Score>=0 ? $"{r.Score:0} б., {r.Sample.LatencyMs:0} мс" : "не прошёл")));
            var comparison=string.Join("\n",builds.Select(d=>
            {
                var result=results.FirstOrDefault(r=>r.Trial.Build==d && r.Dial==variants[0].Dial);
                return $"{EngineSettings.Name(d.Kind)} {EngineVersions.Version(d)} · "+
                    (result is {Score:>=0} ? $"{result.Score:0} б., {result.Sample.LatencyMs:0} мс" : "не прошёл");
            }));
            token.ThrowIfCancellationRequested();
            if (best==null || best.Score<0)
            {
                summary = results.Any(r=>r.Sample.Reachable)
                    ? "Сервер ответил, но не прошёл проверку качества." : await DiagnoseAsync(server,addresses,token);
                summary += "\n"+string.Join("\n",failures.Distinct().Take(3))+"\nПредыдущие настройки сохранены.";
            }
            else
            {
                int before=results.Count;
                await Check(best.Trial);
                if (results.Count==before || results[^1].Score<0 ||
                    best.Sample.UdpReachable==true && results[^1].Sample.UdpReachable!=true ||
                    results[0].Score>=0 && (results[^1].Score<results[0].Score*.95 ||
                        results[0].Sample.UdpReachable==true && results[^1].Sample.UdpReachable!=true))
                { summary="Повторный тест не подтвердил выбор. Предыдущие настройки сохранены."; tuningDetails[id]=summary+"\n"+comparison+"\n"+mssReport; return; }
                best=results[^1];
                if (best.Dial.Mss>0 && mssBase!=null)
                {
                    var firstControl=results.FirstOrDefault(r=>r.Trial==mssBase);
                    int n=results.Count;
                    await Check(mssBase);
                    if (results.Count==n || results[^1].Score>=0 && (results[^1].Score+1>=best.Score ||
                        results[^1].Sample.UdpReachable==true && best.Sample.UdpReachable!=true))
                    {
                        if (results.Count==n || firstControl is not {Score:>=0})
                        { summary="Преимущество MSS не подтверждено. Профиль сохранён без изменений."; return; }
                        best=results[^1];
                    }
                }
                // A previous release must still beat the primary on the same endpoint
                // and transport after warming up, including the selected MSS limit.
                var primary=definitions[best.Kind];
                if (best.Trial.Build!=primary)
                {
                    int n=results.Count;
                    await Check(best.Trial with { Build=primary });
                    if (results.Count>n && results[^1].Score>=0)
                    {
                        var control=results[^1];
                        bool preferPrimary=control.Score+1>=best.Score ||
                            control.Sample.UdpReachable==true && best.Sample.UdpReachable!=true;
                        if (preferPrimary)
                        {
                            if (best.Dial.Mss>0 && mssBase!=null)
                            {
                                n=results.Count;
                                await Check(mssBase with { Build=primary });
                                if (results.Count==n)
                                {
                                    summary="Не получен контрольный результат основной версии. Настройки не изменены.";
                                    tuningDetails[id]=summary+"\n"+comparison+"\n"+mssReport;
                                    return;
                                }
                                if (results[^1].Score>=0 && results[^1].Score+1>=control.Score) control=results[^1];
                            }
                            best=control;
                        }
                    }
                }
                var (tunChoice,tunNote)=await CompareTunAsync(best.Dial,best.Trial.Build,network,token);
                bool? relay = tunSettings==null ? await CompareRelayAsync(best.Dial,best.Trial.Build,best.Sample,token) : null;
                token.ThrowIfCancellationRequested();
                if (network!=ConnectionOptimizer.Network) { summary="Сеть изменилась. Подбор прерван."; return; }
                if((await PhysicalRoute.DetectAsync(token)) is not {ProtectConnection:false} verified || verified.Key!=routeProfile.Key)
                { summary="Сменилось подключение. Профиль не изменён.";return; }
                var address = best.Address==null ? null : ServerTuning.Fingerprint(best.Address);
                var prior = ServerTuning.Stored(id);
                var tuning = new ServerTuning(network,best.Kind,address,relay ??
                    (prior?.Engine==best.Kind && prior.AddressHash==address && prior.Relay),best.Fast,best.Mux,tunChoice,best.Trial.Build.Sha256,best.Dial.Mss);
                WritePreference("ServerTune_"+ProfileKey(id),JsonSerializer.Serialize(tuning));
                ServerTuning.Set(id,tuning);
                ResetOutcome(id);
                manualOverrides.Remove(id);
                var initial = results.FirstOrDefault(r=>r.Trial==trials[0])?.Sample;
                string Describe(ServerMeasurement m) => !m.Reachable ? "нет ответа" :
                    m.SpeedMeasured ? $"{m.LatencyMs:0} мс, ↓{m.DownloadMbps:0.#} ↑{m.UploadMbps:0.#} Мбит/с" :
                    m.RejectionReason ?? "неполный тест";
                string State(bool b)=>b?"вкл":"выкл";
                string Mss(int m)=>m>0?m.ToString():"системный";
                string Endpoint(string? hash)=>hash==null?"из профиля":addresses.FirstOrDefault(a=>ServerTuning.Fingerprint(a)==hash)?.ToString()??"предыдущий адрес";
                var oldBuild=builds.FirstOrDefault(b=>b.Sha256==prior?.BuildHash) ?? trials[0].Build;
                var changes=new List<string>();
                void Diff(string label,string from,string to){ if(from!=to) changes.Add($"{label} — {from} → {to}"); }
                Diff("Движок",EngineSettings.Name(prior?.Engine??oldBuild.Kind),EngineSettings.Name(best.Kind));
                Diff("Версия",EngineVersions.Version(oldBuild),EngineVersions.Version(best.Trial.Build));
                Diff("Адрес",Endpoint(prior?.AddressHash),Endpoint(address));
                Diff("MSS",Mss(prior?.Mss??0),Mss(tuning.Mss));
                Diff("Mux",State(prior?.Mux==true),State(tuning.Mux));
                Diff("Fast Open",State(prior?.FastOpen==true),State(tuning.FastOpen));
                Diff("TCP_NODELAY",State(prior?.Relay==true),State(tuning.Relay));
                Diff("TUN",prior?.Tun?.ToString()??"стандарт",tuning.Tun?.ToString()??"стандарт");
                summary = (changes.Count==0?"Параметры не изменились":string.Join("\n",changes))+"\n"+$"{best.Trial.Name} · {best.Address?.AddressFamily.ToString() ?? "адрес из профиля"}" +
                    (best.Dial.Mss>0 ? $" · MSS ≤ {best.Dial.Mss}" : "") + (best.Mux ? " · Mux ×4" : "") + (best.Fast ? " · TCP Fast Open" : "") +
                    (tuning.Relay ? " · TCP_NODELAY" : "") +
                    (initial==null ? "" : "\nИсходный вариант — "+Describe(initial)) + "\nВыбранный вариант — "+Describe(best.Sample)+tunNote;
            }
            token.ThrowIfCancellationRequested();
            DesktopConnection.ClearScores();
            summary+="\nВерсии на исходном профиле\n"+comparison;
            if (mssReport.Length>0) summary+="\n"+mssBase!.Name+" · MSS\n"+mssReport;
            if (best is { Score:>=0 }) WritePreference("ServerTuneReport_"+ProfileKey(id),summary);
            if (best?.Report!=null)
            {
                rowTests[id] = new RowResult { Full=best.Report,FullAt=DateTimeOffset.UtcNow };
                ShowBaseline(best.Report.Baseline);
            }
            tuningDetails[id]=summary;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        { summary="Подбор не завершён. "+ex.GetType().Name; }
        finally
        {
            EndSteps();
            testRunning = false;
            optimizingId = null;
            powerButton.ClearProgress();
            StatusText=summary;
            if (Visible && !token.IsCancellationRequested) tips.Show(summary,profiles,8,8,10000);
        }
    }
}
