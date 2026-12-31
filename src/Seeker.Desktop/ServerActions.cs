using Seeker.Core;

namespace Seeker.Desktop;

internal sealed partial class MainForm
{
    private enum RowTest { Full, Speed }
    private readonly Dictionary<string, RowResult> rowTests = new();
    // Prevent an older batch result from resurfacing after a row result expires.
    private readonly HashSet<string> rowOverrides = new();
    private void CommitRow(string id, RowResult result)
    {
        result.At=DateTimeOffset.UtcNow;
        rowOverrides.Add(id);
        rowTests[id]=result;
        runningSteps.Remove(id);
        liveLatencies.Remove(id);
        liveMeasurements.Remove(id);
        replacing.Remove(id);
        Render();
    }

    private static bool Available(LatencySample ping) =>
        ping.Reliable && ping.Successes > 0 && ping.MedianMs is >= 0 and < double.PositiveInfinity;

    private sealed class RowResult
    {
        internal DateTimeOffset At=DateTimeOffset.UtcNow;
        internal LatencySample? Ping;
        internal ServerMeasurement? Speed;
        internal ScanReport? Full;
        internal DateTimeOffset FullAt;
    }

    private void ApplyRowResult(ServerRow item, ImportedServer server, ServerPreferences pref, string? active, RowResult result)
    {
        if (result.Ping is { } checkedPing && !Available(checkedPing))
        {
            item.Details = TestCells(checkedPing,null,ProbeStep.None);
            item.Ping = item.Download = item.Upload = item.Score = null;
            item.ScoreText = "—";
            item.ForeColor = DashboardTheme.Priority(DashboardPresentation.State(pref.Enabled,server.Id==active,true,true));
            item.ToolTipText = "Сервер недоступен"+TestHint(checkedPing,null,ProbeStep.None);
            return;
        }
        if (result.Full is { } report)
        {
            var measurement = report.Measurements.FirstOrDefault(m => m.ServerId == item.Id);
            var decision = new ServerSelectionPolicy { Adaptive=true, SoftQuality = true }.Select(report.Measurements,
                null, result.FullAt, null, priorities: new Dictionary<string, int> { [item.Id] = pref.Priority },
                baseline: report.Baseline);
            FillDashboardItem(item, server, pref, report.Latencies.GetValueOrDefault(item.Id), measurement,
                decision.Scores.TryGetValue(item.Id, out double score) ? score : null, active, result.FullAt);
        }
        if(result.Ping is {} ping)
        {
            var state=DashboardPresentation.State(pref.Enabled,server.Id==active,true,
                result.Speed?.RejectionReason!=null && pref.Priority<ServerPriority.QualityExemption);
            item.ForeColor=DashboardTheme.Priority(state);
            item.Score=null;
            item.ScoreText="—";
            item.Ping=ping.MedianMs;
            item.Download=result.Speed?.DownloadMbps;
            item.Upload=result.Speed?.UploadMbps;
            item.Details=TestCells(ping,result.Speed,ProbeStep.None);
            item.ToolTipText=(result.Speed?.RejectionReason??result.Speed?.SpeedIssue??"Пинг + скорость")+TestHint(ping,result.Speed,ProbeStep.None);
        }
    }

    private void ClearSelectedTests(string[] ids)
    {
        var selected=ids.ToHashSet(StringComparer.Ordinal);
        ScanReport Filter(ScanReport report)=>report with {
            Measurements=report.Measurements.Where(m=>!selected.Contains(m.ServerId)).ToArray(),
            Latencies=report.Latencies.Where(p=>!selected.Contains(p.Key)).ToDictionary(),
            EngineReports=report.EngineReports?.ToDictionary(p=>p.Key,p=>Filter(p.Value))
        };
        ServerScanner.ForgetResults(ids);
        if(testReport!=null)testReport=Filter(testReport);
        resultReports=resultReports.ToDictionary(p=>p.Key,p=>Filter(p.Value));
        foreach(var id in ids)history.Remove(id);
        if(!preview && historyScope is {Length:>0})
            WritePreference("LastTest-"+historyScope,System.Text.Json.JsonSerializer.Serialize(history));
        ResetRows(ids);
        rowOverrides.ExceptWith(ids);
        replacing.ExceptWith(ids);
    }

    private ContextMenuStrip CreateServerMenu(string id)
    {
        var menu = new ContextMenuStrip { ShowImageMargin = false, BackColor = DashboardTheme.Surface,
            ForeColor = DashboardTheme.Text, RenderMode = ToolStripRenderMode.System };
        StyleMenu(menu);
        menu.Items.Add(connection?.CurrentServerId==id ? "Подключён" : connection!=null ? "Переключиться на сервер" : "Подключиться", null, (_, _) => Run(() => SelectDashboardServerAsync(id))).Enabled = !busy && catalog.GetPreferences(id).Enabled && connection?.CurrentServerId!=id;
        menu.Items.Add("Приоритет", null, (_, _) => BeginInvoke(new Action(() => ShowPriorityStrip(id))));
        var tests = new ToolStripMenuItem("Тест") { Enabled = !busy && !automaticTesting };
        StyleMenu(tests.DropDown);
        foreach (var (label, kind) in new[] { ("Полный", RowTest.Full), ("Пинг + скорость", RowTest.Speed) })
            tests.DropDownItems.Add(label, null, (_, _) => Run(() => TestRowAsync(id, kind)));
        tests.DropDownItems.Add("Очистить результаты",null,(_,_)=>ClearSelectedTests([id]));
        tests.DropDownItems.Add("Полный даже при пинге > 200 мс",null,(_,_)=>Run(()=>TestBatchAsync([id],true)));
        tests.DropDown.BackColor = DashboardTheme.Surface;
        tests.DropDown.ForeColor = DashboardTheme.Text;
        menu.Items.Add(tests);
        var optimize = new ToolStripMenuItem(optimizingId==id ? "Отменить оптимизацию" : "Оптимизировать сервер")
        {
            Enabled = optimizingId==id || (!busy && connection == null && !automaticTesting),
            ToolTipText = connection!=null ? "Сначала отключите Seeker" : "Проверка может передать несколько ГБ данных"
        };
        optimize.Click += (_, _) =>
        {
            if (optimizingId==id) operation?.Cancel();
            else Run(() => OptimizeServerAsync(id));
        };
        menu.Items.Add(optimize);
        if(HealthHint(id) is {Length:>0} hint)
            menu.Items.Add("Состояние оптимизации",null,(_,_)=>MessageBox.Show(this,hint,"Seeker"));
        if (tuningDetails.TryGetValue(id,out var report))
            menu.Items.Add("Результаты оптимизации",null,(_,_)=>MessageBox.Show(this,report,"Seeker · Оптимизация сервера",
                MessageBoxButtons.OK,MessageBoxIcon.Information));
        if (ServerTuning.Stored(id) != null)
            menu.Items.Add("Сбросить оптимизацию", null, (_, _) => ForgetServerTuning(id)).Enabled = !busy && connection == null;
        if(!DeepRejections.Allowed(ConnectionOptimizer.Network,id,catalog.GetPreferences(id).Priority))
            menu.Items.Add("Снять глубокую отбраковку",null,(_,_)=>{
                DeepRejections.Shared.Reset(ConnectionOptimizer.Network,id);
                DesktopConnection.ClearScores();
                ServerScanner.ForgetResults([id]);
                Render();
            }).Enabled=!busy && !automaticTesting;
        menu.Items.Add("Удалить", null, (_, _) => Run(() => { RemoveProfile(id); return Task.CompletedTask; }));
        menu.Items[1].Enabled = menu.Items[menu.Items.Count-1].Enabled = !busy;
        return menu;
    }

    private string? runningGroup;
    private string GroupTitle(string key,string fallback) =>
        !preview && ReadPreference("GroupName_"+key) is {Length:>0} title ? title : fallback;

    private ContextMenuStrip GroupMenu(string key)
    {
        var menu=new ContextMenuStrip { ShowImageMargin=false,BackColor=DashboardTheme.Surface,ForeColor=DashboardTheme.Text };
        StyleMenu(menu);
        var ids=catalog.Groups().First(g=>g.Key==key).Ids;
        bool ready=!busy && !automaticTesting;
        bool enable=ids.All(id=>!catalog.GetPreferences(id).Enabled);
        menu.Items.Add(enable?"Включить группу":"Отключить группу",null,(_,_)=>{
            foreach(var id in ids) catalog.SetPreferences(id,catalog.GetPreferences(id) with { Enabled=enable });
            DesktopConnection.ClearScores();
            connection?.UpdateCatalog(catalog);
            Changed(); Render();
        }).Enabled=ready;
        var tests=new ToolStripMenuItem("Тест"){Enabled=ready};
        StyleMenu(tests.DropDown);
        foreach (var (label,kind) in new[]{("Полный",RowTest.Full),("Пинг + скорость",RowTest.Speed)})
            tests.DropDownItems.Add(label,null,(_,_)=>Run(()=>GroupRun(key,ids,kind)));
        tests.DropDownItems.Add("Очистить результаты",null,(_,_)=>ClearSelectedTests(ids));
        menu.Items.Add(tests);
        if (runningGroup==key)
            menu.Items.Add("Отменить",null,(_,_)=>operation?.Cancel());
        else menu.Items.Add("Оптимизировать группу",null,(_,_)=>Run(()=>GroupRun(key,ids,null))).Enabled=ready && connection==null;
        if (ids.Any(id=>ServerTuning.Stored(id)!=null))
            menu.Items.Add("Сбросить оптимизацию",null,(_,_)=>{
                foreach (var id in ids) ForgetServerTuning(id,false);
                Render();
            }).Enabled=ready && connection==null;
        menu.Items.Add("Переименовать группу",null,(_,_)=>{
            var original=catalog.Groups().First(g=>g.Key==key).Name;
            using var dialog=new TextPrompt("Переименовать группу","Название группы. Пустое поле вернёт исходное название.",false,GroupTitle(key,original));
            if(dialog.ShowDialog(this)!=DialogResult.OK)return;
            WritePreference("GroupName_"+key,dialog.Value);
            Render();
        }).Enabled=ready;
        menu.Items.Add("Удалить группу",null,(_,_)=>{
            if (MessageBox.Show(this,$"Удалить все профили группы ({ids.Length}) и исключить их из будущих обновлений?",
                "Seeker",MessageBoxButtons.YesNo,MessageBoxIcon.Warning,MessageBoxDefaultButton.Button2)!=DialogResult.Yes) return;
            WritePreference("GroupName_"+key,"");
            foreach (var id in ids) { CatalogEditor.RemoveProfile(catalog,id); rowTests.Remove(id); }
            Changed(); Render();
        }).Enabled=ready && connection==null;
        return menu;
    }

    private async Task GroupRun(string key,string[] ids,RowTest? kind)
    {
        var network=ConnectionOptimizer.Network;
        ids=ids.Where(id=>catalog.GetPreferences(id).Enabled && DeepRejections.Allowed(network,id,catalog.GetPreferences(id).Priority)).ToArray();
        if(ids.Length==0)return;
        if(kind!=null) PrepareRows(ids);
        runningGroup=key;
        var token=operation!.Token;
        try
        {
            if (kind==RowTest.Full) { await TestBatchAsync(ids.ToHashSet()); return; }
            if(kind==RowTest.Speed){ await SpeedBatchAsync(ids); return; }
            if(kind==null && (connection!=null || Definitions().Count==0 || !await PrepareExclusiveAsync(true)))return;
            foreach (var id in ids)
            {
                token.ThrowIfCancellationRequested();
                try
                {
                    if (kind==null)
                    {
                        if((await PhysicalRoute.DetectAsync(token)) is not {ProtectConnection:false} current || current.Key!=routeProfile?.Key)
                        { DirectStatus("Подключение изменилось. Оптимизация группы остановлена.");return; }
                        await OptimizeServerAsync(id);
                    }

                }
                catch(Exception e) when (e is IOException or TimeoutException or HttpRequestException)
                { rowTests[id]=new RowResult { Ping=new LatencySample(null,1,0) }; }
                Render();
            }
        }
        finally { runningGroup=null; }
    }

    private ContextMenuStrip? serverMenu;

    private void ShowServerMenu(string id, Point at)
    {
        serverMenu?.Close();
        var menu = serverMenu = id.StartsWith("@",StringComparison.Ordinal) ? GroupMenu(id) : CreateServerMenu(id);
        menu.Closed += (_, _) =>
        {
            if (serverMenu == menu) serverMenu = null;
            if (IsHandleCreated && !IsDisposed) BeginInvoke(new Action(menu.Dispose));
            else menu.Dispose();
        };
        menu.Show(profiles, at);
    }

    private async Task TestRowAsync(string id, RowTest kind)
    {
        var server = catalog.Servers.FirstOrDefault(s => s.Id == id);
        if (server is null || automaticTesting) return;
        if(kind==RowTest.Full) { await TestBatchAsync([id]); return; }
        await SpeedBatchAsync([id]);
    }

    private async Task SpeedBatchAsync(string[] ids)
    {
        if(!await PrepareTests())return;
        var token=operation!.Token;
        var network=ConnectionOptimizer.Network;
        if(runningGroup!=null)ids=ids.Where(id=>DeepRejections.Allowed(network,id,catalog.GetPreferences(id).Priority)).ToArray();
        if(ids.Length==0)return;
        PrepareRows(ids);
        testRunning=true;
        StartScanAnimation(powerButton,manualRingProgress,servers:ids.Length);
        UpdateControls();
        try
        {
            using var slots=new SemaphoreSlim(10);
            async Task<(ImportedServer Server,XrayProfileProbe Probe,LatencySample Ping)?> PingWithSlot(string id)
            {
                await slots.WaitAsync(token);
                try { return await PingRowAsync(id); }
                finally { slots.Release(); }
            }
            var pings=await Task.WhenAll(ids.Select(PingWithSlot));
            var checkedRows=pings.Where(r=>r.HasValue).Select(r=>r!.Value).ToList();
            // Retry uncertain group results without competing core startups.
            if(ids.Length>1)
            {
                for(int i=0;i<checkedRows.Count;i++)
                {
                    if(Available(checkedRows[i].Ping))continue;
                    token.ThrowIfCancellationRequested();
                    var retry=await PingRowAsync(checkedRows[i].Server.Id);
                    if(retry is {} r && (Available(r.Ping) || r.Ping.RawReplies>checkedRows[i].Ping.RawReplies))
                        checkedRows[i]=r;
                }
            }
            foreach(var row in checkedRows.OrderBy(r=>r.Ping.MedianMs??double.MaxValue))
            {
                token.ThrowIfCancellationRequested();
                await SpeedRowAsync(row.Server,row.Probe,row.Ping,token);
            }
            token.ThrowIfCancellationRequested();
            if(!preview && network.Length>0 && network==ConnectionOptimizer.Network)
            {
                var stamp=DateTimeOffset.UtcNow;
                var prefs=DesktopConnection.Tests;
                var direct=historyScope==network && displayedDirectBaseline is {Running:ProbeStep.None} b &&
                    stamp-b.MeasuredAt<TimeSpan.FromMinutes(10)?b.WithTariff(prefs.DownloadTariff,prefs.UploadTariff):null;
                bool online=direct?.ComparableLatencyMs>0 || checkedRows.Any(r=>r.Ping.Successes>0);
                foreach(var row in checkedRows)
                    DeepRejections.Shared.Observe(network,row.Server.Id,catalog.GetPreferences(row.Server.Id).Priority,
                        stamp,row.Ping,rowTests.GetValueOrDefault(row.Server.Id)?.Speed,direct,online);
                DeepRejections.Shared.Flush(network);
            }
            if(!preview && historyScope is {Length:>0} && historyScope==ConnectionOptimizer.Network)
            {
                var now=DateTimeOffset.UtcNow;
                foreach(var id in ids)
                    if(rowTests.GetValueOrDefault(id) is {Ping:{} ping} row)
                        history[id]=new(row.At,ping.MedianMs,row.Speed?.DownloadMbps,row.Speed?.UploadMbps,
                            TestCells(ping,row.Speed,ProbeStep.None),null);
                WritePreference("LastTest-"+historyScope,System.Text.Json.JsonSerializer.Serialize(history));
            }
        }
        finally
        {
            EndSteps();
            testRunning=false;
            Render();
            if(token.IsCancellationRequested && systemTun is null && systemProxy is null)powerButton.ClearProgress();
            else powerButton.FinishProgress(systemTun is not null || systemProxy is not null);
        }
    }

    private async Task<(ImportedServer Server,XrayProfileProbe Probe,LatencySample Ping)?> PingRowAsync(string id)
    {
        var server=catalog.Servers.FirstOrDefault(s=>s.Id==id);
        if(server==null)return null;
        if (!Definitions().TryGetValue(ManualEngineFor(id), out var engine))
        {
            StatusText="Нет совместимого движка.";
            return null;
        }
        var token = operation!.Token;
        string directory = Path.GetDirectoryName(engine.Executable)!;
        var probe = DesktopConnection.CreateProbe(engine.Executable, engine.Sha256, directory,
            engine.Kind, tunSettings?.OutboundInterface);
        var available=ProfileDefinitions();
        probe.ResolveProfile=s=>DesktopConnection.Resolve(s,available);
        ApplyScanUpdate(new(id,Step:ProbeStep.Ping));
        LatencySample ping;
        probe.QuickSpeed=true;
        try { ping = await probe.LatencyAsync(server,token); }
        catch (Exception ex) when (!token.IsCancellationRequested &&
            ex is IOException or HttpRequestException or TimeoutException or OperationCanceledException)
        { ping = new LatencySample(null, 0, 0); }
        token.ThrowIfCancellationRequested();
        ApplyScanUpdate(new(id,ping));
        return (server,probe,ping);
    }

    private async Task SpeedRowAsync(ImportedServer server,XrayProfileProbe probe,LatencySample ping,CancellationToken token)
    {
        string id=server.Id;
        var result=new RowResult {Ping=ping};
        if (!Available(ping))
        {
            CommitRow(id,new RowResult { Ping = ping });
            StatusText = "Сервер недоступен. Проверка завершена.";
            return;
        }
        {
            var seed = new ServerMeasurement(id, DateTimeOffset.UtcNow, true, ping.MedianMs!.Value, 0, 0, 0, 0,
                Complete: false, IpStabilityAvailable: false);
            if(seed.LatencyMs>200)
            {
                result.Speed=seed with {SpeedIssue="Скорость пропущена при пинге выше 200 мс"};
                CommitRow(id,result);
                StatusText=result.Speed.SpeedIssue;
                return;
            }
            ApplyScanUpdate(new(id,Step:ProbeStep.Download));
            manualRingProgress.Report(new ScanProgress("speedOnly", 0, 1));
            var samples = new Progress<ServerMeasurement>(m =>
            {
                if (testRunning && operation?.Token == token && runningSteps.ContainsKey(id)) ApplyScanUpdate(new(id,Measurement:m));
            });
            try
            {
                var notify=(IProgress<ServerMeasurement>)samples;
                var first=await probe.SpeedAsync(server,seed with {PingTarget=ping.PingTarget},null,notify.Report,token);
                result.Speed=first;
            }
            catch(Exception e) when(!token.IsCancellationRequested &&
                e is IOException or HttpRequestException or TimeoutException or OperationCanceledException)
            { result.Speed=seed with {SpeedIssue="Не удалось запустить замер скорости"}; }
        }
        CommitRow(id,result);
    }
}
