using static Seeker.Desktop.DashboardTheme;
using Seeker.Core;

namespace Seeker.Desktop;

internal sealed partial class MainForm
{
    private sealed record PcProfile(string Key,string Label,string Baseline,DirectPreset Preset,bool Before,bool Last=false)
    {
        public override string ToString()=>Label+" · "+(Before?"До оптимизации":"Оптимизирован");
    }
    private static void UpsertPc(List<PcProfile> rows,PcProfile item)
    {
        int prior=rows.FindIndex(x=>x.Key==item.Key && x.Before==item.Before && (!item.Before || x.Baseline==item.Baseline));
        if(prior<0)rows.Add(item);
        else if(!item.Before)rows[prior]=item;
    }
    private static bool ResolvePc(PcProfile profile,int mtu,int[] candidates,TrialInfo[] options,out List<int> indices)
    {
        indices=[];
        var preset=profile.Preset;
        if(preset.Best!=mtu && !candidates.Contains(preset.Best))return false;
        using var snapshot=System.Text.Json.JsonDocument.Parse(profile.Baseline);
        var targets=snapshot.RootElement.GetProperty("values").EnumerateArray().ToDictionary(
            x=>x.GetProperty("Key").GetString()!,x=>x.GetProperty("Original").GetString()!);
        foreach(var choice in preset.Choices)targets[choice.Key]=choice.Candidate;
        foreach(var (key,value) in targets){
            if(options.Any(x=>x.Key==key && x.Original==value))continue;
            int index=Array.FindIndex(options,x=>x.Key==key && x.Candidate==value);
            if(index<0)return false;
            indices.Add(index);
        }
        return true;
    }
    private static void RememberPc(List<PcProfile> rows,PcProfile item)
    {
        UpsertPc(rows,item);
        for(int i=0;i<rows.Count;i++)
        {
            var row=rows[i];
            if(row.Key==item.Key)rows[i]=row with {Last=row.Before==item.Before && row.Baseline==item.Baseline};
        }
    }

    private bool pcDeferred;
    private async Task ResumePcAsync(PhysicalRoute? next)
    {
        pcDeferred=false;
        if(next==null || next.ProfileKey.Length==0 || rollbackFailed || closing)return;
        try
        {
            var selected=Profiles().FirstOrDefault(p=>p.Key==next.ProfileKey && p.Last);
            if(selected==null)return;
            if(next.ProtectConnection || connection!=null || systemTun!=null || systemProxy!=null)
            {
                if(pcMessage=="Профиль ПК будет применён после отключения VPN или прокси."){pcDeferred=true;return;}
                pcDeferred=true;
                DirectStatus("Профиль ПК будет применён после отключения VPN или прокси.");
                return;
            }
            await OptimizeDirectAsync(selected,true);
        }
        catch(OperationCanceledException){throw;}
        catch(Exception ex){DirectStatus("Не удалось применить профиль ПК. "+ex.Message);}
    }
    private const string PcStore="DirectProfilesV1";
    private List<PcProfile> Profiles()=>preview?[]:System.Text.Json.JsonSerializer.Deserialize<List<PcProfile>>(ReadPreference(PcStore)??"[]")??[];
    private void SaveProfiles(List<PcProfile> rows)
    {
        if(preview)return;
        Seeker.Core.PortableRegistry.SetValue(@"HKEY_CURRENT_USER\Software\Seeker",PcStore,System.Text.Json.JsonSerializer.Serialize(rows));
        reloadPc?.Invoke();
    }
    private Action? reloadPc,refreshPc;
    private void RefreshDirectPage()=>refreshPc?.Invoke();
    private string pcMessage="";
    private PcProfile? activePc;
    private void DirectPage(Fields f)
    {
        var start=f.Add(PageButton("Оптимизировать",true));
        var current=f.Add(new Label{ForeColor=DashboardTheme.Text,UseMnemonic=false});
        f.LabelLine("Профили");
        var tree=f.Add(new TreeView{Name="DirectProfiles",AccessibleName="Профили по сетям",
            BackColor=Surface,ForeColor=DashboardTheme.Text,LineColor=Muted,BorderStyle=BorderStyle.FixedSingle,
            HideSelection=false,FullRowSelect=true,Height=180});
        var bar=f.Add(new TableLayoutPanel{Height=38,ColumnCount=2,RowCount=1});
        Button ActionButton(string caption)
        {
            bar.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,50));
            var button=PageButton(caption);
            button.Dock=DockStyle.Fill;
            button.Margin=new Padding(1);
            button.Font=new Font("Segoe UI",10);
            bar.Controls.Add(button);
            return button;
        }
        var apply=ActionButton("Применить");
        var remove=ActionButton("Удалить");
        f.LabelLine("Для подбора и применения отключите Seeker. Потребуются права администратора. Сторонний VPN будет отключён. Подбор может прервать связь и израсходовать десятки ГБ.");
        f.LabelLine("При выходе настройки Windows сохраняются. При запуске и смене сети Seeker применяет последний выбранный для неё профиль. Windows может запросить права администратора.");
        var info=f.Add(new Label{ForeColor=DashboardTheme.Text,UseMnemonic=false});
        void Update()
        {
            var row=tree.SelectedNode?.Tag as PcProfile;
            bool available=!busy && connection==null && systemTun==null && systemProxy==null && !rollbackFailed;
            tree.Enabled=!busy;
            start.Enabled=optimizing || available;
            start.Text=optimizing?"Отменить":"Оптимизировать";
            apply.Enabled=available && row!=null && !IsActive(row);
            remove.Enabled=!busy && row!=null && !IsActive(row);
            string title="Текущий профиль — "+(activePc?.ToString()??"Системные настройки");
            if(info.Text!=pcMessage || current.Text!=title){current.Text=title;info.Text=pcMessage;f.PerformLayout();}
        }
        bool IsActive(PcProfile row)=>row.Key==activePc?.Key && row.Before==activePc.Before && row.Baseline==activePc.Baseline;
        void Reload()
        {
            tree.BeginUpdate();
            tree.Nodes.Clear();
            try{
                foreach(var group in Profiles().GroupBy(x=>x.Key)){
                    var root=tree.Nodes.Add(group.First().Label);
                    int n=0;
                    foreach(var item in group.OrderByDescending(x=>x.Before)){
                        var child=root.Nodes.Add(item.Before?(++n==1?"До оптимизации":"До оптимизации ("+n+")"):"Оптимизирован");
                        child.Tag=item;
                        if(IsActive(item)){child.ForeColor=Teal;tree.SelectedNode=child;}
                    }
                    root.Expand();
                }
            }catch(System.Text.Json.JsonException){pcMessage="Ошибка чтения списка профилей.";}
            finally{tree.EndUpdate();}
            Update();
        }
        refreshPc=Update; reloadPc=Reload;
        f.Disposed+=(_,_)=>{if(refreshPc==Update){refreshPc=null;reloadPc=null;}};
        tree.AfterSelect+=(_,_)=>Update();
        start.Click+=(_,_)=>{if(optimizing)operation?.Cancel();else if(!busy)Run(()=>OptimizeDirectAsync());};
        apply.Click+=(_,_)=>{
            if(busy)return;
            if(tree.SelectedNode?.Tag is PcProfile row)Run(()=>OptimizeDirectAsync(row));

        };
        remove.Click+=(_,_)=>{
            if(tree.SelectedNode?.Tag is not PcProfile row || busy || IsActive(row))return;
            if(MessageBox.Show(this,"Удалить профиль «"+row+"»?","Seeker",MessageBoxButtons.YesNo)!=DialogResult.Yes)return;
            try{
                var rows=Profiles();
                rows.RemoveAll(x=>x.Key==row.Key && x.Before==row.Before && x.Baseline==row.Baseline);
                SaveProfiles(rows);
            }catch(Exception e){DirectStatus(e.Message);}
        };
        Reload();
    }
    private bool optimizing, rollbackFailed;
    private MtuSession? directSession;
    private string? directNetwork, directAdapter;
    private string AdapterIdentity()
    {
        try
        {
            var nic=System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces()
                .FirstOrDefault(n=>n.Id==directAdapter && n.OperationalStatus==System.Net.NetworkInformation.OperationalStatus.Up);
            if(nic==null)return "";
            var info=nic.GetIPProperties();
            var ips=info.UnicastAddresses.Where(a=>a.Address.AddressFamily==System.Net.Sockets.AddressFamily.InterNetwork)
                .Select(a=>a.Address.ToString()).Order().ToArray();
            var gateways=info.GatewayAddresses.Where(a=>a.Address.AddressFamily==System.Net.Sockets.AddressFamily.InterNetwork)
                .Select(a=>a.Address.ToString()).Order();
            return ips.Length==0?"":nic.Id+"|"+string.Join(",",ips)+"|"+string.Join(",",gateways);
        }
        catch(System.Net.NetworkInformation.NetworkInformationException){return "";}
    }

    private async Task VerifyAdapter(CancellationToken token)
    {
        for(int i=0;i<20;i++)
        {
            token.ThrowIfCancellationRequested();
            var key=AdapterIdentity();
            if(key==directNetwork)return;
            if(key.Length>0 && i>=2)break;
            await Task.Delay(250,token);
        }
        throw new IOException("Изменился адрес, шлюз или доступность выбранного адаптера.");
    }
    private long nextNetworkCheck;

    private async void CheckDirectSession()
    {
        if (directSession == null || busy || closing || Environment.TickCount64 < nextNetworkCheck) return;
        nextNetworkCheck = Environment.TickCount64 + 5000;
        var session = directSession;
        bool valid = directNetwork == AdapterIdentity() && await session.IsCurrentAsync();
        if (!valid && directSession==session && !busy && !closing) Run(StopDirectAsync);
    }

    private void DirectStatus(string message)
    {
        StatusText = message;
        pcMessage=message;
        RefreshDirectPage();
    }

    private async Task StopDirectAsync()
    {
        var session = directSession;
        if (session == null) return;
        try
        {
            await session.DisposeAsync();
            DirectStatus("Пробные изменения отменены.");
        }
        catch
        {
            rollbackFailed=true;
            DirectStatus($"Не подтверждён возврат параметров Windows (MTU {(session.Original==0 ? "недоступен" : session.Original.ToString())}). Перезапустите Seeker для проверки журнала.");
            if (!preview) MessageBox.Show(this,StatusText,"Seeker",MessageBoxButtons.OK,MessageBoxIcon.Warning);
        }
        finally
        {
            directSession = null; reloadPc?.Invoke();
            DesktopConnection.Configure(preferences.Tests);
        }
    }

    private async Task OptimizeDirectAsync(PcProfile? selected=null,bool automatic=false)
    {
        if(selected!=null && !automatic){
            var route=await PhysicalRoute.DetectAsync(operation!.Token);
            if(route?.ProfileKey!=selected.Key){DirectStatus("Подключитесь к сети выбранного профиля.");return;}
        }
        if (directSession != null) { await StopDirectAsync(); if(rollbackFailed)return; }
        if (connection != null || preview) return;
        var token = operation!.Token;
        rollbackFailed=false;
        optimizing = testRunning = true;
        pcMessage="Подготовка…";
        UpdateControls();
        bool keep = false;
        string status = "Подбор отменён.";
        try
        {
            if (!System.Net.NetworkInformation.NetworkInterface.GetIsNetworkAvailable())
            { status="Нет подключения. Подбор не запущен."; return; }
            if(!automatic && !await PrepareExclusiveAsync(true)){status=StatusText;return;}
            var adapter = await MtuSession.PhysicalAsync(token);
            if (adapter == null || routeProfile==null || Guid.Parse(adapter.Id)!=routeProfile.Id)
            {
                status = "Не удалось подтвердить физический маршрут IPv4.";
                return;
            }
            directAdapter=adapter.Id; directNetwork = AdapterIdentity();
            var address = adapter.GetIPProperties().UnicastAddresses.FirstOrDefault(a =>
                a.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)?.Address;
            if (address==null) { status="Прямой IPv4 недоступен. Подбор не запущен."; return; }
            if (string.IsNullOrEmpty(directNetwork)) { status="Не удалось определить сеть."; return; }
            token.ThrowIfCancellationRequested();
            directSession = await MtuSession.StartAsync(adapter, token);
            int original=directSession.Original;
            var options=System.Text.Json.JsonSerializer.Deserialize<TrialInfo[]>(await directSession.OptionAsync(selected==null?"list":"profile")) ?? [];
            token.ThrowIfCancellationRequested();
            async Task CheckExclusive()
            {
                if((await PhysicalRoute.DetectAsync(token)) is not {ProtectConnection:false} active || active.Id!=routeProfile.Id)
                    throw new IOException("Изменился маршрут или включён другой VPN. Подбор прерван.");
            }
            StartScanAnimation(manualRingProgress);
            int best=original, skipped=original==0 ? 1 : 0;
            var accepted=new List<int>();
            async Task<ConnectionOptimizer.Comparison?> Compare(string name,int mtu,int[] fields)
            {
                bool dual=fields.Any(i=>options[i].Key is "Family" or "*LsoV2IPv6");
                bool applied=false, unavailable=false;
                async Task<bool> Toggle(bool on)
                {
                    if (on==applied) return true;
                    if(on)
                    {
                        await VerifyAdapter(token);
                        await CheckExclusive();
                    }
                    applied=on;
                    foreach (var index in on ? fields : fields.Reverse())
                    {
                        if (on) token.ThrowIfCancellationRequested();
                        if (await directSession.OptionAsync((on?"on:":"off:")+index)!="ok") return false;
                    }
                    if (mtu!=original && !await directSession.SetAsync(on ? mtu : original)) return false;
                    return true;
                }
                try
                {
                    return await ConnectionOptimizer.CompareAsync(
                        dual ? [SpeedSite.Cloudflare, SpeedSite.Clouvider] : [SpeedSite.Moscow, SpeedSite.Cloudflare, SpeedSite.Clouvider],
                        async (site,i)=>{
                            if (unavailable) return null;
                            DirectStatus($"{name} · {site} · {i+1}/4");
                            StatusText=$"{name} · {site} · {i+1}/4";
                            if (!await Toggle(i is 1 or 2)) { unavailable=true; return null; }
                            token.ThrowIfCancellationRequested();
                            await VerifyAdapter(token);
                            return await ConnectionOptimizer.MeasureAsync(false,token,site:site,
                                target:site==SpeedSite.Moscow ? DirectBaselineProbe.MoscowTarget : NetworkMeasurements.DefaultPing,
                                source:dual ? null : address,interfaceIndex:dual ? null : routeProfile.Index);
                        },token);
                }
                finally { await Toggle(false); }
            }

            var rows=Profiles();
            var identity=routeProfile.ProfileKey;
            var key=identity==""?Guid.NewGuid().ToString("N"):identity;
            var label=rows.FirstOrDefault(x=>x.Key==key)?.Label??routeProfile.NetworkLabel;
            if(!rows.Any(x=>x.Key==key)){
                var baseName=label;
                for(int n=2;rows.Any(x=>x.Label==label);n++)label=baseName+" "+n;
            }
            var baseline=System.Text.Json.JsonSerializer.Serialize(new{original,values=options.Select(x=>new{x.Key,x.Original}).Distinct().OrderBy(x=>x.Key)});
            if(selected!=null && selected.Key!=key){
                status="Сеть изменилась. Профиль не применён.";return;
            }
            if(selected==null && !rows.Any(x=>x.Key==key && x.Before && x.Baseline==baseline)){
                var count=rows.Count(x=>x.Key==key && x.Before);
                UpsertPc(rows,new(key,count==0?label:label+" ("+(count+1)+")",baseline,new(original,original,[]),true));
                SaveProfiles(rows);
            }
            var preset=selected?.Preset;
            ConnectionOptimizer.Comparison? final=null;
            int[] candidates=TemporaryMtu.Candidates(original,adapter.GetIPProperties().GetIPv4Properties()?.Mtu).ToArray();
            if(preset!=null)
            {
                if(!ResolvePc(selected!,original,candidates,options,out var indices)){
                    status="Адаптер не поддерживает все параметры профиля. Изменения не применены.";return;
                }
                best=preset.Best;accepted.AddRange(indices);
            }
            else
            {
                double gain=0;
                foreach (var mtu in candidates)
                {
                    var result=await Compare("MTU "+mtu,mtu,[]);
                    if (result==null) { skipped++; continue; }
                    if (!result.Tuned) continue;
                    var r=result.Runs;
                    double Value(DirectTrial t)=>Math.Sqrt(t.Download*t.Upload)/Math.Sqrt(t.Ping*(t.Loaded??t.Ping));
                    double ratio=(Value(r[1])+Value(r[2]))/(Value(r[0])+Value(r[3]));
                    if (ratio>gain) { best=mtu; gain=ratio; }
                }
                for (int i=0;i<options.Length;i++)
                {
                    var o=options[i];
                    var result=await Compare(o.Key,original,[i]);
                    if (result==null) skipped++;
                    else if (result.Tuned) accepted.Add(i);
                }
                if (best==original && accepted.Count==0)
                { status=$"Устойчивого выигрыша нет. Пропущено или без замера — {skipped}."; return; }
                final=await Compare("Итог",best,accepted.ToArray());
            }
            if (selected==null && final?.Tuned!=true) { status="Итоговая проверка не подтвердила прирост. Параметры возвращены."; return; }
            await CheckExclusive();
            await VerifyAdapter(token);
            if((await PhysicalRoute.DetectAsync(token))?.ProfileKey!=identity)throw new IOException("Сеть изменилась.");
            var names=new List<string>();
            foreach (var index in accepted)
            {
                token.ThrowIfCancellationRequested();
                if (await directSession.OptionAsync("on:"+index)!="ok") throw new IOException("Параметр изменился.");
                var option=options[index];
                names.Add($"{option.Key.TrimStart('*')} {option.Original} → {option.Candidate}");
            }
            if (best!=original) { if (!await directSession.SetAsync(best)) throw new IOException("Выбранный MTU больше недоступен."); names.Add($"MTU {original} → {best}"); }
            token.ThrowIfCancellationRequested();
            await VerifyAdapter(token);
            DesktopConnection.Configure(preferences.Tests);
            string Describe(DirectTrial t)=>$"{t.Ping:0} мс, ↓{t.Download:0.#} ↑{t.Upload:0.#} Мбит/с";
            status=final==null?"Применён профиль «"+label+"».":$"Windows · {adapter.Name} · {string.Join(", ",names)}\n{Describe(final.Runs[0])} → {Describe(final.Runs[1])}\nПропущено или без замера — {skipped}.";
            if((await PhysicalRoute.DetectAsync(token)) is not {ProtectConnection:false} verified || verified.Key!=routeProfile.Key || verified.ProfileKey!=identity)
                throw new IOException("Сменилось физическое подключение.");
            var saved=new DirectPreset(original,best,accepted.Select(i=>options[i]).ToArray());

            var profileResult=selected??new PcProfile(key,label,baseline,saved,false);
            token.ThrowIfCancellationRequested();
            await directSession.CommitAsync();
            directSession=null;
            keep=true;
            pcDeferred=false;
            activePc=profileResult;
            if(!automatic)
            {
                RememberPc(rows,profileResult);
                try { SaveProfiles(rows); }
                catch(Exception e){status="Параметры применены, но выбор не сохранён. "+e.Message;}
            }
            reloadPc?.Invoke();
            SelectScope(profileResult.Before?"normal":ConnectionOptimizer.ScopeKey(System.Text.Json.JsonSerializer.Serialize(profileResult.Preset),"optimized"));
        }
        catch (System.Net.Sockets.SocketException) { status="Сеть или адрес проверки недоступны. Подбор остановлен."; }
        catch (OperationCanceledException) { status = token.IsCancellationRequested ? "Подбор отменён пользователем." : "Истекло время ожидания сетевой проверки."; }
        catch (System.ComponentModel.Win32Exception ex) when (ex.NativeErrorCode == 1223) { status = "Запрос прав администратора отменён."; }
        catch (Exception ex) { status = "Не удалось проверить адаптер Windows. " + ex.Message; }
        finally
        {
            if (!keep && directSession != null) await StopDirectAsync();
            optimizing = testRunning = false;
            powerButton.ClearProgress();
            UpdateControls();
            if (!rollbackFailed) DirectStatus(status);
            reloadPc?.Invoke();
        }
    }
}
